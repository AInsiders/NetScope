package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

var labLAN = localLAN{"192.168.42.10", "Lab adapter", netip.MustParsePrefix("192.168.42.0/24")}
var labPeer = netip.MustParseAddr("192.168.42.31")

func TestDesktopDeviceNetworkLimits(t *testing.T) {
	for _, raw := range []string{"192.168.42.0", "192.168.42.255", "192.168.42.10", "192.168.43.31", "10.0.0.1", "127.0.0.1", "0.0.0.0", "203.0.113.1", "169.254.10.2", "::1", "::ffff:192.168.42.31"} {
		ip := netip.MustParseAddr(raw)
		if labLAN.allows(ip) {
			t.Error("allowed non-neighbor", raw)
		}
		if _, err := sharedLAN(ip, []localLAN{labLAN}); err == nil {
			t.Error("cross-network client")
		}
	}
	if _, err := sharedLAN(labPeer, []localLAN{labLAN}); err != nil {
		t.Fatal(err)
	}
	n := deviceNetwork{localLAN: labLAN, Category: "Public", Key: randomHex(16)}
	if _, ok := chooseDeviceNetwork([]deviceNetwork{n}, deviceConfig{}); ok {
		t.Fatal("auto-enabled Public discovery")
	}
	conf := deviceConfig{TrustedNetwork: n.Key}
	if _, ok := chooseDeviceNetwork([]deviceNetwork{n}, conf); !ok {
		t.Fatal("specific approval ignored")
	}
	n.Key = randomHex(16)
	if n.trusted(conf) {
		t.Fatal("approval extended to another public network")
	}
	n.Category = "Private"
	if !n.trusted(conf) {
		t.Fatal("private profile not supported")
	}
	conf.Disabled = true
	if _, ok := chooseDeviceNetwork([]deviceNetwork{n}, conf); ok {
		t.Fatal("disabled discovery")
	}
	id, run := randomHex(16), randomHex(16)
	b := beaconPrefix + id + " " + run
	if key, nonce, ok := decodeBeacon([]byte(b)); !ok || key != id || nonce != run {
		t.Fatal("bad discovery message")
	}
	for _, bad := range []string{b + " ", b + "1234", strings.ToUpper(b), b[1:], beaconPrefix + id + " " + strings.Repeat("z", 32)} {
		if _, _, ok := decodeBeacon([]byte(bad)); ok {
			t.Fatal("bad beacon accepted")
		}
	}
}

type pairFixture struct {
	c    *deviceCenter
	conf *deviceConfig
	ip   netip.Addr
}

func memoryPC(t *testing.T, addr string, save *deviceConfig) *pairFixture {
	t.Helper()
	d, _ := testDesktop(t)
	d.snapshot = func() (snapshot, error) { return snapshot{}, nil }
	if save == nil {
		save = &deviceConfig{}
	}
	pc, err := initDeviceCenter(d, *save, func(v deviceConfig) error { *save = v; return nil }, func() bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	d.devices = pc
	ctx, cancel := context.WithCancel(context.Background())
	n := deviceNetwork{localLAN: labLAN, Category: "Private", Key: randomHex(16)}
	n.IP = addr
	pc.networks = []deviceNetwork{n}
	pc.channel = &localChannel{network: n, center: pc, ctx: ctx, cancel: cancel, outgoing: make(chan struct{}, 3)}
	pc.channel.renew(time.Now())
	t.Cleanup(pc.close)
	return &pairFixture{pc, save, netip.MustParseAddr(addr)}
}
func linkLab(t *testing.T, a, b *pairFixture) {
	t.Helper()
	for _, pair := range [][2]*pairFixture{{a, b}, {b, a}} {
		local, remote := pair[0], pair[1]
		local.c.channel.record(time.Now(), remote.ip, remote.c.id, remote.c.runID)
		remoteChannel := remote.c.channel
		local.c.channel.dial = func(_ context.Context, ip netip.Addr) (net.Conn, error) {
			if ip != remote.ip {
				return nil, errLAN
			}
			client, server := net.Pipe()
			go remoteChannel.accept(server, local.ip)
			return client, nil
		}
	}
}
func (f *pairFixture) act(what string, other *pairFixture, match string) error {
	_, err := f.c.action(deviceAction{Action: what, Confirm: true, Role: "manager", Device: other.c.id, Match: match})
	return err
}
func tickLab(t *testing.T, f *pairFixture) error {
	t.Helper()
	ch, jobs := f.c.tasks(time.Now())
	if len(jobs) != 1 {
		t.Fatalf("expected one task, got %d", len(jobs))
	}
	j := jobs[0]
	res, _, err := ch.send(context.Background(), j.addr, j.id, j.request)
	f.c.finishTask(time.Now(), ch, j, res, err)
	return err
}
func pairLab(t *testing.T, a, b *pairFixture) {
	t.Helper()
	linkLab(t, a, b)
	if err := a.act("pair", b, ""); err != nil {
		t.Fatal(err)
	}
	p := a.c.pending[b.c.id]
	if p == nil || b.c.pending[a.c.id] == nil || p.Match != b.c.pending[a.c.id].Match || len(p.Match) != 8 || p.Binding != b.c.pending[a.c.id].Binding {
		t.Fatal("TLS-bound comparison mismatch")
	}
	if err := a.act("accept", b, "bad"); err == nil {
		t.Fatal("wrong match")
	}
	if err := a.act("accept", b, p.Match); err != nil {
		t.Fatal(err)
	}
	if err := tickLab(t, a); err != nil {
		t.Fatal(err)
	}
	if len(a.conf.Peers)+len(b.conf.Peers) != 0 || b.c.link != nil {
		t.Fatal("single-sided confirmation committed trust")
	}
	if err := b.act("accept", a, p.Match); err != nil {
		t.Fatal(err)
	}
	if err := tickLab(t, a); err != nil {
		t.Fatal(err)
	}
	if len(a.conf.Peers) != 1 || len(b.conf.Peers) != 1 || b.c.manager != a.c.id || a.c.manager != "" {
		t.Fatal("missing or reversed approval")
	}
	if err := tickLab(t, b); err != nil {
		t.Fatal(err)
	}
}
func TestDesktopDeviceConsentAndRevoke(t *testing.T) {
	a, b := memoryPC(t, labLAN.IP, nil), memoryPC(t, labPeer.String(), nil)
	pairLab(t, a, b)
	if !a.c.peers[b.c.id].view.Online || !b.c.peers[a.c.id].view.Online {
		t.Fatal("one-sided status")
	}
	a.c.refreshInventory()
	b.c.refreshInventory()
	if v, err := a.c.page(); err != nil || len(v.Peers) != 1 || v.Peers[0].Role != "manager" || v.Local != nil {
		t.Fatal("bad controller view")
	}
	if v, err := b.c.page(); err != nil || len(v.Peers) != 1 || v.Peers[0].Role != "member" || v.Local == nil {
		t.Fatal("bad member view")
	}
	if _, err := a.c.action(deviceAction{Action: "label", Device: b.c.id, Name: "Finance laptop", Group: "Finance", Confirm: true}); err != nil {
		t.Fatal(err)
	}
	oldID := a.c.id
	a.c.close()
	b.c.close()
	a = memoryPC(t, "192.168.42.19", a.conf)
	b = memoryPC(t, "192.168.42.32", b.conf)
	linkLab(t, a, b)
	if a.c.id != oldID || a.c.cfg.Peers[b.c.id].Group != "Finance" {
		t.Fatal("lost identity or organization")
	}
	if err := tickLab(t, b); err != nil {
		t.Fatal("could not reconnect", err)
	}
	if !a.c.peers[b.c.id].view.Online || a.c.peers[b.c.id].view.Address != b.ip.String() {
		t.Fatal("could not follow verified IP change")
	}
	if err := b.act("forget", a, ""); err != nil {
		t.Fatal(err)
	}
	if b.c.manager != "" || len(b.conf.Peers) > 0 || b.c.link != nil {
		t.Fatal("remote trust retained")
	}
	a.c.peers[b.c.id].last = time.Time{}
	if err := tickLab(t, a); err == nil {
		t.Fatal("reconnected after local revocation")
	}
}
func TestDesktopDeviceTLSInMemory(t *testing.T) {
	a, b := memoryPC(t, labLAN.IP, nil), memoryPC(t, labPeer.String(), nil)
	linkLab(t, a, b)
	id := b.c.id
	// A new computer at the same IP has a different private key.
	other := memoryPC(t, b.ip.String(), nil)
	linkLab(t, a, other)
	if err := a.act("pair", b, ""); err == nil || len(other.c.pending) != 0 {
		t.Fatal("wrong public key accepted")
	}
	if _, err := authenticatedPeer(tls.ConnectionState{}, id, time.Now()); err == nil {
		t.Fatal("unauthenticated peer")
	}
	linkLab(t, a, b)
	b.c.unlocked = func() bool { return false }
	if err := a.act("pair", b, ""); err == nil || len(b.c.pending) > 0 {
		t.Fatal("started pairing against locked desktop")
	}
	b.c.unlocked = func() bool { return true }
	if err := a.act("pair", b, ""); err != nil {
		t.Fatal(err)
	}
	p := a.c.pending[id]
	p.Until = time.Now().Add(-time.Second)
	if err := a.act("accept", b, p.Match); err == nil {
		t.Fatal("expired comparison accepted")
	}
	if len(a.conf.Peers)+len(b.conf.Peers) > 0 {
		t.Fatal("unconfirmed trust")
	}
}
func TestDesktopDeviceBoundary(t *testing.T) {
	a, b := randomHex(16), randomHex(16)
	p := peerPacket{Version: deviceProtocol, Kind: "begin", Manager: a}
	if !p.valid(a, b) {
		t.Fatal("begin")
	}
	p.Report = &deviceReport{}
	if p.valid(a, b) {
		t.Fatal("inventory before trust")
	}
	p.Report = nil
	p.Name = "Alice"
	if p.valid(a, b) {
		t.Fatal("premature name disclosure")
	}
	p.Name = ""
	p.Kind = "sync"
	p.Binding = randomHex(16)
	p.Revision = 1
	p.Run = randomHex(16)
	p.Name = "Lab"
	if !p.valid(a, b) || p.valid(b, a) {
		t.Fatal("role confusion")
	}
	p.Pause = []string{"cmd.exe"}
	if p.valid(a, b) {
		t.Fatal("raw program as a remote request")
	}
	p.Pause = []string{randomHex(16)}
	var out bytes.Buffer
	if writePeer(&out, p) != nil {
		t.Fatal("bad frame")
	}
	got, err := readPeer(&out)
	if err != nil || !got.valid(a, b) {
		t.Fatal("frame parse")
	}
	for _, body := range []string{`{"command":"run"}`, `{}{}`, `[]`, strings.Repeat("x", maxReportBytes+1)} {
		buf := binary.BigEndian.AppendUint32(nil, uint32(len(body)))
		if _, err := readPeer(bytes.NewReader(append(buf, body...))); err == nil {
			t.Fatal("invalid frame")
		}
	}
	packet := deviceReport{Version: deviceProtocol, Name: "Lab", Platform: "Windows", Sequence: 1, Control: true, Apps: []appReport{{ID: randomHex(16), Name: "example.exe"}}}
	if !packet.valid() {
		t.Fatal("valid report refused")
	}
	packet.Apps[0].Paused = true
	if packet.valid() {
		t.Fatal("unapproved pauses")
	}
	packet.Apps[0].Name = `C:\sample.exe`
	packet.Apps[0].Paused = false
	if packet.valid() {
		t.Fatal("app path sent to manager")
	}
}
func TestDesktopDeviceIsolation(t *testing.T) {
	a, b := memoryPC(t, labLAN.IP, nil), memoryPC(t, labPeer.String(), nil)
	pairLab(t, a, b)
	a.c.sequence += 10
	old := a.c.prepareLocked(b.c.id)
	newer := a.c.prepareLocked(b.c.id)
	if err := b.c.syncLocked(time.Now(), a.ip, a.c.id, newer); err != nil {
		t.Fatal(err)
	}
	if err := b.c.syncLocked(time.Now(), a.ip, a.c.id, old); err == nil {
		t.Fatal("stale state")
	}
	bad := a.c.prepareLocked(b.c.id)
	bad.Binding = randomHex(16)
	if err := b.c.syncLocked(time.Now(), a.ip, a.c.id, bad); err == nil {
		t.Fatal("wrong pairing")
	}
	if _, err := b.c.action(deviceAction{Action: "block", Confirm: true, Device: a.c.id, App: randomHex(16)}); err == nil {
		t.Fatal("member controlled manager")
	}
	a.c.peers[b.c.id].desired[randomHex(16)] = true
	a.c.expireLocked(time.Now().Add(deviceTimeout + time.Second))
	if a.c.peers[b.c.id].view.Online || len(a.c.peers[b.c.id].desired) > 0 {
		t.Fatal("stale requests survived disconnect")
	}
	config, _ := json.Marshal(*b.conf)
	for _, x := range []string{"192.168.42.", "Finance laptop", "test.com"} {
		if strings.Contains(string(config), x) {
			t.Fatal("session data persisted")
		}
	}
	b.c.save = func(deviceConfig) error { return errors.New("denied") }
	if err := b.act("forget", a, ""); err == nil || b.c.link == nil {
		t.Fatal("reported unsaved edit as successful")
	}
}
func TestDesktopDeviceConcurrentRefresh(t *testing.T) {
	a, b := memoryPC(t, labLAN.IP, nil), memoryPC(t, labPeer.String(), nil)
	pairLab(t, a, b)
	var workers sync.WaitGroup
	for i := range 12 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			if i%2 == 0 {
				b.c.refreshInventory()
			} else {
				_, _ = b.c.page()
			}
		}()
	}
	workers.Wait()
}

// End-to-end control messages go over real TLS on in-memory pipes. The only
// enforcement target here is a recording fake, never a Windows session.
func TestDesktopDevicePairedAppRoundTrip(t *testing.T) {
	manager, member := memoryPC(t, labLAN.IP, nil), memoryPC(t, labPeer.String(), nil)
	pairLab(t, manager, member)
	d, _, sample := sourceFixture(t)
	helper := &mockManaged{mockShield: &mockShield{}}
	d.session = helper
	member.c.desktop = d
	member.c.link.desktop = d
	member.c.refreshInventory()
	syncOnce := func() {
		member.c.peers[manager.c.id].lastTry = time.Time{}
		if err := tickLab(t, member); err != nil {
			t.Fatal(err)
		}
	}
	syncOnce()
	remoteView := manager.c.peers[member.c.id]
	if len(remoteView.view.Apps) != 1 {
		t.Fatal("missing shared report")
	}
	id := remoteView.view.Apps[0].ID
	command := func(a, b *pairFixture, action string) error {
		_, err := a.c.action(deviceAction{Action: action, Device: b.c.id, App: id, Confirm: true})
		return err
	}
	if command(manager, member, "block") == nil {
		t.Fatal("manager controlled a view-only app")
	}
	if err := command(member, manager, "grant"); err != nil {
		t.Fatal(err)
	}
	syncOnce()
	if err := command(manager, member, "block"); err != nil {
		t.Fatal(err)
	}
	syncOnce()
	syncOnce()
	if !remoteView.view.Apps[0].Paused || len(helper.calls) == 0 || len(helper.calls[0]) != 1 || helper.calls[0][0] != sampleOwner {
		t.Fatal("missing scoped enforcement confirmation")
	}
	if err := command(manager, member, "allow"); err != nil {
		t.Fatal(err)
	}
	syncOnce()
	syncOnce()
	if remoteView.view.Apps[0].Paused || len(helper.calls[len(helper.calls)-1]) != 0 {
		t.Fatal("release unconfirmed")
	}
	if err := command(manager, member, "block"); err != nil {
		t.Fatal(err)
	}
	syncOnce()
	if err := command(member, manager, "revoke"); err != nil {
		t.Fatal(err)
	}
	if len(helper.calls[len(helper.calls)-1]) != 0 {
		t.Fatal("revoke did not release")
	}
	syncOnce()
	if len(remoteView.desired) != 0 || len(member.conf.Peers[manager.c.id].Selected) != 0 {
		t.Fatal("revoked permission preserved")
	}
	v, _ := manager.c.page()
	data, _ := json.Marshal(v)
	if bytes.Contains(data, []byte("Program Files")) || bytes.Contains(data, []byte(sample.Remote)) {
		t.Fatal("report disclosed private details")
	}
}
