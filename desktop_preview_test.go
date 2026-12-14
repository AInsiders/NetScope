package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestAccessPreviewEstimatesWithoutChangingRules(t *testing.T) {
	now := time.Now().UnixMilli()
	peer := "198.51.100.50"
	first := socketSample(peer, 50001, now)
	second := socketSample("192.0.2.24", 50002, now)
	third := socketSample("192.0.2.52", 50003, now)
	third.PID++
	fourth := socketSample("192.0.2.52", 50004, now)
	fourth.Program = ""
	fourth.PID = 0
	incoming := socketSample("2001:db8::1", 50010, now)
	incoming.Direction = "inbound"
	incoming.Src, incoming.Dst = incoming.Dst, incoming.Src
	incoming.SPort, incoming.DPort = incoming.DPort, incoming.SPort
	incoming.Port = incoming.DPort
	incoming.derive()
	udp := first
	udp.Transport = "UDP"
	self := socketSample("127.0.0.1", 50011, now)
	items := []approval{{Application: sampleOwner}, {Address: netip.MustParseAddr(peer), Direction: "outbound", Protocol: "TCP", Port: 443}}
	calls := 0
	identify := func(pid uint32, name string) string {
		calls++
		if pid == first.PID {
			return sampleOwner
		}
		return `\device\harddiskvolume8\second\sample.exe`
	}
	list := []Event{first, second, third, fourth, incoming, udp, self}
	p, err := estimateAccess(context.Background(), "both", now, list, items, identify)
	if err != nil || p.Checked != 5 || p.Matched != 3 || p.Unmatched != 1 || p.Unknown != 1 || p.Groups != 2 || calls != 2 {
		t.Fatalf("incorrect estimate or identity cache: %+v (%d) %v", p, calls, err)
	}
	bytes, _ := json.Marshal(p)
	if strings.Contains(string(bytes), peer) || strings.Contains(string(bytes), "harddiskvolume") || strings.Contains(string(bytes), "123456") {
		t.Fatal("estimate exposes identity details")
	}
	p, err = estimateAccess(context.Background(), "inbound", now, list, items[1:], identify)
	if err != nil || p.Checked != 1 || p.Matched != 0 || p.Unmatched != 1 {
		t.Fatalf("direction: %+v %v", p, err)
	}
	wrong := []approval{
		{Address: netip.MustParseAddr(incoming.Remote), Direction: "outbound", Protocol: "TCP", Port: uint16(incoming.Port)},
		{Address: netip.MustParseAddr(incoming.Remote), Direction: "inbound", Protocol: "UDP", Port: uint16(incoming.Port)},
		{Address: netip.MustParseAddr(incoming.Remote), Direction: "inbound", Protocol: "TCP", Port: uint16(incoming.Port + 1)},
	}
	p, err = estimateAccess(context.Background(), "inbound", now, list, wrong, identify)
	if err != nil || p.Matched != 0 || p.Unmatched != 1 {
		t.Fatalf("endpoint match was widened: %+v %v", p, err)
	}
	wrong[0].Direction = "inbound"
	p, err = estimateAccess(context.Background(), "inbound", now, list, wrong, identify)
	if err != nil || p.Matched != 1 || p.Unmatched != 0 || p.Groups != 0 {
		t.Fatalf("IPv6 incoming estimate: %+v %v", p, err)
	}
}

func TestAccessPreviewNoWritesAndPrivacy(t *testing.T) {
	d, g := testDesktop(t)
	count := 0
	d.snapshot = func() (snapshot, error) {
		count++
		return snapshot{sockets: []socketEntry{
			{tcpPair: tcpPair{netip.MustParseAddrPort("192.0.2.5:53000"), netip.MustParseAddrPort("198.51.100.1:443")}, state: "established"},
			{tcpPair: tcpPair{netip.MustParseAddrPort("127.0.0.1:53000"), netip.MustParseAddrPort("127.0.0.1:443")}, state: "established"},
		}}, nil
	}
	d.app.sys.Config.Programs = false
	d.identify = func(uint32, string) string { t.Fatal("unexpected process query"); return "" }
	d.store = func([]byte) error { t.Fatal("preview wrote the profile"); return nil }
	d.open = func(context.Context) (shieldSession, error) { t.Fatal("preview tried to elevate"); return nil, nil }
	ctx := context.Background()
	p, err := d.preview(ctx, "both")
	if err != nil || p.Checked != 1 || p.Unmatched != 1 || count != 1 || p.Apps[0].Program != "" {
		t.Fatalf("%v %+v", err, p)
	}
	if d.app.model.Samples != 0 || len(d.approved) > 0 || len(d.active) != 0 || g.mode != "" || d.session != nil {
		t.Fatal("preview changed protection")
	}
	if _, err = d.preview(ctx, "bad"); err == nil {
		t.Fatal("invalid mode")
	}
	cancelCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err = d.preview(cancelCtx, "both"); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation")
	}
	d.app.sys.Config.Capture = false
	if _, err = d.preview(ctx, "both"); err == nil || count != 1 {
		t.Fatal("preview ran after monitoring was paused")
	}
	if _, err = (*desktopShield)(nil).preview(ctx, "both"); err == nil {
		t.Fatal("available outside desktop")
	}
}

func TestAccessPreviewTruncatesOnlyRows(t *testing.T) {
	var list []Event
	for i := 0; i < 20; i++ {
		e := socketSample("192.0.2.24", 50102+i, 1000)
		e.Program = fmt.Sprintf("test%d.exe", i)
		list = append(list, e)
	}
	p, err := estimateAccess(context.Background(), "both", 1000, list, nil, nil)
	if err != nil || p.Checked != 20 || p.Groups != 20 || len(p.Apps) != 8 || p.Unmatched != 20 || p.Matched != 0 {
		t.Fatal("truncated totals")
	}
}

func TestDesktopLearnedThreatWaitsForValidatedListAfterRestart(t *testing.T) {
	d, g := testDesktop(t)
	peer := testPeer(t, d)
	if err := d.start(context.Background()); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UnixMilli()
	for i := 0; i < 2; i++ {
		observeForTest(t, d, socketSample(peer, 55001+i, now+int64(i)))
	}
	if len(g.adds) != 1 {
		t.Fatal("learning prerequisite")
	}
	b, err := d.encodeProfile()
	if err != nil {
		t.Fatal(err)
	}
	for _, older := range []time.Duration{time.Hour * 2, time.Hour * 90} {
		next, g2 := testDesktop(t)
		n := *d.app.network.Load()
		n.Updated = time.Now().Add(-older)
		next.app.network.Store(&n)
		if err = next.restoreProfile(b); err != nil {
			t.Fatal(err)
		}
		if err = next.start(context.Background()); err != nil {
			t.Fatal(err)
		}
		if next.app.system().FeedFresh || len(g2.adds) != 0 || !next.memory[g.adds[0]].pending {
			t.Fatalf("rollback to %v allowed", older)
		}
		for i := 0; i < 2; i++ {
			observeForTest(t, next, socketSample(peer, 55201+i, now+int64(i)))
		}
		if len(g2.adds) != 0 {
			t.Fatal("repeat events used downgraded list")
		}
		next.app.network.Store(d.app.network.Load())
		next.reconcile(now + 20)
		next.reconcile(now + 21)
		if len(g2.adds) != 1 || next.memory[g.adds[0]].pending || next.memory[g.adds[0]].Seen != now+1 {
			t.Fatal("failed revalidation or extended TTL")
		}
	}
}

func TestDesktopDormantThreatCannotOutliveEvidence(t *testing.T) {
	d, _ := testDesktop(t)
	peer := testPeer(t, d)
	key := applicationFilter{scope{netip.MustParseAddr(peer), "outbound", 443}, sampleOwner}
	now := time.Now().UnixMilli()
	d.memory[key] = threatMemory{Filter: key, Seen: now}
	data, err := d.encodeProfile()
	if err != nil {
		t.Fatal(err)
	}
	for _, op := range []string{"forget", "off", "expired", "removed"} {
		next, g2 := testDesktop(t)
		n := *d.app.network.Load()
		n.Updated = time.Now().Add(-95 * time.Hour)
		next.app.network.Store(&n)
		if err = next.restoreProfile(data); err != nil {
			t.Fatal(err)
		}
		if err = next.start(context.Background()); err != nil {
			t.Fatal(err)
		}
		if !next.memory[key].pending {
			t.Fatal("no dormant entry")
		}
		switch op {
		case "forget":
			err = next.action(context.Background(), "forget", key.id())
		case "off":
			err = next.app.updateSettings([]byte(`{"intel":false}`))
		case "expired":
			next.reconcile(now + memoryLife.Milliseconds())
		case "removed":
			delete(next.memory, key)
			key2 := key
			key2.Scope.Peer = netip.MustParseAddr("8.8.8.8")
			if d.app.network.Load().HasIP(key2.Scope.Peer) {
				t.Fatal("unexpected fixture")
			}
			next.memory[key2] = threatMemory{Filter: key2, Seen: now, pending: true}
		}
		if err != nil {
			t.Fatal(err)
		}
		next.app.network.Store(d.app.network.Load())
		next.reconcile(now + 3)
		if len(next.memory) != 0 || len(g2.adds) != 0 {
			t.Fatalf("dormant hit survived %s", op)
		}
	}
}
