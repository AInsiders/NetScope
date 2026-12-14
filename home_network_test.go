package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"net/netip"
	"netscope/home"
	"os"
	"strings"
	"testing"
)

func actionFor(v homeView, action string) homeInput {
	return homeInput{Action: action, Network: v.Network, IP: "192.168.1.18", MAC: "02:00:56:97:12:18", Confirm: true}
}
func TestPracticeNetwork(t *testing.T) {
	a := testMonitor(t, Options{})
	ctx := context.Background()
	v := a.homeData(ctx)
	if len(v.Users) != 6 || v.Driver != home.Fritz || !v.Manager || !v.Ready || a.system().NewDevices != 1 || v.Users[0].Known {
		t.Fatal(v)
	}
	for _, p := range v.Users {
		if p.CanPause && (p.Protected || p.IP == demoIP || p.IP == v.Gateway || p.Online != "online") {
			t.Fatal("unsafe item")
		}
	}
	in := actionFor(v, "pause")
	for _, change := range []func(*homeInput){
		func(i *homeInput) { i.Network = "other" }, func(i *homeInput) { i.IP = demoIP }, func(i *homeInput) { i.IP = v.Gateway },
		func(i *homeInput) { i.MAC = "02:00:56:97:12:19" }, func(i *homeInput) { i.Confirm = false },
		func(i *homeInput) { i.IP = "192.168.1.27"; i.MAC = "02:43:16:41:19:27" },
	} {
		n := in
		change(&n)
		if _, err := a.homeAction(ctx, n); err == nil {
			t.Fatal("unconfirmed or unsafe pause accepted")
		}
	}
	a.lan.busyPeer = func(string) bool { return true }
	if _, err := a.homeAction(ctx, in); err == nil {
		t.Fatal("connected peer unprotected")
	}
	a.lan.busyPeer = func(string) bool { return false }
	after, err := a.homeAction(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range after.Users {
		if d.IP == in.IP && (!d.CanResume || d.CanPause || !d.Owned || d.Access != "paused") {
			t.Fatal("pause missing")
		}
		if d.IP != in.IP && d.Access == "paused" {
			t.Fatal("wrong device")
		}
	}
	if _, err = a.homeAction(ctx, in); err == nil {
		t.Fatal("duplicate pause")
	}
	if _, err = a.homeAction(ctx, actionFor(v, "resume")); err != nil {
		t.Fatal(err)
	}
	if len(a.rules) != 0 || len(a.blocks) > 0 || a.report().Decisions != 0 {
		t.Fatal("LAN choices affected host malware detection")
	}
	remember := actionFor(v, "save")
	remember.Label = "Homework tablet"
	remember.Essential = true
	if _, err = a.homeAction(ctx, remember); err != nil {
		t.Fatal(err)
	}
	if _, err = a.homeAction(ctx, in); err == nil {
		t.Fatal("essential device paused")
	}
	gone, err := a.homeAction(ctx, actionFor(v, "disconnect"))
	if err != nil || gone.Driver != "" || len(gone.Users) != 5 {
		t.Fatal(gone, err)
	}
	for _, p := range gone.Users {
		if p.CanPause || p.CanResume || p.Online != "seen" {
			t.Fatal("cache presented as active")
		}
	}
	if _, err = a.homeAction(ctx, homeInput{Network: v.Network, Action: "connect", Confirm: true, Login: home.Login{Secret: "sample"}}); err == nil {
		t.Fatal("demo accepted a real credential")
	}
	if _, err = a.homeAction(ctx, homeInput{Network: v.Network, Action: "connect", Confirm: true}); err != nil {
		t.Fatal(err)
	}
}
func TestHomeSessionAndPrivacy(t *testing.T) {
	a := testMonitor(t, Options{})
	a.opt.Live = true
	a.opt.Home = true
	a.lan.demo = false
	ctx := context.Background()
	v := a.homeData(ctx)
	in := actionFor(v, "pause")
	if _, err := a.homeAction(ctx, in); err == nil {
		t.Fatal("missing PIN accepted")
	}
	parent, err := a.familyAction(familyInput{Action: "setup", NewPIN: "592248"})
	if err != nil {
		t.Fatal(err)
	}
	in.Session = parent.Session
	if _, err = a.homeAction(ctx, in); err != nil {
		t.Fatal(err)
	}
	var b []byte
	if err = a.db.QueryRow("SELECT value FROM prefs WHERE key='home-v1'").Scan(&b); err != nil || strings.Contains(string(b), parent.Session) || strings.Contains(string(b), "592248") {
		t.Fatal("unexpected PIN or token in network data")
	}
	a.opt.Home = false
	if _, err := a.homeAction(ctx, actionFor(v, "resume")); err == nil {
		t.Fatal("normal monitor allowed change")
	}
	a.opt.Home = true
	if _, err = a.familyAction(familyInput{Action: "lock", Session: parent.Session}); err != nil {
		t.Fatal(err)
	}
	in.Action = "resume"
	if _, err = a.homeAction(ctx, in); err == nil {
		t.Fatal("locked session accepted")
	}
	a.lan.discover = func() ([]home.Link, error) {
		l := sampleLink()
		l.RouterMAC = "02:00:00:00:31:02"
		return []home.Link{l}, nil
	}
	changed, err := a.homeAction(ctx, homeInput{Action: "refresh"})
	if err != nil || changed.Driver != "" || changed.Problem == "" || changed.Network == v.Network || a.lan.controller != nil {
		t.Fatal("gateway change retained access")
	}
}
func TestProtectedNetworkRules(t *testing.T) {
	a := testMonitor(t, Options{Protected: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}})
	v := a.homeData(context.Background())
	for _, d := range v.Users {
		if d.CanPause || !d.Protected {
			t.Fatal("protected address vulnerable", d)
		}
	}
	l := sampleLink()
	dup := l.Peers[0]
	dup.MAC = "02:06:07:88:11:10"
	l.Peers = append(l.Peers, dup)
	for _, p := range mergePeers(l, sampleRouter().peers) {
		if p.IP == dup.IP && !p.Protected {
			t.Fatal("conflicting match")
		}
	}
	r := testMonitor(t, Options{Pcap: "offline"})
	w := call(r.handler("session"), "POST", "/api/home", `{"action":"refresh"}`, nil)
	if w.Code != 400 {
		t.Fatal(w.Code)
	}
	w = call(r.handler("session"), "GET", "/api/home", "", nil)
	var replay homeView
	if json.Unmarshal(w.Body.Bytes(), &replay) != nil || replay.Manager || len(replay.Users) > 0 || len(replay.Networks) > 0 {
		t.Fatal("replay read local state")
	}
}

// Exercise the private UI on loopback, with the entire LAN and authorization
// endpoint replaced by synthetic fixtures. This test never calls home.Pair,
// home.Discover, a real driver, or a firewall.
func TestHomeLoopback(t *testing.T) {
	if os.Getenv("NETSCOPE_PRIVATE_TEST") != "1" {
		t.Skip("requires isolated browser harness")
	}
	a := testMonitor(t, Options{})
	a.opt.Live, a.opt.Home, a.opt.Observe = true, true, true
	a.sys.Demo, a.sys.Firewall, a.sys.Config.AutoBlock = false, false, false
	a.sys.Protection = ""
	a.lan.demo = false
	a.lan.closeLocked()
	a.lan.pair = func(_ context.Context, l home.Link, in home.Login) (home.Controller, error) {
		if !l.SameNetwork(sampleLink()) || in.Driver != home.Fritz || in.User != "fixture" || in.Secret != "test-only" || in.Certificate != "" {
			return nil, errors.New("router session rejected by test fixture")
		}
		return a.lan.practice, nil
	}
	key := randomKey()
	srv := httptest.NewServer(a.handler(key))
	defer srv.Close()
	if !strings.HasPrefix(srv.URL, "http://127.0.0.1:") {
		t.Fatal("unexpected bind")
	}
	fmt.Println("HomeTest", srv.URL+"/#key="+key+"&home=1")
	_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
}

func TestHomeWatchAndLock(t *testing.T) {
	a := testMonitor(t, Options{})
	ctx := context.Background()
	v := a.homeData(ctx)
	in := actionFor(v, "watch")
	in.Watch = false
	v, err := a.homeAction(ctx, in)
	if err != nil || v.Watch || a.system().NewDevices != 0 {
		t.Fatal(err, v)
	}
	count := 0
	a.lan.discover = func() ([]home.Link, error) { count++; return []home.Link{sampleLink()}, nil }
	a.lan.latest.Updated = 1
	if a.homeData(ctx).Updated != 1 || count != 0 {
		t.Fatal("watch refreshed while disabled")
	}
	if _, err = a.homeAction(ctx, homeInput{Action: "refresh"}); err != nil || count != 1 {
		t.Fatal(err, count)
	}
	a.opt.Live, a.opt.Home, a.lan.demo = true, true, false
	in = actionFor(v, "disconnect")
	if _, err = a.homeAction(ctx, in); err == nil {
		t.Fatal("disconnect without a parent PIN")
	}
	in.Action = "select"
	if _, err = a.homeAction(ctx, in); err == nil {
		t.Fatal("selection ended an active pairing")
	}
	parent, err := a.familyAction(familyInput{Action: "setup", NewPIN: "593781"})
	if err != nil {
		t.Fatal(err)
	}
	in.Session, in.Action = parent.Session, "disconnect"
	if _, err = a.homeAction(ctx, in); err != nil || a.lan.controller != nil {
		t.Fatal("disconnect", err)
	}
}

func TestExternalDeviceReleaseIsFinal(t *testing.T) {
	a := testMonitor(t, Options{})
	ctx := context.Background()
	v := a.homeData(ctx)
	in := actionFor(v, "pause")
	if _, err := a.homeAction(ctx, in); err != nil {
		t.Fatal(err)
	}
	fake := a.lan.practice
	var device *home.Peer
	for i := range fake.peers {
		if fake.peers[i].IP == in.IP {
			device = &fake.peers[i]
		}
	}
	if device == nil {
		t.Fatal("fixture")
	}
	device.Access = "allowed"
	if _, err := a.homeAction(ctx, homeInput{Action: "refresh"}); err != nil {
		t.Fatal(err)
	}
	device.Access = "paused"
	in.Action = "resume"
	if _, err := a.homeAction(ctx, in); err == nil || device.Access != "paused" {
		t.Fatal("must never resume an unrelated router pause")
	}
}
