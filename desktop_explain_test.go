package main

import (
	"context"
	"encoding/json"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestDesktopReasonFollowsVerifiedIdentity(t *testing.T) {
	d, g := testDesktop(t)
	ctx := context.Background()
	peer := testPeer(t, d)
	now := time.Now().UnixMilli()
	check := func(e Event, want string, active bool) {
		t.Helper()
		result, err := d.explain(ctx, strconv.FormatInt(e.ID, 10))
		if err != nil || result.Title != want || result.Detail == "" || (result.Until > 0) != active {
			t.Fatalf("expected %q got %+v %v", want, result, err)
		}
		b, _ := json.Marshal(result)
		if strings.Contains(string(b), "harddiskvolume") || strings.Contains(string(b), peer) {
			t.Fatal("unnecessary identity disclosed")
		}
	}
	if _, err := d.explain(ctx, "0"); err == nil {
		t.Fatal("invalid event")
	}
	if _, err := d.explain(ctx, "1"); err == nil {
		t.Fatal("nonexistent event")
	}
	e := observeForTest(t, d, socketSample(peer, 51001, now))
	check(e, "Automatic protection is off", false)
	if err := d.start(ctx); err != nil {
		t.Fatal(err)
	}
	first := observeForTest(t, d, socketSample(peer, 51002, now+1))
	check(first, "Waiting for another match", false)
	second := observeForTest(t, d, socketSample(peer, 51003, now+2))
	check(first, "Temporary rule active", true)
	check(second, "Temporary rule active", true)
	d.identify = func(uint32, string) string { return `\device\harddiskvolume9\other\sample.exe` }
	sameName := observeForTest(t, d, socketSample(peer, 51004, now+3))
	check(sameName, "Waiting for another match", false)
	if len(g.adds) != 1 {
		t.Fatal("inspection changed enforcement")
	}
	if err := d.action(ctx, "undo", g.adds[0].id()); err != nil {
		t.Fatal(err)
	}
	check(second, "Rule undone", false)
	for _, row := range []struct{ source, transport, expected string }{
		{"Windows firewall", "TCP", "Denied by Windows"},
		{"Imported IDS", "TCP", "Evidence for review"},
		{"Windows events", "UDP", "Review only"},
	} {
		item := socketSample(peer, 51201, now+4)
		item.Interface = row.source
		item.Transport = row.transport
		check(observeForTest(t, d, item), row.expected, false)
	}
	if len(g.adds) != 1 {
		t.Fatal("unexpected rule after explanation")
	}
}

func TestDesktopUnfamiliarInboundRaisesAlertWithoutBlocking(t *testing.T) {
	d, g := testDesktop(t)
	d.app.model.Samples = 99
	if err := d.start(context.Background()); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UnixMilli()
	item := socketSample("198.51.100.38", 51103, now)
	item.Src, item.Dst = item.Dst, item.Src
	item.SPort, item.DPort = item.DPort, item.SPort
	item.DPort = 3030
	item.Port = 3030
	item.Direction = "inbound"
	item.derive()
	e := observeForTest(t, d, item)
	if e.Title != "Unfamiliar incoming TCP service" || e.Severity != "medium" || d.state.MessageType != "alert" || d.state.IncomingTCP != 1 || len(g.adds) != 0 {
		t.Fatalf("incoming service risk %s %s %s", e.Title, e.Severity, d.state.MessageType)
	}
	when := d.state.MessageAt
	item.TS++
	follow := observeForTest(t, d, item)
	if follow.Review != "grouped" || d.state.MessageAt != when || d.state.IncomingTCP != 2 {
		t.Fatal("duplicate alert or dropped event")
	}
}

func TestDesktopUDPResponseCorrelationPreservesEvidence(t *testing.T) {
	d, g := testDesktop(t)
	if err := d.start(context.Background()); err != nil {
		t.Fatal(err)
	}
	d.app.model.Samples = 120
	makePair := func(addr string, when int64) (Event, Event) {
		outgoing := networkSignal{TS: when, PID: 39, Src: netip.AddrPortFrom(netip.MustParseAddr(sampleLocal), 50418), Dst: netip.AddrPortFrom(netip.MustParseAddr(addr), 53), UDP: true}
		reply := outgoing
		reply.TS += 5
		reply.Src, reply.Dst = reply.Dst, reply.Src
		reply.Inbound = true
		out, _ := signalEvent(outgoing, d.app.locals)
		in, _ := signalEvent(reply, d.app.locals)
		return out, in
	}
	now := time.Now().UnixMilli()
	out, in := makePair("192.0.2.34", now)
	if !d.capture.noteFlow(&out, true) || !d.capture.noteFlow(&in, true) || !in.udpReply || in.Port != 50418 || in.Protocol != "DNS" || in.Direction != "inbound" {
		t.Fatalf("wrong UDP relationship %+v", in)
	}
	observeForTest(t, d, out)
	reply := observeForTest(t, d, in)
	if reply.Severity != "" || d.app.model.Samples != 121 || len(d.app.model.Services) != 1 || d.state.UDP != 2 {
		t.Fatal("ordinary reply polluted the baseline or was lost")
	}
	for _, change := range []func(*Event){func(e *Event) { e.PID++ }, func(e *Event) { e.SPort = 54 }, func(e *Event) { e.TS += 31000 }, func(e *Event) { e.Src = "192.0.2.83" }} {
		_, other := makePair("192.0.2.34", now)
		change(&other)
		if !d.capture.noteFlow(&other, true) || other.udpReply {
			t.Fatal("unrelated UDP classified as a reply")
		}
	}
	peer := testPeer(t, d)
	out, in = makePair(peer, now+50000)
	if !d.capture.noteFlow(&out, true) || !d.capture.noteFlow(&in, true) || !in.udpReply {
		t.Fatal("expected response metadata")
	}
	reply = observeForTest(t, d, in)
	if reply.Match != "ip" || reply.Severity != "critical" || len(g.adds) > 0 {
		t.Fatal("UDP reply lost threat evidence or auto-blocked")
	}
}
