package main

import (
	"context"
	"net/netip"
	"net/url"
	"testing"
	"time"

	"github.com/gopacket/gopacket/layers"
)

func TestBuiltInChecks(t *testing.T) {
	r := selfTest()
	if r.Failure != "" || len(r.Passed) != 14 {
		t.Fatal(r.String())
	}
}
func TestPCAPReplayAccounting(t *testing.T) {
	opt := Options{Pcap: "examples/offline.pcap"}
	if err := parseList(&opt, "192.0.2.25,2001:db8::25", ""); err != nil {
		t.Fatal(err)
	}
	a := testMonitor(t, opt)
	ctx := context.Background()
	if err := a.replay(ctx); err != nil {
		t.Fatal(err)
	}
	o, err := a.overview(ctx, url.Values{"window": {"300"}})
	if err != nil {
		t.Fatal(err)
	}
	if o.Total.In <= 0 || o.Total.Out <= 0 || o.Total.Threats < 2 || o.Total.Blocked > 0 || o.System.Capture.State != "complete" {
		t.Fatalf("wrong summary: %+v %s", o.Total, o.System.Capture.State)
	}
	var in, out int64
	for _, b := range o.Buckets {
		in += b.In
		out += b.Out
	}
	if o.Total.In != in || o.Total.Out != out {
		t.Fatalf("chart differs from captured data %d/%d, %d/%d", in, o.Total.In, out, o.Total.Out)
	}
	var packs int
	if err = a.db.QueryRow("SELECT sum(packets) FROM events").Scan(&packs); err != nil || packs != 86 {
		t.Fatal("wrong packet count", packs, err)
	}
	if a.report().Decisions != 0 || len(a.blocks) != 0 {
		t.Fatal("replay fabricated confirmations or queued blocks")
	}
}
func TestAggregation(t *testing.T) {
	m := flows{}
	e := normalFlow()
	m.add(e)
	m.add(e)
	if len(m) != 1 {
		t.Fatal("same flow split")
	}
	e.TS += 1000
	m.add(e)
	e.Interface = "other"
	m.add(e)
	e.Domain = "example.net"
	m.add(e)
	if len(m) != 4 {
		t.Fatal("unrelated flows merged")
	}
	var total int64
	for _, v := range m {
		total += v.Bytes
	}
	if total != e.Bytes*5 {
		t.Fatal("incorrect aggregation")
	}
}
func TestSocketObservation(t *testing.T) {
	prev := counters{"A": {20, 40}, "B": {11, 13}, "gone": {20, 20}}
	cur := counters{"A": {122, 151}, "B": {0, 21}, "new": {200, 300}}
	if got := delta(prev, cur); got.In != 102 || got.Out != 119 {
		t.Fatal("counter reset or adapter change miscounted", got)
	}
	pair := func(local, peer string) tcpPair {
		return tcpPair{netip.MustParseAddrPort(local), netip.MustParseAddrPort(peer)}
	}
	s := snapshot{sockets: []socketEntry{
		{pair("0.0.0.0:443", "0.0.0.0:0"), "listen", 0},
		{pair("192.168.1.24:443", "198.51.100.25:50201"), "established", 0},
		{pair("192.168.1.24:50005", "192.0.2.12:8443"), "established", 0},
		{pair("127.0.0.1:7500", "127.0.0.1:8000"), "established", 0},
	}}
	ts := time.Now().UnixMilli()
	events, seen := socketEvents(s, nil, ts)
	if len(events) != 2 || events[0].Direction != "inbound" || events[0].Remote != "198.51.100.25" || events[1].Direction != "outbound" || events[1].Bytes != 0 || events[1].Packets != 0 {
		t.Fatal("socket classification mismatch", events)
	}
	if again, _ := socketEvents(s, seen, ts+2000); len(again) != 0 {
		t.Fatal("counted an established connection twice")
	}
	a := testMonitor(t, Options{})
	_, err := a.db.Exec("INSERT INTO counters VALUES (?,?,?)", ts-90000, 4567, 222)
	if err != nil {
		t.Fatal(err)
	}
	if err = a.ingest(events, false); err != nil {
		t.Fatal(err)
	}
	o, err := a.overview(context.Background(), url.Values{})
	if err != nil || o.Total.In != 4567 || o.Total.Out != 222 {
		t.Fatal("adapter totals incorrect", o.Total, err)
	}
}
func TestMalformedHostnames(t *testing.T) {
	for _, data := range [][]byte{nil, {0}, {255, 1, 0}, {22, 3, 1, 0, 12, 1, 2, 0, 3}, {0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 254, 0}} {
		if hostname(data, 53, false) != "" || hostname(data, 443, true) != "" {
			t.Fatal("accepted invalid hostname")
		}
	}
}
func TestNoLoopbackOrTransitCapture(t *testing.T) {
	a := testMonitor(t, Options{})
	if a.direction(netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"), false) != "" {
		t.Fatal("unrelated transit traffic retained")
	}
	if _, ok := a.packet([]byte{0, 1, 2}, layers.LayerTypeIPv4, 3, "test", 0); ok {
		t.Fatal("invalid packet logged")
	}
}

func TestApplicationAttributionAndPrivacy(t *testing.T) {
	a := testMonitor(t, Options{})
	x := normalFlow()
	x.PID = 333
	x.Origin = "Socket"
	x.Bytes = 0
	x.Packets = 0
	y := x
	y.SPort = 50300
	z := x
	z.PID = 0
	events := []Event{x, y, z}
	calls := 0
	lookup := func(pid uint32) string {
		calls++
		if pid != 333 {
			t.Error("looked up unrelated PID", pid)
		}
		return "Browser.exe"
	}
	attributeSockets(events, true, lookup)
	if calls != 1 || events[0].Program != "Browser.exe" || events[1].Program != "Browser.exe" || events[2].Program != "" {
		t.Fatal("incorrect program lookup", events)
	}
	if err := a.ingest(events, false); err != nil {
		t.Fatal(err)
	}
	for _, q := range []url.Values{{"q": {"browser"}}, {"program": {"browser.exe"}}, {"q": {"333"}}} {
		now := time.Now().UnixMilli()
		f, err := makeFilter(q, now)
		if err != nil {
			t.Fatal(err)
		}
		page, err := queryPage(context.Background(), a.db, f, 10, 0, now)
		if err != nil || page.Total != 2 || page.Events[0].PID != 333 || page.Events[0].Program != "Browser.exe" {
			t.Fatal("failed app filter", q, page.Total, err)
		}
	}
	if contextKey(events[0]) == contextKey(events[2]) {
		t.Fatal("label would apply to an unrelated application")
	}
	attributeSockets(events, false, lookup)
	if calls != 1 || events[0].Program != "" || events[0].PID != 0 {
		t.Fatal("app details remained while disabled")
	}
}
