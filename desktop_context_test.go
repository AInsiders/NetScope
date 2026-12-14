package main

import (
	"context"
	"encoding/json"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

func contextFixture(now int64) *networkContext {
	local := netip.MustParseAddr("192.168.2.5")
	router := netip.MustParseAddr("192.168.2.1")
	peer := netip.MustParseAddr("192.168.2.20")
	return &networkContext{At: now, Adapters: map[netip.Addr]localAdapter{
		local: {7, "Wired", "00:11:22:33:44:55", netip.MustParsePrefix("192.168.2.0/24")},
	}, Neighbors: map[neighborID]localNeighbor{
		{7, router}:                         {"00:22:44:34:56:78", "Reachable", true},
		{7, peer}:                           {"02:23:45:67:89:AB", "Cached", false},
		{21, peer}:                          {"00:0C:29:13:34:55", "Reachable", false},
		{7, netip.MustParseAddr("1.1.1.1")}: {"00:22:44:34:56:78", "Reachable", false},
	}, Names: map[netip.Addr][]nameHint{peer: {{"printer.example.test", now + 10000}, {"expired.example.test", now - 5}}}}
}
func TestDesktopAddressBookAndRestrictions(t *testing.T) {
	b := referenceBook()
	if len(b.Vendors) < 45000 || len(b.Owners) < 50000 || len(b.registry) < 100 || len(b.reserved) < 25 {
		t.Fatal("incomplete address data", len(b.Vendors), len(b.Owners), len(b.registry), len(b.reserved))
	}
	for _, addr := range []string{"1.1.1.1", "2606:4700:4700::1111", "8.8.8.8", "2001:4860:4860::8888"} {
		ip := netip.MustParseAddr(addr)
		row, first, last := lookupNetwork(ip)
		if !publicResearchIP(ip) || registrar(ip) == "" || row.ASN == 0 || row.Name == "" || netip.MustParseAddr(first).Compare(ip) > 0 || netip.MustParseAddr(last).Compare(ip) < 0 {
			t.Fatal("incorrect mapping", addr, row)
		}
	}
	for _, addr := range []string{"192.0.2.34", "198.51.100.5", "203.0.113.4", "192.168.1.1", "127.0.0.1", "10.0.0.1", "100.64.0.1", "0.0.0.0", "224.0.0.1", "255.255.255.255", "::1", "::", "fd00::1", "fe80::2%eth0", "2001:db8::1", "::ffff:8.8.8.8", "64:ff9b::1", "ff01::1"} {
		ip := netip.MustParseAddr(addr)
		if publicResearchIP(ip) || registrar(ip) != "" {
			t.Fatal("external lookup allowed", addr)
		}
	}
	if vendor := hardwareVendor("00-0C-29-11-22-33"); !strings.Contains(strings.ToLower(vendor), "vmware") {
		t.Fatal("vendor", vendor)
	}
	if hardwareVendor("02-0C-29-11-22-33") != "" || normalizeMAC("00:00:00:00:00:00") != "" || normalizeMAC("ff:ff:ff:ff:ff:ff") != "" {
		t.Fatal("private or group address")
	}
	ip := netip.MustParseAddr("8.8.8.8")
	sample := []byte(`{"objectClassName":"ip network","startAddress":"8.8.8.0","endAddress":"8.8.8.255","name":"Example","country":"US","entities":[{"email":"do-not-copy"}],"links":[{"href":"https://do-not-copy.invalid"}]}`)
	v, err := parseRegistration(ip, registrar(ip), sample)
	if err != nil || v.Name != "Example" {
		t.Fatal("registry response", err)
	}
	data, _ := json.Marshal(v)
	if strings.Contains(string(data), "do-not-copy") {
		t.Fatal("registry contacts or link copied")
	}
	if _, err = parseRegistration(netip.MustParseAddr("1.1.1.1"), registrar(ip), sample); err == nil {
		t.Fatal("mismatched range")
	}
	if _, err = parseRegistration(ip, "https://other.invalid/", sample); err == nil {
		t.Fatal("unexpected registry")
	}
}
func TestDesktopNeighborEvidence(t *testing.T) {
	now := time.Now().UnixMilli()
	n := contextFixture(now)
	ip := netip.MustParseAddr("192.168.2.5")
	for addr, area := range map[string]string{"192.168.2.5": "device", "127.0.0.1": "device", "192.168.2.1": "lan", "10.0.0.2": "private", "192.168.2.255": "group", "ff02::1": "group", "192.0.2.4": "special", "1.1.1.1": "internet"} {
		f := n.lookup(ip, netip.MustParseAddr(addr), now)
		if f.Area != area || area != "lan" && f.MAC != "" {
			t.Fatal("scope or MAC", addr, f)
		}
	}
	peer := netip.MustParseAddr("192.168.2.20")
	f := n.lookup(ip, peer, now)
	if f.MAC != "02:23:45:67:89:AB" || f.Vendor != "" || len(f.Names) != 1 || f.Names[0] != "printer.example.test" {
		t.Fatal("incorrect NIC or name", f)
	}
	if f = n.lookup(ip, peer, now+90000); f.MAC != "" || len(f.Names) != 0 {
		t.Fatal("stale cache")
	}
	d, _ := testDesktop(t)
	d.context.Store(n)
	sample := socketSample(peer.String(), 49993, now)
	sample.Src = ip.String()
	batch := []Event{sample}
	d.describeConnections(batch)
	if err := saveEvents(d.app.db, batch); err != nil {
		t.Fatal(err)
	}
	rows, err := d.localDevices(context.Background(), false)
	if err != nil || len(rows.Rows) < 3 || rows.Rows[0].Outbound != 1 || rows.Rows[0].Inbound != 0 || !rows.Rows[0].PrivateMAC || rows.Rows[0].MAC != "02:23:45:67:89:AB" {
		t.Fatal("cache confused with observed", err)
	}
	info, err := d.research(context.Background(), peer.String())
	if err != nil || info.Seen != 1 || info.Registry != "" || len(info.Matches) != 1 {
		t.Fatal("local lookup", err)
	}
	if _, err = d.queryRegistry(context.Background(), peer.String()); err == nil {
		t.Fatal("private IP sent to registry")
	}
}
func TestDesktopRelatedEvidenceAndFilters(t *testing.T) {
	d, _, e := sourceFixture(t)
	e.TS += 100
	e.Facts = &connectionFacts{Area: "special", Names: []string{"local.example.test"}, Operator: "Example network", ASN: 123}
	one := e
	one.Origin = "Snort"
	one.Interface = "IDS log"
	one.Severity = "medium"
	one.Signature = "12:3:4"
	one.owner, one.Facts = nil, nil
	two := one
	two.TS += 31000
	three := one
	three.DPort++
	batch := []Event{e, one, two, three}
	if err := saveEvents(d.app.db, batch); err != nil {
		t.Fatal(err)
	}
	v, err := d.connectionContext(context.Background(), strconv.FormatInt(batch[0].ID, 10))
	if err != nil || v.Facts == nil || v.SameApp != 1 || v.Previous != 1 || len(v.Reports) != 1 || v.Reports[0].Signature != one.Signature {
		t.Fatal("correlation", v, err)
	}
	for _, lookup := range []string{"AS123", "local.example.test", "Example network"} {
		q := url.Values{"lookup": {lookup}, "pid": {"123456"}}
		f, err := makeFilter(q, e.TS)
		if err != nil || d.app.extendFilter(&f, q) != nil {
			t.Fatal(err)
		}
		page, err := queryPage(context.Background(), d.app.db, f, 25, 0, e.TS)
		if err != nil || page.Total != 1 {
			t.Fatal(lookup, page.Total, err)
		}
	}
}
