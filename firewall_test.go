package main

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"
)

type pretendFirewall struct {
	fail    bool
	applied []string
}

func (*pretendFirewall) Name() string { return "Test double" }
func (f *pretendFirewall) Set(ip netip.Addr, add bool) error {
	if f.fail {
		return errors.New("simulated failure")
	}
	op := "remove"
	if add {
		op = "add"
	}
	f.applied = append(f.applied, op+" "+ip.String())
	return nil
}
func TestRuleValidationAndReversal(t *testing.T) {
	a := testMonitor(t, Options{Protected: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/25")}})
	mock := &pretendFirewall{}
	a.firewall = mock
	for _, ip := range []string{"", demoIP, "192.168.1.1", "127.0.0.1", "::1", "::ffff:127.0.0.1", "224.0.0.251", "0.0.0.0", "169.254.2.3", "fe80::a%lo", "192.0.2.1/24", "example.com", "a;b"} {
		if err := a.changeRule(ip, "block", "", "Manual"); err == nil {
			t.Errorf("should reject %q", ip)
		}
	}
	if len(mock.applied) != 0 {
		t.Fatal("invalid address reached enforcement")
	}
	ip := "192.0.2.10"
	if err := a.changeRule(ip, "trust", "known service", "Manual"); err != nil {
		t.Fatal(err)
	}
	if err := a.changeRule(ip, "block", "", "Automatic"); err != nil {
		t.Fatal(err)
	}
	if a.rules[ip].Action != "trust" || len(mock.applied) != 0 {
		t.Fatal("auto-block superseded a trust exception")
	}
	if err := a.changeRule(ip, "remove", "", "Manual"); err != nil {
		t.Fatal(err)
	}
	mock.fail = true
	if err := a.changeRule(ip, "block", "", "Manual"); err == nil || len(a.rules) > 0 {
		t.Fatal("host failure reported as successful")
	}
	mock.fail = false
	if err := a.changeRule(ip, "block", "", "Manual"); err != nil {
		t.Fatal(err)
	}
	if err := a.changeRule(ip, "block", "", "Manual"); err == nil {
		t.Fatal("accepted duplicate rule")
	}
	mock.fail = true
	if err := a.changeRule(ip, "remove", "", "Manual"); err == nil || len(a.rules) != 1 {
		t.Fatal("failed removal was not tracked")
	}
	mock.fail = false
	if err := a.changeRule(ip, "remove", "", "Manual"); err != nil {
		t.Fatal(err)
	}
	if len(mock.applied) != 2 || mock.applied[1] != "remove "+ip || len(a.rules) != 0 {
		t.Fatal("did not reverse both logic and backend")
	}
}
func TestNoAccessByDefault(t *testing.T) {
	a := testMonitor(t, Options{Pcap: "fixture"})
	if a.sys.Firewall || a.sys.Config.AutoBlock || a.firewall != nil {
		t.Fatal("enabled enforcement in replay")
	}
	if err := a.updateSettings([]byte(`{"autoBlock":true}`)); err == nil {
		t.Fatal("auto-block enabled without backend")
	}
	if err := a.changeRule("192.0.2.10", "block", "", "Manual"); err == nil {
		t.Fatal("manual block accepted in replay")
	}
}
func TestLinuxCommandRollback(t *testing.T) {
	ip := netip.MustParseAddr("2001:db8::9")
	var calls []string
	run := func(bin string, args ...string) (string, int, error) {
		got := bin + " " + strings.Join(args, " ")
		calls = append(calls, got)
		if bin != "ip6tables" || !strings.HasSuffix(got, " -m comment --comment NetScope -j DROP") {
			t.Fatal("wrong scope", got)
		}
		if args[2] == "-C" {
			return "", 1, errors.New("absent")
		}
		if args[3] == "OUTPUT" {
			return "", 2, errors.New("simulated error")
		}
		return "", 0, nil
	}
	n := nativeFirewall{run: run}
	if err := n.Set(ip, true); err == nil {
		t.Fatal("did not report failed output rule")
	}
	if len(calls) != 5 || !strings.Contains(calls[4], "-D INPUT -s "+ip.String()) {
		t.Fatal("partial rule not rolled back", calls)
	}
}
func TestWindowsCommandsAreScoped(t *testing.T) {
	ip := netip.MustParseAddr("192.0.2.123")
	adds := 0
	n := nativeFirewall{windows: true, run: func(bin string, args ...string) (string, int, error) {
		payload := args[len(args)-1]
		if bin != "powershell" || !strings.Contains(payload, "NetScope-") || !strings.Contains(payload, ip.String()) || !strings.Contains(payload, "'Inbound','Outbound'") {
			t.Fatal("unscoped rule")
		}
		if strings.Contains(payload, "New-NetFirewallRule") {
			adds++
			if !strings.Contains(payload, "-RemoteAddress $ip") {
				t.Fatal("missing peer")
			}
		}
		if !strings.Contains(payload, "Remove-NetFirewallRule") {
			t.Fatal("missing scoped removal")
		}
		return "", 0, nil
	}}
	if err := n.Set(ip, true); err != nil {
		t.Fatal(err)
	}
	if err := n.Set(ip, false); err != nil {
		t.Fatal(err)
	}
	if adds != 1 {
		t.Fatalf("wrong action count %d", adds)
	}
}
func TestAutomaticDecisionBoundary(t *testing.T) {
	a := testMonitor(t, Options{})
	e := normalFlow()
	mark(&e, 96, "Unusual traffic pattern", "")
	e.Origin = "AI"
	e.TS = time.Now().UnixMilli()
	if autoCandidate(e, false) {
		t.Fatal("novelty score must not trigger enforcement")
	}
	e.Origin = "Snort"
	dns := e
	dns.Port = 53
	private := e
	private.Remote = "10.0.0.17"
	udp := e
	udp.Transport = "UDP"
	for _, v := range []Event{dns, private, udp} {
		if autoCandidate(v, false) {
			t.Fatal("unexpected candidate", v)
		}
	}
	if err := a.ingest([]Event{e}, true); err != nil {
		t.Fatal(err)
	}
	if len(a.blocks) != 0 {
		t.Fatal("one alert triggered a block")
	}
	e.TS++
	if err := a.ingest([]Event{e}, true); err != nil {
		t.Fatal(err)
	}
	if len(a.blocks) != 1 || <-a.blocks != e.Remote {
		t.Fatal("repeated high-confidence alert did not enqueue the peer")
	}
	if err := a.updateSettings([]byte(`{"autoBlock":false}`)); err != nil {
		t.Fatal(err)
	}
	if err := a.ingest([]Event{e, e}, true); err != nil || len(a.blocks) > 0 {
		t.Fatal("block queued when disabled")
	}
}

func TestAutoBlockRequiresCurrentLocalEvidence(t *testing.T) {
	a := testMonitor(t, Options{})
	e := normalFlow()
	mark(&e, 95, "Test alert", "")
	e.Origin = "Snort"
	for _, change := range []func(*Event){
		func(x *Event) { x.DPort = 53 }, func(x *Event) { x.SPort = 853 }, func(x *Event) { x.Direction = "unknown" },
		func(x *Event) { x.TimeInferred = true }, func(x *Event) { x.TS -= 180000 }, func(x *Event) { x.TS += 90000 },
		func(x *Event) { x.Remote = "100.64.0.14" }, func(x *Event) { x.Remote = "::ffff:192.168.1.50" },
	} {
		v := e
		change(&v)
		if autoCandidate(v, true) || autoCandidate(v, false) {
			t.Errorf("ineligible indicator or alert %v", v)
		}
	}
	if err := a.ingest([]Event{e, e}, true); err != nil || len(a.blocks) > 0 {
		t.Fatal("duplicate alert counted twice", err)
	}
	e.Src = "10.0.0.8"
	e.TS++
	if err := a.ingest([]Event{e}, true); err != nil || len(a.blocks) > 0 {
		t.Fatal("different device could trigger blocking", err)
	}
	if err := a.resetLearning(); err != nil || len(a.candidates) != 0 {
		t.Fatal("old candidates were not cleared", err)
	}
	if err := a.updateSettings([]byte(`{"autoBlock":false}`)); err != nil {
		t.Fatal(err)
	}
	fake := &pretendFirewall{}
	a.firewall = fake
	if err := a.changeRule(e.Remote, "block", "", "Automatic"); err != nil || len(fake.applied) != 0 {
		t.Fatal("queued command survived disarm")
	}
}
