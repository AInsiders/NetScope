package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"
)

type mockShield struct {
	adds, releases                    []applicationFilter
	closed, failAdd, failRemove, keep bool
	mode                              string
}

func (g *mockShield) Poll() ([]networkSignal, streamHealth, error) {
	return nil, streamHealth{Live: true, Strict: g.mode != ""}, nil
}
func (g *mockShield) Apply(v applicationFilter, ts time.Time) error {
	if g.failAdd {
		return errors.New("mock failure")
	}
	g.adds = append(g.adds, v)
	return nil
}
func (g *mockShield) Remove(v applicationFilter) error {
	if g.failRemove {
		return errors.New("mock failure")
	}
	g.releases = append(g.releases, v)
	return nil
}
func (g *mockShield) Restrict(mode string, _ []approval) error { g.mode = mode; return nil }
func (g *mockShield) Keep() error                              { g.keep = true; return nil }
func (g *mockShield) Close() error                             { g.closed = true; g.mode = ""; return nil }

const sampleOwner = `\device\harddiskvolume3\program files\sample\sample.exe`
const sampleLocal = "10.2.3.4"

func testDesktop(t *testing.T) (*desktopShield, *mockShield) {
	t.Helper()
	a := testMonitor(t, Options{Live: true, Observe: true})
	d := attachDesktop(a)
	if err := d.restoreProfile(nil); err != nil {
		t.Fatal(err)
	}
	a.sys.Config.Programs = true
	a.locals = map[netip.Addr]bool{netip.MustParseAddr(sampleLocal): true}
	d.identify = func(pid uint32, program string) string { return sampleOwner }
	g := &mockShield{}
	d.open = func(context.Context) (shieldSession, error) { return g, nil }
	d.snapshot = func() (snapshot, error) { return snapshot{}, nil }
	d.feedChoice = true
	return d, g
}
func testPeer(t *testing.T, d *desktopShield) string {
	t.Helper()
	// Reuse the bundled list strictly as offline evidence. No sockets are
	// opened, DNS performed, or Windows filters installed by these tests.
	n := *d.app.network.Load()
	n.Updated = time.Now().Add(-time.Hour)
	d.app.network.Store(&n)
	for line := range strings.Lines(string(localFeed(t, "tif-ips.txt.gz"))) {
		ip, err := netip.ParseAddr(strings.TrimSpace(line))
		f := applicationFilter{scope{ip, "outbound", 443}, sampleOwner}
		if err == nil && f.valid() && n.HasIP(ip) {
			return ip.String()
		}
	}
	t.Fatal("no usable offline fixture")
	return ""
}
func socketSample(remote string, port int, when int64) Event {
	e := Event{TS: when, PID: 123456, Program: "sample.exe", Interface: "Windows events", Origin: "Socket", Transport: "TCP", Direction: "outbound", Src: sampleLocal, Dst: remote, SPort: port, DPort: 443, Port: 443, Protocol: "HTTPS"}
	e.derive()
	return e
}
func observeForTest(t *testing.T, d *desktopShield, e Event) Event {
	t.Helper()
	events := []Event{e}
	if err := d.app.ingest(events, false); err != nil {
		t.Fatal(err)
	}
	d.onConnections(events, false, e.TS)
	return events[0]
}
func TestDesktopConfidenceLearningAndUndo(t *testing.T) {
	d, g := testDesktop(t)
	peer := testPeer(t, d)
	if err := d.start(context.Background()); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UnixMilli()
	first := observeForTest(t, d, socketSample(peer, 50000, now))
	if len(g.adds) != 0 || first.Match != "ip" || first.Severity != "critical" {
		t.Fatal("first sighting must only alert")
	}
	observeForTest(t, d, socketSample(peer, 50000, now+1))
	if len(g.adds) != 0 {
		t.Fatal("duplicate counted as corroboration")
	}
	observeForTest(t, d, socketSample(peer, 50001, now+2))
	if len(g.adds) != 1 || len(d.active) != 1 || len(d.memory) != 1 || d.state.AutoTotal != 1 {
		t.Fatal("second connection did not install precisely one scoped lease")
	}
	f := g.adds[0]
	if f.Application != sampleOwner || f.Scope.Port != 443 || f.Scope.Direction != "outbound" || f.Scope.Peer.String() != peer {
		t.Fatal("incorrect target")
	}
	d.reconcile(now + blockDuration.Milliseconds() + 3)
	if len(g.releases) != 1 || len(d.active) != 0 || len(d.memory) != 1 {
		t.Fatal("lease lifetime and remembered threat lifetime are distinct")
	}
	observeForTest(t, d, socketSample(peer, 50002, now+blockDuration.Milliseconds()+4))
	if len(g.adds) != 2 {
		t.Fatal("remembered threat did not block immediately")
	}
	if err := d.action(context.Background(), "undo", f.id()); err != nil {
		t.Fatal(err)
	}
	if len(g.releases) != 2 || len(d.memory) != 0 {
		t.Fatal("undo must withdraw learned evidence")
	}
	observeForTest(t, d, socketSample(peer, 50003, now+blockDuration.Milliseconds()+5))
	observeForTest(t, d, socketSample(peer, 50004, now+blockDuration.Milliseconds()+6))
	if len(g.adds) != 2 {
		t.Fatal("undo did not veto repeat actions for this session")
	}
}
func TestDesktopTrustedFeedbackWinsAndRestores(t *testing.T) {
	d, g := testDesktop(t)
	peer := testPeer(t, d)
	if err := d.start(context.Background()); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UnixMilli()
	e := observeForTest(t, d, socketSample(peer, 50123, now))
	if err := d.app.review(e.ID, "threat"); err != nil {
		t.Fatal(err)
	}
	if len(g.adds) != 1 || d.app.model.Reviews != 1 {
		t.Fatal("explicit threat was not learned")
	}
	choice := d.app.decisions[contextKey(e)]
	if err := d.app.editDecision(choice.Key, "", "safe", "", choice.TS); err != nil {
		t.Fatal(err)
	}
	if len(d.active) != 0 || len(d.memory) != 0 || len(g.releases) != 1 || d.app.model.Reviews != 1 {
		t.Fatal("correction did not withdraw the previous rule and replace its label")
	}
	profile, err := d.encodeProfile()
	if err != nil {
		t.Fatal(err)
	}
	next, other := testDesktop(t)
	testPeer(t, next)
	if err = next.restoreProfile(profile); err != nil {
		t.Fatal(err)
	}
	if err = next.start(context.Background()); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		e = observeForTest(t, next, socketSample(peer, 50200+i, now+int64(i)))
		if e.List != "safe" {
			t.Fatal("lost trust on restart")
		}
	}
	if len(other.adds) > 0 || next.app.model.Reviews != 1 {
		t.Fatal("trust or model did not survive")
	}
	dec := next.app.decisions[contextKey(e)]
	if dec.EventID != 0 {
		t.Fatal("stale event ID after reload")
	}
	if err = next.app.editDecision(dec.Key, "", "remove", "", dec.TS); err != nil {
		t.Fatal(err)
	}
	if next.app.model.Reviews != 0 {
		t.Fatal("removal did not retract feedback")
	}
}
func TestDesktopRestrictedModeSafety(t *testing.T) {
	d, g := testDesktop(t)
	ctx := context.Background()
	if d.action(ctx, "restrict-both", "") == nil {
		t.Fatal("cannot restrict while off")
	}
	if err := d.start(ctx); err != nil {
		t.Fatal(err)
	}
	if d.action(ctx, "restrict-both", "") == nil {
		t.Fatal("cannot enable an empty allowlist")
	}
	if err := d.addApproval(approval{Application: sampleOwner}); err != nil {
		t.Fatal(err)
	}
	if err := d.action(ctx, "restrict-inbound", ""); err != nil {
		t.Fatal(err)
	}
	if g.mode != "inbound" || !d.state.Strict || d.state.TrialUntil < time.Now().Add(25*time.Second).UnixMilli() {
		t.Fatal("missing recovery trial")
	}
	if _, err := submitApprovals(d, approvalRequest{Kind: "remove", Remove: []string{(approval{Application: sampleOwner}).id()}}); err == nil {
		t.Fatal("approval changed while restricted")
	}
	if err := d.action(ctx, "keep", ""); err != nil || !g.keep || d.state.TrialUntil != 0 {
		t.Fatal("could not confirm")
	}
	b, err := d.encodeProfile()
	if err != nil {
		t.Fatal(err)
	}
	p, _ := testDesktop(t)
	if err = p.restoreProfile(b); err != nil {
		t.Fatal(err)
	}
	if p.state.Strict || p.state.TrialUntil != 0 || len(p.approved) != 1 {
		t.Fatal("restore approvals only, never strict mode")
	}
	if err := d.action(ctx, "pause", ""); err != nil {
		t.Fatal(err)
	}
	if !g.closed || d.state.Strict || d.session != nil || d.app.settings().AutoBlock {
		t.Fatal("pause did not release all rules")
	}
}
func TestDesktopNoActionsFromWeakOrExcludedRecords(t *testing.T) {
	d, g := testDesktop(t)
	peer := testPeer(t, d)
	if err := d.start(context.Background()); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UnixMilli()
	for _, change := range []func(*Event){
		func(e *Event) { e.Interface = "PCAP" }, func(e *Event) { e.Interface = "Imported IDS" }, func(e *Event) { e.Transport = "UDP" },
		func(e *Event) { e.PID = 0 }, func(e *Event) { e.Program = "" }, func(e *Event) { e.Src = "10.0.0.33" },
		func(e *Event) { e.Match = "test" }, func(e *Event) { e.Match = ""; e.Origin = "AI"; e.Score = 100 }, func(e *Event) { e.Port = 53; e.DPort = 53 },
		func(e *Event) { e.Port = 3389; e.DPort = 3389 }, func(e *Event) { e.TimeInferred = true }, func(e *Event) { e.TS = now - 180000 },
	} {
		for i := 0; i < 2; i++ {
			e := socketSample(peer, 50003+i, now+int64(i))
			e.Severity = "critical"
			e.Match = "ip"
			change(&e)
			d.onConnections([]Event{e}, false, now+int64(i))
		}
	}
	for _, addr := range []string{"127.0.0.1", "10.0.0.1", "fe80::1", "::1", "ff02::1", "192.0.2.1", "169.254.10.1", "100.64.0.1"} {
		if (applicationFilter{scope{netip.MustParseAddr(addr), "outbound", 443}, sampleOwner}).valid() {
			t.Fatal("protected address allowed")
		}
	}
	if len(g.adds) > 0 || len(d.memory) > 0 {
		t.Fatal("weak evidence should never create a filter")
	}
	n := *d.app.network.Load()
	n.Updated = time.Now().Add(-73 * time.Hour)
	d.app.network.Store(&n)
	for i := 0; i < 2; i++ {
		observeForTest(t, d, socketSample(peer, 50700+i, now+int64(i)))
	}
	if len(g.adds) > 0 {
		t.Fatal("stale list")
	}
	n.Updated = time.Now()
	d.app.pinned[netip.MustParseAddr(peer)] = true
	for i := 0; i < 2; i++ {
		observeForTest(t, d, socketSample(peer, 50700+i, now+int64(i)))
	}
	if len(g.adds) > 0 {
		t.Fatal("existing connection lost protection")
	}
}
func TestDesktopFailureIsVisible(t *testing.T) {
	d, g := testDesktop(t)
	d.open = func(context.Context) (shieldSession, error) { return nil, errors.New("not approved") }
	if d.start(context.Background()) == nil || d.app.settings().AutoBlock || d.app.system().GuardIssue == "" {
		t.Fatal("unavailable protection must be visible")
	}
	d.open = func(context.Context) (shieldSession, error) { return g, nil }
	if err := d.start(context.Background()); err != nil {
		t.Fatal(err)
	}
	g.failAdd = true
	peer := testPeer(t, d)
	now := time.Now().UnixMilli()
	for i := 0; i < 2; i++ {
		observeForTest(t, d, socketSample(peer, 50100+i, now+int64(i)))
	}
	if d.app.system().LastRuleError == "" || len(d.active) != 0 || d.state.AutoTotal != 0 {
		t.Fatal("reported a block without Windows acknowledgment")
	}
	g.failAdd = false
	observeForTest(t, d, socketSample(peer, 50102, now+2))
	if len(g.adds) != 1 {
		t.Fatal("recovery")
	}
	g.failRemove = true
	if err := d.release(g.adds[0], "test"); err == nil || !g.closed || d.session != nil {
		t.Fatal("failed removal must close the dynamic session")
	}
}
func TestDesktopNoTrafficInLearningProfile(t *testing.T) {
	d, _ := testDesktop(t)
	now := time.Now().UnixMilli()
	for i := 0; i < 4; i++ {
		observeForTest(t, d, socketSample("198.51.100.82", 50100+i, now))
	}
	profile, err := d.encodeProfile()
	if err != nil {
		t.Fatal(err)
	}
	for _, private := range []string{"198.51.100.82", sampleLocal, "sample.exe", "\"sport\":50103", "Windows events"} {
		if bytes.Contains(profile, []byte(private)) {
			t.Fatalf("traffic leaked into profile (%s)", private)
		}
	}
	if d.app.model.Samples != 4 {
		t.Fatal("baseline did not learn")
	}
	next, _ := testDesktop(t)
	if err = next.restoreProfile(profile); err != nil {
		t.Fatal(err)
	}
	if next.app.model.Samples != 4 {
		t.Fatal("baseline not restored")
	}
	e := socketSample("198.51.100.82", 50199, now)
	if next.app.model.Peers[next.app.model.bucket(contextKey(e))].N != 4 {
		t.Fatal("profile bucket lost")
	}
	if _, err = next.app.programs(context.Background(), url.Values{"window": {"invalid"}}); err == nil {
		t.Fatal("bad window accepted")
	}
	programs, err := d.app.programs(context.Background(), url.Values{"window": {"0"}})
	if err != nil || len(programs) != 1 || programs[0].Outbound != 4 {
		t.Fatal("application rollup")
	}
	if next.restoreProfile([]byte("{}")) == nil {
		t.Fatal("invalid profile loaded")
	}
	if err = d.app.resetLearning(); err != nil || len(d.app.model.privateSalt) != 32 || d.app.model.Samples != 0 {
		t.Fatal("model reset lost privacy configuration")
	}
}
func TestDesktopEventReconciliation(t *testing.T) {
	s := networkSignal{TS: 100, PID: 18, Src: netip.MustParseAddrPort("10.2.3.4:50000"), Dst: netip.MustParseAddrPort("203.0.113.1:443")}
	local := map[netip.Addr]bool{s.Src.Addr(): true}
	e, ok := signalEvent(s, local)
	if !ok || e.Remote != "203.0.113.1" || e.Port != 443 {
		t.Fatal("direction")
	}
	in := newDesktopInputs()
	if !in.accept(e, true) || in.accept(e, false) || !in.accept(e, true) {
		t.Fatal("TCP cross-source duplicates")
	}
	s.UDP = true
	s.Inbound = true
	e, ok = signalEvent(s, local)
	if !ok || e.Remote != "203.0.113.1" || e.Direction != "inbound" || e.Port != 50000 {
		t.Fatal("inbound normalization")
	}
	if !in.accept(e, true) || in.accept(e, true) {
		t.Fatal("UDP grouping")
	}
	e.TS += 30000
	if !in.accept(e, true) {
		t.Fatal("UDP flow did not expire")
	}
	s.Drop = true
	d, _ := testDesktop(t)
	d.eventBatch([]networkSignal{s}, 0)
	if d.state.InboundDenied != 1 || d.state.Denied != 1 || len(d.active) != 0 {
		t.Fatal("Windows denials and automatic rules must be different counters")
	}
	b, err := json.Marshal(d.app.system().Desktop)
	if err != nil || !bytes.Contains(b, []byte(`"denied":1`)) {
		t.Fatal("denial not published")
	}
}

func TestDesktopNoveltyAndGrouping(t *testing.T) {
	d, _ := testDesktop(t)
	a := d.app
	a.model.Samples = 80
	now := time.Now().UnixMilli()
	e := observeForTest(t, d, socketSample("198.51.100.22", 50242, now))
	if e.Severity != "" || a.model.Samples != 81 {
		t.Fatal("novelty without adverse evidence should build the balanced baseline")
	}
	if err := a.updateSettings([]byte(`{"sensitivity":"high"}`)); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		incoming := socketSample("198.51.100.23", 50250+i, now+int64(i))
		incoming.Program = "other.exe"
		got := observeForTest(t, d, incoming)
		if (i == 0 && got.Review != "pending") || (i > 0 && got.Review != "grouped") {
			t.Fatalf("unexpected duplicate review state %d %q", i, got.Review)
		}
	}
	var n int
	if err := a.db.QueryRow("SELECT count(*) FROM events").Scan(&n); err != nil || n != 4 {
		t.Fatal("grouping lost traffic")
	}
}

func TestDesktopPauseAndOptOutSurviveRestart(t *testing.T) {
	d, _ := testDesktop(t)
	if err := d.app.updateSettings([]byte(`{"capture":false,"refresh":false}`)); err != nil {
		t.Fatal(err)
	}
	b, err := d.encodeProfile()
	if err != nil {
		t.Fatal(err)
	}
	next, _ := testDesktop(t)
	if err = next.restoreProfile(b); err != nil {
		t.Fatal(err)
	}
	if next.app.settings().Capture || next.app.settings().Refresh || next.app.system().Capture.State != "paused" || next.wantProtection {
		t.Fatal("overrode privacy choices")
	}
	if next.start(context.Background()) == nil {
		t.Fatal("protected while paused")
	}
}

func TestDesktopForgottenMemoryAndStaleList(t *testing.T) {
	d, g := testDesktop(t)
	peer := testPeer(t, d)
	if err := d.start(context.Background()); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UnixMilli()
	for j := 0; j < 2; j++ {
		observeForTest(t, d, socketSample(peer, 50090+j, now+int64(j)))
	}
	if len(g.adds) != 1 {
		t.Fatal("no temporary rule")
	}
	b, err := d.encodeProfile()
	if err != nil {
		t.Fatal(err)
	}
	next, g2 := testDesktop(t)
	testPeer(t, next)
	if err = next.restoreProfile(b); err != nil {
		t.Fatal(err)
	}
	if err = next.start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(g2.adds) != 1 || g2.adds[0] != g.adds[0] {
		t.Fatal("no early protection on restart")
	}
	n := *next.app.network.Load()
	n.Updated = time.Now().Add(-74 * time.Hour)
	next.app.network.Store(&n)
	next.reconcile(now + 5)
	if len(g2.releases) != 1 || len(next.memory) != 0 {
		t.Fatal("stale threat remained eligible")
	}
}

func TestDesktopMissedApprovalAndProcessChanges(t *testing.T) {
	d, g := testDesktop(t)
	ctx := context.Background()
	if err := d.start(ctx); err != nil {
		t.Fatal(err)
	}
	if err := d.addApproval(approval{Application: sampleOwner}); err != nil {
		t.Fatal(err)
	}
	if err := d.action(ctx, "restrict-both", ""); err != nil {
		t.Fatal(err)
	}
	d.state.TrialUntil = time.Now().Add(-time.Second).UnixMilli()
	if d.action(ctx, "keep", "") == nil || g.keep {
		t.Fatal("expired approval extended")
	}
	if err := d.strictOff(); err != nil || d.state.Strict || g.mode != "" {
		t.Fatal("trial was not released")
	}
	if err := d.app.updateSettings([]byte(`{"programs":false}`)); err == nil {
		t.Fatal("disarmed identity checks while protecting")
	}
}
