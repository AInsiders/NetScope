package main

import (
	"context"
	"math"
	"net/url"
	"path/filepath"
	"testing"
	"time"
)

func testMonitor(t *testing.T, opt Options) *App {
	t.Helper()
	db, err := openStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	a, err := newApp(db, opt)
	if err != nil {
		t.Fatal(err)
	}
	return a
}
func normalFlow() Event {
	e := Event{TS: time.Now().Add(-time.Second).UnixMilli(), Origin: "Capture", Src: demoIP, Dst: "198.51.100.10", Direction: "outbound", SPort: 50100, DPort: 443, Transport: "TCP", Protocol: "HTTPS", Bytes: 3500, Packets: 3, Interface: "fixture"}
	e.derive()
	return e
}
func TestBaselineAndAnomalies(t *testing.T) {
	m := newModel()
	s := Settings{AI: true, Learning: true, Phishing: true, Sensitivity: "balanced"}
	base := normalFlow()
	for i := 0; i < 100; i++ {
		e := base
		e.Bytes += int64(i%10) * 41
		m.assess(&e, s, "")
		if e.Severity != "" {
			t.Errorf("routine flow flagged: %v", e)
		}
	}
	if m.Samples != 100 || len(m.Peers) != 1 {
		t.Fatal("incorrect training count")
	}
	volume := base
	volume.Bytes = 12_000_000
	m.assess(&volume, s, "")
	if volume.Severity == "" || m.Samples != 100 {
		t.Fatal("large deviation should go to review without training")
	}
	e := base
	e.Port = 8443
	e.Remote = "203.0.113.4"
	m.assess(&e, s, "")
	if e.Review != "pending" || e.Score < 50 {
		t.Fatalf("novel peer and service missed %+v", e)
	}
	known := base
	m.assess(&known, s, "threat")
	if known.Severity != "critical" {
		t.Fatal("negative label not respected")
	}
	clean := base
	clean.Bytes = 12_000_000
	m.assess(&clean, s, "safe")
	if clean.Severity != "" || m.Samples != 101 {
		t.Fatal("explicit safe feedback ignored")
	}
	s.Learning = false
	m.assess(&base, s, "")
	if m.Samples != 101 {
		t.Fatal("baseline changed while paused")
	}
}
func TestHostnamesAndPortBehavior(t *testing.T) {
	for _, name := range []string{"docs.example.org", "login.microsoftonline.com", "mail.google.com", "amazon.com", "support.apple.com", ""} {
		if phishingHint(name) != "" {
			t.Errorf("unexpected domain warning for %q", name)
		}
	}
	for _, name := range []string{"account-verify-login.example", "micr0soft-login.example", "xn--test-billing.example"} {
		if phishingHint(name) == "" {
			t.Errorf("missed risk signal for %q", name)
		}
	}
	m := newModel()
	s := Settings{AI: true, Learning: true, Phishing: true, Sensitivity: "balanced"}
	for p := 1; p <= 16; p++ {
		e := normalFlow()
		e.Direction = "inbound"
		e.DPort = p
		m.assess(&e, s, "")
		if (p == 16) != (e.Title == "Unusual port activity") {
			t.Errorf("wrong service burst result for %d", p)
		}
	}
}
func TestBanditLearnsFromFrozenActions(t *testing.T) {
	p := Policy{}
	e := normalFlow()
	e.Origin = "AI"
	e.Severity = "medium"
	e.Score = 62
	p.recommend(&e)
	if e.Advice != "routine" {
		t.Fatal("unexpected cold-start action")
	}
	before := e.Priority
	p.reinforce(e, "threat", 1)
	if p.Correct != 0 || p.Recent[0].Reward != -1 || p.Routine.N != 1 || p.Urgent.N != 0 {
		t.Fatal("credited the wrong action")
	}
	p.recommend(&e)
	if e.Priority <= before || e.Advice != "prioritize" {
		t.Fatalf("no adaptation: %+v", e)
	}
	if e.Score != 62 {
		t.Fatal("feedback changed detector evidence")
	}
	p.reinforce(e, "threat", 2)
	if p.Correct != 1 || p.Urgent.N != 1 || p.Recent[1].Reward != 1 {
		t.Fatal("did not record the confirmed prediction")
	}
	p.recommend(&e)
	first := e.Priority
	for i := 0; i < 1000; i++ {
		p.reinforce(e, "safe", int64(i))
		p.recommend(&e)
	}
	if e.Priority >= first || e.Advice != "routine" || len(p.Recent) != 100 {
		t.Fatal("did not respond to repeated corrections")
	}
	if math.IsNaN(p.Urgent.value(eventContext(e))) {
		t.Fatal("unstable model")
	}
}
func TestLearningSurvivesRestartAndResets(t *testing.T) {
	path := filepath.Join(t.TempDir(), "local.sqlite")
	db, err := openStore(path)
	if err != nil {
		t.Fatal(err)
	}
	a, err := newApp(db, Options{})
	if err != nil {
		t.Fatal(err)
	}
	rows := []Event{normalFlow(), normalFlow()}
	// This case verifies that an unrelated decision leaves a frozen reward
	// untouched. A direct contradiction is covered by TestRetractWhilePaused.
	rows[1].Dst = "198.51.100.21"
	if err = a.ingest(rows, false); err != nil {
		t.Fatal(err)
	}
	if err = a.review(rows[0].ID, "safe"); err != nil {
		t.Fatal(err)
	}
	if err = a.review(rows[0].ID, "safe"); err == nil {
		t.Fatal("duplicate reward accepted")
	}
	if err = a.updateSettings([]byte(`{"sensitivity":"high","phishing":false}`)); err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = openStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	b, err := newApp(db, Options{})
	if err != nil {
		t.Fatal(err)
	}
	r := b.report()
	if len(r.Preferences) != 2 || r.Correct != 1 || r.Decisions != 1 || len(r.Labels) != 1 || b.settings().Sensitivity != "high" || b.settings().Phishing {
		t.Fatalf("stored data incomplete %+v", r)
	}
	if err = b.updateSettings([]byte(`{"feedback":false}`)); err != nil {
		t.Fatal(err)
	}
	if err = b.updateSettings([]byte(`{"sensitivity":"low"}`)); err != nil {
		t.Fatal(err)
	}
	if err = b.review(rows[1].ID, "threat"); err != nil {
		t.Fatal(err)
	}
	r = b.report()
	if r.Decisions != 1 || r.Labels[0].Choice != "safe" || r.Preferences[0].Count != 1 {
		t.Fatalf("feedback changed while frozen: %+v", r)
	}
	if err = b.forget(contextKey(rows[0])); err != nil {
		t.Fatal(err)
	}
	if len(b.report().Labels) != 0 || b.report().Correct != 1 {
		t.Fatal("forgetting must remove only the exact exception")
	}
	if err = b.resetLearning(); err != nil {
		t.Fatal(err)
	}
	c, err := newApp(db, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if c.report().Decisions != 0 || c.system().Samples != 0 || len(c.report().Preferences) != 0 {
		t.Fatal("reset was incomplete")
	}
	f, _ := makeFilter(url.Values{}, time.Now().UnixMilli())
	p, err := queryPage(context.Background(), db, f, 20, 0, time.Now().UnixMilli())
	if err != nil || p.Total != 2 {
		t.Fatal("reset should preserve traffic", err)
	}
}
func TestPreferenceChangesAreSeparate(t *testing.T) {
	a := testMonitor(t, Options{})
	for _, patch := range []string{`{"capture":false}`, `{"capture":false}`, `{"autoBlock":false}`, `{"learning":false}`} {
		if err := a.updateSettings([]byte(patch)); err != nil {
			t.Fatal(err)
		}
	}
	report := a.report()
	if len(report.Preferences) != 3 || report.Decisions != 0 || report.Correct != 0 {
		t.Fatalf("preference changes counted as reviewed events: %+v", report)
	}
	for _, p := range report.Preferences {
		if p.Count != 1 || p.Value != "off" {
			t.Fatalf("unexpected setting recommendation: %+v", p)
		}
	}
}
func TestDriverlessObservationsKeepVolumeSeparate(t *testing.T) {
	m := newModel()
	e := normalFlow()
	for range 40 {
		m.observe(e)
	}
	before := m.Services[serviceKey(e)]
	e.Origin = "Socket"
	e.Packets = 0
	e.Bytes = 0
	for range 200 {
		m.observe(e)
	}
	after := m.Services[serviceKey(e)]
	if after.N != 240 || after.VolumeN != 40 || after.Mean != before.Mean || after.Variance != before.Variance {
		t.Fatal("OS snapshots altered the byte baseline", before, after)
	}
}
