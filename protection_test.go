package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"netscope/threatdb"
)

type fakeGuard struct {
	added, removed []scope
	fail           bool
	closed         bool
}

func (g *fakeGuard) Name() string { return "Test only" }
func (g *fakeGuard) SetScope(s scope, add bool) error {
	if g.fail {
		return errors.New("simulated permission failure")
	}
	if add {
		g.added = append(g.added, s)
	} else {
		g.removed = append(g.removed, s)
	}
	return nil
}
func (g *fakeGuard) Close() error { g.closed = true; return nil }
func applyNext(t *testing.T, a *App) {
	t.Helper()
	select {
	case ip := <-a.blocks:
		a.applyBlock(ip)
	default:
		t.Fatal("missing automatic decision")
	}
}
func TestProtectionDrillAndCorrection(t *testing.T) {
	a := testMonitor(t, Options{})
	events, err := a.simulationDrill()
	if err != nil || len(events) != 3 || events[2].Match != "test" || len(a.blocks) != 1 {
		t.Fatal("drill", err, len(events), len(a.blocks))
	}
	applyNext(t, a)
	if len(a.temporary) != 1 || a.system().ActiveAuto != 1 {
		t.Fatal("temporary block missing")
	}
	if a.report().Decisions != 0 {
		t.Fatal("automatic action trained its own model")
	}
	r := ReviewResult{}
	if err = a.reviewInto(events[0].ID, "threat", &r); err != nil || r.Reward != 1 || !r.Trained {
		t.Fatal("review", r, err)
	}
	d := a.listDecisions()[0]
	if !d.Trained || d.Choice != "threat" || d.Peer != "192.0.2.91" || d.EventID != events[0].ID {
		t.Fatal(d)
	}
	if err = a.editDecision(d.Key, "", "safe", "", d.TS); err != nil {
		t.Fatal(err)
	}
	if len(a.temporary) != 0 || a.system().Whitelist != 1 || a.system().Blacklist != 0 {
		t.Fatal("correction failed to release")
	}
	r2 := a.report()
	if r2.Correct != 0 || r2.Decisions != 1 || r2.Recent[0].Reward != -1 || a.model.Reviews != 1 {
		t.Fatalf("correction double-counted %+v", r2)
	}
	if err = a.editDecision(d.Key, "", "threat", "", d.TS); err == nil {
		t.Fatal("stale overwrite allowed")
	}
	if _, err = a.simulationDrill(); err != nil || len(a.blocks) > 0 {
		t.Fatal("trusted target reblocked")
	}
	d = a.listDecisions()[0]
	if err = a.editDecision(d.Key, "", "remove", "", d.TS); err != nil {
		t.Fatal(err)
	}
	if len(a.listDecisions()) != 0 || a.report().Decisions != 0 || a.model.Reviews != 0 || len(a.model.Weights) != 0 {
		t.Fatal("old reward remains")
	}
	if n := a.system().Blocked; n != 0 {
		t.Fatal("old block remains")
	}
}
func TestQueueAndLeaseSafety(t *testing.T) {
	a := testMonitor(t, Options{})
	guard := &fakeGuard{}
	a.guard = guard
	e := normalFlow()
	if err := a.editDecision("", e.Remote, "threat", "Test", 0); err != nil {
		t.Fatal(err)
	}
	if err := a.ingest([]Event{e}, false); err != nil || len(a.blocks) > 0 {
		t.Fatal("replay reached enforcement")
	}
	if err := a.ingest([]Event{e}, true); err != nil {
		t.Fatal(err)
	}
	d := a.listDecisions()[0]
	if err := a.editDecision(d.Key, "", "safe", "", d.TS); err != nil {
		t.Fatal(err)
	}
	applyNext(t, a)
	if len(guard.added) > 0 {
		t.Fatal("queued request ignored intervening whitelist")
	}
	d = a.listDecisions()[0]
	if err := a.editDecision(d.Key, "", "threat", "", d.TS); err != nil {
		t.Fatal(err)
	}
	if err := a.ingest([]Event{e}, true); err != nil {
		t.Fatal(err)
	}
	applyNext(t, a)
	if len(guard.added) != 1 || guard.added[0].Direction != "outbound" || guard.added[0].Port != 443 {
		t.Fatal(guard.added)
	}
	var persisted int
	if err := a.db.QueryRow("SELECT COUNT(*) FROM rules").Scan(&persisted); err != nil || persisted != 0 {
		t.Fatal("temporary filter persisted as a manual rule")
	}
	a.expireAuto(time.Now().Add(time.Minute).UnixMilli(), false)
	if len(guard.removed) > 0 {
		t.Fatal("lease released early")
	}
	guard.fail = true
	a.expireAuto(time.Now().Add(11*time.Minute).UnixMilli(), false)
	if len(a.temporary) != 1 || a.system().LastRuleError == "" {
		t.Fatal("unreported failure")
	}
	guard.fail = false
	a.expireAuto(time.Now().UnixMilli(), false)
	if len(a.temporary) > 0 || len(guard.removed) != 1 {
		t.Fatal("release did not retry")
	}
	if err := a.ingest([]Event{e}, true); err != nil {
		t.Fatal(err)
	}
	applyNext(t, a)
	if err := a.updateSettings([]byte(`{"autoBlock":false}`)); err != nil || len(guard.removed) != 2 || len(a.temporary) != 0 {
		t.Fatal("pause did not release", err)
	}
	a.closeGuard()
	if !guard.closed {
		t.Fatal("guard not closed")
	}
}
func TestExplicitListsIndependentOfTraining(t *testing.T) {
	a := testMonitor(t, Options{})
	if err := a.updateSettings([]byte(`{"feedback":false,"ai":false,"intel":false}`)); err != nil {
		t.Fatal(err)
	}
	ev := []Event{normalFlow()}
	ev[0].Domain = "sample.invalid"
	if err := a.ingest(ev, false); err != nil {
		t.Fatal(err)
	}
	if err := a.review(ev[0].ID, "threat"); err != nil {
		t.Fatal(err)
	}
	if a.report().Decisions != 0 || a.system().Blacklist != 1 {
		t.Fatal("selection failed with learning paused")
	}
	ev[0] = normalFlow()
	ev[0].Domain = "sample.invalid"
	if err := a.ingest(ev, true); err != nil || ev[0].List != "threat" || len(a.blocks) != 1 {
		t.Fatal("explicit blacklist missed", err)
	}
	applyNext(t, a)
	if err := a.editDecision("", ev[0].Remote, "safe", "", 0); err != nil || len(a.temporary) > 0 {
		t.Fatal("broader whitelist did not release", err)
	}
	if err := a.resetLearning(); err != nil || a.system().Whitelist != 1 || a.system().Blacklist != 1 {
		t.Fatal("reset erased explicit policy")
	}
	ev[0] = normalFlow()
	ev[0].Domain = "sample.invalid"
	if err := a.ingest(ev, true); err != nil || len(a.blocks) > 0 || ev[0].List != "safe" {
		t.Fatal("whitelist failed", err)
	}
}
func TestNoAutomaticActionOnExcludedTraffic(t *testing.T) {
	a := testMonitor(t, Options{Protected: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}})
	a.pinned[netip.MustParseAddr("203.0.113.48")] = true
	for _, mutate := range []func(*Event){
		func(e *Event) { e.Dst = "192.0.2.80" },
		func(e *Event) { e.Dst = "203.0.113.48" },
		func(e *Event) { e.Dst = "10.0.0.1" },
		func(e *Event) { e.Dst = demoIP },
		func(e *Event) { e.DPort = 53; e.Port = 53 },
		func(e *Event) { e.SPort = 853 },
		func(e *Event) { e.DPort = 3389; e.Port = 3389 },
		func(e *Event) { e.DPort = 22; e.Port = 22 },
		func(e *Event) { e.Transport = "UDP" },
		func(e *Event) { e.Src = "192.0.2.83" },
		func(e *Event) { e.Interface = "Imported IDS" },
		func(e *Event) { e.TS -= 300_000 },
		func(e *Event) { e.TimeInferred = true },
	} {
		e := normalFlow()
		mutate(&e)
		a.feed[e.Dst] = true
		if err := a.ingest([]Event{e}, true); err != nil || len(a.blocks) > 0 {
			t.Fatal("excluded event queued", e, err)
		}
	}
}
func TestLocalDownloadsAndTestDigest(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "previous.txt")
	sample, err := os.ReadFile("examples/test-fingerprint.txt")
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(f, sample, 0600); err != nil {
		t.Fatal(err)
	}
	a := testMonitor(t, Options{})
	a.sys.Config.Downloads = true
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	ctx := context.Background()
	var states fileTracker
	tick := func() {
		t.Helper()
		states, err = a.checkDownloads(ctx, root, states)
		if err != nil {
			t.Fatal(err)
		}
	}
	tick()
	tick()
	if a.checked.Load() != 0 {
		t.Fatal("old contents were read")
	}
	for _, name := range []string{"test.txt", "file.partial", "regular.bin"} {
		raw := sample
		if name == "regular.bin" {
			raw = []byte("ordinary text")
		}
		if err := os.WriteFile(filepath.Join(dir, name), raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.Symlink(f, filepath.Join(dir, "linked.txt"))
	tick()
	if a.checked.Load() != 0 {
		t.Fatal("incomplete file checked")
	}
	tick()
	tick()
	if a.checked.Load() != 2 || len(a.blocks) != 0 {
		t.Fatal(a.checked.Load(), len(a.blocks))
	}
	var count int
	err = a.db.QueryRow("SELECT COUNT(*) FROM events WHERE direction='local' AND matched='test' AND sha256=? AND program='test.txt' AND review='pending'", threatdb.TestDigest).Scan(&count)
	if err != nil || count != 1 {
		t.Fatal("missing download alert", count, err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "test.txt"))
	if err != nil || string(b) != string(sample) {
		t.Fatal("file was modified")
	}
}
func TestBoundedDatabaseAndDecisionAPI(t *testing.T) {
	a := testMonitor(t, Options{})
	h := a.handler("session")
	for _, tc := range []struct {
		path, body string
		code       int
	}{
		{"library", "", 200}, {"lists", "", 200}, {"catalog?section=issues&q=CVE-2021-44228", "", 200}, {"catalog?section=malware&q=wannacry", "", 200}, {"catalog?section=invalid", "", 400},
		{"lookup", `{"target":"` + threatdb.TestDigest + `"}`, 200}, {"lookup", `{"target":"https://example.invalid/#"}`, 400},
		{"list", `{"target":"Example.Invalid.","choice":"safe"}`, 200}, {"list", `{"target":"EXAMPLE.INVALID","choice":"threat"}`, 400},
		{"list", `{"target":"*.invalid","choice":"safe"}`, 400}, {"list", `{"target":"192.0.2.0/24","choice":"safe"}`, 400}, {"list", `{"target":"::1","choice":"safe"}`, 400},
		{"settings", `{"downloads":true}`, 400}, {"settings", `{"refresh":true}`, 400},
	} {
		method := "GET"
		if tc.body != "" {
			method = "POST"
		}
		w := call(h, method, "/api/"+tc.path, tc.body, nil)
		if w.Code != tc.code {
			t.Fatalf("api %s %s status %d: %.150s", tc.path, tc.body, w.Code, w.Body.String())
		}
	}
	if w := call(h, "GET", "/api/lists", "", nil); !strings.Contains(w.Body.String(), "domain example.invalid") {
		t.Fatal("decision not normalized")
	}
	if w := call(h, "POST", "/api/drill", "{}", nil); w.Code != 200 {
		t.Fatal("drill", w.Code)
	}
	h = testMonitor(t, Options{Pcap: "isolated"}).handler("session")
	if w := call(h, "POST", "/api/drill", "{}", nil); w.Code == 200 {
		t.Fatal("drill allowed outside demo")
	}
}
func TestSuricataFileMetadataAndThreatReferences(t *testing.T) {
	a := testMonitor(t, Options{})
	build := func(v string) string {
		return fmt.Sprintf(`{"timestamp":"%s","proto":"TCP","src_ip":"%s","dest_ip":"198.51.100.4","src_port":50001,"dest_port":443,%s}`, time.Now().Format(time.RFC3339Nano), demoIP, v)
	}
	lines := []string{build(`"event_type":"fileinfo","fileinfo":{"sha256":"` + threatdb.TestDigest + `"}`),
		build(`"event_type":"fileinfo","fileinfo":{"sha256":"` + strings.Repeat("0", 64) + `"}`),
		build(`"event_type":"tls","tls":{"sni":"` + threatdb.TestDomain + `"}`),
		build(`"event_type":"alert","alert":{"signature":"Test CVE-2021-44228","severity":2,"action":"blocked"}`),
		build(`"event_type":"alert","alert":{"signature":"Test hash","severity":1},"files":[{"sha256":"` + strings.Repeat("0", 64) + `"},{"sha256":"` + threatdb.TestDigest + `"}]`)}
	res, err := a.readAlerts([]byte(strings.Join(lines, "\n")), true)
	if err != nil || res.Added != 4 || res.Skipped != 1 || res.Invalid != 0 || len(a.blocks) != 0 {
		t.Fatal("unexpected processing", res, err)
	}
	w := call(a.handler("session"), "GET", "/api/events?scope=intel&window=0", "", nil)
	var page Page
	if err = json.Unmarshal(w.Body.Bytes(), &page); err != nil || page.Total != 4 {
		t.Fatal("intel search", err, page.Total)
	}
	var cve, file bool
	for _, e := range page.Events {
		if e.Match == "cve" && strings.Contains(e.Evidence, "CISA KEV") && e.Verdict == "blocked" && e.Score == 80 {
			cve = true
		}
		if e.FileHash == threatdb.TestDigest && e.Match == "test" && e.Origin == "Suricata" {
			file = true
		}
	}
	if !cve || !file {
		t.Fatal("lost prior IDS evidence")
	}
	if err := a.updateSettings([]byte(`{"intel":false}`)); err != nil {
		t.Fatal(err)
	}
	res, err = a.readAlerts([]byte(lines[0]), true)
	if err != nil || res.Skipped != 1 || res.Added != 0 {
		t.Fatal("intel toggle", res, err)
	}
}
