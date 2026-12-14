package main

import (
	"context"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"netscope/threatdb"
)

// These tests only use synthetic records, bundled offline data and mockShield.
func resolutionFixture(t *testing.T) (*desktopShield, *mockShield, Event) {
	t.Helper()
	d, g := testDesktop(t)
	peer := testPeer(t, d)
	if err := d.start(context.Background()); err != nil {
		t.Fatal(err)
	}
	when := time.Now().Add(-14 * time.Second).UnixMilli()
	first := observeForTest(t, d, socketSample(peer, 50400, when))
	second := observeForTest(t, d, socketSample(peer, 50401, when+1000))
	if first.Review != "pending" || second.Review != "grouped" || len(g.adds) != 1 {
		t.Fatal("expected one open report, a grouped copy and one temporary rule", first.Review, second.Review, len(g.adds))
	}
	return d, g, first
}

func readRecord(t *testing.T, a *App, id int64) Event {
	t.Helper()
	e, err := scanEvent(a.db.QueryRow("SELECT id,"+cols+" FROM events WHERE id=?", id))
	if err != nil {
		t.Fatal(err)
	}
	return e
}
func expectOverview(t *testing.T, d *desktopShield, alerts, denied, pending, active int) Overview {
	t.Helper()
	ctx := context.Background()
	q := url.Values{"window": {"300"}}
	o, err := d.app.overview(ctx, q)
	if err != nil {
		t.Fatal(err)
	}
	s := o.System.Desktop
	if int(o.Total.Threats) != alerts || int(o.Total.Blocked) != denied || o.Pending != pending || len(o.Latest) != min(pending, 6) || len(s.Active) != active || int(s.AutoTotal) != active {
		t.Fatalf("got %d open, %d denials, %d pending (%d latest), %d rules / %d counter. Want %d, %d, %d, %d", o.Total.Threats, o.Total.Blocked, o.Pending, len(o.Latest), len(s.Active), s.AutoTotal, alerts, denied, pending, active)
	}
	q.Set("scope", "alerts")
	q.Set("review", "open")
	f, err := makeFilter(q, o.Now)
	if err != nil {
		t.Fatal(err)
	}
	p, err := queryPage(ctx, d.app.db, f, 25, 0, o.Now)
	if err != nil || p.Total != alerts {
		t.Fatal("drill-down mismatch", p.Total, alerts, err)
	}
	if alerts == 0 && denied == 0 {
		for _, b := range o.Buckets {
			if b.Threats != 0 || b.Blocked != 0 {
				t.Fatal("stale chart", b)
			}
		}
		for _, v := range o.Locations {
			if v.Alerts != 0 || v.Blocked != 0 {
				t.Fatal("stale map", v)
			}
		}
	}
	return o
}

func TestResolutionCorrectConfirmationAndKeepEvidence(t *testing.T) {
	d, g, first := resolutionFixture(t)
	a := d.app
	expectOverview(t, d, 1, 0, 1, 1)
	if err := a.review(first.ID, "threat"); err != nil {
		t.Fatal(err)
	}
	expectOverview(t, d, 1, 0, 0, 1)
	extra := socketSample(first.Remote, 50402, first.TS+2050)
	extra.Interface = "Windows firewall"
	extra.Origin = "Firewall"
	extra.Verdict = "blocked"
	extra.Severity = "critical"
	extra.Title = "Retain this original evidence"
	extra.Review = "threat"
	extra.List = "threat"
	earlier := extra
	earlier.TS -= 360000
	reports := []Event{extra, earlier}
	if err := saveEvents(a.db, reports); err != nil {
		t.Fatal(err)
	}
	d.refreshDenials()
	d.publish()
	if o := expectOverview(t, d, 2, 1, 0, 1); o.Previous.Threats != 1 || o.Previous.Blocked != 1 {
		t.Fatal("missing prior window", o.Previous)
	}
	if err := a.review(first.ID, "safe"); err != nil {
		t.Fatal(err)
	}
	o := expectOverview(t, d, 0, 0, 0, 0)
	if o.Previous.Threats != 0 || o.Previous.Blocked != 0 || d.state.Denied != 0 || len(g.releases) != 1 || len(d.memory) != 0 || d.state.MessageType == "blocked" || d.state.MessageType == "alert" {
		t.Fatal("stale rule, memory, notification or prior comparison")
	}
	e := readRecord(t, a, reports[0].ID)
	if e.Review != "safe" || e.List != "threat" || e.Title != extra.Title || e.Severity != extra.Severity || e.Verdict != "blocked" {
		t.Fatal("changed original evidence or left an open denial")
	}
	if err := a.review(first.ID, "safe"); err == nil {
		t.Fatal("duplicate label trained twice")
	}
	next := observeForTest(t, d, socketSample(first.Remote, 50403, first.TS+4000))
	if next.Review != "safe" || len(g.adds) != 1 {
		t.Fatal("trusted match returned")
	}
	expectOverview(t, d, 0, 0, 0, 0)
	apps, err := a.programs(context.Background(), url.Values{"window": {"0"}})
	if err != nil || len(apps) != 1 || apps[0].Denied != 0 || apps[0].Alerts != 0 || apps[0].Outbound != 5 {
		t.Fatal("app totals", apps, err)
	}
	x, err := d.research(context.Background(), first.Remote)
	if err != nil || x.Seen != 5 || x.Denied != 0 || x.Alerts != 0 {
		t.Fatal("address totals", x.Seen, x.Denied, x.Alerts, err)
	}
	why, err := d.explain(context.Background(), strconv.FormatInt(first.ID, 10))
	if err != nil || why.Title != "Marked safe" {
		t.Fatal(why, err)
	}
}

func TestResolutionTrustScopeAndFutureDecisions(t *testing.T) {
	d, g, first := resolutionFixture(t)
	a := d.app
	other := socketSample(first.Remote, 50510, first.TS+500)
	other.Program = "different.exe"
	port := socketSample(first.Remote, 50511, first.TS+600)
	port.Port = 8443
	port.DPort = 8443
	incoming := socketSample(first.Remote, 50512, first.TS+800)
	incoming.Direction = "inbound"
	incoming.Src, incoming.Dst = incoming.Dst, incoming.Src
	events := []Event{other, port, incoming}
	if err := a.ingest(events, false); err != nil {
		t.Fatal(err)
	}
	expectOverview(t, d, 4, 0, 4, 1)
	if err := d.action(context.Background(), "trust", g.adds[0].id()); err != nil {
		t.Fatal(err)
	}
	expectOverview(t, d, 3, 0, 3, 0)
	if len(g.releases) != 1 || readRecord(t, a, first.ID).Review != "safe" {
		t.Fatal("protection trust did not release and resolve")
	}
	for _, e := range events {
		if readRecord(t, a, e.ID).Review != "pending" {
			t.Fatal("decision crossed scope", e.ID)
		}
	}
	if err := a.editDecision("", first.Remote, "safe", "trusted address", 0); err != nil {
		t.Fatal(err)
	}
	expectOverview(t, d, 0, 0, 0, 0)
	if err := a.forget("ip " + first.Remote); err != nil {
		t.Fatal(err)
	}
	if readRecord(t, a, first.ID).Review != "safe" || readRecord(t, a, events[0].ID).Review != "resolved" {
		t.Fatal("overlapping trust not preserved")
	}
	expectOverview(t, d, 0, 0, 0, 0)
	if err := a.forget(contextKey(first)); err != nil {
		t.Fatal(err)
	}
	expectOverview(t, d, 0, 0, 0, 0)
	if readRecord(t, a, first.ID).Review != "resolved" {
		t.Fatal("removed whitelist reopened old reports")
	}
}

func TestResolutionWindowsDenialReports(t *testing.T) {
	d, _ := testDesktop(t)
	peer := testPeer(t, d)
	now := time.Now().Add(-10 * time.Second).UnixMilli()
	s := networkSignal{Drop: true, Inbound: true, TS: now, Src: netip.AddrPortFrom(netip.MustParseAddr(peer), 50100), Dst: netip.MustParseAddrPort(sampleLocal + ":8443")}
	d.eventBatch([]networkSignal{s, s}, d.generation.Load())
	o := expectOverview(t, d, 1, 1, 1, 0)
	if d.state.Denied != 1 || d.state.InboundDenied != 1 {
		t.Fatal("duplicate denial counted")
	}
	id := o.Latest[0].ID
	if why, err := d.explain(context.Background(), strconv.FormatInt(id, 10)); err != nil || why.Title != "Denied by Windows" || why.Until != 0 {
		t.Fatal("missing denial evidence", why, err)
	}
	if err := d.app.review(id, "reviewed"); err != nil {
		t.Fatal(err)
	}
	expectOverview(t, d, 0, 0, 0, 0)
	if why, err := d.explain(context.Background(), strconv.FormatInt(id, 10)); err != nil || why.Title != "Past Windows denial" || why.Until != 0 {
		t.Fatal("stale denial explanation", why, err)
	}
	if len(d.app.listDecisions()) != 0 || d.state.InboundDenied != 0 || d.state.Denied != 0 || d.state.MessageType == "alert" {
		t.Fatal("closing a report changed protection or retained stale denial")
	}
	if err := d.app.review(id, "safe"); err != nil {
		t.Fatal(err)
	}
	s.TS += 3000
	d.eventBatch([]networkSignal{s}, d.generation.Load())
	expectOverview(t, d, 0, 0, 0, 0)
	if d.state.InboundDenied != 0 || d.state.Denied != 0 || readRecord(t, d.app, id).Verdict != "blocked" {
		t.Fatal("history or current state lost")
	}
}

func TestResolutionReleaseReasons(t *testing.T) {
	for _, op := range []string{"undo", "forget", "clear-auto", "expiry", "remove", "pause", "delist"} {
		t.Run(op, func(t *testing.T) {
			d, g, e := resolutionFixture(t)
			a := d.app
			open := 1
			switch op {
			case "expiry":
				d.reconcile(e.TS + blockDuration.Milliseconds() + 1500)
				d.publish()
			case "remove":
				if err := a.review(e.ID, "threat"); err != nil {
					t.Fatal(err)
				}
				v := a.listDecisions()[0]
				if err := a.editDecision(v.Key, "", "remove", "", v.TS); err != nil {
					t.Fatal(err)
				}
				open = 0
			case "delist":
				now := time.Now()
				stale := &threatdb.Network{Updated: now.Add(-96 * time.Hour)}
				if err := a.resolveDelisted(stale, now); err != nil {
					t.Fatal(err)
				}
				expectOverview(t, d, 1, 0, 1, 1)
				n := &threatdb.Network{Updated: now}
				a.network.Store(n)
				if err := a.resolveDelisted(n, now); err != nil {
					t.Fatal(err)
				}
				d.reconcile(now.UnixMilli())
				d.publish()
				open = 0
			default:
				if err := d.action(context.Background(), op, g.adds[0].id()); err != nil {
					t.Fatal(err)
				}
			}
			expectOverview(t, d, open, 0, open, 0)
			if !g.closed && len(g.releases) != 1 {
				t.Fatal("counter cleared without a removal")
			}
			if d.state.MessageType == "blocked" {
				t.Fatal("obsolete notification")
			}
			if open == 0 && readRecord(t, a, e.ID).Review != "resolved" {
				t.Fatal("alert not retired")
			}
		})
	}
}

func TestResolutionIndependentSignalsAndBatchedUpdate(t *testing.T) {
	d, _ := testDesktop(t)
	a := d.app
	now := time.Now()
	e := socketSample("192.168.2.40", 51000, now.Add(-20*time.Second).UnixMilli())
	e.Domain = "test.example.org"
	e.Origin = "Indicators"
	e.Match = "domain"
	e.Severity = "high"
	e.Review = "pending"
	e.Facts = &connectionFacts{Area: "lan", MAC: "00:01:02:03:04:05", Adapter: "Test link"}
	ids := e
	ids.Origin = "Suricata"
	manual := e
	manual.Review = "threat"
	manual.List = "threat"
	rows := []Event{e, ids, manual}
	if err := saveEvents(a.db, rows); err != nil {
		t.Fatal(err)
	}
	n := &threatdb.Network{Updated: now}
	a.network.Store(n)
	if err := a.resolveDelisted(n, now); err != nil {
		t.Fatal(err)
	}
	expectOverview(t, d, 2, 0, 1, 0)
	if readRecord(t, a, rows[1].ID).Review != "pending" || readRecord(t, a, rows[2].ID).Review != "threat" {
		t.Fatal("independent evidence was lost")
	}
	past := ids
	past.ID = -123
	past.Verdict = "blocked"
	if err := storeRecords(a.db, []Event{past}, true); err != nil {
		t.Fatal(err)
	}
	before, err := d.localDevices(context.Background(), true)
	if err != nil || len(before.Rows) != 1 || before.Rows[0].Alerts != 2 || before.Rows[0].Denied != 0 {
		t.Fatal("history inflated current counts", before, err)
	}
	events := make([]Event, 1001)
	for i := range events {
		events[i] = ids
		events[i].FileHash = strings.Repeat("a", 64)
		events[i].Facts = nil
	}
	if err := saveEvents(a.db, events); err != nil {
		t.Fatal(err)
	}
	if err := a.editDecision("", strings.ToUpper(e.Domain), "safe", "", 0); err != nil {
		t.Fatal(err)
	}
	expectOverview(t, d, 0, 0, 0, 0)
	if readRecord(t, a, events[len(events)-1].ID).Review != "safe" {
		t.Fatal("domain + digest batch missed last row")
	}
	after, err := d.localDevices(context.Background(), true)
	if err != nil || len(after.Rows) != 1 || after.Rows[0].Alerts != 0 || after.Rows[0].Outbound != 4 {
		t.Fatal("device summary", after, err)
	}
}
func TestResolutionRollbackOnWriteFailure(t *testing.T) {
	d, g, e := resolutionFixture(t)
	a := d.app
	if _, err := a.db.Exec("CREATE TRIGGER reject_review BEFORE UPDATE OF review ON events WHEN NEW.review='safe' BEGIN SELECT RAISE(ABORT, 'fixture'); END"); err != nil {
		t.Fatal(err)
	}
	if err := a.review(e.ID, "safe"); err == nil {
		t.Fatal("failed commit reported as successful")
	}
	expectOverview(t, d, 1, 0, 1, 1)
	if len(g.releases) != 0 || len(a.listDecisions()) != 0 || readRecord(t, a, e.ID).Review != "pending" {
		t.Fatal("partial policy or record update")
	}
}

func TestResolutionDelayedClassificationAndNotice(t *testing.T) {
	d, _ := testDesktop(t)
	a := d.app
	peer := testPeer(t, d)
	ts := time.Now().Add(-10 * time.Second).UnixMilli()
	first := observeForTest(t, d, socketSample(peer, 50301, ts))
	if d.state.MessageType != "alert" {
		t.Fatal("expected a live alert")
	}
	n := &threatdb.Network{Updated: time.Now()}
	a.network.Store(n)
	if err := a.resolveDelisted(n, time.Now()); err != nil {
		t.Fatal(err)
	}
	d.refreshDenials()
	if d.state.MessageType != "" {
		t.Fatal("delisted notice stayed visible")
	}
	delayed := []Event{first}
	delayed[0].ID = 0
	if err := a.saveAssessed(delayed); err != nil {
		t.Fatal(err)
	}
	if delayed[0].Review != "resolved" {
		t.Fatal("old list alert raced with replacement")
	}
	d.onConnections([]Event{first}, false, ts+3000)
	if d.state.MessageType != "" {
		t.Fatal("delayed notification resurfaced")
	}
	if err := a.review(first.ID, "safe"); err != nil {
		t.Fatal(err)
	}
	if err := a.saveAssessed(delayed); err != nil {
		t.Fatal(err)
	}
	if delayed[0].Review != "safe" {
		t.Fatal("late record missed standing decision")
	}
	d.onConnections([]Event{first}, false, ts+4000)
	if d.state.MessageType != "" {
		t.Fatal("safe notice resurfaced")
	}
	expectOverview(t, d, 0, 0, 0, 0)
}

func TestResolutionIndependentConfirmations(t *testing.T) {
	d, _, e := resolutionFixture(t)
	a := d.app
	if err := a.review(e.ID, "threat"); err != nil {
		t.Fatal(err)
	}
	if err := a.editDecision("", e.Remote, "threat", "independent IP confirmation", 0); err != nil {
		t.Fatal(err)
	}
	if err := a.forget("ip " + e.Remote); err != nil {
		t.Fatal(err)
	}
	expectOverview(t, d, 1, 0, 0, 1)
	if err := a.forget(contextKey(e)); err != nil {
		t.Fatal(err)
	}
	expectOverview(t, d, 0, 0, 0, 0)
}

func TestResolutionFailedReleaseWarnsAndClosesMockSession(t *testing.T) {
	d, g, e := resolutionFixture(t)
	g.failRemove = true
	if err := d.app.review(e.ID, "safe"); err != nil {
		t.Fatal(err)
	}
	o := expectOverview(t, d, 0, 0, 0, 0)
	if !g.closed || d.session != nil || o.System.GuardIssue == "" || o.System.Desktop.MessageType != "warning" {
		t.Fatal("unconfirmed release silently reported success")
	}
}
