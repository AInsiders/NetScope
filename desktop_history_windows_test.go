//go:build windows && amd64

package main

import (
	"bytes"
	"context"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func testJournal(t *testing.T, path string) (*desktopShield, *trafficHistory) {
	t.Helper()
	d, _ := testDesktop(t)
	d.files = sampleOps(&processSource{Program: "sample.exe", Path: sampleFile, Started: time.Now().Add(-time.Minute).UnixNano()})
	h := newTrafficHistory(d.app.db, path, protectProfile)
	d.history = h
	t.Cleanup(h.close)
	if h.broken {
		t.Fatal("encrypted database init", h.status())
	}
	if err := h.load(context.Background(), time.Now()); err != nil {
		t.Fatal(err)
	}
	return d, h
}
func TestDesktopSavedHistoryProtectionRestoreAndClear(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "logs", "history.db")
	d, h := testJournal(t, path)
	now := time.Now()
	sample := socketSample("192.168.2.4", 49993, now.UnixMilli())
	sample.Title = "Only in encrypted history"
	before := d.app.model.Samples
	events := []Event{sample}
	d.app.attributeDesktop(events, true, 0)
	events[0].Facts = &connectionFacts{Area: "lan", Names: []string{"app.example.test"}, MAC: "00:01:02:03:04:05", Adapter: "My adapter"}
	if err := saveEvents(d.app.db, events); err != nil {
		t.Fatal(err)
	}
	if err := h.flush(now, true); err != nil {
		t.Fatal(err)
	}
	if h.status().Records != 1 || h.status().Bytes <= 0 || h.status().Bytes > historySize {
		t.Fatal("counters", h.status())
	}
	if _, err := d.app.db.Exec("UPDATE events SET review='reviewed'"); err != nil {
		t.Fatal(err)
	}
	if err := h.flush(now, true); err != nil {
		t.Fatal(err)
	}
	h.close()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{sample.Dst, sample.Title, sample.Program, "Program Files", "app.example.test", "00:01:02:03:04:05", "My adapter"} {
		if bytes.Contains(b, []byte(s)) {
			t.Fatal("plaintext in database")
		}
	}
	d2, h2 := testJournal(t, path)
	if h2.status().Records != 1 || h2.status().Previous != 1 {
		t.Fatal("history size", h2.status())
	}
	if d2.app.model.Samples != before || d2.state.Checked != 0 || len(d2.active) > 0 {
		t.Fatal("replayed record")
	}
	f, err := makeFilter(url.Values{"window": {"0"}}, now.UnixMilli())
	if err != nil {
		t.Fatal(err)
	}
	page, err := queryPage(ctx, d2.app.db, f, 20, 0, now.UnixMilli())
	if err != nil || page.Total != 0 {
		t.Fatal("old record in live log", err)
	}
	q := url.Values{"history": {"1"}, "area": {"nearby"}, "lookup": {"app.example.test"}, "mac": {"00-01-02-03-04-05"}}
	if err := d2.app.extendFilter(&f, q); err != nil {
		t.Fatal(err)
	}
	page, err = queryPage(ctx, d2.app.db, f, 20, 0, now.UnixMilli())
	if err != nil || page.Total != 1 || len(page.Events) != 1 {
		t.Fatal("missing saved record", err, page.Total)
	}
	e := page.Events[0]
	if e.ID >= 0 || e.Facts == nil || e.Facts.MAC == "" || e.Review != "reviewed" || e.Title != sample.Title {
		t.Fatal("incomplete record")
	}
	info, err := d2.sourceInfo(ctx, strconv.FormatInt(e.ID, 10))
	if err != nil || info.Path != sampleFile || info.State != "Saved record" {
		t.Fatal("source restore", err)
	}
	if _, err := submitApprovals(d2, approvalRequest{Kind: "apps", Events: []int64{e.ID}}); err == nil {
		t.Fatal("historical action")
	}
	if err := saveEvents(d2.app.db, []Event{sample}); err != nil {
		t.Fatal(err)
	}
	if err := h2.flush(now, true); err != nil {
		t.Fatal(err)
	}
	if h2.status().Records != 2 {
		t.Fatal("history collision")
	}
	learn, err := d2.encodeProfile()
	if err != nil {
		t.Fatal(err)
	}
	if err := d2.clearConnections(); err != nil {
		t.Fatal(err)
	}
	learnAfter, err := d2.encodeProfile()
	if err != nil || !bytes.Equal(learn, learnAfter) {
		t.Fatal("history cleared learning")
	}
	h2.close()
	_, h3 := testJournal(t, path)
	if h3.status().Records != 0 || h3.status().Previous != 0 {
		t.Fatal("records recovered after clear")
	}
}
func TestDesktopSavedHistoryRetentionAndCorruption(t *testing.T) {
	path := filepath.Join(t.TempDir(), "history.db")
	d, h := testJournal(t, path)
	h.limit = 4
	now := time.Now()
	var batch []Event
	for i := 0; i < 9; i++ {
		batch = append(batch, socketSample("192.0.2.44", 50101+i, now.Add(time.Duration(i)*time.Second).UnixMilli()))
	}
	if err := saveEvents(d.app.db, batch); err != nil {
		t.Fatal(err)
	}
	if err := h.flush(now, true); err != nil {
		t.Fatal(err)
	}
	if h.status().Records != 4 {
		t.Fatal("count bound", h.status())
	}
	if err := h.flush(now.Add(historyAge+time.Hour), true); err != nil {
		t.Fatal(err)
	}
	if h.status().Records != 0 {
		t.Fatal("age bound", h.status())
	}
	if err := saveEvents(d.app.db, batch[:2]); err != nil {
		t.Fatal(err)
	}
	if err := h.flush(now, true); err != nil {
		t.Fatal(err)
	}
	if _, err := h.disk.Exec("UPDATE records SET body=zeroblob(120) WHERE seq=(SELECT max(seq) FROM records)"); err != nil {
		t.Fatal(err)
	}
	h.close()
	other, _ := testDesktop(t)
	check := newTrafficHistory(other.app.db, path, protectProfile)
	defer check.close()
	if check.load(context.Background(), now) == nil {
		t.Fatal("corrupted ciphertext accepted")
	}
}

func TestDesktopHistoryClearRotatesOrRollsBack(t *testing.T) {
	path := filepath.Join(t.TempDir(), "journal.db")
	d, h := testJournal(t, path)
	now := time.Now()
	if err := saveEvents(d.app.db, []Event{socketSample("192.0.2.44", 50001, now.UnixMilli())}); err != nil {
		t.Fatal(err)
	}
	if err := h.flush(now, true); err != nil {
		t.Fatal(err)
	}
	var sealed []byte
	if err := h.disk.QueryRow("SELECT body FROM records WHERE seq=1").Scan(&sealed); err != nil {
		t.Fatal(err)
	}
	h.protect = func([]byte, bool) ([]byte, error) { return nil, os.ErrPermission }
	if err := d.clearConnections(); err == nil {
		t.Fatal("cleared on key rotation failure")
	}
	for _, db := range []struct {
		check func(string) int
		table string
	}{
		{func(q string) int { var n int; _ = h.disk.QueryRow(q).Scan(&n); return n }, "records"},
		{func(q string) int { var n int; _ = h.db.QueryRow(q).Scan(&n); return n }, "events"},
	} {
		if db.check("SELECT count(*) FROM "+db.table) != 1 {
			t.Fatal("lost records after failed clear")
		}
	}
	h.protect = protectProfile
	if err := d.clearConnections(); err != nil {
		t.Fatal(err)
	}
	if _, err := h.cipher.Open(nil, nil, sealed, historyAAD(1)); err == nil {
		t.Fatal("cleared log can be read with new key")
	}
	if err := saveEvents(d.app.db, []Event{socketSample("192.0.2.45", 50002, now.UnixMilli())}); err != nil {
		t.Fatal(err)
	}
	h.close()
	_, restored := testJournal(t, path)
	if restored.status().Previous != 1 {
		t.Fatal("new traffic was not saved after clear")
	}
}
func TestDesktopHistoryCloseWhileLoading(t *testing.T) {
	path := filepath.Join(t.TempDir(), "journal.db")
	a, h := testJournal(t, path)
	if err := saveEvents(a.app.db, []Event{socketSample("192.0.2.44", 50001, time.Now().UnixMilli())}); err != nil {
		t.Fatal(err)
	}
	h.close()
	d, _ := testDesktop(t)
	next := newTrafficHistory(d.app.db, path, protectProfile)
	if err := saveEvents(d.app.db, []Event{socketSample("192.0.2.45", 50002, time.Now().UnixMilli())}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	next.run(ctx)
	next.close()
	_, end := testJournal(t, path)
	if end.status().Previous != 2 {
		t.Fatal("lost current traffic during shutdown")
	}
}

func TestDesktopEncryptedHistoryPressure(t *testing.T) {
	if os.Getenv("NETSCOPE_STRESS") != "1" {
		t.Skip("enable synthetic encrypted history test")
	}
	const total = 12288
	now := time.Now()
	path := filepath.Join(t.TempDir(), "history.db")
	d, h := testJournal(t, path)
	h.maxBytes = 12 << 20
	for start := 0; start < total; start += 512 {
		batch := make([]Event, 512)
		for i := range batch {
			e := socketSample("192.0.2.45", 20000+start+i, now.Add(-time.Duration(total-start-i)*time.Second).UnixMilli())
			e.Facts = &connectionFacts{Area: "special", Adapter: "Example wired", Names: []string{"example.test"}, Traffic: flowMeter{Sent: 1242, Received: 2419, Sends: 5, Receives: 12}}
			e.owner = &processSource{Program: e.Program, Path: sampleFile, Stamp: "synthetic", Started: now.Add(-6 * time.Hour).UnixNano()}
			batch[i] = e
		}
		if err := saveEvents(d.app.db, batch); err != nil {
			t.Fatal(err)
		}
		if err := h.flush(now, true); err != nil {
			t.Fatal(err)
		}
		if h.status().Bytes > h.maxBytes {
			t.Fatal("size limit exceeded")
		}
	}
	status := h.status()
	if status.Records < 100 || status.Records >= total {
		t.Fatal("unexpected bounded row count", status.Records)
	}
	h.close()
	loadStart := time.Now()
	b, reopened := testJournal(t, path)
	if reopened.status().Previous != status.Records {
		t.Fatal("saved record count mismatch")
	}
	var latest, orphans int
	if err := b.app.db.QueryRow("SELECT MAX(sport) FROM desktop_previous").Scan(&latest); err != nil || latest != 20000+total-1 {
		t.Fatal("lost latest record", err)
	}
	if err := b.app.db.QueryRow("SELECT count(*) FROM desktop_facts f LEFT JOIN desktop_log e ON e.id=f.event_id WHERE e.id IS NULL").Scan(&orphans); err != nil || orphans != 0 {
		t.Fatal("unbounded metadata", err)
	}
	t.Logf("Wrote %d encrypted records. Retained the newest %d in %d bytes under a 12 MiB test budget. Restored in %s.", total, status.Records, status.Bytes, time.Since(loadStart))
}

func TestResolutionHistoryAfterCorrectionAndRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "logs", "history.db")
	d, h := testJournal(t, path)
	now := time.Now()
	e := socketSample("192.168.2.35", 50011, now.Add(-15*time.Second).UnixMilli())
	e.Origin = "Firewall"
	e.Interface = "Windows firewall"
	e.Verdict = "blocked"
	e.Review = "pending"
	e.Severity = "high"
	reports := []Event{e, e}
	reports[1].Review = "grouped"
	reports[1].TS++
	if err := saveEvents(d.app.db, reports); err != nil {
		t.Fatal(err)
	}
	if err := h.flush(now, true); err != nil {
		t.Fatal(err)
	}
	if err := d.app.review(reports[0].ID, "threat"); err != nil {
		t.Fatal(err)
	}
	if err := h.flush(now, true); err != nil {
		t.Fatal(err)
	}
	if err := d.app.review(reports[0].ID, "safe"); err != nil {
		t.Fatal(err)
	}
	if err := h.flush(now, true); err != nil {
		t.Fatal(err)
	}
	h.close()
	next, _ := testJournal(t, path)
	expectOverview(t, next, 0, 0, 0, 0)
	q := url.Values{"window": {"0"}, "history": {"1"}, "verdict": {"blocked"}}
	for _, review := range []string{"safe", "open"} {
		q.Set("review", review)
		f, err := makeFilter(q, now.UnixMilli())
		if err != nil {
			t.Fatal(err)
		}
		if err := next.app.extendFilter(&f, q); err != nil {
			t.Fatal(err)
		}
		p, err := queryPage(context.Background(), next.app.db, f, 25, 0, now.UnixMilli())
		if err != nil {
			t.Fatal(err)
		}
		if review == "safe" && p.Total != 2 || review == "open" && p.Total != 0 {
			t.Fatal("restored review status", review, p.Total)
		}
		for _, r := range p.Events {
			if r.ID >= 0 || r.Review != "safe" || r.Severity != "high" || r.Verdict != "blocked" {
				t.Fatal("damaged evidence")
			}
		}
	}
	gen := next.generation.Load()
	next.eventBatch([]networkSignal{{Drop: true, TS: now.UnixMilli(), Src: netip.MustParseAddrPort(sampleLocal + ":50390"), Dst: netip.MustParseAddrPort("192.168.2.35:4000")}}, gen)
	if next.state.Denied != 1 {
		t.Fatal("missing live denial")
	}
	if err := next.clearConnections(); err != nil {
		t.Fatal(err)
	}
	if next.state.Denied != 0 || next.state.InboundDenied != 0 {
		t.Fatal("stale counters after history clear")
	}
	expectOverview(t, next, 0, 0, 0, 0)
}
