package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

const sampleFile = `C:\Program Files\Sample\sample.exe`
const otherFile = `D:\Sandbox\sample.exe`

func sampleOps(live *processSource) *sourceOps {
	return &sourceOps{
		process: func(pid uint32) processSource { return *live },
		stamp:   func(path string) string { return "file-" + imageKey(path) },
		describe: func(path, stamp string) (fileInfo, bool) {
			return fileInfo{Product: "Example", Version: "1.0"}, stamp == "file-"+imageKey(path)
		},
		identity: func(path string) (string, error) {
			if path == sampleFile {
				return sampleOwner, nil
			}
			return "", errors.New("unexpected identity")
		},
		firewall: func(raw string) string {
			if raw == sampleOwner {
				return sampleFile
			}
			return ""
		},
	}
}
func sourceFixture(t *testing.T) (*desktopShield, *processSource, Event) {
	t.Helper()
	d, _ := testDesktop(t)
	live := &processSource{Program: "sample.exe", Path: sampleFile, Started: time.Now().Add(-5 * time.Second).UnixNano()}
	d.files = sampleOps(live)
	events := []Event{socketSample("192.0.2.2", 50233, time.Now().UnixMilli())}
	d.app.attributeDesktop(events, true, 0)
	if err := saveEvents(d.app.db, events); err != nil {
		t.Fatal(err)
	}
	return d, live, events[0]
}

func TestDesktopSourceLifetimeAndPrivacy(t *testing.T) {
	d, live, e := sourceFixture(t)
	ctx := context.Background()
	id := strconv.FormatInt(e.ID, 10)
	info, err := d.sourceInfo(ctx, id)
	if err != nil || info.Path != sampleFile || info.State != "Running" || info.Folder != `C:\Program Files\Sample` || info.File == nil || info.File.Product != "Example" || info.Started != live.Started/1000000 {
		t.Fatalf("bad detail %#v %v", info, err)
	}
	loaded, err := scanEvent(d.app.db.QueryRow("SELECT id,"+cols+" FROM events WHERE id=?", e.ID))
	if err != nil || loaded.owner != nil || d.observedIdentity(loaded) != sampleOwner {
		t.Fatal("event integrity", err)
	}
	raw, err := json.Marshal(e)
	if err != nil || strings.Contains(string(raw), "Program Files") {
		t.Fatal("event path leaked")
	}
	q := url.Values{"window": {"0"}}
	f, err := makeFilter(q, time.Now().UnixMilli())
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	d.app.export(ctx, response, f)
	if response.Code != 200 || !strings.Contains(response.Body.String(), "sample.exe") || strings.Contains(response.Body.String(), "Program Files") {
		t.Fatal("CSV privacy")
	}
	profile, err := d.encodeProfile()
	if err != nil || strings.Contains(string(profile), "Program Files") || strings.Contains(string(profile), imageKey(sampleFile)) {
		t.Fatal("saved path in learning")
	}
	live.Started++
	if d.observedIdentity(loaded) != "" || d.observedIdentity(e) != "" {
		t.Fatal("same-millisecond PID reuse")
	}
	if out, err := submitApprovals(d, approvalRequest{Kind: "apps", Events: []int64{e.ID}}); err != nil || out.Skipped != 1 || out.Changes != 0 || len(d.approved) != 0 {
		t.Fatal("approval for new process")
	}
	live.Path = otherFile
	info, err = d.sourceInfo(ctx, id)
	if err != nil || info.State != "PID reused" || info.Path != sampleFile {
		t.Fatal("substituted newer executable", err)
	}
	*live = processSource{}
	info, err = d.sourceInfo(ctx, id)
	if err != nil || info.State != "No longer visible" || info.Path != sampleFile {
		t.Fatal("lost historical path", err)
	}
	d.files.describe = func(string, string) (fileInfo, bool) { return fileInfo{}, false }
	info, err = d.sourceInfo(ctx, id)
	if err != nil || info.File != nil || info.Path != sampleFile || !strings.Contains(info.Reason, "changed") {
		t.Fatal("file replacement", err)
	}
	d.app.sys.Config.Programs = false
	info, err = d.sourceInfo(ctx, id)
	if err != nil || info.Path != "" || info.PID != 0 || !strings.Contains(info.Reason, "off") {
		t.Fatal("disabled", err)
	}
	if err = d.showSource(ctx, e.ID); err == nil {
		t.Fatal("disabled action")
	}
	d.app.sys.Config.Programs = true
	if _, err = d.app.db.Exec("DELETE FROM events WHERE id=?", e.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = d.sourceInfo(ctx, id); err == nil {
		t.Fatal("expired event")
	}
	var count int
	if err = d.app.db.QueryRow("SELECT COUNT(*) FROM desktop_sources").Scan(&count); err != nil || count != 0 {
		t.Fatal("orphaned path")
	}
}
func TestDesktopSourceBatchAndFilter(t *testing.T) {
	d, live, e := sourceFixture(t)
	lookups, checks := 0, 0
	d.files.process = func(uint32) processSource { lookups++; return *live }
	d.files.stamp = func(path string) string { checks++; return "file-" + imageKey(path) }
	live.Path = otherFile
	batch := []Event{e, e, e, e}
	batch[2].PID++
	batch[3].TS = live.Started/1000000 - 1
	d.app.attributeDesktop(batch, true, 0)
	if lookups != 2 || checks != 1 || batch[3].Program != "" || batch[3].owner.Path != "" || batch[1].owner.Path != otherFile {
		t.Fatal("batch identity", lookups, checks)
	}
	if err := saveEvents(d.app.db, batch); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	q := url.Values{"window": {"0"}}
	list, err := d.app.programs(ctx, q)
	if err != nil || len(list) != 3 {
		t.Fatal("duplicate filenames not separated", list, err)
	}
	for _, row := range list {
		if row.EventID == 0 || row.Image == "" {
			t.Fatal("no source link")
		}
		q.Set("image", row.Image)
		q.Set("program", row.Program)
		f, err := makeFilter(q, e.TS)
		if err != nil {
			t.Fatal(err)
		}
		page, err := queryPage(ctx, d.app.db, f, 20, 0, e.TS)
		if err != nil || int64(len(page.Events)) != row.Outbound {
			t.Fatal("wrong app traffic", err)
		}
		for _, item := range page.Events {
			info, _, err := d.recordedSource(ctx, item.ID)
			if err != nil || info.Folder != row.Folder {
				t.Fatal("wrong file", err)
			}
		}
	}
	q.Set("image", "bad'")
	if _, err := makeFilter(q, e.TS); err == nil {
		t.Fatal("bad filter allowed")
	}
	d.app.attributeDesktop(batch, true, live.Started/1000000-1)
	if batch[0].Program != "" || batch[0].owner.Path != "" {
		t.Fatal("TCP snapshot race")
	}
	lookups = 0
	d.app.attributeDesktop(batch, false, 0)
	if lookups != 0 || batch[0].owner != nil || batch[0].PID != 0 || batch[0].Program != "" {
		t.Fatal("identity requested while disabled")
	}
}
func TestDesktopSourceDeniedAndImported(t *testing.T) {
	d, _, e := sourceFixture(t)
	e.Interface = "Windows firewall"
	e.Direction = "inbound"
	d.attributeDenial(&e, sampleOwner, map[string]processSource{})
	if e.Program != "sample.exe" || e.owner.Path != sampleFile || e.PID != 0 {
		t.Fatal("denial identity")
	}
	other := e
	other.Interface = "Imported"
	batch := []Event{e, other}
	if err := saveEvents(d.app.db, batch); err != nil {
		t.Fatal(err)
	}
	info, err := d.sourceInfo(context.Background(), strconv.FormatInt(batch[0].ID, 10))
	if err != nil || info.State != "Firewall report" || info.PID != 0 || info.File == nil || info.Direction != "inbound" {
		t.Fatal("denial info", err)
	}
	info, err = d.sourceInfo(context.Background(), strconv.FormatInt(batch[1].ID, 10))
	if err != nil || info.Path != "" || info.PID != 0 || info.Program != "" || info.File != nil {
		t.Fatal("untrusted import", err)
	}
	if d.showSource(context.Background(), batch[1].ID) == nil {
		t.Fatal("opened imported location")
	}
	for _, id := range []string{"-1", "0", "1.exe", "", "00005:secret", "999999999999999999999999999999"} {
		if _, err = d.sourceInfo(context.Background(), id); err == nil {
			t.Fatal("invalid event id", id)
		}
	}
}
