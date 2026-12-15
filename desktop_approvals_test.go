package main

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"
)

// These exercise the same preview, commit and saved profile paths as the
// renderer. All observations, processes, file checks and filters are fake.
func reviewApprovals(t *testing.T, d *desktopShield, req approvalRequest) (approvalSummary, approvalRequest) {
	t.Helper()
	out, err := submitApprovals(d, req)
	if err != nil || len(out.Token) != 64 || out.Saved {
		t.Fatalf("preview: %+v %v", out, err)
	}
	req.Confirm, req.Token = true, out.Token
	return out, req
}

func submitApprovals(d *desktopShield, req approvalRequest) (approvalSummary, error) {
	b, err := json.Marshal(req)
	if err != nil {
		return approvalSummary{}, err
	}
	return d.approvalBatch(context.Background(), b)
}

func approvalEvents(t *testing.T, d *desktopShield, events []Event) []int64 {
	t.Helper()
	if err := saveEvents(d.app.db, events); err != nil {
		t.Fatal(err)
	}
	ids := make([]int64, len(events))
	for i, e := range events {
		ids[i] = e.ID
	}
	return ids
}

func TestApprovalBulkServiceIdentity(t *testing.T) {
	d, g := testDesktop(t)
	base := socketSample("192.168.2.45", 50982, time.Now().UnixMilli())
	incoming := base
	incoming.Src, incoming.Dst = base.Dst, base.Src
	incoming.Direction = "inbound"
	incoming.Port, incoming.DPort = 8443, 8443
	incoming.derive()
	retry := incoming
	retry.SPort = 43121
	retry.Program = "different.exe"
	udp := incoming
	udp.Transport = "UDP"
	udp.Interface = "Windows firewall"
	udp.PID = 0
	imported, local := base, socketSample("127.0.0.1", 45612, base.TS)
	imported.Interface = "IDS file"
	ids := approvalEvents(t, d, []Event{base, incoming, retry, udp, imported, local})
	req := approvalRequest{Kind: "connections", Events: append(ids, 900000)}
	out, save := reviewApprovals(t, d, req)
	if out.Selected != 7 || out.Changes != 3 || out.Duplicate != 1 || out.Skipped != 3 || out.Live != 0 || len(d.approved) != 0 || len(out.Rows) != 3 || len(out.Omissions) != 3 {
		t.Fatalf("grouping: %+v", out)
	}
	var stored []byte
	d.store = func(b []byte) error { stored = slices.Clone(b); return nil }
	out, err := submitApprovals(d, save)
	if err != nil || !out.Saved || out.Count != 3 || len(d.approved) != 3 || len(stored) == 0 || g.mode != "" || d.session != nil {
		t.Fatal("commit", out, err)
	}
	if _, err = submitApprovals(d, save); err == nil {
		t.Fatal("repeated confirm accepted")
	}
	out, _ = reviewApprovals(t, d, req)
	if out.Changes != 0 || out.Existing != 3 || out.Duplicate != 1 {
		t.Fatal("duplicate approval", out)
	}
	for _, e := range []Event{base, incoming, udp} {
		v, ok := connectionApproval(e)
		if !ok || v.Application != "" || v.Address.String() != base.Remote || v.Port != uint16(e.DPort) || d.approved[v.id()] != v {
			t.Fatalf("wrong remote, service or scope: %+v", v)
		}
	}
	restarted, _ := testDesktop(t)
	if err := restarted.restoreProfile(stored); err != nil || !maps.Equal(restarted.approved, d.approved) || restarted.state.Strict {
		t.Fatal("restore", err)
	}
	// A new source port still matches. Another peer or service does not.
	otherPort, otherPeer := retry, retry
	otherPort.Port++
	otherPeer.Remote = "192.168.2.46"
	estimate, err := estimateAccess(context.Background(), "both", base.TS, []Event{retry, otherPort, otherPeer, base}, approvalSet(restarted.approved, "both"), nil)
	if err != nil || estimate.Matched != 2 || estimate.Unmatched != 2 {
		t.Fatal(estimate, err)
	}
	_, remove := reviewApprovals(t, restarted, approvalRequest{Kind: "remove", Remove: []string{out.Rows[0].ID, out.Rows[2].ID}})
	if v, err := submitApprovals(restarted, remove); err != nil || v.Count != 1 || len(restarted.approved) != 1 || restarted.items()[0].ID != out.Rows[1].ID {
		t.Fatal("bulk remove", v, err)
	}
}

func TestApprovalAppUsesVerifiedPathAndRunningInstance(t *testing.T) {
	d, live, e := sourceFixture(t)
	newPeer := socketSample("192.168.2.50", 59001, e.TS+1)
	newPeer.Port, newPeer.DPort = 25, 25
	events := []Event{newPeer}
	d.app.attributeDesktop(events, true, 0)
	ids := approvalEvents(t, d, events)
	denial := newPeer
	denial.Interface = "Windows firewall"
	denial.TS++
	d.attributeDenial(&denial, sampleOwner, map[string]processSource{})
	blockedID := approvalEvents(t, d, []Event{denial})[0]
	apps, err := d.app.programs(context.Background(), url.Values{"window": {"0"}})
	if err != nil || len(apps) != 1 || apps[0].EventID != blockedID || apps[0].ApprovalID != ids[0] {
		t.Fatal("app without latest PID", apps, err)
	}
	req := approvalRequest{Kind: "apps", Events: []int64{e.ID, ids[0], blockedID}}
	out, save := reviewApprovals(t, d, req)
	if out.Changes != 1 || out.Duplicate != 1 || out.Skipped != 1 || !out.Rows[0].App || out.Rows[0].Description != sampleFile || out.Rows[0].Count != 2 {
		t.Fatal(out)
	}
	orig := *live
	for _, edit := range []func(){
		func() { live.Started++ }, func() { live.Path = otherFile }, func() { *live = processSource{} },
		func() { d.files.stamp = func(string) string { return "changed" } },
	} {
		edit()
		if _, err := submitApprovals(d, save); err == nil || len(d.approved) != 0 {
			t.Fatal("changed process authorized")
		}
		*live = orig
		d.files = sampleOps(live)
	}
	if _, err := submitApprovals(d, save); err != nil || len(d.approved) != 1 {
		t.Fatal(err)
	}
	app := approval{Application: sampleOwner}
	if d.approved[app.id()] != app {
		t.Fatal("incorrect app scope")
	}
	next := socketSample("192.168.4.128", 50391, e.TS+10)
	next.Port = 3891
	sameName := next
	sameName.PID++
	incoming := next
	incoming.Direction = "inbound"
	identify := func(pid uint32, name string) string {
		if pid == sameName.PID {
			return `\device\harddiskvolume3\downloads\sample.exe`
		}
		return sampleOwner
	}
	check, err := estimateAccess(context.Background(), "both", next.TS, []Event{next, sameName, incoming}, approvalSet(d.approved, "both"), identify)
	if err != nil || check.Matched != 2 || check.Unmatched != 1 {
		t.Fatal("wrong executable covered", check, err)
	}
}

func TestApprovalSelectionBoundariesAndAPI(t *testing.T) {
	d, _, e := sourceFixture(t)
	for _, raw := range []string{
		`{}`, `{"kind":"apps","events":[1,1]}`, `{"kind":"apps","events":[-1]}`,
		`{"kind":"connections","events":[1],"path":"program.exe"}`,
		`{"kind":"apps","events":[1],"ip":"192.168.1.123"}`,
		`{"kind":"connections","events":[1],"confirm":true}`,
		`{"kind":"remove","remove":["bad"]}`, `{"kind":"apps","events":[1]}{}`,
	} {
		if _, err := d.approvalBatch(context.Background(), []byte(raw)); err == nil {
			t.Fatalf("bad input accepted %s", raw)
		}
	}
	ids := make([]int64, maxApprovalSelection+1)
	for i := range ids {
		ids[i] = int64(i + 1)
	}
	if _, err := submitApprovals(d, approvalRequest{Kind: "connections", Events: ids}); err == nil {
		t.Fatal("oversized selection")
	}
	req := approvalRequest{Kind: "apps", Events: []int64{e.ID}}
	h := d.app.handler("session")
	raw, _ := json.Marshal(req)
	if res := call(h, "POST", "/api/approvals", string(raw), func(r *http.Request) { r.Header.Del("Authorization") }); res.Code == 200 {
		t.Fatal("unlocked API")
	}
	res := call(h, "POST", "/api/approvals", string(raw), nil)
	var out approvalSummary
	if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &out) != nil || out.Changes != 1 || len(d.approved) != 0 {
		t.Fatalf("API preview %d %s", res.Code, res.Body)
	}
	req.Token, req.Confirm = out.Token, true
	changed := req
	changed.Kind = "connections"
	if _, err := submitApprovals(d, changed); err == nil {
		t.Fatal("reused app token for a connection")
	}
	raw, _ = json.Marshal(req)
	res = call(h, "POST", "/api/approvals", string(raw), nil)
	if res.Code != 200 || len(d.approved) != 1 {
		t.Fatal(res.Code, res.Body)
	}
}

func TestApprovalCapacityAndStaleSelection(t *testing.T) {
	d, _ := testDesktop(t)
	events := make([]Event, maxApprovalSelection)
	for i := range events {
		events[i] = socketSample("192.168.2.12", 50000+i, time.Now().UnixMilli())
		events[i].Port, events[i].DPort = 8000+i, 8000+i
	}
	ids := approvalEvents(t, d, events)
	out, save := reviewApprovals(t, d, approvalRequest{Kind: "connections", Events: ids})
	if out.Changes != len(ids) || out.Problem == "" {
		t.Fatal("expected cap warning", out.Changes, out.Problem)
	}
	if _, err := submitApprovals(d, save); err == nil || len(d.approved) != 0 {
		t.Fatal("partial save over capacity")
	}
	req := approvalRequest{Kind: "connections", Events: ids[:maxApprovals]}
	_, save = reviewApprovals(t, d, req)
	if err := d.addApproval(approval{Address: netip.MustParseAddr("192.168.2.45"), Port: 80, Direction: "inbound", Protocol: "TCP"}); err != nil {
		t.Fatal(err)
	}
	if _, err := submitApprovals(d, save); err == nil || !strings.Contains(err.Error(), "changed") || len(d.approved) != 1 {
		t.Fatal("stale preview", err)
	}
	req.Events = ids[:maxApprovals-1]
	_, save = reviewApprovals(t, d, req)
	if out, err := submitApprovals(d, save); err != nil || out.Count != maxApprovals {
		t.Fatal("full list", out.Count, err)
	}
}

type liveApprovalMock struct {
	*mockShield
	updates [][]approval
	failAt  int
}

func (s *liveApprovalMock) ReplaceApprovals(mode string, items []approval) error {
	if !s.keep || s.mode != mode || mode == "" || len(items) == 0 {
		return errors.New("not active")
	}
	s.updates = append(s.updates, slices.Clone(items))
	if s.failAt == len(s.updates) {
		return errors.New("test failure")
	}
	return nil
}

func approvalTrial(t *testing.T, mode string) (*desktopShield, *liveApprovalMock, approvalRequest) {
	t.Helper()
	d, g := testDesktop(t)
	s := &liveApprovalMock{mockShield: g}
	d.open = func(context.Context) (shieldSession, error) { return s, nil }
	if err := d.addApproval(approval{Application: sampleOwner}); err != nil {
		t.Fatal(err)
	}
	events := []Event{socketSample("192.168.1.42", 59100, time.Now().UnixMilli())}
	req := approvalRequest{Kind: "connections", Events: approvalEvents(t, d, events)}
	_, prior := reviewApprovals(t, d, req)
	ctx := context.Background()
	for _, op := range []string{"enable", "restrict-" + mode} {
		if err := d.action(ctx, op, ""); err != nil {
			t.Fatal(op, err)
		}
	}
	if _, err := submitApprovals(d, req); err == nil {
		t.Fatal("edited trial")
	}
	if err := d.action(ctx, "keep", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := submitApprovals(d, prior); err == nil {
		t.Fatal("token from before activation accepted")
	}
	return d, s, req
}

func TestApprovalLiveEditAndRevoke(t *testing.T) {
	for _, mode := range []string{"both", "inbound"} {
		d, s, req := approvalTrial(t, mode)
		before := d.items()[0].ID
		out, save := reviewApprovals(t, d, req)
		if (out.Live == 1) != (mode == "both") || out.Mode != mode {
			t.Fatal("direction mismatch", out)
		}
		if _, err := submitApprovals(d, save); err != nil || !d.state.Strict || s.mode != mode || s.closed || len(d.approved) != 2 {
			t.Fatal(err)
		}
		if mode == "both" && (len(s.updates) != 1 || len(s.updates[0]) != 2) || mode == "inbound" && len(s.updates) != 0 {
			t.Fatal("live update", s.updates)
		}
		_, remove := reviewApprovals(t, d, approvalRequest{Kind: "remove", Remove: []string{out.Rows[0].ID}})
		if _, err := submitApprovals(d, remove); err != nil || len(d.approved) != 1 || s.closed || s.mode != mode {
			t.Fatal(err)
		}
		if mode == "both" && (len(s.updates) != 2 || len(s.updates[1]) != 1) || mode == "inbound" && len(s.updates) != 0 {
			t.Fatal("live revoke", s.updates)
		}
		out, remove = reviewApprovals(t, d, approvalRequest{Kind: "remove", Remove: []string{before}})
		if _, err := submitApprovals(d, remove); err == nil || out.Problem == "" || len(d.approved) != 1 || !d.state.Strict {
			t.Fatal("removed last permit", err)
		}
		d.files = sampleOps(&processSource{})
		d.files.identity = func(string) (string, error) { return `\device\harddiskvolume4\apps\example.exe`, nil }
		d.chooseProgram = func() (string, error) { return `D:\Apps\example.exe`, nil }
		chosen, err := d.selectProgram()
		if err != nil || chosen.Kind != "file" || len(d.approved) != 1 {
			t.Fatal("file picker granted access before confirmation", err)
		}
		_, file := reviewApprovals(t, d, chosen)
		if _, err := submitApprovals(d, file); err != nil || len(d.approved) != 2 || len(s.updates[len(s.updates)-1]) != 2 || s.closed {
			t.Fatal("choose app while active", err)
		}
	}
}

func TestApprovalFailurePreservesSavedState(t *testing.T) {
	for _, failAt := range []int{0, 1, 2} {
		d, s, req := approvalTrial(t, "both")
		before := maps.Clone(d.approved)
		s.failAt = failAt
		stores := 0
		d.store = func([]byte) error { stores++; return errors.New("disk full") }
		_, save := reviewApprovals(t, d, req)
		if out, err := submitApprovals(d, save); err == nil || out.Saved || !maps.Equal(before, d.approved) {
			t.Fatal("saved on failure", err)
		}
		if failAt == 1 {
			if stores != 0 || len(s.updates) != 1 || !d.state.Strict {
				t.Fatal("changed settings despite helper rejection")
			}
			continue
		}
		if stores != 1 || len(s.updates) != 2 || !slices.Equal(s.updates[1], approvalSet(before, "both")) || d.state.SaveIssue == "" {
			t.Fatal("did not restore", s.updates, stores)
		}
		if (failAt == 2) != s.closed || (failAt == 2) == d.state.Strict {
			t.Fatal("incorrect session status", failAt, s.closed, d.state.Strict)
		}
	}
}

func TestApprovalDoesNotResolveThreat(t *testing.T) {
	d, g, first := resolutionFixture(t)
	rejected, _ := reviewApprovals(t, d, approvalRequest{Kind: "apps", Events: []int64{first.ID}})
	if rejected.Skipped != 1 || rejected.Changes != 0 {
		t.Fatal("approved from a PID without a recorded file")
	}
	live := &processSource{Program: first.Program, Path: sampleFile, Started: (first.TS - 1000) * int64(time.Millisecond)}
	d.files = sampleOps(live)
	if _, err := d.app.db.Exec("INSERT INTO desktop_sources(event_id,image_key,location,started,reason,stamp) VALUES (?,?,?,?,?,?)", first.ID, imageKey(sampleFile), sampleFile, live.Started, "", d.files.stamp(sampleFile)); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"connections", "apps"} {
		out, save := reviewApprovals(t, d, approvalRequest{Kind: kind, Events: []int64{first.ID}})
		if len(out.Rows) != 1 || out.Rows[0].Flagged != 1 {
			t.Fatal("missing review warning", out)
		}
		if _, err := submitApprovals(d, save); err != nil {
			t.Fatal(err)
		}
		expectOverview(t, d, 1, 0, 1, 1)
		if len(g.releases) != 0 {
			t.Fatal("approval removed independent block")
		}
	}
	if err := d.app.review(first.ID, "safe"); err != nil {
		t.Fatal(err)
	}
	expectOverview(t, d, 0, 0, 0, 0)
	if len(d.approved) != 2 || len(g.releases) != 1 {
		t.Fatal("correction changed saved approvals")
	}
}

func TestApprovalPickerRevalidatesAndExpires(t *testing.T) {
	d, _, _ := sourceFixture(t)
	d.chooseProgram = func() (string, error) { return "", nil }
	if r, err := d.selectProgram(); err != nil || r.Picker != "" {
		t.Fatal("cancel changed selection", r, err)
	}
	d.chooseProgram = func() (string, error) { return sampleFile, nil }
	first, err := d.selectProgram()
	if err != nil || first.Kind != "file" || first.Picker == "" {
		t.Fatal("selection", first, err)
	}
	out, save := reviewApprovals(t, d, first)
	if len(d.approved) > 0 || out.Changes != 1 || out.Rows[0].Description != sampleFile {
		t.Fatal("wrong preview", out)
	}
	d.pickedProgram.expires = time.Now().Add(-time.Second)
	if _, err = submitApprovals(d, save); err == nil {
		t.Fatal("accepted expired picker")
	}
	replaced, err := d.selectProgram()
	if err != nil || first.Picker == replaced.Picker {
		t.Fatal("token reuse", err)
	}
	if _, err = submitApprovals(d, save); err == nil {
		t.Fatal("accepted previous picker")
	}
	_, save = reviewApprovals(t, d, replaced)
	d.files.stamp = func(string) string { return "another-stamp" }
	if _, err = submitApprovals(d, save); err == nil || len(d.approved) > 0 {
		t.Fatal("accepted file that changed")
	}
	d.files = sampleOps(&processSource{})
	last, err := d.selectProgram()
	if err != nil {
		t.Fatal(err)
	}
	_, save = reviewApprovals(t, d, last)
	if _, err = submitApprovals(d, save); err != nil || len(d.approved) != 1 || d.pickedProgram.key != "" {
		t.Fatal("picker save", err)
	}
	item := d.items()[0]
	if item.Description != sampleFile || item.Image != imageKey(sampleFile) {
		t.Fatal("wrong display path", item)
	}
	if _, err = submitApprovals(d, save); err == nil {
		t.Fatal("reused picker")
	}
}
func TestApprovalManyFlowsRecheckIdentityOncePerRequest(t *testing.T) {
	d, live, base := sourceFixture(t)
	batch := make([]Event, maxApprovalSelection)
	for i := range batch {
		batch[i] = socketSample(base.Remote, 43000+i, base.TS)
	}
	d.app.attributeDesktop(batch, true, 0)
	ids := approvalEvents(t, d, batch)
	checks := 0
	d.files.process = func(uint32) processSource { checks++; return *live }
	out, save := reviewApprovals(t, d, approvalRequest{Kind: "apps", Events: ids})
	if checks != 1 || out.Changes != 1 || out.Duplicate != maxApprovalSelection-1 || out.Rows[0].Count != len(ids) {
		t.Fatal("verification count", checks, out.Changes, out.Duplicate)
	}
	if _, err := submitApprovals(d, save); err != nil || checks != 2 || len(d.approved) != 1 {
		t.Fatal("confirmation failed to recheck", err, checks)
	}
}
func TestApprovalEndedRestrictionIsNeverPresentedAsLive(t *testing.T) {
	d, s, req := approvalTrial(t, "inbound")
	d.clearRestrictions()
	s.mode = ""
	preview, save := reviewApprovals(t, d, req)
	if preview.Mode != "" || preview.Live != 0 || d.state.Health.Strict || d.state.TrialUntil != 0 {
		t.Fatal("stale active mode", preview.Mode)
	}
	if out, err := submitApprovals(d, save); err != nil || !out.Saved || len(s.updates) != 0 {
		t.Fatal("unexpected helper call", err)
	}
}
