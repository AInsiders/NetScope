package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"
)

// A selection is only a set of live record numbers or existing approval
// identifiers. The renderer never supplies an endpoint or executable path.
const maxApprovalSelection = 500
const approvalWireBudget = 480 << 10

type approvalRequest struct {
	Kind    string   `json:"kind"`
	Picker  string   `json:"picker,omitempty"`
	Events  []int64  `json:"events,omitempty"`
	Remove  []string `json:"remove,omitempty"`
	Token   string   `json:"token,omitempty"`
	Confirm bool     `json:"confirm,omitempty"`
}
type allowanceRow struct {
	allowedItem
	Count    int  `json:"count"`
	Existing bool `json:"existing"`
	Flagged  int  `json:"flagged"`
	Live     bool `json:"live"`
}
type approvalOmission struct {
	Reason string `json:"reason"`
	Count  int    `json:"count"`
}
type approvalSummary struct {
	Kind      string             `json:"kind"`
	Mode      string             `json:"mode"`
	Selected  int                `json:"selected"`
	Count     int                `json:"count"`
	Capacity  int                `json:"capacity"`
	Changes   int                `json:"changes"`
	Existing  int                `json:"existing"`
	Duplicate int                `json:"duplicate"`
	Skipped   int                `json:"skipped"`
	Live      int                `json:"live"`
	Rows      []allowanceRow     `json:"rows"`
	Omissions []approvalOmission `json:"omissions"`
	Problem   string             `json:"problem,omitempty"`
	Token     string             `json:"token,omitempty"`
	Saved     bool               `json:"saved"`
}

func decodeApprovalRequest(raw []byte) (approvalRequest, error) {
	var req approvalRequest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&req) != nil || dec.Decode(&struct{}{}) != io.EOF || req.Confirm != (req.Token != "") || (req.Confirm && len(req.Token) != 64) {
		return req, errors.New("invalid approval request")
	}
	if req.Kind != "file" && req.Picker != "" {
		return req, errors.New("unexpected app choice")
	}
	switch req.Kind {
	case "file":
		if !isID(req.Picker) || len(req.Remove) > 0 || len(req.Events) > 0 {
			return req, errors.New("choose an installed app")
		}
	case "apps", "connections":
		if len(req.Remove) != 0 || len(req.Events) == 0 || len(req.Events) > maxApprovalSelection {
			return req, fmt.Errorf("select 1 to %d live records", maxApprovalSelection)
		}
		seen := map[int64]bool{}
		for _, id := range req.Events {
			if id < 1 || seen[id] {
				return req, errors.New("select unique records from the current session")
			}
			seen[id] = true
		}
	case "remove":
		if len(req.Events) != 0 || len(req.Remove) < 1 || len(req.Remove) > maxApprovals {
			return req, errors.New("select saved approvals to remove")
		}
		seen := map[string]bool{}
		for _, id := range req.Remove {
			if _, err := hex.DecodeString(id); err != nil || len(id) != 32 || seen[id] {
				return req, errors.New("invalid approval selection")
			}
			seen[id] = true
		}
	default:
		return req, errors.New("choose connections or entire apps")
	}
	return req, nil
}

// A file picked in the native dialog is a short-lived candidate, never a
// permission by itself. Only an opaque handle goes back in the request.
type chosenExecutable struct {
	key, path, stamp string
	app              approval
	expires          time.Time
}

func (d *desktopShield) selectProgram() (approvalRequest, error) {
	var empty approvalRequest
	a := d.app
	a.ops.Lock()
	if err := d.approvalEditable(); err != nil {
		a.ops.Unlock()
		return empty, err
	}
	if d.pickingProgram || d.chooseProgram == nil || d.files == nil || d.files.stamp == nil || d.files.identity == nil {
		a.ops.Unlock()
		return empty, errors.New("the Windows app picker is unavailable or already open")
	}
	d.pickingProgram = true
	d.pickedProgram = chosenExecutable{}
	a.ops.Unlock()
	// Do not block observation or policy updates while the user browses.
	path, err := d.chooseProgram()
	a.ops.Lock()
	defer a.ops.Unlock()
	d.pickingProgram = false
	if err != nil || path == "" {
		return empty, err
	}
	if err = d.approvalEditable(); err != nil {
		return empty, err
	}
	// stamp checks the local drive and rejects links and cloud placeholders
	// before Windows resolves the application identifier.
	stamp := d.files.stamp(path)
	invalid := errors.New("choose a local .exe file on a fixed drive. Shortcuts and online-only files cannot be verified")
	if stamp == "" {
		return empty, invalid
	}
	id, err := d.files.identity(path)
	v := approval{Application: id}
	if err != nil || !v.valid() || !strings.EqualFold(imageName(path), imageName(id)) {
		return empty, invalid
	}
	key := randomHex(16)
	d.pickedProgram = chosenExecutable{key, path, stamp, v, time.Now().Add(5 * time.Minute)}
	return approvalRequest{Kind: "file", Picker: key}, nil
}

func (d *desktopShield) verifiedChoice(key string) (chosenExecutable, error) {
	p := d.pickedProgram
	invalid := errors.New("this app selection expired or changed. Choose the file again")
	if key == "" || key != p.key || !time.Now().Before(p.expires) || d.files == nil || d.files.stamp == nil || d.files.identity == nil || d.files.stamp(p.path) != p.stamp {
		return chosenExecutable{}, invalid
	}
	id, err := d.files.identity(p.path)
	if err != nil || id != p.app.Application {
		return chosenExecutable{}, invalid
	}
	return p, nil
}

// Windows enforces the native volume path. Resolve a friendly drive letter
// once per saved app for display and matching the Applications list. The
// friendly name is never used to construct or authorize a permit.
func (d *desktopShield) approvalLabel(v approval) allowedItem {
	if v.Application == "" || d.files == nil || d.files.firewall == nil {
		return v.item()
	}
	if item, ok := d.approvalLabels[v.Application]; ok {
		return item
	}
	item := v.item()
	if path := d.files.firewall(v.Application); path != "" {
		item.Description = path
		item.Image = imageKey(path)
	}
	if d.approvalLabels == nil {
		d.approvalLabels = make(map[string]allowedItem)
	}
	d.approvalLabels[v.Application] = item
	return item
}

func (v approval) item() allowedItem {
	row := allowedItem{ID: v.id(), App: v.Application != ""}
	if row.App {
		row.Title = imageName(v.Application)
		row.Description = v.Application
	} else {
		row.Title = v.Address.String()
		row.Description = fmt.Sprintf("%s · %s/%d · all apps", v.Direction, v.Protocol, v.Port)
	}
	return row
}

func (v approval) applies(mode string) bool {
	return mode == "both" || mode == "inbound" && (v.Application != "" || v.Direction == "inbound")
}

func approvalSet(items map[string]approval, mode string) []approval {
	keys := make([]string, 0, len(items))
	for k, v := range items {
		if v.applies(mode) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	out := make([]approval, 0, len(keys))
	for _, k := range keys {
		out = append(out, items[k])
	}
	return out
}

func validateApprovals(items map[string]approval, mode string) error {
	if len(items) > maxApprovals {
		return fmt.Errorf("This would exceed %d saved approvals. Remove %d or select fewer.", maxApprovals, len(items)-maxApprovals)
	}
	for k, v := range items {
		if !v.valid() || k != v.id() {
			return errors.New("an approval is invalid. Check the selection")
		}
	}
	if mode != "" && len(approvalSet(items, mode)) == 0 {
		return errors.New("Keep at least one matching approval or turn off approved-only mode first.")
	}
	if b, err := json.Marshal(approvalSet(items, "both")); err != nil || len(b) > approvalWireBudget {
		return errors.New("the saved app paths are too long for the protection helper. Choose fewer apps")
	}
	return nil
}

// Only edit a confirmed session. A pending 30-second trial must not be
// silently extended, confirmed or restarted by an approval change.
func (d *desktopShield) approvalEditable() error {
	if d.closed || d.broken || d.state.Starting {
		return errors.New("approval storage is unavailable or protection is starting")
	}
	if d.state.TrialUntil != 0 {
		return errors.New("finish the 30-second trial before editing approvals")
	}
	if d.state.Strict && (d.session == nil || d.state.StrictMode != "both" && d.state.StrictMode != "inbound") {
		return errors.New("the active approval mode could not be verified")
	}
	return nil
}

type activeApprovalSession interface {
	ReplaceApprovals(string, []approval) error
}

// Called under App.ops. Stage the profile before touching the live helper.
// The helper swaps permits in one transaction without releasing the default
// block rules. A failed disk save restores the old live permits.
func (d *desktopShield) commitApprovals(next map[string]approval, audit string) error {
	if err := d.approvalEditable(); err != nil {
		return err
	}
	mode := d.state.StrictMode
	if err := validateApprovals(next, mode); err != nil {
		return err
	}
	var data []byte
	if d.store != nil {
		raw, err := d.profileWithApprovals(next)
		if err != nil {
			return errors.New("could not prepare the local approval list")
		}
		data = raw
		defer clear(data)
	}
	var live activeApprovalSession
	var previous []approval
	if d.state.Strict && !maps.Equal(d.approved, next) {
		previous = approvalSet(d.approved, mode)
		future := approvalSet(next, mode)
		if !slices.Equal(previous, future) {
			var ok bool
			live, ok = d.session.(activeApprovalSession)
			if !ok {
				return errors.New("live editing unavailable. Turn off approved-only mode before editing")
			}
			if err := live.ReplaceApprovals(mode, future); err != nil {
				return fmt.Errorf("no approvals saved. Windows could not update the live list: %w", err)
			}
		}
	}
	if d.store != nil {
		if err := d.store(data); err != nil {
			d.state.SaveIssue = "The approval list could not be saved. Check local storage."
			if live != nil && live.ReplaceApprovals(mode, previous) != nil {
				d.disconnect("The old approvals could not be restored. The temporary protection session was closed.", false)
				return errors.New("no approvals saved. Check protection status before continuing")
			}
			d.publish()
			return errors.New("no approvals changed. Check local storage")
		}
		d.state.SaveIssue = ""
	}
	d.approved = next
	clear(d.approvalLabels)
	d.dirty = d.store == nil
	d.nextSave = time.Now().Add(time.Minute)
	d.publish()
	d.app.audit(audit)
	return nil
}

// Read from live events only. In particular, IDs from the saved log,
// imported IDS reports and other machines cannot authorize this PC.
type approvalRecord struct {
	event   Event
	flagged bool
}

func (d *desktopShield) approvalRecords(ctx context.Context, ids []int64) (map[int64]approvalRecord, error) {
	args := make([]any, len(ids))
	for i, id := range ids {
		args[i] = id
	}
	query := `SELECT e.id,e.remote,e.direction,e.transport,e.port,e.program,e.pid,e.iface,e.ts,
 COALESCE(s.location,''),COALESCE(s.started,0),COALESCE(s.stamp,''),` + openAlertSQL + `
 FROM events e LEFT JOIN desktop_sources s ON s.event_id=e.id WHERE e.id IN (` + strings.Repeat("?,", len(ids)-1) + "?)"
	rows, err := d.app.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[int64]approvalRecord, len(ids))
	for rows.Next() {
		var e Event
		var src processSource
		var flag bool
		if err := rows.Scan(&e.ID, &e.Remote, &e.Direction, &e.Transport, &e.Port, &e.Program, &e.PID, &e.Interface, &e.TS, &src.Path, &src.Started, &src.Stamp, &flag); err != nil {
			return nil, err
		}
		src.Program = e.Program
		e.owner = &src
		out[e.ID] = approvalRecord{e, flag}
	}
	return out, rows.Err()
}

func connectionApproval(e Event) (approval, bool) {
	peer, err := netip.ParseAddr(e.Remote)
	if err != nil || !localObservation(e.Interface) || e.Port < 1 || e.Port > 65535 {
		return approval{}, false
	}
	v := approval{Address: peer.Unmap(), Direction: e.Direction, Protocol: e.Transport, Port: uint16(e.Port)}
	return v, v.valid()
}

type approvalProcess struct {
	pid    uint32
	source processSource
}

func (d *desktopShield) recordApproval(e Event, kind string, verified map[approvalProcess]string) (approval, string) {
	if e.ID < 1 || !localObservation(e.Interface) {
		return approval{}, "Not a live connection from this PC"
	}
	if kind == "connections" {
		if v, ok := connectionApproval(e); ok {
			return v, ""
		}
		return approval{}, "Local-only, multicast or missing service information"
	}
	if !d.app.settings().Programs || e.PID <= 4 || e.Program == "" || e.Interface == "Windows firewall" {
		return approval{}, "No running app identity. Use Choose app to select the executable"
	}
	if d.files == nil || d.files.process == nil || d.files.stamp == nil || d.files.identity == nil || e.owner == nil || e.owner.Stamp == "" || e.owner.Started <= 0 || e.owner.Started/int64(time.Millisecond) > e.TS || !strings.EqualFold(imageName(e.owner.Path), e.Program) {
		return approval{}, "The original executable could not be verified"
	}
	// A process with hundreds of connections needs one Windows check per
	// request. Never reuse an identity between preview and confirmation.
	key := approvalProcess{e.PID, *e.owner}
	path, found := verified[key]
	if !found {
		path = d.observedIdentity(e)
		verified[key] = path
	}
	v := approval{Application: path}
	if !v.valid() || !strings.EqualFold(imageName(path), e.Program) {
		return approval{}, "The app stopped, changed or could not be verified. Use Choose app instead"
	}
	return v, ""
}

func (d *desktopShield) approvalBatch(ctx context.Context, raw []byte) (approvalSummary, error) {
	var out approvalSummary
	if d == nil {
		return out, errors.New("choose the Windows desktop app")
	}
	req, err := decodeApprovalRequest(raw)
	if err != nil {
		return out, err
	}
	a := d.app
	a.ops.Lock()
	defer a.ops.Unlock()
	if err := d.approvalEditable(); err != nil {
		return out, err
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	out = approvalSummary{Kind: req.Kind, Mode: d.state.StrictMode, Selected: len(req.Events) + len(req.Remove), Count: len(d.approved), Capacity: maxApprovals, Rows: []allowanceRow{}, Omissions: []approvalOmission{}}
	next := maps.Clone(d.approved)
	grouped := map[string]int{}
	skipped := map[string]int{}
	if req.Kind == "file" {
		p, err := d.verifiedChoice(req.Picker)
		if err != nil {
			return out, err
		}
		key := p.app.id()
		_, already := d.approved[key]
		row := allowanceRow{allowedItem: p.app.item(), Count: 1, Existing: already, Live: p.app.applies(out.Mode)}
		row.Description = p.path
		out.Rows = append(out.Rows, row)
		out.Selected = 1
		if already {
			out.Existing = 1
		} else {
			next[key] = p.app
			out.Changes = 1
			if row.Live {
				out.Live = 1
			}
		}
	} else if req.Kind == "remove" {
		for _, id := range req.Remove {
			v, ok := next[id]
			if !ok {
				return out, errors.New("one of the selected approvals changed. Refresh the list")
			}
			delete(next, id)
			row := allowanceRow{allowedItem: d.approvalLabel(v), Count: 1, Live: v.applies(out.Mode)}
			out.Rows = append(out.Rows, row)
			out.Changes++
			if row.Live {
				out.Live++
			}
		}
	} else {
		records, err := d.approvalRecords(ctx, req.Events)
		if err != nil {
			return out, errors.New("could not read your selection. Refresh the traffic log")
		}
		verified := make(map[approvalProcess]string)
		for _, id := range req.Events {
			if err := ctx.Err(); err != nil {
				return out, errors.New("could not verify all records in time. Select fewer and try again")
			}
			record, found := records[id]
			if !found {
				skipped["No longer in this session"]++
				out.Skipped++
				continue
			}
			v, problem := d.recordApproval(record.event, req.Kind, verified)
			if problem != "" {
				skipped[problem]++
				out.Skipped++
				continue
			}
			key := v.id()
			idx, ok := grouped[key]
			if !ok {
				_, already := d.approved[key]
				row := allowanceRow{allowedItem: v.item(), Existing: already, Live: v.applies(out.Mode)}
				if row.App && record.event.owner != nil && record.event.owner.Path != "" {
					row.Description = record.event.owner.Path
				}
				if already {
					out.Existing++
				} else {
					next[key] = v
					out.Changes++
					if row.Live {
						out.Live++
					}
				}
				idx = len(out.Rows)
				grouped[key] = idx
				out.Rows = append(out.Rows, row)
			} else {
				out.Duplicate++
			}
			out.Rows[idx].Count++
			if record.flagged {
				out.Rows[idx].Flagged++
			}
		}
	}
	for reason, n := range skipped {
		out.Omissions = append(out.Omissions, approvalOmission{reason, n})
	}
	sort.Slice(out.Omissions, func(i, j int) bool { return out.Omissions[i].Reason < out.Omissions[j].Reason })
	sort.Slice(out.Rows, func(i, j int) bool {
		x, y := out.Rows[i], out.Rows[j]
		if x.Existing != y.Existing {
			return !x.Existing
		}
		return x.Title < y.Title || x.Title == y.Title && x.ID < y.ID
	})
	if problem := validateApprovals(next, out.Mode); problem != nil {
		out.Problem = problem.Error()
	}
	if err := ctx.Err(); err != nil {
		return out, err
	}
	// Include the selected IDs, verified matches, current approvals and helper
	// generation. A confirmation never silently widens a stale preview.
	review := req.Token
	req.Token = ""
	req.Confirm = false
	body, err := json.Marshal([]any{req, out, d.items(), d.generation.Load()})
	if err != nil {
		return out, err
	}
	hash := sha256.Sum256(body)
	out.Token = hex.EncodeToString(hash[:])
	if review == "" {
		return out, nil
	}
	if review != out.Token {
		return out, errors.New("your selection or protection status changed. Review the list again")
	}
	if out.Problem != "" {
		return out, errors.New(out.Problem)
	}
	if out.Changes == 0 {
		return out, errors.New("no new changes to save")
	}
	audit := fmt.Sprintf("Approved-only access · %s · %d changes from %d selections", req.Kind, out.Changes, out.Selected)
	if err := d.commitApprovals(next, audit); err != nil {
		return out, err
	}
	if req.Kind == "file" {
		d.pickedProgram = chosenExecutable{}
	}
	out.Saved = true
	out.Count = len(next)
	return out, nil
}
