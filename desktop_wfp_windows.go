//go:build windows && amd64

package main

import (
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/tailscale/wf"
	"golang.org/x/sys/windows"
)

// All OS filters are dynamic. A separate dynamic sublayer owns approved-only
// mode. Its permits are soft, so they cannot override other Windows blocks.
type filterLease struct {
	id    wf.RuleID
	until time.Time
}
type windowsShield struct {
	managed      *wf.Session
	managedApps  []string
	managedUntil time.Time
	dynamic      *windowsGuard
	rules        map[applicationFilter]filterLease
	recent       []time.Time
	strict       *wf.Session
	strictLayer  wf.SublayerID
	strictMode   string
	permits      []wf.RuleID
	trial        time.Time
	report       *dropReader
}

func newWindowsShield() (*windowsShield, error) {
	guard, err := openTemporaryFirewall()
	if err != nil {
		return nil, err
	}
	w := &windowsShield{dynamic: guard.(*windowsGuard), rules: make(map[applicationFilter]filterLease)}
	return w, nil
}
func (w *windowsShield) close() error {
	var err error
	if w.strict != nil {
		err = w.strict.Close()
		w.strict = nil
	}
	if w.managed != nil {
		err = errors.Join(err, w.managed.Close())
		w.managed = nil
	}
	if w.report != nil {
		w.report.close()
	}
	if w.dynamic != nil {
		err = errors.Join(err, w.dynamic.Close())
	}
	return err
}
func applicationRule(g *windowsGuard, v applicationFilter, id wf.RuleID) (*wf.Rule, error) {
	if !v.valid() {
		return nil, errors.New("protected or invalid target")
	}
	r := g.rule(v.Scope, id)
	r.Conditions = append(r.Conditions, &wf.Match{Field: wf.FieldALEAppID, Op: wf.MatchTypeEqual, Value: v.Application})
	return r, nil
}
func (w *windowsShield) apply(v applicationFilter, until time.Time) error {
	now := time.Now()
	if !until.After(now) || until.Sub(now) > blockDuration || !v.valid() {
		return errors.New("invalid temporary rule")
	}
	if _, ok := w.rules[v]; ok {
		return errors.New("rule already installed")
	}
	w.recent = slices.DeleteFunc(w.recent, func(ts time.Time) bool { return now.Sub(ts) >= time.Minute })
	if len(w.rules) >= maxLeases || len(w.recent) >= maxPerMinute {
		return errors.New("safety limit reached")
	}
	if localAddrs(nil)[v.Scope.Peer] {
		return errors.New("local endpoint is protected")
	}
	id, err := windows.GenerateGUID()
	if err != nil {
		return err
	}
	rule, err := applicationRule(w.dynamic, v, wf.RuleID(id))
	if err != nil {
		return err
	}
	if err = w.dynamic.session.AddRule(rule); err != nil {
		return err
	}
	w.rules[v] = filterLease{rule.ID, now.Add(until.Sub(now))}
	w.recent = append(w.recent, now)
	return nil
}
func (w *windowsShield) remove(v applicationFilter) error {
	if item, ok := w.rules[v]; ok {
		if err := w.dynamic.session.DeleteRule(item.id); err != nil {
			return err
		}
		delete(w.rules, v)
	}
	return nil
}
func (w *windowsShield) expire(now time.Time) error {
	if w.managed != nil && !now.Before(w.managedUntil) {
		if err := w.setManaged(nil, now); err != nil {
			return err
		}
	}
	if w.strict != nil && !w.trial.IsZero() && !now.Before(w.trial) {
		if err := w.restrict("", nil); err != nil {
			return err
		}
	}
	for v, r := range w.rules {
		if !r.until.After(now) {
			if err := w.remove(v); err != nil {
				return err
			}
		}
	}
	return nil
}

type layerSpec struct {
	id            wf.LayerID
	inbound, ipv6 bool
}

var connectionLayers = []layerSpec{
	{wf.LayerALEAuthConnectV4, false, false}, {wf.LayerALEAuthConnectV6, false, true},
	{wf.LayerALEAuthRecvAcceptV4, true, false}, {wf.LayerALEAuthRecvAcceptV6, true, true},
}

func restrictedRules(mode string, items []approval, layer wf.SublayerID) ([]*wf.Rule, error) {
	if mode != "both" && mode != "inbound" || len(items) < 1 || len(items) > maxApprovals {
		return nil, errors.New("invalid approval set")
	}
	for _, v := range items {
		if !v.valid() {
			return nil, errors.New("invalid approval")
		}
	}
	var rules []*wf.Rule
	allowed := 0
	for _, spec := range connectionLayers {
		if mode == "inbound" && !spec.inbound {
			continue
		}
		for _, v := range items {
			permit := &wf.Rule{Name: "NetScope · user approval", Layer: spec.id, Sublayer: layer, Weight: 200, Action: wf.ActionPermit}
			if v.Application != "" {
				permit.Conditions = []*wf.Match{{Field: wf.FieldALEAppID, Op: wf.MatchTypeEqual, Value: v.Application}}
			} else {
				if v.Address.Is6() != spec.ipv6 || (v.Direction == "inbound") != spec.inbound {
					continue
				}
				proto := wf.IPProtoTCP
				if v.Protocol == "UDP" {
					proto = wf.IPProtoUDP
				}
				port := wf.FieldIPRemotePort
				if spec.inbound {
					port = wf.FieldIPLocalPort
				}
				permit.Conditions = []*wf.Match{
					{Field: wf.FieldIPRemoteAddress, Op: wf.MatchTypeEqual, Value: v.Address},
					{Field: wf.FieldIPProtocol, Op: wf.MatchTypeEqual, Value: proto},
					{Field: port, Op: wf.MatchTypeEqual, Value: v.Port},
				}
			}
			rules = append(rules, permit)
			allowed++
		}
		// Leave loopback available for local communication and recovery. All
		// unapproved non-loopback flows, including reauthorizations, are denied.
		rules = append(rules, &wf.Rule{Name: "NetScope · approved connections only", Layer: spec.id, Sublayer: layer, Weight: 1, Action: wf.ActionBlock,
			Conditions: []*wf.Match{{Field: wf.FieldFlags, Op: wf.MatchTypeFlagsNoneSet, Value: wf.ConditionFlagIsLoopback}}})
	}
	if allowed == 0 {
		return nil, errors.New("no matching approvals")
	}
	return rules, nil
}
func (w *windowsShield) restrict(mode string, items []approval) error {
	if mode == "" {
		if w.strict == nil {
			return nil
		}
		if err := w.strict.Close(); err != nil {
			return err
		}
		w.strict = nil
		w.strictMode = ""
		w.permits = nil
		w.trial = time.Time{}
		return nil
	}
	if w.strict != nil {
		return errors.New("restrictions already active")
	}
	id, err := windows.GenerateGUID()
	if err != nil {
		return err
	}
	layer := wf.SublayerID(id)
	rules, err := restrictedRules(mode, items, layer)
	if err != nil {
		return err
	}
	s, err := wf.New(&wf.Options{Name: "NetScope approved connections only", Dynamic: true, TransactionStartTimeout: 3 * time.Second})
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			s.Close()
		}
	}()
	tx, err := s.BeginTransaction()
	if err != nil {
		return err
	}
	defer tx.Abort()
	if err = s.AddSublayer(&wf.Sublayer{ID: layer, Name: "NetScope temporary approved-only mode", Weight: 80}); err != nil {
		return err
	}
	var permits []wf.RuleID
	for _, r := range rules {
		guid, err := windows.GenerateGUID()
		if err != nil {
			return err
		}
		r.ID = wf.RuleID(guid)
		if err = s.AddRule(r); err != nil {
			return err
		}
		if r.Action == wf.ActionPermit {
			permits = append(permits, r.ID)
		}
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	committed = true
	w.strict = s
	w.strictMode = mode
	w.strictLayer = layer
	w.permits = permits
	w.trial = time.Now().Add(trialDuration)
	return nil
}

// Replacing just the temporary permits leaves every default restriction,
// independent threat block and other Windows policy in place. Old and new
// permits are swapped in one WFP transaction on the original session.
func (w *windowsShield) replaceApprovals(mode string, items []approval) error {
	if w.strict == nil || mode != w.strictMode || !w.trial.IsZero() || len(w.permits) == 0 {
		return errors.New("approved-only mode changed. Review the selection again")
	}
	rules, err := restrictedRules(mode, items, w.strictLayer)
	if err != nil {
		return err
	}
	tx, err := w.strict.BeginTransaction()
	if err != nil {
		return err
	}
	defer tx.Abort()
	next, err := swapPermits(w.strict, w.permits, rules)
	if err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	w.permits = next
	return nil
}

type approvalRules interface {
	AddRule(*wf.Rule) error
	DeleteRule(wf.RuleID) error
}

func swapPermits(session approvalRules, previous []wf.RuleID, rules []*wf.Rule) ([]wf.RuleID, error) {
	var next []wf.RuleID
	for _, r := range rules {
		if r.Action != wf.ActionPermit {
			continue
		}
		id, err := windows.GenerateGUID()
		if err != nil {
			return nil, err
		}
		r.ID = wf.RuleID(id)
		if err = session.AddRule(r); err != nil {
			return nil, err
		}
		next = append(next, r.ID)
	}
	if len(next) == 0 {
		return nil, errors.New("at least one permit is required")
	}
	for _, id := range previous {
		if err := session.DeleteRule(id); err != nil {
			return nil, err
		}
	}
	return next, nil
}

func (w *windowsShield) keep() error {
	if w.strict == nil || w.trial.IsZero() || !time.Now().Before(w.trial) {
		return errors.New("restriction trial has already ended")
	}
	w.trial = time.Time{}
	return nil
}

func localAppID(path string) (string, error) {
	if len(path) < 4 || path[1] != ':' || path[2] != '\\' || !strings.EqualFold(filepath.Ext(path), ".exe") || strings.ContainsAny(path[2:], ":*?") {
		return "", errors.New("choose a local Windows application")
	}
	root, err := windows.UTF16PtrFromString(path[:3])
	if err != nil || windows.GetDriveType(root) != windows.DRIVE_FIXED {
		return "", errors.New("choose an app installed on a fixed local drive")
	}
	app, err := wf.AppID(path)
	if err != nil {
		return "", fmt.Errorf("Windows could not identify the selected application")
	}
	app = strings.ToLower(strings.TrimRight(app, "\x00"))
	if !(approval{Application: app}).valid() {
		return "", errors.New("unsupported application location")
	}
	return app, nil
}
func processIdentity(pid uint32, program string) string {
	if pid <= 4 || program == "" {
		return ""
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	var buf [4096]uint16
	n := uint32(len(buf))
	if windows.QueryFullProcessImageName(h, 0, &buf[0], &n) != nil || n == 0 {
		return ""
	}
	path := windows.UTF16ToString(buf[:n])
	if !strings.EqualFold(filepath.Base(path), program) {
		return ""
	}
	app, _ := localAppID(path)
	return app
}

// Read only recent Windows ALE drop records. No Windows audit policy or
// global network-event collection option is changed. Other firewall policies
// can also produce these events, so the UI attributes them to Windows.
type dropReader struct {
	session *wf.Session
	layers  map[uint16]bool
	after   time.Time
	seen    map[dropKey]bool
}
type dropKey struct {
	stamp       int64
	filter      uint64
	local, peer netip.AddrPort
	proto       uint8
}

func openDropReader() (*dropReader, error) {
	s, err := wf.New(&wf.Options{Name: "NetScope connection event reports", Dynamic: true})
	if err != nil {
		return nil, err
	}
	layers, err := s.Layers()
	if err != nil {
		s.Close()
		return nil, err
	}
	r := &dropReader{s, make(map[uint16]bool), time.Now(), make(map[dropKey]bool)}
	for _, layer := range layers {
		for _, spec := range connectionLayers {
			if layer.ID == spec.id {
				r.layers[layer.KernelID] = spec.inbound
			}
		}
	}
	return r, nil
}
func (r *dropReader) close() { r.session.Close() }
func (r *dropReader) read() ([]networkSignal, error) {
	drops, err := r.session.DropEvents()
	if err != nil {
		return nil, err
	}
	newest := r.after
	var out []networkSignal
	for _, v := range drops {
		inbound, known := r.layers[v.LayerID]
		if !known || v.Timestamp.Before(r.after) || v.IPProtocol != 6 && v.IPProtocol != 17 || !v.RemoteAddr.IsValid() || !v.LocalAddr.IsValid() {
			continue
		}
		k := dropKey{v.Timestamp.UnixNano(), v.FilterID, v.LocalAddr, v.RemoteAddr, v.IPProtocol}
		if r.seen[k] {
			continue
		}
		r.seen[k] = true
		local, peer := v.LocalAddr, v.RemoteAddr
		src, dst := local, peer
		if inbound {
			src, dst = peer, local
		}
		name := reportAppID(v.AppID)
		out = append(out, networkSignal{TS: v.Timestamp.UnixMilli(), Src: src, Dst: dst, Inbound: inbound, UDP: v.IPProtocol == 17, Drop: true, Program: name})
		if v.Timestamp.After(newest) {
			newest = v.Timestamp
		}
	}
	// Overlap one second to accommodate delayed and out-of-order publications.
	if cutoff := newest.Add(-time.Second); cutoff.After(r.after) {
		r.after = cutoff
	}
	for k := range r.seen {
		if k.stamp < r.after.UnixNano() {
			delete(r.seen, k)
		}
	}
	return out, nil
}
