package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync/atomic"
	"time"
	"unicode"
)

const memoryLife = 24 * time.Hour
const repeatWindow = 2 * time.Minute
const maxRemembered = 1024

type networkSignal struct {
	Meter        *flowMeter `json:",omitempty"`
	TS           int64
	PID          uint32
	Src, Dst     netip.AddrPort
	Inbound, UDP bool
	Drop         bool
	Program      string
}
type streamHealth struct {
	Strict      bool   `json:"strict"`
	DropReports bool   `json:"dropReports"`
	Live        bool   `json:"live"`
	Issue       string `json:"issue"`
	Missed      uint64 `json:"missed"`
	Buffers     uint64 `json:"buffers"`
}
type applicationFilter struct {
	Scope scope `json:"scope"`
	// Native Windows application ID never reaches the web view.
	Application string `json:"application"`
}

func (f applicationFilter) program() string {
	i := strings.LastIndexByte(f.Application, '\\')
	return f.Application[i+1:]
}
func (f applicationFilter) id() string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%d|%s", f.Scope.Peer, f.Scope.Direction, f.Scope.Port, f.Application)))
	return hex.EncodeToString(sum[:16])
}
func (f applicationFilter) event() Event {
	return Event{Remote: f.Scope.Peer.String(), Direction: f.Scope.Direction, Transport: "TCP", Port: int(f.Scope.Port), Program: f.program()}
}
func (f applicationFilter) valid() bool {
	s := f.Scope
	if !s.Peer.IsValid() || s.Peer.Is4In6() || !publicCandidate(s.Peer) || s.Port == 0 || s.Direction != "inbound" && s.Direction != "outbound" {
		return false
	}
	if s.Peer.Is6() && !globalIPv6.Contains(s.Peer) {
		return false
	}
	for _, prefix := range desktopReserved {
		if prefix.Contains(s.Peer) {
			return false
		}
	}
	e := f.event()
	e.DPort = e.Port
	if _, ok := serviceScope(e); !ok {
		return false
	}
	app := f.Application
	if !strings.HasPrefix(app, `\device\harddiskvolume`) || !strings.HasSuffix(app, ".exe") || len(app) > 2048 || strings.ContainsAny(app, ":/*?\"<>|") || strings.Contains(app, `\..\`) || strings.IndexFunc(app, unicode.IsControl) >= 0 {
		return false
	}
	volume, path, found := strings.Cut(strings.TrimPrefix(app, `\device\harddiskvolume`), `\`)
	if !found || len(volume) < 1 || len(volume) > 6 || len(path) < 5 || strings.IndexFunc(volume, func(r rune) bool { return r < '0' || r > '9' }) >= 0 {
		return false
	}
	if app != strings.ToLower(app) || strings.HasPrefix(path, `windows\`) {
		return false
	}
	switch f.program() {
	case "lsass.exe", "system.exe", "svchost.exe", "services.exe", "netscope.exe", "winlogon.exe", "msmpeng.exe", "openvpn.exe", "tailscaled.exe", "wireguard.exe", "mstsc.exe", "sshd.exe", "ssh.exe", "wslhost.exe", "teamviewer.exe", "anydesk.exe", "rustdesk.exe", "zerotier-one_x64.exe", "cloudflared.exe", "vpnagent.exe":
		return false
	}
	return true
}

var globalIPv6 = netip.MustParsePrefix("2000::/3")
var desktopReserved = []netip.Prefix{
	netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("2001::/32"), netip.MustParsePrefix("2002::/16"),
}

type shieldSession interface {
	Poll() ([]networkSignal, streamHealth, error)
	Apply(applicationFilter, time.Time) error
	Remove(applicationFilter) error
	Restrict(string, []approval) error
	Keep() error
	Close() error
}
type threatMemory struct {
	Filter   applicationFilter `json:"filter"`
	Seen     int64             `json:"seen"`
	Decision string            `json:"decision"`
	pending  bool              // restored while awaiting newer network evidence
}
type protectionEntry struct {
	ID        string `json:"id"`
	Peer      string `json:"peer"`
	Direction string `json:"direction"`
	Program   string `json:"program"`
	Port      uint16 `json:"port"`
	Reason    string `json:"reason"`
	Since     int64  `json:"since"`
	Until     int64  `json:"until"`
}

func (m threatMemory) entry() protectionEntry {
	f := m.Filter
	reason := "Repeated match on a current threat list"
	until := m.Seen + memoryLife.Milliseconds()
	if m.pending {
		reason = "Waiting for a current list · no rule"
	}
	if m.Decision != "" {
		reason = "Confirmed in your decision list"
		until = 0
	}
	return protectionEntry{f.id(), f.Scope.Peer.String(), f.Scope.Direction, f.program(), f.Scope.Port, reason, m.Seen, until}
}

type desktopState struct {
	FilesChecked  uint64            `json:"filesChecked"`
	FileWarnings  uint64            `json:"fileWarnings"`
	FilesSkipped  uint64            `json:"filesSkipped"`
	DeviceMode    string            `json:"deviceMode,omitempty"`
	PairRequests  int               `json:"pairRequests,omitempty"`
	History       historyStatus     `json:"history"`
	Strict        bool              `json:"strict"`
	StrictMode    string            `json:"strictMode"`
	TrialUntil    int64             `json:"trialUntil"`
	Approvals     []allowedItem     `json:"approvals"`
	Denied        uint64            `json:"denied"`
	InboundDenied uint64            `json:"inboundDenied"`
	IncomingTCP   uint64            `json:"incomingTcp"`
	Starting      bool              `json:"starting"`
	Health        streamHealth      `json:"health"`
	Checked       uint64            `json:"checked"`
	TCP           uint64            `json:"tcp"`
	UDP           uint64            `json:"udp"`
	AutoTotal     uint64            `json:"autoTotal"`
	Active        []protectionEntry `json:"active"`
	Remembered    []protectionEntry `json:"remembered"`
	Message       string            `json:"message"`
	MessageAt     int64             `json:"messageAt"`
	MessageType   string            `json:"messageType"`
	SaveIssue     string            `json:"saveIssue"`
}
type firstSighting struct {
	time                int64
	localPort, peerPort int
}
type activeFilter struct {
	memory       threatMemory
	since, until int64
	reason       string
}
type desktopShield struct {
	appJobs                     programJobs
	devices                     *deviceCenter
	udpPorts                    func() ([]socketEntry, error)
	context                     atomic.Pointer[networkContext]
	registry                    registryCache
	history                     *trafficHistory
	metrics                     trafficMeters
	alertGroups                 map[string]int64 // guarded by App.mu
	noticeKeys                  []string
	noticeEvent                 int64
	app                         *App
	files                       *sourceOps
	identify                    func(uint32, string) string
	open                        func(context.Context) (shieldSession, error)
	snapshot                    func() (snapshot, error)
	store                       func([]byte) error
	alert                       func(string, string)
	chooseProgram               func() (string, error)
	pickingProgram              bool
	pickedProgram               chosenExecutable
	approvalLabels              map[string]allowedItem
	approved                    map[string]approval
	session                     shieldSession
	state                       desktopState
	memory                      map[applicationFilter]threatMemory
	active                      map[applicationFilter]activeFilter
	first                       map[applicationFilter]firstSighting
	snoozed                     map[applicationFilter]bool
	observed                    map[int64]applicationFilter
	recent                      []int64
	feedChoice                  bool
	wantProtection              bool
	closed                      bool
	dirty                       bool
	broken                      bool
	nextSave                    time.Time
	lastAlert                   int64
	lastUpdate                  int64
	missedBefore, buffersBefore uint64
	capture                     *desktopInputs
	generation                  atomic.Uint64
	// A reboot must not silently roll back newer evidence to the bundled list.
	listFloor atomic.Int64
}

// All policy transitions and OS rule changes are serialized by App.ops.
// The renderer sees only immutable snapshots. It cannot submit firewall targets.
func attachDesktop(a *App) *desktopShield {
	d := &desktopShield{app: a, approved: make(map[string]approval), memory: make(map[applicationFilter]threatMemory), active: make(map[applicationFilter]activeFilter),
		first: make(map[applicationFilter]firstSighting), snoozed: make(map[applicationFilter]bool), observed: make(map[int64]applicationFilter),
		snapshot: func() (snapshot, error) { return readNetwork("") }, capture: newDesktopInputs()}
	d.appJobs.init()
	a.desktop = d
	a.mu.Lock()
	a.sys.FirewallName = "Windows protection off"
	a.sys.Capture = Status{"starting", "Checking Windows network activity…"}
	a.mu.Unlock()
	d.publish()
	return d
}
func (d *desktopShield) publish() {
	d.state.AutoTotal = uint64(len(d.active))
	s := d.state
	if d.devices != nil {
		switch d.devices.mode.Load() {
		case 1:
			s.DeviceMode = "manager"
		case 2:
			s.DeviceMode = "sharing"
		case 3:
			s.DeviceMode = "both"
		}
		s.PairRequests = int(d.devices.requests.Load())
	}
	if d.history != nil {
		s.History = d.history.status()
	}
	s.Approvals = d.items()
	s.Active = make([]protectionEntry, 0, len(d.active))
	s.Remembered = make([]protectionEntry, 0, len(d.memory))
	for _, v := range d.active {
		row := v.memory.entry()
		row.Since = v.since
		row.Until = v.until
		row.Reason = v.reason
		s.Active = append(s.Active, row)
	}
	for _, v := range d.memory {
		s.Remembered = append(s.Remembered, v.entry())
	}
	sort.Slice(s.Active, func(i, j int) bool { return s.Active[i].Since > s.Active[j].Since })
	sort.Slice(s.Remembered, func(i, j int) bool { return s.Remembered[i].Since > s.Remembered[j].Since })
	a := d.app
	a.mu.Lock()
	a.sys.Desktop = &s
	a.sys.Config.AutoBlock = d.session != nil
	a.sys.Protection = ""
	a.sys.FirewallName = "Windows protection off"
	if d.session != nil {
		a.sys.Protection = "Windows Filtering Platform"
		a.sys.FirewallName = a.sys.Protection
	}
	a.mu.Unlock()
	d.lastUpdate = time.Now().UnixMilli()
}
func (d *desktopShield) noticeFor(e Event, kind, detail string, now int64) {
	// Classification, storage and this callback can straddle a user review
	// or a verified list change. Never resurrect an already closed notice.
	if kind == "alert" && e.ID > 0 && !d.reportOpen(e.ID) {
		return
	}
	d.notice(kind, detail, now)
	d.noticeKeys = decisionKeys(e)
	d.noticeEvent = e.ID
}

func (d *desktopShield) reportOpen(id int64) bool {
	var open bool
	err := d.app.db.QueryRow("SELECT EXISTS(SELECT 1 FROM events WHERE id=? AND ("+openAlertSQL+" OR "+openDenialSQL+"))", id).Scan(&open)
	if err != nil {
		d.app.storageError(err)
	}
	return open
}

func (d *desktopShield) clearReviewNotice(key string) {
	if d.state.MessageType == "alert" && slices.Contains(d.noticeKeys, key) {
		d.state.MessageType = ""
		d.state.Message = ""
		d.noticeKeys = nil
	}
	d.refreshDenials()
}

// Denials are reports, not rule installations. Count only unresolved reports
// still retained in this session. The in-memory index covers both counters.
func (d *desktopShield) refreshDenials() {
	var total, incoming uint64
	err := d.app.db.QueryRow("SELECT COUNT(*),coalesce(sum(direction='inbound'),0) FROM events WHERE "+openWindowsDenialSQL).Scan(&total, &incoming)
	if err != nil {
		d.app.storageError(err)
		return
	}
	d.state.Denied = total
	d.state.InboundDenied = incoming
	if d.state.MessageType == "alert" && d.noticeEvent > 0 && !d.reportOpen(d.noticeEvent) {
		d.state.MessageType = ""
		d.state.Message = ""
		d.noticeKeys = nil
		d.noticeEvent = 0
	}
}

func (d *desktopShield) notice(kind, detail string, now int64) {
	d.noticeKeys = nil
	d.noticeEvent = 0
	d.state.Message = detail
	d.state.MessageAt = max(now, d.state.MessageAt+1)
	d.state.MessageType = kind
	if kind == "blocked" || kind == "warning" {
		d.app.audit(detail)
	}
	if d.alert != nil && (kind == "blocked" || now-d.lastAlert > 30000) {
		d.lastAlert = now
		d.alert(kind, detail)
	}
}

// A saved unexpired list hit may be displayed while the app waits for the
// current list to download. It remains inert until the new list confirms it.
func (d *desktopShield) waitingForList(m threatMemory, now int64) bool {
	if m.Decision != "" || !m.Filter.valid() || m.Seen <= 0 || m.Seen > now+5000 || now-m.Seen >= memoryLife.Milliseconds() {
		return false
	}
	a := d.app
	if a.currentList(a.network.Load(), time.UnixMilli(now)) {
		return false
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.sys.Config.Intel && !a.locals[m.Filter.Scope.Peer] && a.decisionFor(m.Filter.event()).Choice != "safe"
}

func (d *desktopShield) validMemory(m threatMemory, now int64) bool {
	f := m.Filter
	if !f.valid() || m.Seen <= 0 || m.Seen > now+5000 {
		return false
	}
	a := d.app
	a.mu.RLock()
	dec := a.decisionFor(f.event())
	local := a.locals[f.Scope.Peer]
	intel := a.sys.Config.Intel
	a.mu.RUnlock()
	if local || dec.Choice == "safe" {
		return false
	}
	if m.Decision != "" {
		return dec.Choice == "threat" && m.Decision == dec.Key
	}
	n := a.network.Load()
	return !m.pending && intel && now-m.Seen < memoryLife.Milliseconds() && a.currentList(n, time.UnixMilli(now)) && n.HasIP(f.Scope.Peer)
}
func (d *desktopShield) eligible(f applicationFilter) bool {
	a := d.app
	if d.session == nil || d.snoozed[f] || a.errors.Load() != nil || d.broken || !f.valid() {
		return false
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.sys.Config.Capture && a.sys.Config.Programs && !a.protectedPeer(f.Scope.Peer) && a.decisionFor(f.event()).Choice != "safe"
}
func (d *desktopShield) arm(m threatMemory, reason string, now int64) bool {
	f := m.Filter
	if _, ok := d.active[f]; ok {
		return false
	}
	if !d.eligible(f) || !d.validMemory(m, now) {
		return false
	}
	if saved, ok := d.memory[f]; !ok || saved != m {
		d.ruleError("Threat memory is full. Review your decision lists before adding more automatic rules.", now)
		return false
	}
	d.recent = slices.DeleteFunc(d.recent, func(t int64) bool { return now-t >= 60000 })
	if len(d.recent) >= maxPerMinute || len(d.active) >= maxLeases {
		d.ruleError("Protection reached its safety limit. Additional alerts need review.", now)
		return false
	}
	until := now + blockDuration.Milliseconds()
	if m.Decision == "" {
		until = min(until, m.Seen+memoryLife.Milliseconds(), d.app.network.Load().Updated.Add(72*time.Hour).UnixMilli())
	}
	if until <= now {
		return false
	}
	if err := d.session.Apply(f, time.UnixMilli(until)); err != nil {
		d.ruleError("Windows did not apply the temporary rule. "+err.Error(), now)
		return false
	}
	d.active[f] = activeFilter{m, now, until, reason}
	d.recent = append(d.recent, now)
	d.app.mu.Lock()
	d.app.sys.LastRuleError = ""
	d.app.mu.Unlock()
	d.noticeFor(f.event(), "blocked", fmt.Sprintf("Blocked new %s TCP connections for %s · %s · port %d. %s.", f.Scope.Direction, f.program(), f.Scope.Peer, f.Scope.Port, reason), now)
	return true
}
func (d *desktopShield) ruleError(message string, now int64) {
	d.app.mu.Lock()
	d.app.sys.LastRuleError = message
	d.app.mu.Unlock()
	d.notice("warning", message, now)
}
func (d *desktopShield) release(f applicationFilter, why string) error {
	if _, ok := d.active[f]; !ok {
		return nil
	}
	if d.session != nil {
		if err := d.session.Remove(f); err != nil {
			d.disconnect("Could not verify a rule removal. Protection was stopped to release the session.", false)
			return err
		}
	}
	delete(d.active, f)
	if d.state.MessageType == "blocked" && (len(d.active) == 0 || slices.Contains(d.noticeKeys, contextKey(f.event()))) {
		d.state.MessageType = ""
		d.state.Message = ""
	}
	d.app.audit(fmt.Sprintf("Rule released · %s · %s TCP/%d · %s", f.program(), f.Scope.Peer, f.Scope.Port, why))
	return nil
}
func (d *desktopShield) reconcile(now int64) {
	for f, m := range d.memory {
		waiting := m.pending
		if waiting && d.waitingForList(m, now) {
			continue
		}
		m.pending = false
		if !d.validMemory(m, now) {
			delete(d.memory, f)
			d.dirty = true
		} else if waiting {
			d.memory[f] = m
			d.dirty = true
			if d.session != nil && len(d.recent) < maxPerMinute {
				d.arm(m, "Remembered threat rechecked on a current list", now)
			}
		}
	}
	for f, v := range d.active {
		if _, ok := d.memory[f]; !ok || v.until <= now || !d.eligible(f) {
			_ = d.release(f, "Expired or excluded")
		}
	}
	for f, v := range d.first {
		if now-v.time > repeatWindow.Milliseconds() {
			delete(d.first, f)
		}
	}
}
func (d *desktopShield) remember(m threatMemory) {
	if _, exists := d.memory[m.Filter]; !exists && len(d.memory) >= maxRemembered {
		var oldest threatMemory
		for _, v := range d.memory {
			if _, active := d.active[v.Filter]; !active && v.Decision == "" && (oldest.Seen == 0 || v.Seen < oldest.Seen) {
				oldest = v
			}
		}
		if oldest.Seen == 0 {
			return
		}
		delete(d.memory, oldest.Filter)
	}
	d.memory[m.Filter] = m
	d.dirty = true
}
func (d *desktopShield) onConnections(events []Event, initial bool, now int64) {
	// Only the two trusted Windows inputs can call this. Imported or replayed
	// records, files and user-supplied log entries have no execution path.
	a := d.app
	d.metrics.record(events)
	a.ops.Lock()
	defer a.ops.Unlock()
	cfg := a.settings()
	if d.closed || !cfg.Capture {
		return
	}
	for _, e := range events {
		if e.Interface != "TCP table" && e.Interface != "Windows events" {
			continue
		}
		if appCheckEnabled(cfg) {
			d.queueApp(e, now)
		}
		d.state.Checked++
		if e.Transport == "UDP" {
			d.state.UDP++
		} else {
			d.state.TCP++
			if e.Direction == "inbound" {
				d.state.IncomingTCP++
			}
		}
		incoming := !initial && e.Direction == "inbound" && e.Transport == "TCP" && e.Origin == "AI" && e.Severity == "medium"
		if e.Severity != "" && e.Review == "pending" && e.List != "safe" && e.Match != "test" && (e.Severity == "critical" || e.Severity == "high" || incoming) {
			if d.state.MessageType != "blocked" || now-d.state.MessageAt > 15000 {
				d.noticeFor(e, "alert", fmt.Sprintf("%s · %s · %s/%d. Review the evidence in Threats.", e.Title, e.Remote, e.Transport, e.Port), now)
			}
		}
		if initial || e.Transport != "TCP" || e.Match == "test" || e.PID <= 4 || e.Program == "" || e.List == "safe" || e.TimeInferred || e.TS > now+5000 || now-e.TS > 120000 || e.Domain != "" || e.FileHash != "" {
			continue
		}
		target, ok := serviceScope(e)
		if !ok || target.Direction != e.Direction || e.Port != e.DPort || d.identify == nil {
			continue
		}
		a.mu.RLock()
		local := a.localEndpoint(e)
		choice := a.decisionFor(e)
		intel := a.sys.Config.Intel
		a.mu.RUnlock()
		if !local || !publicCandidate(target.Peer) || choice.Choice == "safe" {
			continue
		}
		n := a.network.Load()
		listed := intel && a.currentList(n, time.UnixMilli(now)) && n.HasIP(target.Peer) && e.Match == "ip"
		if !listed && choice.Choice != "threat" && e.Severity == "" {
			continue
		}
		f := applicationFilter{target, d.observedIdentity(e)}
		if !f.valid() || !strings.EqualFold(f.program(), e.Program) {
			continue
		}
		if len(d.observed) >= 4096 {
			for id := range d.observed {
				if id < e.ID-3000 {
					delete(d.observed, id)
				}
			}
		}
		if e.ID > 0 {
			d.observed[e.ID] = f
		}
		if !d.eligible(f) {
			continue
		}
		if _, ok = d.active[f]; ok {
			continue
		}
		if choice.Choice == "threat" {
			m := threatMemory{Filter: f, Seen: now, Decision: choice.Key}
			d.remember(m)
			d.arm(m, "Matched your confirmed threat", now)
			continue
		}
		if !listed {
			continue
		}
		if m, ok := d.memory[f]; ok && d.validMemory(m, now) {
			d.arm(m, "Remembered threat confirmed by the current list", now)
			continue
		}
		prior := d.first[f]
		if prior.time != 0 && e.TS >= prior.time && e.TS-prior.time <= repeatWindow.Milliseconds() &&
			(prior.localPort != e.SPort || prior.peerPort != e.DPort) {
			delete(d.first, f)
			m := threatMemory{Filter: f, Seen: now}
			d.remember(m)
			d.arm(m, "Two distinct connections matched the current IP list", now)
		} else if prior.time == 0 || e.TS-prior.time > repeatWindow.Milliseconds() {
			if len(d.first) >= 4096 {
				clear(d.first)
			}
			d.first[f] = firstSighting{e.TS, e.SPort, e.DPort}
		}
	}
	if now-d.lastUpdate >= 400 || d.state.MessageAt >= now {
		d.publish()
	}
}
func (d *desktopShield) decisionChanged(dec Decision, e *Event) {
	now := time.Now().UnixMilli()
	d.clearReviewNotice(dec.Key)
	clear(d.first)
	d.reconcile(now)
	if dec.Choice == "threat" && e != nil && (e.Interface == "Windows events" || e.Interface == "TCP table") {
		if _, ok := d.observed[e.ID]; !ok && d.identify != nil && e.PID > 4 && e.Program != "" && now-e.TS < 120000 {
			if target, valid := serviceScope(*e); valid && target.Direction == e.Direction && target.Port == uint16(e.DPort) {
				f := applicationFilter{target, d.observedIdentity(*e)}
				if f.valid() && strings.EqualFold(e.Program, f.program()) {
					d.observed[e.ID] = f
				}
			}
		}
		if f, ok := d.observed[e.ID]; ok && contextKey(f.event()) == dec.Key {
			delete(d.snoozed, f)
			m := threatMemory{Filter: f, Seen: now, Decision: dec.Key}
			if d.validMemory(m, now) {
				d.remember(m)
				d.arm(m, "Confirmed in your review", now)
			}
		}
	}
	d.dirty = true
	d.save()
	d.publish()
}

func (d *desktopShield) disconnect(issue string, disable bool) {
	if d.session != nil {
		if err := d.session.Close(); err != nil && issue == "" {
			issue = "Windows did not confirm shutdown. Check protection status before continuing."
		}
		d.session = nil
		d.generation.Add(1)
	}
	clear(d.active)
	clear(d.first)
	d.missedBefore = d.state.Health.Missed
	d.buffersBefore = d.state.Health.Buffers
	d.clearRestrictions()
	d.state.Health.Live = false
	d.state.Health.DropReports = false
	d.state.Message = ""
	d.state.MessageType = ""
	d.state.Health.Issue = ""
	if disable {
		d.wantProtection = false
		d.dirty = true
	}
	d.app.mu.Lock()
	d.app.sys.GuardIssue = issue
	d.app.mu.Unlock()
	if issue != "" {
		d.notice("warning", issue, time.Now().UnixMilli())
	}
	d.publish()
}
func (d *desktopShield) start(ctx context.Context) error {
	a := d.app
	a.ops.Lock()
	if d.closed || d.session != nil || d.state.Starting || d.open == nil || d.broken {
		a.ops.Unlock()
		return errors.New("protection is already running or unavailable")
	}
	if cfg := a.settings(); !cfg.Capture || !cfg.Programs {
		a.ops.Unlock()
		return errors.New("resume monitoring and application identification first")
	}
	d.state.Starting = true
	d.publish()
	a.ops.Unlock()
	// The Windows elevation prompt must never stall the observation worker.
	g, err := d.open(ctx)
	a.ops.Lock()
	defer a.ops.Unlock()
	d.state.Starting = false
	if err != nil {
		d.disconnect(err.Error(), true)
		d.save()
		return err
	}
	if d.closed || ctx.Err() != nil || !a.settings().Capture || !a.settings().Programs {
		g.Close()
		d.disconnect("", true)
		return errors.New("protection request cancelled")
	}
	snap, err := d.snapshot()
	if err != nil {
		g.Close()
		message := "Windows could not identify existing connections. Protection remains off."
		d.disconnect(message, true)
		d.save()
		return errors.New(message)
	}
	pinned := map[netip.Addr]bool{}
	for _, x := range snap.sockets {
		if ip := x.Peer.Addr().Unmap(); x.state != "listen" && ip.IsValid() && !ip.IsUnspecified() {
			pinned[ip] = true
		}
	}
	a.mu.Lock()
	if !d.feedChoice {
		a.sys.Config.Refresh = true
		d.feedChoice = true
		a.requestRefresh()
	}
	a.pinned = pinned
	a.sys.StartupProtected = len(pinned)
	a.sys.GuardIssue = ""
	a.sys.LastRuleError = ""
	a.mu.Unlock()
	d.session = g
	d.generation.Add(1)
	d.wantProtection = true
	d.dirty = true
	d.state.Health.Issue = "Starting Windows connection events…"
	d.state.MessageType = ""
	d.state.Message = ""
	now := time.Now().UnixMilli()
	d.reconcile(now)
	for _, m := range d.memory {
		if len(d.recent) >= maxPerMinute {
			break
		}
		d.arm(m, "Restored a remembered threat", now)
	}
	d.save()
	d.publish()
	a.audit("Automatic protection enabled · Windows temporary rules")
	return nil
}
func (d *desktopShield) action(ctx context.Context, op, id string) error {
	if op == "enable" {
		return d.start(ctx)
	}
	a := d.app
	a.ops.Lock()
	defer a.ops.Unlock()
	if d.closed || d.state.Starting {
		return errors.New("wait for Windows to finish the protection request")
	}
	switch op {
	case "restrict-inbound", "restrict-both", "release-restrictions", "keep":
		return d.access(op)
	case "pause":
		d.disconnect("", true)
		a.audit("Protection paused · released all session rules")
	case "undo", "forget", "trust":
		var f applicationFilter
		for key := range d.memory {
			if key.id() == id {
				f = key
				break
			}
		}
		if !f.Scope.Peer.IsValid() {
			return errors.New("this entry has already changed")
		}
		if op == "trust" {
			e := f.event()
			dec := Decision{Key: contextKey(e), Choice: "safe", Peer: e.Remote, Reason: "Trusted from protection history"}
			return a.commitDecision(dec, nil, nil, false)
		}
		if op == "undo" {
			d.snoozed[f] = true
		}
		if op == "forget" && d.memory[f].Decision != "" {
			return errors.New("remove this decision from the decision list first")
		}
		if op == "forget" || d.memory[f].Decision == "" {
			delete(d.memory, f)
		}
		delete(d.first, f)
		if err := d.release(f, "Undone by you"); err != nil {
			return err
		}
		d.state.Message = ""
		d.state.MessageType = ""
		d.dirty = true
	case "clear-auto":
		for f, m := range d.memory {
			if m.Decision == "" {
				delete(d.memory, f)
			}
		}
		clear(d.first)
		d.reconcile(time.Now().UnixMilli())
		d.dirty = true
		a.audit("Forgot automatically learned threats")
	default:
		return errors.New("invalid protection action")
	}
	d.save()
	d.publish()
	return nil
}
