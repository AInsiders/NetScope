package main

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// Automatic protection only denies future TCP opens on the observed service.
// This backend never falls back to the permanent, bidirectional manual rules.
const blockDuration = 10 * time.Minute
const maxLeases = 64
const maxPerMinute = 8

type scope struct {
	Peer      netip.Addr `json:"peer"`
	Direction string     `json:"direction"`
	Port      uint16     `json:"port"`
}
type temporaryFirewall interface {
	Name() string
	SetScope(scope, bool) error
	Close() error
}
type lease struct {
	scope
	Expires int64    `json:"expires"`
	Trigger string   `json:"trigger"`
	Keys    []string `json:"-"`
	Release bool     `json:"-"`
}
type blockRequest struct {
	event Event
	scope
	sig      blockSignal
	revision uint64
}

func (a *App) prepareGuard(s *System) error {
	// Get a stable exemption set before enabling either packet or socket input.
	// If this snapshot fails, stay in review mode, never guess which peers matter.
	state, err := readNetwork("")
	if err != nil {
		s.GuardIssue = "Could not protect existing connections. Automatic blocking is unavailable."
		return nil
	}
	for _, x := range state.sockets {
		ip := x.Peer.Addr().Unmap()
		if x.state != "listen" && ip.IsValid() && !ip.IsUnspecified() {
			a.pinned[ip] = true
		}
	}
	s.StartupProtected = len(a.pinned)
	enabled := s.Autopilot
	if s.Autopilot {
		if err := readValue(a.db, "automaticProtection", &enabled); err != nil {
			return err
		}
	}
	g, err := openTemporaryFirewall()
	if err != nil {
		s.GuardIssue = err.Error()
		return nil
	}
	a.guard = g
	s.Protection = g.Name()
	s.Config.AutoBlock = enabled
	return nil
}

func (a *App) invalidateCandidates() {
	clear(a.candidates)
	clear(a.queued)
	a.revision++
}
func (a *App) protectedPeer(ip netip.Addr) bool {
	if a.locals[ip] || a.pinned[ip] {
		return true
	}
	for _, p := range a.opt.Protected {
		if p.Contains(ip) {
			return true
		}
	}
	if a.exempt[ip.String()] > time.Now().UnixMilli() {
		return true
	}
	return false
}
func serviceScope(e Event) (scope, bool) {
	ip, err := netip.ParseAddr(e.Remote)
	if err != nil || e.Transport != "TCP" || isDNS(e) {
		return scope{}, false
	}
	direction := e.Direction
	port := e.Port
	if direction != "inbound" && direction != "outbound" || port < 1 || port > 65535 {
		return scope{}, false
	}
	// Match the service under observation, including a response from that port.
	if e.SPort == port && e.DPort != port {
		if direction == "outbound" {
			direction = "inbound"
		} else {
			direction = "outbound"
		}
	} else if e.DPort != port {
		return scope{}, false
	}
	// Keep common name resolution, time, tunnel and management services reachable.
	for _, p := range []int{22, 53, 67, 68, 123, 179, 500, 853, 1194, 1701, 1723, 3389, 4500, 5353, 5900, 5985, 5986, 8443, 51820} {
		if e.SPort == p || e.DPort == p {
			return scope{}, false
		}
	}
	return scope{ip.Unmap(), direction, uint16(port)}, true
}
func (a *App) eligible(req blockRequest) bool {
	e := req.event
	if !a.sys.Config.AutoBlock || req.revision != a.revision || (!a.sys.Demo && a.guard == nil) || a.sys.Replay || a.errors.Load() != nil {
		return false
	}
	if a.rules[e.Remote].Action != "" || a.protectedPeer(req.Peer) || a.decisionFor(e).Choice == "safe" {
		return false
	}
	if !a.localEndpoint(e) || !autoCandidate(e, true) || e.Transport != "TCP" || e.Match == "test" || e.Interface == "Imported IDS" || e.Interface == "PCAP" {
		return false
	}
	if req.sig.key == "" || !req.Peer.IsValid() || req.Direction != "inbound" && req.Direction != "outbound" || req.Port == 0 {
		return false
	}
	if !a.sys.Demo && a.feed[e.Remote] == false && strings.HasPrefix(req.sig.key, "domain ") && (req.Direction != "outbound" || e.Direction != "outbound") {
		return false
	}
	return true
}

// Caller holds a.mu. Duplicate timestamps and two unrelated alerts never count
// as a repeated match. A prediction, anomaly or a DNS query is insufficient.
func (a *App) consider(e Event, sig blockSignal) (blockRequest, bool) {
	target, ok := serviceScope(e)
	if !ok || sig.key == "" {
		return blockRequest{}, false
	}
	req := blockRequest{e, target, sig, a.revision}
	if !a.eligible(req) {
		return blockRequest{}, false
	}
	if sig.immediate {
		return req, true
	}
	key := fmt.Sprintf("%s/%s/%d/%s", e.Remote, target.Direction, target.Port, sig.key)
	prev := a.candidates[key]
	if len(a.candidates) > 4096 {
		clear(a.candidates)
	}
	if prev > 0 && e.TS > prev && e.TS-prev <= 120000 {
		delete(a.candidates, key)
		return req, true
	}
	if e.TS > prev {
		a.candidates[key] = e.TS
	}
	return blockRequest{}, false
}
func (a *App) enqueue(req blockRequest) {
	ip := req.event.Remote
	a.mu.Lock()
	if _, ok := a.queued[ip]; ok || !a.eligible(req) {
		a.mu.Unlock()
		return
	}
	a.queued[ip] = req
	select {
	case a.blocks <- ip:
		a.mu.Unlock()
	default:
		delete(a.queued, ip)
		a.mu.Unlock()
		a.audit("Automatic block queue full · " + ip)
	}
}
func (a *App) guardError(ip string, err error) {
	a.mu.Lock()
	a.sys.LastRuleError = ip + " · " + err.Error()
	a.mu.Unlock()
	a.audit("Automatic protection error · " + ip + " · " + err.Error())
}
func (a *App) applyBlock(ip string) {
	a.ops.Lock()
	defer a.ops.Unlock()
	a.mu.Lock()
	req, pending := a.queued[ip]
	delete(a.queued, ip)
	if !pending || !a.eligible(req) {
		a.mu.Unlock()
		return
	}
	now := time.Now().UnixMilli()
	a.recentBlocks = slices.DeleteFunc(a.recentBlocks, func(v int64) bool { return now-v > 60_000 })
	if len(a.recentBlocks) >= maxPerMinute || len(a.temporary) >= maxLeases {
		a.mu.Unlock()
		a.guardError(ip, errors.New("automatic block limit reached. Sent to review"))
		return
	}
	a.mu.Unlock()
	if a.guard != nil {
		if err := a.guard.SetScope(req.scope, true); err != nil {
			a.guardError(ip, err)
			return
		}
	}
	now = time.Now().UnixMilli()
	a.mu.Lock()
	r := Rule{ip, "block", req.sig.reason, now, "Automatic"}
	a.rules[ip] = r
	a.temporary[ip] = lease{scope: req.scope, Expires: now + blockDuration.Milliseconds(), Trigger: req.sig.key, Keys: decisionKeys(req.event)}
	a.recentBlocks = append(a.recentBlocks, now)
	a.sys.LastRuleError = ""
	a.mu.Unlock()
	a.audit(fmt.Sprintf("Automatic · %s · %s TCP/%d · 10 minutes · %s", ip, req.Direction, req.Port, r.Reason))
}

// Caller holds a.ops. A failed release stays visible and is scheduled for retry.
func (a *App) releaseAuto(ip, why string) error {
	a.mu.RLock()
	active, ok := a.temporary[ip]
	a.mu.RUnlock()
	if !ok {
		return nil
	}
	if a.guard != nil {
		if err := a.guard.SetScope(active.scope, false); err != nil {
			a.mu.Lock()
			active.Release = true
			a.temporary[ip] = active
			a.mu.Unlock()
			a.guardError(ip, err)
			return err
		}
	}
	a.mu.Lock()
	delete(a.temporary, ip)
	delete(a.rules, ip)
	if why == "Manual undo" {
		a.exempt[ip] = time.Now().Add(blockDuration).UnixMilli()
	}
	a.invalidateCandidates()
	a.mu.Unlock()
	a.audit("Released automatic block · " + ip + " · " + why)
	return nil
}

func (a *App) expireAuto(now int64, all bool) {
	a.ops.Lock()
	defer a.ops.Unlock()
	a.mu.Lock()
	var pending []string
	for ip, v := range a.temporary {
		if all || v.Expires <= now || v.Release || !a.sys.Config.AutoBlock || a.exempt[ip] > now {
			pending = append(pending, ip)
		}
	}
	for k, v := range a.exempt {
		if v <= now {
			delete(a.exempt, k)
		}
	}
	a.mu.Unlock()
	for _, ip := range pending {
		a.releaseAuto(ip, "Expired, trusted or paused")
	}
}

func (a *App) closeGuard() {
	if a.guard == nil {
		return
	}
	a.expireAuto(time.Now().UnixMilli(), true)
	if err := a.guard.Close(); err != nil {
		a.guardError("Session", err)
	}
}
