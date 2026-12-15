package main

import (
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strings"
)

// These are working-set sizes, never a maximum number of observations.
// Long-lived summaries do not contain addresses, paths or file names.
const (
	peerWorkingSet    = 40000
	serviceWorkingSet = 8192
	featureWorkingSet = 20000
	roleCount         = 12
)

type continuity struct {
	Retired int64            `json:"retired"`
	Counts  [roleCount]int64 `json:"counts"`
	// Completed minute rates only. The active windows are session-local.
	Rates [roleCount]Profile `json:"rates"`
}

type minuteFlow struct {
	start  int64
	count  int
	warned bool
}

// Evict in small batches, oldest use first. Time ties don't affect the
// lifetime summary. Existing hot entries continue to adapt on every use.
func (m *Model) keep(work map[string]Profile, key string, p Profile, capacity int) {
	if len(work) >= capacity && p.N == 1 {
		times := make([]int64, 0, len(work))
		for _, v := range work {
			times = append(times, v.Last)
		}
		slices.Sort(times)
		n := len(times) - capacity + capacity/16
		cutoff := times[n-1]
		for k, v := range work {
			if v.Last < cutoff {
				delete(work, k)
				n--
				m.History.Retired++
			}
		}
		for k, v := range work {
			if n <= 0 {
				break
			}
			if v.Last == cutoff {
				delete(work, k)
				n--
				m.History.Retired++
			}
		}
	}
	work[key] = p
}

// Decay unconfirmed correlations. Never discard decisions, labels or rules.
// Replay after a correction uses a deterministic order even for equal weights.
func (m *Model) refreshWeights() {
	if m.Reviews > 0 && m.Reviews%128 == 0 {
		for k, w := range m.Weights {
			m.Weights[k] = w * .94
		}
	}
	if len(m.Weights)+12 <= featureWorkingSet {
		return
	}
	keys := make([]string, 0, len(m.Weights))
	for k := range m.Weights {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b string) int {
		x, y := math.Abs(m.Weights[a]), math.Abs(m.Weights[b])
		if x == y {
			return strings.Compare(a, b)
		}
		if x < y {
			return -1
		}
		return 1
	})
	for _, k := range keys[:len(keys)-featureWorkingSet*7/8] {
		delete(m.Weights, k)
		m.Replaced++
	}
}

const (
	spreadShare = "NS-SHARE"
	spreadAdmin = "NS-ADMIN"
	reconnect   = "NS-INTERVAL"
	volumeRate  = "NS-RATE"
	portSweep   = "NS-PORTS"
)

func patternIndex(e Event) int {
	if e.Origin != "AI" {
		return -1
	}
	switch e.Signature {
	case spreadShare:
		return 0
	case spreadAdmin:
		return 1
	case reconnect:
		return 2
	case volumeRate:
		return 3
	case portSweep:
		return 4
	}
	return -1
}

// Protocol/service roles are coarse by design. Never infer application-layer
// contents from a port number. Rates are for the whole device, not one app.
func serviceRole(e Event) int {
	role := 5
	switch {
	case e.Port == 53 || e.Port == 853 || e.Port == 5353 || e.Port == 123:
		role = 0
	case e.Port == 80 || e.Port == 443:
		role = 1
	case e.Transport == "TCP" && (e.Port == 445 || e.Port == 139):
		role = 2
	case e.Transport == "TCP" && (e.Port == 3389 || e.Port == 5985 || e.Port == 5986 || e.Port == 22 || e.Port == 135):
		role = 3
	case e.Transport == "TCP":
		role = 4
	}
	if e.Direction == "inbound" {
		role += 6
	}
	return role
}

var roleNames = [roleCount]string{
	"Outgoing name or time services", "Outgoing web ports", "Outgoing file sharing", "Outgoing administration",
	"Other outgoing TCP", "Other outgoing traffic",
	"Incoming name or time services", "Incoming web ports", "Incoming file sharing", "Incoming administration",
	"Other incoming TCP", "Other incoming traffic",
}

func level(s Settings) int {
	if s.Sensitivity == "low" {
		return 0
	}
	if s.Sensitivity == "high" {
		return 2
	}
	return 1
}

func (m *Model) rateSignal(e *Event, s Settings, role int) bool {
	// Use only distinct, live connection starts. A snapshot on launch or an
	// interval overlapping a paused sensor does not describe a full minute.
	if e.Origin != "AI" || e.Transport != "TCP" || e.TS <= 0 || e.TimeInferred || e.Interface != "Windows events" {
		return false
	}
	w := &m.minutes[role]
	p := &m.History.Rates[role]
	if w.start == 0 || e.TS-w.start >= 60_000 {
		if w.start > 0 && e.TS-w.start < 120_000 && !w.warned && s.Learning {
			x := math.Log1p(float64(w.count))
			// A short spike cannot immediately replace a mature reference.
			if p.VolumeN >= 20 {
				x = min(x, p.Mean+2*math.Sqrt(max(.1, p.Variance)))
			}
			p.add(x, w.start, true)
		}
		*w = minuteFlow{start: e.TS}
	}
	if e.TS < w.start {
		return false
	}
	w.count++
	if p.VolumeN < 25 {
		return false
	}
	threshold := max(float64([3]int{160, 100, 65}[level(s)]), math.Expm1(p.Mean+[3]float64{5.5, 4.8, 4.2}[level(s)]*math.Sqrt(max(.10, p.Variance))))
	if float64(w.count) < threshold {
		return false
	}
	// Only one rate alert per window. Later events remain in Traffic but
	// never enter the rate or novelty baseline for the remainder of the burst.
	if !w.warned {
		mark(e, 72, "Sudden surge in connections", fmt.Sprintf("%s reached %d connections in under a minute. The usual active minute is around %.0f. Check for an expected update or sync before treating this as suspicious.", roleNames[role], w.count, math.Expm1(p.Mean)))
		e.Signature = volumeRate
	}
	w.warned = true
	return true
}

type localSpread struct {
	start   int64
	peers   map[netip.Addr]bool
	alerted bool
}
type rhythm struct {
	last     int64
	interval float64
	count    int
	port     int
}
type behaviorWindows struct {
	shares  map[string]*localSpread
	cadence map[string]rhythm
	swept   int64
}

func (m *Model) clearWindows() {
	m.minutes = [roleCount]minuteFlow{}
	m.behaviors = behaviorWindows{}
	m.fan = map[string]*burst{}
	m.lastPrune = 0
}

// These observations are leads for a human, never grounds for a block.
// They work before a local baseline exists, including on unknown addresses.
// Ignore snapshot timestamps, UDP replies and duplicate local socket ports.
func (m *Model) behavior(e *Event, s Settings) bool {
	if e.udpReply || e.TimeInferred || e.TS <= 0 || e.Direction != "outbound" || e.Transport != "TCP" || e.Program == "" || e.PID <= 4 || e.Port == 0 || e.Port != e.DPort || e.SPort < 1 {
		return false
	}
	ip, err := netip.ParseAddr(e.Remote)
	if err != nil || !ip.IsGlobalUnicast() || ip.Zone() != "" {
		return false
	}
	ip = ip.Unmap()
	role := serviceRole(*e)
	if !(ip.IsPrivate() && (role == 2 || role == 3)) && !(role == 4 && !ip.IsPrivate() && e.Interface == "Windows events") {
		return false
	}
	b := &m.behaviors
	if b.shares == nil {
		b.shares = map[string]*localSpread{}
		b.cadence = map[string]rhythm{}
	}
	if e.TS-b.swept > 60_000 {
		for k, v := range b.shares {
			if e.TS-v.start > 90_000 {
				delete(b.shares, k)
			}
		}
		for k, v := range b.cadence {
			if e.TS-v.last > 900_000 {
				delete(b.cadence, k)
			}
		}
		b.swept = e.TS
	}
	if ip.IsPrivate() {
		key := fmt.Sprintf("%d/%s/%d", e.PID, strings.ToLower(e.Program), role)
		v := b.shares[key]
		if v == nil || e.TS-v.start > 90_000 {
			if v == nil && len(b.shares) >= 1024 {
				evictOldestSpread(b.shares)
			}
			v = &localSpread{start: e.TS, peers: map[netip.Addr]bool{}}
			b.shares[key] = v
		}
		if e.TS < v.start {
			return false
		}
		if len(v.peers) < 32 {
			v.peers[ip] = true
		}
		if len(v.peers) < [3]int{10, 6, 4}[level(s)] {
			return false
		}
		if !v.alerted {
			title, code, what := "Rapid file sharing across devices", spreadShare, "file-sharing"
			if role == 3 {
				title, code, what = "Rapid remote access across devices", spreadAdmin, "administration"
			}
			mark(e, 80, title, fmt.Sprintf("%s contacted %d private network addresses on %s ports in 90 seconds or less. Backups and support tools can do this. Unexpected activity can signal malware spreading. Check the app and affected devices. This does not show that files were opened or encrypted.", e.Program, len(v.peers), what))
			e.Signature = code
			v.alerted = true
		}
		return true
	}
	key := fmt.Sprintf("%d/%s/%s/%d", e.PID, strings.ToLower(e.Program), ip, e.DPort)
	r, exists := b.cadence[key]
	if exists && (e.TS <= r.last || r.port == e.SPort && e.TS-r.last < 10_000) {
		return false
	}
	if !exists && len(b.cadence) >= 8192 {
		evictOldestRhythms(b.cadence)
	}
	gap := float64(e.TS - r.last)
	switch {
	case !exists || gap < 15_000 || gap > 900_000:
		r = rhythm{count: 1}
	case r.interval == 0 || math.Abs(gap-r.interval) > max(1000, r.interval*.08):
		r = rhythm{count: 2, interval: gap}
	default:
		r.interval = .8*r.interval + .2*gap
		r.count++
	}
	r.last, r.port = e.TS, e.SPort
	b.cadence[key] = r
	minimum := [3]int{12, 9, 7}[level(s)]
	if r.count < minimum {
		return false
	}
	if r.count == minimum {
		mark(e, 70, "Regular reconnects to one address", fmt.Sprintf("%s made %d connections about %.0f seconds apart to the same address on TCP port %d. Some apps poll for updates. Malware can also check in on a schedule. Check whether this app and destination are expected.", e.Program, r.count, r.interval/1000, e.Port))
		e.Signature = reconnect
	}
	return true
}

func evictOldestSpread(m map[string]*localSpread) {
	oldest := int64(math.MaxInt64)
	key := ""
	for k, v := range m {
		if v.start < oldest {
			oldest = v.start
			key = k
		}
	}
	delete(m, key)
}
func evictOldestRhythms(m map[string]rhythm) {
	times := make([]int64, 0, len(m))
	for _, r := range m {
		times = append(times, r.last)
	}
	slices.Sort(times)
	cutoff := times[len(times)/8]
	for k, r := range m {
		if r.last <= cutoff {
			delete(m, k)
		}
	}
}
