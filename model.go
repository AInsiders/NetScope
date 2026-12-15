package main

import (
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// The novelty detector learns distributions of log flow volume and frequency for
// each service and peer. Analyst feedback also trains a small logistic classifier.
// Scores are for prioritization, not probabilities of compromise.
type Profile struct {
	VolumeN  int64   `json:"volumeN"`
	N        int64   `json:"n"`
	Mean     float64 `json:"mean"`
	Variance float64 `json:"var"`
	Last     int64   `json:"last"`
}

func (p *Profile) add(x float64, ts int64, measured bool) {
	p.N++
	p.Last = max(p.Last, ts)
	// A connection from a driverless TCP snapshot has no per-flow volume.
	// Count its occurrence without introducing an artificial zero into the distribution.
	if !measured {
		return
	}
	p.VolumeN++
	rate := math.Max(.025, 1/float64(p.VolumeN))
	delta := x - p.Mean
	p.Mean += rate * delta
	p.Variance = (1 - rate) * (p.Variance + rate*delta*delta)
}
func (p Profile) deviation(x float64) float64 {
	if p.VolumeN < 20 {
		return 0
	}
	return (x - p.Mean) / math.Sqrt(math.Max(p.Variance, .55))
}

type Model struct {
	privateSalt []byte
	Policy      Policy                 `json:"policy"`
	Preferences map[string]*Preference `json:"preferences"`
	Samples     int64                  `json:"samples"`
	Services    map[string]Profile     `json:"services"`
	Peers       map[string]Profile     `json:"peers"`
	Weights     map[string]float64     `json:"weights"`
	Reviews     int64                  `json:"reviews"`
	fan         map[string]*burst
	lastPrune   int64
	History     continuity `json:"history"`
	Replaced    int64      `json:"replaced"`
	Coaching    coaching   `json:"coaching"`
	minutes     [roleCount]minuteFlow
	behaviors   behaviorWindows
}

type burst struct {
	begin int64
	ports map[int]bool
}

func newModel() *Model {
	return &Model{Preferences: map[string]*Preference{}, Services: map[string]Profile{}, Peers: map[string]Profile{}, Weights: map[string]float64{}, fan: map[string]*burst{}}
}

func serviceKey(e Event) string {
	service := e.Direction + " " + e.Transport + "/" + strconv.Itoa(e.Port)
	if e.Program != "" {
		service += " · " + strings.ToLower(e.Program)
	}
	return service
}
func contextKey(e Event) string {
	if e.FileHash != "" {
		return "sha256 " + strings.ToLower(e.FileHash)
	}
	if e.Domain != "" {
		return "domain " + strings.ToLower(e.Domain)
	}
	return e.Remote + " · " + serviceKey(e)
}
func features(e Event) []string {
	if e.Direction == "local" {
		return []string{"file:" + e.FileHash, "intel:" + e.Match}
	}
	list := []string{"peer:" + e.Remote, "service:" + serviceKey(e), "dir:" + e.Direction, "protocol:" + e.Protocol}
	if e.Match != "" {
		list = append(list, "intel:"+e.Match)
	}
	if e.FileHash != "" {
		list = append(list, "file:"+e.FileHash)
	}
	if e.Program != "" {
		list = append(list, "app:"+strings.ToLower(e.Program))
	}
	if e.Domain != "" {
		list = append(list, "host:"+e.Domain)
		// Do not label a shared DNS resolver as dangerous based on a single query.
		if e.Port == 53 {
			list[0] = "name:" + e.Domain
		}
	}
	if patternIndex(e) >= 0 {
		list = append(list, "behavior:"+e.Signature)
	}
	return list
}
func (m *Model) probability(e Event) float64 {
	var z float64
	for _, f := range features(e) {
		z += m.Weights[f]
	}
	return 1 / (1 + math.Exp(-z))
}
func (m *Model) train(e Event, choice string) {
	y := 0.0
	if choice == "threat" {
		y = 1
	}
	m.refreshWeights()
	diff := y - m.probability(e)
	for _, f := range features(e) {
		rate := .14
		if strings.HasPrefix(f, "peer:") || strings.HasPrefix(f, "host:") || strings.HasPrefix(f, "name:") {
			rate = .9
		}
		m.Weights[f] = math.Max(-3, math.Min(3, m.Weights[f]*.998+rate*diff))
	}
	m.Reviews++
}
func (m *Model) observe(e Event) {
	s := m.bucket(serviceKey(e))
	p := m.Services[s]
	value := math.Log1p(float64(e.Bytes))
	p.add(value, e.TS, e.Packets > 0)
	m.keep(m.Services, s, p, serviceWorkingSet)
	k := m.bucket(contextKey(e))
	peer := m.Peers[k]
	peer.add(value, e.TS, e.Packets > 0)
	m.keep(m.Peers, k, peer, peerWorkingSet)
	m.History.Counts[serviceRole(e)]++
	m.Samples++
}

func (m *Model) prune(before int64) {
	for k, v := range m.Peers {
		if v.Last < before {
			delete(m.Peers, k)
			m.History.Retired++
		}
	}
	for k, v := range m.Services {
		if v.Last < before {
			delete(m.Services, k)
			m.History.Retired++
		}
	}
}

var lure = regexp.MustCompile(`(?i)(login|verify|auth|secure|billing|password|confirm|account|signin|wallet|support|reset)`)
var brand = regexp.MustCompile(`(?i)(m[i1]cr[o0]s[o0]ft|paypa[l1]|app[l1]e|g[o0]{2}g[l1]e|[o0]ff[i1]ce365|amaz[o0]n|[o0]ut[l1][o0]{2}k|dr[o0]pb[o0]x)`)
var official = []string{"microsoft.com", "live.com", "microsoftonline.com", "paypal.com", "apple.com", "icloud.com", "google.com", "amazon.com", "office.com", "office365.com", "outlook.com", "dropbox.com"}

func inDomain(host, domain string) bool { return host == domain || strings.HasSuffix(host, "."+domain) }

func phishingHint(host string) string {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if len(host) < 5 {
		return ""
	}
	for _, d := range official {
		if inDomain(host, d) {
			return ""
		}
	}
	if strings.Contains(host, "xn--") && lure.MatchString(host) {
		return "An internationalized name contains a sign-in or payment prompt."
	}
	if brand.MatchString(host) && lure.MatchString(host) {
		return "A brand-like name and an account prompt appear outside the usual service domains."
	}
	if len(lure.FindAllString(host, -1)) >= 2 && (strings.Count(host, "-") >= 2 || strings.Count(host, ".") >= 4) {
		return "Several account prompts appear in an unusually structured hostname."
	}
	return ""
}

func mark(e *Event, score int, title, detail string) {
	e.Score = min(score, 100)
	e.Title = title
	e.Detail = detail
	e.Verdict = "flagged"
	e.Review = "pending"
	switch {
	case score >= 90:
		e.Severity = "critical"
	case score >= 75:
		e.Severity = "high"
	case score >= 55:
		e.Severity = "medium"
	default:
		e.Severity = "low"
	}
}

func (m *Model) assess(e *Event, s Settings, choice string) {
	e.Origin = "AI"
	if choice == "threat" {
		mark(e, 97, "Previously confirmed threat", "A reviewer marked this same peer and service or hostname as a threat.")
		return
	}
	if choice == "safe" {
		if s.Learning {
			m.observe(*e)
		}
		e.Origin = "Capture"
		return
	}
	if e.Domain != "" && s.Phishing {
		if reason := phishingHint(e.Domain); reason != "" {
			mark(e, 83, "Possible phishing domain", reason+" Verify the domain before signing in. A name alone is inconclusive.")
			return
		}
	}
	// Short rolling windows track new destination port bursts independently of
	// baseline updates, so a burst cannot silently become a new normal.
	if e.TS-m.lastPrune > 60_000 {
		for k, b := range m.fan {
			if e.TS-b.begin > 60_000 {
				delete(m.fan, k)
			}
		}
		m.lastPrune = e.TS
	}
	if e.Direction == "inbound" && !e.udpReply && e.DPort > 0 && e.DPort < 32768 {
		b := m.fan[e.Remote]
		if b == nil || e.TS-b.begin > 60_000 {
			b = &burst{e.TS, map[int]bool{}}
			if len(m.fan) < 10000 {
				m.fan[e.Remote] = b
			}
		}
		if len(b.ports) < 256 {
			b.ports[e.DPort] = true
		}
		if len(b.ports) >= map[string]int{"low": 28, "balanced": 16, "high": 10}[s.Sensitivity] {
			e.Signature = portSweep
			mark(e, 81, "Unusual port activity", fmt.Sprintf("This peer contacted %d distinct local service ports within one minute.", len(b.ports)))
			return
		}
	}
	// Keep soft behavior evidence independent of learned novelty. Repeated
	// signals do not become normal samples or silence other sensor sources.
	suspect := m.behavior(e, s)
	if e.Severity != "" {
		return
	}
	if m.rateSignal(e, s, serviceRole(*e)) {
		suspect = true
	}
	if e.Severity != "" {
		return
	}
	baseline := *e
	if e.udpReply {
		// Compare replies to the preceding outbound service. Ephemeral
		// local receive ports should not fill the service baseline.
		baseline.Direction = "outbound"
		baseline.Port = e.SPort
	}
	peer := m.Peers[m.bucket(contextKey(baseline))]
	service := m.Services[m.bucket(serviceKey(baseline))]
	x := math.Log1p(float64(e.Bytes))
	z := math.Max(peer.deviation(x), service.deviation(x))
	score := 0
	reasons := []string{}
	if m.Samples >= 64 {
		if peer.N == 0 {
			score += 18
			reasons = append(reasons, "No previous traffic for this peer and service or domain.")
		}
		if service.N == 0 {
			// Windows socket observations contain no payload or transfer volume.
			// Novelty alone must not flood the ordinary review queue.
			if len(m.privateSalt) > 0 && e.Origin == "AI" && e.Packets == 0 && baseline.Direction == "outbound" {
				score += 22
			} else {
				score += 32
			}
			reasons = append(reasons, "This service or application and service combination is new for the device.")
		}
		if peer.N > 0 && e.TS-peer.Last > 7*24*time.Hour.Milliseconds() {
			score += 14
			reasons = append(reasons, "This peer has been inactive for over a week.")
		}
		if z > 3.2 && e.Bytes > 32768 {
			score += min(78, int(z*13))
			reasons = append(reasons, fmt.Sprintf("Transfer volume is %.1f standard deviations above the learned log-volume baseline.", z))
		}
		if e.Direction == "outbound" && peer.N == 0 && e.Bytes > 2_000_000 {
			score += 38
			reasons = append(reasons, "A new destination received more than 2 MB in one interval.")
		}
	}
	delta := int(math.Round((m.probability(*e) - .5) * 55))
	if delta >= 8 {
		reasons = append(reasons, "Similar traffic was marked as threatening.")
	}
	score += delta
	threshold := map[string]int{"low": 74, "balanced": 50, "high": 36}[s.Sensitivity]
	if score >= threshold {
		title := "Unusual traffic pattern"
		if len(m.privateSalt) > 0 && e.Transport == "TCP" && e.Direction == "inbound" && service.N == 0 {
			title = "Unfamiliar incoming TCP service"
			reasons = append(reasons, "Check whether you expect this application to receive connections on this port.")
		}
		mark(e, min(94, score+10), title, strings.Join(reasons, " "))
		return
	}
	e.Score = max(score, 0)
	e.Origin = "Capture"
	if s.Learning && !e.udpReply && !suspect && !e.TimeInferred {
		m.observe(*e)
	}
}
