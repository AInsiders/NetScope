package main

import (
	"context"
	"fmt"
	"math"
	"math/rand/v2"
	"netscope/threatdb"
	"time"
)

const demoIP = "192.168.1.24"

type samplePeer struct {
	ip, domain string
	Place
}

var peers = []samplePeer{
	{"142.250.191.14", "www.google.com", Place{"US", "Mountain View", 37.39, -122.08}},
	{"104.18.32.47", "cdn.example.org", Place{"US", "Ashburn", 39.04, -77.49}},
	{"151.101.1.69", "assets.example.com", Place{"GB", "London", 51.51, -.13}},
	{"13.107.42.14", "office.com", Place{"NL", "Amsterdam", 52.37, 4.9}},
	{"203.0.113.201", "", Place{"RU", "Moscow", 55.75, 37.62}},
	{"52.219.170.14", "storage.example.net", Place{"DE", "Frankfurt", 50.11, 8.68}},
	{"1.1.1.1", "one.one.one.one", Place{"AU", "Sydney", -33.87, 151.21}},
	{"8.8.8.8", "dns.google", Place{"US", "Dallas", 32.78, -96.8}},
	{"20.42.73.26", "updates.example.org", Place{"CA", "Toronto", 43.65, -79.38}},
	{"198.51.100.86", "", Place{"CN", "Beijing", 39.9, 116.4}},
	{"54.250.12.8", "edge.example.net", Place{"JP", "Tokyo", 35.68, 139.69}},
	{"13.228.18.107", "media.example.com", Place{"SG", "Singapore", 1.35, 103.8}},
	{"18.229.41.145", "relay.example.org", Place{"BR", "São Paulo", -23.55, -46.63}},
	{"15.206.112.15", "api.example.net", Place{"IN", "Mumbai", 19.08, 72.88}},
	{"192.0.2.47", "", Place{"NG", "Lagos", 6.52, 3.38}},
	{"13.244.72.28", "data.example.com", Place{"ZA", "Cape Town", -33.92, 18.42}},
	{"34.94.12.101", "cache.example.org", Place{"US", "Los Angeles", 34.05, -118.24}},
	{"34.76.91.5", "connect.example.net", Place{"FR", "Paris", 48.86, 2.35}},
}
var normal = []int{0, 1, 2, 0, 3, 5, 6, 7, 8, 10, 11, 12, 13, 15, 16, 17, 1, 2, 0, 3, 5, 7, 8, 10}
var denied = []int{4, 9, 14}
var flaggedPeers = []string{"203.0.113.222", "198.51.100.141", "192.0.2.81"}

// Demo records use documentation-only addresses for every suspicious peer.
// Location, volume, and verdicts are illustrative, never external IP reputation.
func sample(ts, idx int64, scale float64, config Settings) Event {
	r := rand.New(rand.NewPCG(uint64(idx), 37))
	p := peers[normal[r.IntN(len(normal))]]
	dir := "inbound"
	if idx%3 == 1 || idx%7 == 2 {
		dir = "outbound"
	}
	tcp := "TCP"
	port := 443
	size := int64(r.IntN(998000) + 450)
	proto := "HTTPS"
	var title, domain, detail, sig, severity, review string
	score := 0
	verdict, origin := "allowed", "Capture"
	switch idx % 11 {
	case 0, 6:
		proto = "TCP"
		port = 8080
	case 1, 8:
		proto = "DNS"
		port = 53
		tcp = "UDP"
		size = int64(r.IntN(346) + 54)
		p = peers[6+r.IntN(2)]
		if config.DNS {
			domain = peers[normal[r.IntN(len(normal))]].domain
		}
	case 2:
		proto = "UDP"
		tcp = "UDP"
		port = 3478
		size /= 7
	case 4:
		proto = "TLS"
		port = 443
	case 7:
		proto = "QUIC"
		tcp = "UDP"
		size = int64(r.IntN(2600000) + 24000)
	}
	// Reserve one record per direction for the interval byte totals. Alert
	// and policy events stay independent, even during a burst.
	slot := idx % 10
	blocked := slot == 3 || slot == 8 && r.Float64() < .76 || slot == 6 && r.Float64() < .36 || slot == 5 && r.Float64() < .16
	warning := slot >= 2 && (idx%83 == 42 || r.Float64() < .032)
	if blocked || warning {
		index := r.IntN(len(denied))
		p = peers[denied[index]]
		domain = ""
		dir = "inbound"
		size = int64(60 + r.IntN(824))
		origin = "Firewall"
		verdict = "blocked"
		proto = "TCP"
		port = []int{22, 3389, 8080, 445}[r.IntN(4)]
		tcp = "TCP"
		title = "Block rule match"
		detail = "A simulated firewall rule denied this connection."
		if warning {
			p.ip = flaggedPeers[index]
			verdict = "flagged"
			orig := idx % 5
			if orig == 0 || orig == 3 {
				origin = "Snort"
				severity = "critical"
				score = 94
				title = "Suspicious inbound connection"
				sig = "1:1000021:1"
				detail = "The sample Snort rule matched inbound traffic to a restricted service."
				if orig == 3 {
					title = "Repeated remote access attempts"
					sig = "1:1000045:2"
					port = 3389
					severity = "high"
					score = 86
				}
			} else {
				origin = "AI"
				severity = "high"
				score = 83
				verdict = "flagged"
				switch orig {
				case 1:
					title = "Possible phishing domain"
					domain = "verify-account-login.example"
					dir = "outbound"
					proto = "HTTPS"
					port = 443
					detail = "A new destination contains multiple account prompts and differs from the usual sign-in domains."
				case 2:
					title = "Unusual outbound volume"
					dir = "outbound"
					proto = "TLS"
					port = 443
					size = 3250048
					detail = "An unfamiliar peer received 4.7 times the typical transfer volume for this service."
				case 4:
					title = "Unfamiliar service"
					port = 8443
					score = 62
					severity = "medium"
					detail = "The peer and destination port have not appeared in the learned activity for this device."
				}
			}
			if origin == "Snort" && !config.IDS || origin == "AI" && !config.AI || domain != "" && (!config.Phishing || !config.DNS) {
				origin = "Capture"
				severity = ""
				title = ""
				detail = ""
				score = 0
				sig = ""
				verdict = "allowed"
			}
		}
	} else if idx%10 < 2 {
		// Background transfers give the aggregate Mbps graph a changing contour.
		if idx%10 == 0 {
			dir = "inbound"
		} else {
			dir = "outbound"
		}
		proto = "HTTPS"
		tcp = "TCP"
		port = 443
		domain = ""
		p = peers[[]int{0, 1, 2, 5, 8, 10, 12}[r.IntN(7)]]
		i := float64(idx / 10)
		if scale > 1 {
			i *= scale
		}
		v := 25 + 5*math.Sin(i*.145) + 3*math.Sin(i*.57) + 4*math.Cos(i*.325) + r.Float64()*8
		for _, spike := range []struct{ period, delay, height, spread float64 }{{31, 5, 17, 2.2}, {47, 14, 19, 3.1}, {22, 19, 9, 2.5}} {
			v += spike.height * math.Exp(-math.Pow((math.Mod(i, spike.period)-spike.delay)/spike.spread, 2))
		}
		if dir == "outbound" {
			v = 9 + 2.6*math.Sin(i*.29) + 2*math.Cos(i*.45) + r.Float64()*5 +
				10*math.Exp(-math.Pow((math.Mod(i, 24)-7)/2.8, 2)) + 8*math.Exp(-math.Pow((math.Mod(i, 37)-21)/1.9, 2))
		}
		if dir == "inbound" {
			v *= 1 + .10*math.Sin(i*.017)
		} else {
			v *= 1 + .10*math.Cos(i*.019)
		}
		size = int64(v * 3750000 * scale)
	}
	if !config.DNS {
		domain = ""
	}
	high := 45000 + r.IntN(20000)
	sport, dport := port, high
	if (blocked || warning) && dir == "inbound" {
		sport, dport = high, port
	}
	src, dst := p.ip, demoIP
	if dir == "outbound" {
		src, dst = dst, src
		sport, dport = high, port
	}
	e := Event{TS: ts, Direction: dir, Src: src, Dst: dst, SPort: sport, DPort: dport, Port: port, Protocol: proto, Transport: tcp,
		Bytes: size, Packets: max(1, size/1200), Verdict: verdict, Origin: origin, Domain: domain, Severity: severity, Review: review,
		Score: score, Title: title, Detail: detail, Signature: sig, Interface: "eth0", Place: p.Place}
	e.derive()
	return e
}
func (a *App) seed() error {
	s := a.settings()
	now := time.Now().UnixMilli()
	events := make([]Event, 0, 10000)
	for _, unit := range []struct{ from, to, step int64 }{{48 * 3600, 7200, 30}, {7200, 0, 3}} {
		for index := (now/1000-unit.from)/unit.step + 1; index <= (now/1000-unit.to)/unit.step; index++ {
			ts := index * unit.step * 1000
			e := sample(ts, index, float64(unit.step)/3, s)
			if e.Severity != "" && now-ts > 540000 {
				e.Review = "reviewed"
			}
			if e.Origin == "Capture" {
				a.model.observe(e)
			}
			a.model.Policy.recommend(&e)
			events = append(events, e)
		}
	}
	if err := saveEvents(a.db, events); err != nil {
		return err
	}
	for _, i := range denied {
		ip := peers[i].ip
		r := Rule{ip, "block", "Sample firewall policy", now - int64(6+i)*3600000, "Simulation"}
		a.rules[ip] = r
		if _, err := a.db.Exec("INSERT INTO rules VALUES (?,?,?,?,?)", r.IP, r.Action, r.Reason, r.Created, r.Source); err != nil {
			return err
		}
	}
	a.audit(fmt.Sprintf("Started simulation · %d sample records", len(events)))
	return nil
}
func (a *App) simulate(ctx context.Context) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	last := time.Now().UnixMilli() / 3000
	for {
		select {
		case <-ctx.Done():
			return
		case t := <-tick.C:
			idx := t.UnixMilli() / 3000
			if idx == last {
				continue
			}
			last = idx
			s := a.settings()
			if !s.Capture {
				continue
			}
			e := sample(idx*3000, idx, 1, s)
			a.mu.RLock()
			label := a.labels[contextKey(e)].Choice
			a.mu.RUnlock()
			if e.Origin == "Firewall" || (e.Origin == "AI" && label != "") {
				e.Origin, e.Verdict = "Capture", "allowed"
				e.Severity, e.Review, e.Title, e.Detail, e.Score = "", "", "", "", 0
			}
			// Synthetic inputs use the same label, priority and rule path as
			// real events. Demo instances have no operating system backend.
			if err := a.ingest([]Event{e}, true); err != nil {
				a.storageError(err)
			}
		}
	}
}

// A repeatable, network-free scenario for the demo. The caller cannot supply
// addresses, rules, paths, payloads or sensor fields.
func (a *App) simulationDrill() ([]Event, error) {
	if !a.system().Demo || a.firewall != nil || a.guard != nil {
		return nil, fmt.Errorf("the protection drill is available only in the simulated demo")
	}
	now := time.Now().UnixMilli()
	e := Event{TS: now - 1000, Src: demoIP, Dst: "192.0.2.91", SPort: 51010, DPort: 443, Direction: "outbound", Transport: "TCP", Protocol: "HTTPS", Origin: "Snort", Interface: "Simulation", Signature: "1:1000007:1"}
	mark(&e, 96, "Protection drill · simulated critical alert", "This harmless exercise uses reserved documentation addresses. Two matching TCP alerts test temporary protection.")
	next := e
	next.TS = now
	next.SPort++
	events := []Event{e, next, {TS: now, Src: demoIP, Dst: "192.0.2.53", SPort: 51012, DPort: 53, Direction: "outbound", Transport: "UDP", Protocol: "DNS", Origin: "Capture", Interface: "Simulation", Domain: threatdb.TestDomain}}
	if err := a.ingest(events, true); err != nil {
		return nil, err
	}
	a.audit("Protection drill · reserved sample addresses · simulation only")
	return events, nil
}
