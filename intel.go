package main

import (
	"errors"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"netscope/threatdb"
)

type LibraryInfo struct {
	threatdb.Manifest
	Updated    int64  `json:"updated"`
	Fresh      bool   `json:"fresh"`
	SampleHash string `json:"sampleHash"`
	SampleHost string `json:"sampleHost"`
}

func (a *App) currentList(n *threatdb.Network, now time.Time) bool {
	return n != nil && n.Fresh(now) && (a.desktop == nil || n.Updated.UnixMilli() >= a.desktop.listFloor.Load())
}

func (a *App) libraryInfo() LibraryInfo {
	n := a.network.Load()
	info := a.library.Info
	info.Checksums = nil
	info.Domains, info.Addresses = n.Domains(), n.Addresses()
	return LibraryInfo{info, n.Updated.UnixMilli(), a.currentList(n, time.Now()), threatdb.TestDigest, threatdb.TestDomain}
}

type Lookup struct {
	Assessment *threatdb.FileAssessment `json:"assessment,omitempty"`
	Key        string                   `json:"key"`
	Found      bool                     `json:"found"`
	Title      string                   `json:"title"`
	Source     string                   `json:"source"`
	Detail     string                   `json:"detail"`
	Choice     string                   `json:"choice"`
	Test       bool                     `json:"test"`
}

func (a *App) checkSummary(target string, shape []float64) (Lookup, error) {
	result, err := a.checkTarget(target)
	if err != nil || shape == nil {
		return result, err
	}
	if !strings.HasPrefix(result.Key, "sha256 ") {
		return Lookup{}, errors.New("a Windows file summary needs a SHA-256 fingerprint")
	}
	// An exact match must never be downgraded by the statistical check.
	cfg := a.settings()
	if result.Found || !cfg.AI {
		return result, nil
	}
	result.Assessment, err = a.library.AssessWindowsFile(shape, cfg.Sensitivity == "high")
	return result, err
}

func (a *App) checkTarget(raw string) (Lookup, error) {
	key, err := canonicalTarget(raw)
	if err != nil {
		return Lookup{}, err
	}
	kind, v, _ := strings.Cut(key, " ")
	a.mu.RLock()
	choice := a.decisions[key].Choice
	a.mu.RUnlock()
	result := Lookup{Key: key, Choice: choice}
	n := a.network.Load()
	switch kind {
	case "sha256":
		if f, ok := a.library.FindFile(v); ok {
			result.Found, result.Test = true, f.Test
			result.Title, result.Detail = fileDescription(f)
			result.Source = "EMBER2024"
			if f.Source != "" {
				result.Source = f.Source
			}
		}
	case "domain":
		if host, ok := n.FindDomain(v); ok {
			result.Found = true
			result.Test = host == threatdb.TestDomain
			result.Title = "Listed domain"
			result.Source = "HaGeZi TIF"
			result.Detail = "Matched a domain or its subdomain in the network threat list."
		}
	case "ip":
		if n.HasIP(netip.MustParseAddr(v)) {
			result.Found = true
			result.Title = "Listed IP address"
			result.Source = "HaGeZi TIF"
			result.Detail = "This address appears in the IP threat list. IP assignments and use can change."
		}
	default:
		return result, errors.New("unknown indicator type")
	}
	if result.Test {
		result.Source = "NetScope self-test"
		result.Title = "Harmless test match"
		result.Detail = "This reserved example verifies the detection path. It cannot trigger a block."
	} else if a.feed[v] && !result.Found {
		result.Found = true
		result.Source = "Local indicators"
		result.Title = "Local indicator match"
		result.Detail = "This entry is in the additional list supplied at startup."
	} else if !result.Found {
		result.Title = "No match in this snapshot"
		result.Detail = "A missing entry does not establish safety. New and modified threats can have different fingerprints."
	}
	return result, nil
}
func fileDescription(f threatdb.File) (string, string) {
	if f.Test {
		return "Harmless test fingerprint", "This local test checks the same SHA-256 lookup path used for downloaded files and IDS file metadata."
	}
	if f.Source == "ESET" {
		return "Published file indicator", "Exact SHA-256 match in ESET research (" + strings.Join(f.Reports, ", ") + "). A report may include tools with legitimate uses. Keep the file closed and verify it with your antivirus. This match alone cannot block a connection."
	}
	title := "Known malware fingerprint"
	for _, tag := range f.Tags {
		if tag == "ransom" {
			title = "Ransomware-tagged file fingerprint"
			break
		}
	}
	if f.Family != "" {
		title += " · " + f.Family
	}
	detail := "Exact SHA-256 match in EMBER2024 · " + f.Platform
	if len(f.Tags) > 0 {
		detail += " · " + strings.Join(f.Tags, ", ")
	}
	if strings.HasPrefix(title, "Ransomware") {
		return title, detail + ". Keep the file closed. If files are unexpectedly changing or a ransom note appears, isolate the affected device and contact your support team."
	}
	return title, detail + ". Keep the file closed and verify it with your antivirus."
}

var cveID = regexp.MustCompile(`(?i)\bCVE-[0-9]{4}-[0-9]{4,10}\b`)

type blockSignal struct {
	key       string
	reason    string
	immediate bool
}

func isDNS(e Event) bool {
	dns := func(p int) bool { return p == 53 || p == 853 || p == 5353 }
	return dns(e.Port) || dns(e.SPort) || dns(e.DPort) || e.Protocol == "DNS"
}
func (a *App) seenIndicator(e Event) bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.decisionFor(e).Choice != "" || a.feed[e.Remote] || a.feed[e.Domain] {
		return true
	}
	if !a.sys.Config.Intel {
		return false
	}
	if _, ok := a.library.FindFile(e.FileHash); ok {
		return true
	}
	n := a.network.Load()
	if _, ok := n.FindDomain(e.Domain); ok {
		return true
	}
	ip, _ := netip.ParseAddr(e.Remote)
	return n.HasIP(ip)
}

// inspect attaches independently visible evidence. A reference to a CVE
// enriches an IDS event but cannot produce a firewall candidate by itself.
// Caller holds a.mu. No DNS requests, content retrieval or network calls.
func (a *App) inspect(e *Event, packet bool) blockSignal {
	n := a.network.Load()
	match := ""
	title := ""
	details := ""
	score := 0
	candidate := blockSignal{}
	ip, ipErr := netip.ParseAddr(e.Remote)
	ipListed := a.sys.Config.Intel && ipErr == nil && n.HasIP(ip)
	if a.sys.Config.Intel {
		if f, ok := a.library.FindFile(e.FileHash); ok {
			title, details = fileDescription(f)
			match, score = "sha256", 99
			if f.Test {
				match, score = "test", 60
			} else if f.Source == "ESET" {
				score = 80
			} else if e.Origin == "Suricata" {
				candidate = blockSignal{"sha256 " + e.FileHash, "IDS file hash matched EMBER2024", true}
			}
		} else if host, ok := n.FindDomain(e.Domain); ok {
			match, title, score = "domain", "Listed threat domain", 95
			details = "HaGeZi TIF matched this hostname or a parent domain."
			if host == threatdb.TestDomain {
				match, title, score, details = "test", "Harmless domain test", 60, "A reserved test name verified the network lookup."
			} else if isDNS(*e) {
				details += " Only a DNS name was visible. The resolver is excluded from blocking."
			} else if e.Direction == "outbound" && a.currentList(n, time.Now()) {
				candidate = blockSignal{"domain " + e.Domain, "Listed destination hostname", ipListed}
			}
			if ipListed {
				details += " The peer address is listed as well."
			}
		} else if ipListed {
			match, title, score = "ip", "Listed threat address", 95
			details = "This address matches the HaGeZi TIF IP list. Shared and reassigned addresses can produce false alarms."
			if a.currentList(n, time.Now()) {
				candidate = blockSignal{"ip " + e.Remote, "Repeated connections with a listed IP", false}
			}
		}
		if (match == "ip" || match == "domain") && !a.currentList(n, time.Now()) {
			details += " This network list is stale. Review only."
		}
		if !packet && (e.Origin == "Snort" || e.Origin == "Suricata") {
			ids := cveID.FindAllString(e.Title+" "+e.Detail, 8)
			for _, id := range ids {
				if record, ok := a.library.CVEs[strings.ToUpper(id)]; ok {
					if match == "" {
						match = "cve"
					}
					details = strings.TrimSpace(details + " CISA KEV lists " + record.ID + " for " + record.Vendor + " " + record.Product + ". Check the affected version and vendor updates.")
					if record.Ransomware {
						details += " CISA reports its use in ransomware campaigns. This alert alone does not prove encryption or infection."
					}
					break
				}
			}
		}
	}
	if match != "test" && e.Remote != "" && a.feed[e.Remote] {
		if match == "" {
			title, score, details = "Known threat address", 99, "The peer matches a local IP threat indicator."
		}
		candidate = blockSignal{"ip " + e.Remote, "Local IP indicator", true}
	} else if match != "test" && e.Domain != "" && a.feed[e.Domain] {
		if match == "" {
			title, score, details = "Known threat domain", 96, "The hostname matches a local indicator. DNS resolvers are excluded from automatic blocking."
		}
		if e.Direction == "outbound" {
			candidate = blockSignal{"domain " + e.Domain, "Local hostname indicator", true}
		}
	}
	if match != "" {
		e.Match, e.Evidence = match, details
	}
	if score > 0 {
		if packet || e.Origin == "Downloads" || e.Severity == "" {
			if packet {
				e.Origin = "Indicators"
			}
			mark(e, score, title, details)
		} else if score > e.Score && match != "test" {
			e.Score = score
			if score >= 90 {
				e.Severity = "critical"
			}
		}
	}
	return candidate
}
