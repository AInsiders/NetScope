package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"netscope/threatdb"

	"golang.org/x/net/publicsuffix"
)

// The optional browser companion receives site rules only. It never sends a
// visited hostname or grants NetScope permission to inspect browser tabs.
// The compiled list changes when the host list, freshness or a manual domain
// decision changes. A normal heartbeat contains just its short description.
type siteSummary struct {
	Key      string `json:"key"`
	Until    int64  `json:"until"`
	Listed   int    `json:"listed"`
	Personal int    `json:"personal"`
}
type sitePlan struct {
	siteSummary
	source *threatdb.Network
	allow  map[string]bool
	deny   []string
}

func browserSite(name string) bool {
	// Avoid propagating manual entries for public suffixes and local names
	// into a wildcard rule that could cover a local management interface.
	if name == threatdb.TestDomain || !threatdb.ValidName(name) {
		return false
	}
	if suffix, _ := publicsuffix.PublicSuffix(name); suffix == name {
		return false
	}
	for _, local := range []string{"localhost", "local", "internal", "home.arpa", "home", "lan", "fritz.box", "routerlogin.net", "routerlogin.com", "tplinkwifi.net", "router.asus.com"} {
		if inDomain(name, local) {
			return false
		}
	}
	return true
}

func (a *App) planSites(enabled bool, now time.Time) sitePlan {
	var plan sitePlan
	if !enabled {
		return plan
	}
	hash := sha256.New()
	fmt.Fprintln(hash, "web-policy-v1")
	a.mu.RLock()
	n := a.network.Load()
	var decisions []string
	for key, d := range a.decisions {
		if strings.HasPrefix(key, "domain ") && (d.Choice == "safe" || d.Choice == "threat") {
			decisions = append(decisions, d.Choice+" "+key[len("domain "):])
		}
	}
	a.mu.RUnlock()
	if n != nil && n.Fresh(now) {
		plan.source = n
		plan.Listed = n.Domains()
		plan.Until = n.Updated.Add(72 * time.Hour).UnixMilli()
		fmt.Fprintln(hash, plan.Until, plan.Listed)
	}
	slices.Sort(decisions)
	plan.allow = map[string]bool{}
	for _, line := range decisions {
		kind, name, _ := strings.Cut(line, " ")
		if !browserSite(name) {
			continue
		}
		if normal, err := familyDomain(name); err != nil || normal != name {
			continue
		}
		fmt.Fprintln(hash, line)
		if kind == "safe" {
			plan.allow[name] = true
		} else {
			plan.deny = append(plan.deny, name)
		}
	}
	plan.Personal = len(plan.deny)
	if plan.Listed+plan.Personal > 0 {
		plan.Key = hex.EncodeToString(hash.Sum(nil))
	}
	return plan
}

// A hostname exception is scoped to the matching block group. It cannot
// bypass a parental rule or create a broad system/browser allow permission.
// Separately listed descendants still have their own independent block.
type siteBatch struct {
	Names  []string `json:"names"`
	Except []string `json:"except,omitempty"`
}
type sitePayload struct {
	Manual []siteBatch `json:"manual"`
	Feed   []siteBatch `json:"feed"`
}

func (p sitePlan) batches() (sitePayload, error) {
	out := sitePayload{Manual: []siteBatch{}, Feed: []siteBatch{}}
	exceptions := map[string][]string{}
	for host := range p.allow {
		for _, parent, ok := strings.Cut(host, "."); ok && strings.Contains(parent, "."); _, parent, ok = strings.Cut(parent, ".") {
			exceptions[parent] = append(exceptions[parent], host)
		}
	}
	for _, group := range exceptions {
		slices.Sort(group)
	}
	include := func(to *[]siteBatch, name string) {
		if p.allow[name] || !browserSite(name) {
			return
		}
		if exceptions[name] != nil {
			*to = append(*to, siteBatch{Names: []string{name}, Except: exceptions[name]})
			return
		}
		n := len(*to)
		if n == 0 || len((*to)[n-1].Names) >= 400 || len((*to)[n-1].Except) > 0 {
			*to = append(*to, siteBatch{Names: make([]string, 0, 400)})
			n++
		}
		b := &(*to)[n-1]
		b.Names = append(b.Names, name)
	}
	for _, name := range p.deny {
		include(&out.Manual, name)
	}
	if p.source != nil {
		for name := range p.source.EachDomain {
			include(&out.Feed, name)
		}
	}
	if len(out.Manual)+len(out.Feed) > 29998 {
		return sitePayload{}, errors.New("too many distinct browser exceptions")
	}
	return out, nil
}

func serveSites(w http.ResponseWriter, key string, hello syncHello, p sitePlan) {
	if p.Key == "" || hello.Sites != p.Key {
		reject(w, 409, errors.New("web protection settings changed"))
		return
	}
	out, err := p.batches()
	if err != nil {
		reject(w, 400, err)
		return
	}
	data, err := json.Marshal(out)
	if err != nil || len(data) > 96<<20 {
		reject(w, 500, errors.New("browser site list exceeds local capacity"))
		return
	}
	digest := sha256.Sum256(data)
	proof := "sites-v1\n" + hello.Nonce + "\n" + p.Key + "\n" + hex.EncodeToString(digest[:])
	w.Header().Set("X-NetScope-Proof", familyMAC(key, proof))
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(200)
	_, _ = w.Write(data)
}
