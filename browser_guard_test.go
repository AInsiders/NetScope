package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestBrowserThreatBoundaries(t *testing.T) {
	a := testMonitor(t, Options{})
	for _, x := range []struct{ name, choice string }{
		{"parent.example.invalid", "threat"}, {"study.parent.example.invalid", "safe"},
		{"other.invalid", "threat"}, {"router.lan", "threat"},
		{"fritz.box", "threat"}, {"co.uk", "threat"}, {"198.51.100.30", "threat"},
	} {
		if err := a.editDecision("", x.name, x.choice, "", 0); err != nil {
			t.Fatal(err)
		}
	}
	now := a.network.Load().Updated.Add(73 * time.Hour)
	p := a.planSites(true, now)
	if p.Key == "" || p.Listed != 0 || p.Personal != 2 || a.planSites(false, now).Key != "" {
		t.Fatal("unexpected browser scope", p.siteSummary)
	}
	b, err := p.batches()
	if err != nil || len(b.Feed) != 0 || len(b.Manual) != 2 || len(b.Manual[1].Except) != 1 || b.Manual[1].Except[0] != "study.parent.example.invalid" {
		t.Fatal("unexpected batch", b, err)
	}
	if a.planSites(true, a.network.Load().Updated).Listed < 800000 {
		t.Fatal("current feed missing")
	}
	for _, name := range []string{"localhost", "routerlogin.net", "co.uk", "router.asus.com", "bad.local", "risk-check.netscope.invalid", "hidden.fritz.box", "example.localhost"} {
		if browserSite(name) {
			t.Fatal("protected hostname", name)
		}
	}
	w := httptest.NewRecorder()
	h := syncHello{Sites: p.Key, RequestSites: true, Nonce: randomKey()}
	key := randomKey()
	serveSites(w, key, h, p)
	hash := sha256.Sum256(w.Body.Bytes())
	if w.Code != 200 || w.Header().Get("X-NetScope-Proof") != familyMAC(key, "sites-v1\n"+h.Nonce+"\n"+h.Sites+"\n"+hex.EncodeToString(hash[:])) {
		t.Fatal("site list proof")
	}
	d := a.decisions["domain other.invalid"]
	if err = a.editDecision(d.Key, "", "safe", "", d.TS); err != nil {
		t.Fatal(err)
	}
	updated := a.planSites(true, now)
	w = httptest.NewRecorder()
	serveSites(w, key, h, updated)
	if w.Code != 409 || updated.Key == h.Sites || updated.Personal != 1 || strings.Contains(w.Body.String(), d.Key) {
		t.Fatal("outdated list served")
	}
}

func TestSignedSiteScopeAndInterleavedSync(t *testing.T) {
	a := testMonitor(t, Options{})
	a.opt.Live = true
	if _, err := a.familyAction(familyInput{Action: "setup", NewPIN: "451359"}); err != nil {
		t.Fatal(err)
	}
	h := a.handler("private")
	callSync := func(v syncHello) int {
		raw, _ := json.Marshal(v)
		return call(h, "POST", "/api/family/sync", string(raw), nil).Code
	}
	first := syncHello{TS: time.Now().UnixMilli(), Nonce: randomKey()}
	first.MAC = familyMAC(a.family.saved.Pair, first.text())
	modified := first
	modified.RequestSites = true
	modified.Sites = randomKey()
	if callSync(modified) != 403 {
		t.Fatal("ordinary request repurposed")
	}
	if callSync(first) != 200 {
		t.Fatal("signed sync failed")
	}
	second := syncHello{TS: time.Now().UnixMilli(), Nonce: randomKey()}
	second.MAC = familyMAC(a.family.saved.Pair, second.text())
	if callSync(second) != 200 || callSync(first) != 403 {
		t.Fatal("interleaved replay accepted")
	}
}
