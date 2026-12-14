package main

import (
	"archive/zip"
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestFamilyScheduleAndExceptions(t *testing.T) {
	a := testMonitor(t, Options{})
	result, err := a.familyAction(familyInput{Action: "unlock", PIN: samplePIN})
	if err != nil {
		t.Fatal(err)
	}
	p := result.Policy
	p.Enabled = true
	p.Scheduled = true
	p.Allow = []string{"docs.games.invalid", "LIBRARY.EXAMPLE."}
	p.Deny = []string{"Games.invalid", "games.invalid"}
	p.Categories = []string{"social", "games", "video", "adult", "gambling"}
	p.Windows = []familyWindow{{Days: []int{1, 3}, Start: "20:30", End: "07:00"}, {Days: []int{5}, Start: "10:00", End: "15:00"}}
	for _, q := range []struct {
		site    string
		day     int
		at      string
		blocked bool
	}{
		{"games.invalid", 1, "20:29", false}, {"games.invalid", 1, "20:30", true},
		{"games.invalid", 2, "06:59", true}, {"games.invalid", 2, "07:00", false},
		{"www.docs.games.invalid", 3, "21:30", false}, {"notgames.invalid", 1, "21:30", false},
		{"games.invalid", 5, "14:59", true}, {"games.invalid", 5, "15:00", false},
		{"www.youtube.com", 1, "23:45", true}, {"roblox.com", 2, "07:10", false},
		{"learn.example.invalid", 2, "00:01", false},
	} {
		report, err := a.familyAction(familyInput{Action: "test", Session: result.Session, Policy: p, Site: q.site, Day: q.day, At: q.at})
		if err != nil || report.Blocked != q.blocked {
			t.Fatal("schedule decision", q, err, report.Explanation)
		}
	}
	save := familyInput{Action: "save", Session: result.Session, Policy: p}
	if r, err := a.familyAction(save); err != nil || !slices.Equal(r.Policy.Deny, []string{"games.invalid"}) || r.Policy.Version != 2 {
		t.Fatal("policy save", err)
	}
	if _, err := a.familyAction(save); err == nil {
		t.Fatal("stale policy wrote over new settings")
	}
	if a.report().Decisions != 0 || len(a.decisions) > 0 || len(a.blocks) > 0 || a.system().Samples != 0 {
		t.Fatal("family decisions affected malware detection")
	}
	if _, err = a.familyAction(familyInput{Action: "lock", Session: result.Session}); err != nil {
		t.Fatal(err)
	}
	save.Policy.Version = 2
	if _, err = a.familyAction(save); err == nil {
		t.Fatal("lock failed")
	}
	for _, v := range []string{"127.0.0.1", "https://example.invalid", "*.invalid", ".invalid", "co.uk", "localhost", "a..b", "https://example.invalid/test", "example.org:443", "\n.", "192.0.2.1"} {
		if _, err = familyDomain(v); err == nil {
			t.Fatal("invalid website accepted", v)
		}
	}
}
func TestPINAccessAndPersistence(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "family.sqlite")
	db, err := openStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	a, err := newApp(db, Options{})
	if err != nil {
		t.Fatal(err)
	}
	a.opt.Live = true // Use a private session with no live collector or network.
	if a.familyStatus().Configured {
		t.Fatal("unexpected PIN")
	}
	if _, err = a.familyAction(familyInput{Action: "setup", NewPIN: "1234"}); err == nil {
		t.Fatal("short PIN")
	}
	in := familyInput{Action: "setup", NewPIN: "82346198"}
	r, err := a.familyAction(in)
	if err != nil || len(r.Session) != 64 {
		t.Fatal(err)
	}
	if _, err = a.familyAction(in); err == nil {
		t.Fatal("PIN overwrite")
	}
	if _, err = a.familyAction(familyInput{Action: "save", Session: "", Policy: defaultFamily()}); err == nil {
		t.Fatal("unlocked policy without credential")
	}
	p := r.Policy
	p.Categories = []string{"social"}
	p.Enabled = true
	if _, err = a.familyAction(familyInput{Action: "save", Session: r.Session, Policy: p}); err != nil {
		t.Fatal(err)
	}
	var b []byte
	if err = db.QueryRow("SELECT value FROM prefs WHERE key='family-v1'").Scan(&b); err != nil || bytes.Contains(b, []byte(in.NewPIN)) || bytes.Contains(b, []byte(r.Session)) {
		t.Fatal("PIN or session persisted as plain text", err)
	}
	db.Close()
	db, err = openStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	a, err = newApp(db, Options{})
	if err != nil {
		t.Fatal(err)
	}
	a.opt.Live = true
	if err = a.initFamily(); err != nil {
		t.Fatal(err)
	}
	if a.family.authorized(r.Session, time.Now().UnixMilli()) || !a.familyStatus().Configured || !a.familyStatus().Enabled {
		t.Fatal("unexpected parent state after restart")
	}
	r, err = a.familyAction(familyInput{Action: "unlock", PIN: in.NewPIN})
	if err != nil || !slices.Equal(r.Policy.Categories, []string{"social"}) {
		t.Fatal("PIN login or profile restore failed", err)
	}
	newer, err := a.familyAction(familyInput{Action: "pin", Session: r.Session, NewPIN: "05512344"})
	if err != nil || newer.Session == r.Session {
		t.Fatal("session not replaced", err)
	}
	a.family.expiry = time.Now().UnixMilli() - 1
	if _, err := a.familyAction(familyInput{Action: "save", Session: newer.Session, Policy: r.Policy}); err == nil {
		t.Fatal("expired credentials")
	}
	for i := 0; i < maxPinAttempts; i++ {
		if _, err = a.familyAction(familyInput{Action: "unlock", PIN: "12987654"}); err == nil {
			t.Fatal("incorrect PIN accepted")
		}
	}
	if _, err = a.familyAction(familyInput{Action: "unlock", PIN: "05512344"}); err == nil || a.familyStatus().LockedUntil <= time.Now().UnixMilli() {
		t.Fatal("no cooldown")
	}
}
func TestCompanionSeparation(t *testing.T) {
	a := testMonitor(t, Options{})
	h := a.handler("session")
	if code := call(h, "POST", "/api/family/bundle", "{}", nil).Code; code == 200 {
		t.Fatal("demo download allowed")
	}
	a.opt.Live = true
	r, err := a.familyAction(familyInput{Action: "setup", NewPIN: "7204751"})
	if err != nil {
		t.Fatal(err)
	}
	buf, err := a.familyBundle("127.0.0.1:7331", r.Session)
	if err != nil {
		t.Fatal(err)
	}
	archive, err := zip.NewReader(bytes.NewReader(buf), int64(len(buf)))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"manifest.json", "worker.js", "pair.json", "rules/social.json", "rules/games.json", "rules/adult.json", "rules/gambling.json", "rules/video.json", "lists/NOTICE.txt"} {
		f, err := archive.Open(name)
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(f)
		f.Close()
		if err != nil || len(b) == 0 || bytes.Contains(b, []byte(r.Session)) || bytes.Contains(b, a.family.saved.Verifier) {
			t.Fatal("invalid extension package", name, err)
		}
		if name == "manifest.json" && (bytes.Contains(b, []byte("history")) || bytes.Contains(b, []byte("all_urls")) || !bytes.Contains(b, []byte("127.0.0.1"))) {
			t.Fatal("extension is overprivileged")
		}
	}
	adjust := func(r *http.Request) {
		r.Header.Del("Authorization")
		r.Header.Del("X-NetScope")
		r.Header.Set("Origin", "chrome-extension://abcdefghijklmnopabcdefghijklmnop")
	}
	data := syncHello{Nonce: randomKey(), TS: time.Now().UnixMilli()}
	post := func() int {
		b, _ := json.Marshal(data)
		return call(h, "POST", "/api/family/sync", string(b), adjust).Code
	}
	if post() != 403 {
		t.Fatal("accepted unsigned companion")
	}
	data.MAC = familyMAC(a.family.saved.Pair, data.text())
	if post() != 200 || post() != 403 {
		t.Fatal("pair authentication or replay protection")
	}
	if code := call(h, "GET", "/api/system", "", adjust).Code; code != 403 {
		t.Fatal("companion granted dashboard access")
	}
	if _, err = a.familyBundle("example.invalid:7331", r.Session); err == nil {
		t.Fatal("nonlocal extension endpoint")
	}
}

// Test-only server for tests/companion.py. It has no live monitor, automatic
// update worker, real firewall, real profile, driver or filesystem watcher.
func TestCompanionLoopback(t *testing.T) {
	if os.Getenv("NETSCOPE_COMPANION_TEST") != "1" {
		t.Skip("requires isolated browser harness")
	}
	a := testMonitor(t, Options{})
	a.opt.Live = true
	a.sys.Demo = false
	a.sys.Firewall = false
	a.sys.Config.AutoBlock = false
	a.sys.Protection = ""
	// Keep the browser fixture repeatable for archived builds. Only the
	// test process controls this copy's freshness window.
	current := *a.network.Load()
	current.Updated = time.Now().Add(-time.Hour)
	a.network.Store(&current)
	key := randomKey()
	srv := httptest.NewServer(a.handler(key))
	defer srv.Close()
	fmt.Println("FamilyTest", srv.URL+"/#key="+key)
	if !strings.HasPrefix(srv.URL, "http://127.0.0.1:") {
		t.Fatal("unexpected bind")
	}
	reader := bufio.NewScanner(os.Stdin)
	for reader.Scan() {
		if reader.Text() != "stale" {
			break
		}
		stale := current
		stale.Updated = time.Now().Add(-90 * time.Hour)
		a.network.Store(&stale)
		fmt.Println("fixture expired")
	}
}
