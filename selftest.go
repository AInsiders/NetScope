package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"netscope/threatdb"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/gopacket/gopacket/pcapgo"
)

//go:embed examples/offline.pcap
var fixture []byte

//go:embed examples/alerts.ndjson
var checkAlerts []byte

//go:embed examples/indicator-check.ndjson
var checkIntel []byte

//go:embed examples/test-fingerprint.txt
var checkFile []byte

type CheckResult struct {
	Platform string   `json:"platform"`
	Time     string   `json:"time"`
	Passed   []string `json:"passed"`
	Failure  string   `json:"failure,omitempty"`
}

func selfTest() (r CheckResult) {
	r.Platform = runtime.GOOS + "/" + runtime.GOARCH
	r.Time = time.Now().UTC().Format(time.RFC3339)
	r.Passed = []string{}
	if err := runChecks(&r); err != nil {
		r.Failure = err.Error()
	}
	return r
}
func runChecks(result *CheckResult) error {
	pass := func(name string) { result.Passed = append(result.Passed, name) }
	// No network listener, system rules, live capture, driver initialization or
	// user database. Exercise the same processing and HTTP handlers in memory.
	db, err := openStore(":memory:")
	if err != nil {
		return err
	}
	defer db.Close()
	a, err := newApp(db, Options{})
	if err != nil {
		return err
	}
	if a.firewall != nil || !a.sys.Demo {
		return fmt.Errorf("expected a sandboxed test monitor")
	}
	a.sys.Config.AutoBlock = false
	pass("Isolated SQLite event log")
	if a.guard != nil || !a.library.VerifySearch() || fmt.Sprintf("%x", sha256.Sum256(checkFile)) != threatdb.TestDigest {
		return fmt.Errorf("failed threat index integrity check")
	}
	info := a.library.Info
	pass(fmt.Sprintf("Embedded threat database · %d file hashes, %d domains and %d addresses", info.Files, info.Domains, info.Addresses))
	a.locals = map[netip.Addr]bool{netip.MustParseAddr("192.0.2.25"): true, netip.MustParseAddr("2001:db8::25"): true}
	reader, err := pcapgo.NewReader(bytes.NewReader(fixture))
	if err != nil {
		return err
	}
	m := flows{}
	in, out := 0, 0
	for {
		buf, ci, err := reader.ReadPacketData()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		e, ok := a.packet(buf, reader.LinkType(), ci.Length, "Offline", ci.Timestamp.UnixMilli())
		if !ok {
			return fmt.Errorf("sample packet could not be decoded")
		}
		if e.Direction == "outbound" {
			out++
		} else {
			in++
		}
		m.add(e)
	}
	if in != 43 || out != 43 {
		return fmt.Errorf("expected 43 inbound and 43 outbound packets. Got %d and %d", in, out)
	}
	if err = a.flush(m, false); err != nil {
		return err
	}
	pass("IPv4 and IPv6 decoding · 43 inbound and 43 outbound")
	if a.system().Samples < 64 {
		return fmt.Errorf("baseline did not train on the fixture")
	}
	pass("Local traffic baseline and novelty scoring")
	at := time.Now().UnixMilli()
	f, err := makeFilter(url.Values{"window": {"0"}, "direction": {"outbound"}, "src": {"192.0.2.0/24"}, "ports": {"53,443"}, "q": {"verify-account-login"}}, at)
	if err != nil {
		return err
	}
	p, err := queryPage(context.Background(), db, f, 10, 0, at)
	if err != nil {
		return err
	}
	if len(p.Events) != 1 || p.Events[0].Title != "Possible phishing domain" || p.Events[0].Advice != "prioritize" {
		return fmt.Errorf("test domain failed the detection or filtering check")
	}
	pass("Hostname risk, port and CIDR filters")
	if err = a.review(p.Events[0].ID, "threat"); err != nil {
		return err
	}
	if err = a.updateSettings([]byte(`{"sensitivity":"high"}`)); err != nil {
		return err
	}
	reopened, err := newApp(db, Options{})
	if err != nil {
		return err
	}
	report := reopened.report()
	if report.Correct != 1 || report.Decisions != 1 || len(report.Preferences) != 1 || report.Preferences[0].Value != "high" {
		return fmt.Errorf("learned state failed the save and reload check")
	}
	pass("Review reward and preference learning after reload")
	imp, err := a.readAlerts(checkAlerts, false)
	if err != nil {
		return err
	}
	if imp.Added != 2 || len(a.blocks) > 0 {
		return fmt.Errorf("failed IDS import isolation check")
	}
	pass("Snort JSON and Suricata EVE import")
	verified, err := a.readAlerts(checkIntel, false)
	if err != nil || verified.Added != 2 || len(a.blocks) != 0 {
		return fmt.Errorf("automatic IDS metadata checks failed")
	}
	var count int
	if err = a.db.QueryRow("SELECT COUNT(*) FROM events WHERE matched='test' AND review='pending'").Scan(&count); err != nil || count != 2 {
		return fmt.Errorf("test indicators did not appear in the queue")
	}
	pass("Harmless file fingerprint and visible DNS indicator detection")
	a.locals[netip.MustParseAddr(demoIP)] = true
	a.sys.Config.AutoBlock = true
	drill, err := a.simulationDrill()
	if err != nil || len(a.blocks) != 1 {
		return fmt.Errorf("isolated automatic protection scenario failed")
	}
	a.applyBlock(<-a.blocks)
	if a.system().ActiveAuto != 1 || a.firewall != nil || a.guard != nil {
		return fmt.Errorf("simulation unexpectedly left isolation")
	}
	pass("Automatic TCP rule simulation · no OS changes")
	before := a.report().Decisions
	if err = a.review(drill[0].ID, "threat"); err != nil {
		return err
	}
	d := a.decisions[contextKey(drill[0])]
	if err = a.editDecision(d.Key, "", "safe", "", d.TS); err != nil {
		return err
	}
	if a.report().Decisions != before+1 || a.system().ActiveAuto != 0 || a.system().Whitelist != 1 {
		return fmt.Errorf("failed to adjust reward or release the simulated rule")
	}
	if _, err = a.simulationDrill(); err != nil || len(a.blocks) > 0 {
		return fmt.Errorf("whitelist veto failed")
	}
	pass("Blacklist correction, replacement reward and whitelist release")
	if err = a.changeRule("203.0.113.1", "block", "Offline self-test", "Simulation"); err != nil {
		return err
	}
	if err = a.changeRule("203.0.113.1", "remove", "", "Simulation"); err != nil {
		return err
	}
	if a.system().Blocked != 0 {
		return fmt.Errorf("simulated block was not removed")
	}
	pass("Simulated block and removal · no OS firewall access")
	for _, path := range []string{"/", "/api/overview", "/api/learning", "/api/family", "/api/dependencies", "/api/library", "/api/lists", "/api/events?window=0&limit=3"} {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:7331"+path, nil)
		req.RemoteAddr = "127.0.0.1:8086"
		rec := httptest.NewRecorder()
		req.Header.Set("Authorization", "Bearer selftest")
		a.handler("selftest").ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || rec.Body.Len() < 20 {
			return fmt.Errorf("dashboard check failed at %s (%d)", path, rec.Code)
		}
		if path == "/" && !strings.Contains(rec.Body.String(), "/assets/") {
			return fmt.Errorf("dashboard assets missing. Rebuild the web app")
		}
	}
	pass("Bundled dashboard and authenticated local API")
	policy := defaultFamily()
	policy.Enabled, policy.Scheduled = true, true
	policy.Categories = []string{"games"}
	policy.Deny = []string{"family.invalid"}
	policy.Allow = []string{"study.family.invalid"}
	if len(a.family.groups) != 5 {
		return fmt.Errorf("incomplete family categories")
	}
	for _, sample := range []struct {
		host, at string
		block    bool
	}{
		{"family.invalid", "01:00", true}, {"study.family.invalid", "01:00", false}, {"family.invalid", "12:00", false},
	} {
		got, _ := policy.checkSite(sample.host, 1, sample.at, a.family.groups)
		if got != sample.block {
			return fmt.Errorf("family schedule mismatch")
		}
	}
	pass("Five website categories, family exceptions and overnight schedule")
	// These synthetic router actions never read a local gateway or open a socket.
	ctx := context.Background()
	v := a.homeData(ctx)
	if !a.lan.demo || len(v.Users) != 6 || v.Network == "" || !v.Ready {
		return fmt.Errorf("home network practice data unavailable")
	}
	request := homeInput{Action: "pause", Network: v.Network, IP: "192.168.1.18", MAC: "02:00:56:97:12:18"}
	if _, err = a.homeAction(ctx, request); err == nil {
		return fmt.Errorf("unconfirmed device change")
	}
	request.Confirm = true
	for _, state := range []struct{ action, access string }{{"pause", "paused"}, {"resume", "allowed"}} {
		request.Action = state.action
		after, err := a.homeAction(ctx, request)
		if err != nil {
			return err
		}
		changed := false
		for _, peer := range after.Users {
			if peer.MAC == request.MAC && peer.Access == state.access {
				changed = true
			}
			if peer.MAC != request.MAC && peer.Access == "paused" {
				return fmt.Errorf("other client affected")
			}
		}
		if !changed {
			return fmt.Errorf("practice device state mismatch")
		}
	}
	pass("Guided router setup · simulated device pause and resume")
	return nil
}
func (r CheckResult) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "NetScope offline self-test\r\n%s  %s\r\n\r\n", r.Platform, r.Time)
	for _, s := range r.Passed {
		fmt.Fprintf(&b, "PASS  %s\r\n", s)
	}
	if r.Failure != "" {
		fmt.Fprintf(&b, "FAIL  %s\r\n", r.Failure)
	} else {
		fmt.Fprintf(&b, "\r\nAll %d checks passed.\r\n", len(r.Passed))
	}
	b.WriteString("\r\nThese checks used embedded samples. They did not connect to a network, open a capture driver, or change firewall, DNS, routing or adapter settings.\r\n")
	return b.String()
}
func offlineChecks(save, view bool) error {
	r := selfTest()
	if err := writeReport("self-test.txt", r.String(), save, view); err != nil {
		return err
	}
	if r.Failure != "" {
		return fmt.Errorf("self-test failed: %s", r.Failure)
	}
	return nil
}
func writeReport(filename, text string, save, view bool) error {
	fmt.Print(text)
	if !save && !view {
		return nil
	}
	dir, err := os.UserCacheDir()
	if err != nil {
		return err
	}
	dir = filepath.Join(dir, "NetScope")
	if err = os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	path := filepath.Join(dir, filename)
	f, err := os.CreateTemp(dir, "report-*.txt")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.WriteString(text)
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return err
	}
	fmt.Println(path)
	if view {
		if runtime.GOOS == "windows" {
			return exec.Command(filepath.Join(os.Getenv("SystemRoot"), "System32", "notepad.exe"), path).Start()
		}
		return launchLocal(path)
	}
	return nil
}
