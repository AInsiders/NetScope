package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"netscope/threatdb"
)

type simulatedTransport func(*http.Request) (*http.Response, error)

func (t simulatedTransport) RoundTrip(r *http.Request) (*http.Response, error) { return t(r) }

func localFeed(t *testing.T, filename string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("threatdb", "data", filename))
	if err != nil {
		t.Fatal(err)
	}
	b, err = threatdb.Inflate(b, threatdb.MaxDomainsBytes)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestLibraryEventAndFileEvidence(t *testing.T) {
	a := testMonitor(t, Options{})
	file, err := os.Open(filepath.Join("threatdb", "data", "files.bin"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	var digest [32]byte
	if _, err = io.ReadFull(file, digest[:]); err != nil {
		t.Fatal(err)
	}
	hash := hex.EncodeToString(digest[:])
	if lookup, err := a.checkTarget(hash); err != nil || !lookup.Found || lookup.Test || lookup.Source != "EMBER2024" {
		t.Fatal("unrecognized genuine index entry")
	}
	line := fmt.Sprintf(`{"event_type":"fileinfo","timestamp":%q,"proto":"TCP","src_ip":%q,"dest_ip":"192.0.2.71","src_port":54001,"dest_port":443,"fileinfo":{"sha256":%q}}`, time.Now().Format(time.RFC3339Nano), demoIP, strings.ToUpper(hash))
	if r, err := a.readAlerts([]byte(line), false); err != nil || r.Added != 1 || len(a.blocks) > 0 {
		t.Fatal("imported file hash handling", r, err)
	}
	var title string
	if err = a.db.QueryRow("SELECT title FROM events WHERE matched='sha256' AND sha256=? AND review='pending'", hash).Scan(&title); err != nil || !strings.Contains(title, "malware") {
		t.Fatal("hash evidence missing", err)
	}
	if r, err := a.readAlerts([]byte(line), true); err != nil || r.Added != 1 || len(a.blocks) != 1 {
		t.Fatal("live IDS metadata", r, err)
	}
	applyNext(t, a)
	if a.system().ActiveAuto != 1 {
		t.Fatal("observed malicious transfer not contained in simulation")
	}
	if err = a.editDecision("", hash, "safe", "Checked", 0); err != nil || a.system().ActiveAuto != 0 {
		t.Fatal("whitelist failed to release", err)
	}
}

func TestFullListUpdateAndRollback(t *testing.T) {
	a := testMonitor(t, Options{})
	// Start from a simulated monitor. Swap in an in-memory response for both
	// official endpoints. The test never opens a socket, driver or OS firewall.
	a.opt.Autopilot = true
	a.opt.Live = true
	a.sys.Config.Refresh = true
	domains := localFeed(t, "tif.txt.gz")
	ips := localFeed(t, "tif-ips.txt.gz")
	original := a.network.Load()
	stamp := original.Updated.Add(8 * time.Hour)
	line := "# Last modified: " + stamp.Format("02 Jan 2006 15:04 UTC")
	start := bytes.Index(domains, []byte("# Last modified: "))
	end := bytes.IndexByte(domains[start:], '\n') + start
	domains = bytes.Replace(domains, domains[start:end], []byte(line), 1)
	// Generate a safe fixture in the same format as the actual feed. The
	// documentation-only endpoint avoids testing with any listed live peer.
	start = bytes.Index(domains, []byte("\n*.")) + 1
	end = bytes.IndexByte(domains[start:], '\n') + start
	domains = bytes.Replace(domains, domains[start:end], []byte("*.netscope-test.invalid"), 1)
	ips = bytes.Replace(ips, ips[:bytes.IndexByte(ips, '\n')], []byte("198.51.100.10"), 1)
	calls := 0
	client := &http.Client{Transport: simulatedTransport(func(r *http.Request) (*http.Response, error) {
		if r.Body != nil || r.URL.RawQuery != "" || r.Method != "GET" || r.Header.Get("Authorization") != "" {
			t.Fatal("unexpected data in update")
		}
		var payload []byte
		switch r.URL.String() {
		case domainsURL:
			payload = domains
		case addressesURL:
			payload = ips
		default:
			t.Fatal("unapproved origin")
		}
		calls++
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(payload)), ContentLength: int64(len(payload))}, nil
	})}
	if err := a.refreshFeeds(context.Background(), client, stamp); err != nil || calls != 2 {
		t.Fatal("update failed", err)
	}
	if a.network.Load() == original || a.network.Load().Updated != stamp {
		t.Fatal("update not activated")
	}
	ev := normalFlow()
	ev.Domain = "sub.netscope-test.invalid"
	list := []Event{ev}
	if err := a.ingest(list, false); err != nil || list[0].Match != "domain" || list[0].Severity != "critical" {
		t.Fatal("real-time domain matching")
	}
	ev.Domain = ""
	list = []Event{ev}
	if err := a.ingest(list, false); err != nil || list[0].Match != "ip" {
		t.Fatal("real-time IP matching")
	}
	active := a.network.Load()
	ips = []byte("not a list")
	if err := a.refreshFeeds(context.Background(), client, stamp); err == nil || a.network.Load() != active {
		t.Fatal("bad list replaced valid state")
	}
	if _, err := fetchList(context.Background(), client, "https://example.invalid", 100); err == nil {
		t.Fatal("accepted arbitrary update endpoint")
	}
	a.network.Store(original)
	a.loadFeeds(&a.sys)
	if stamp.Before(time.Now().Add(time.Hour)) && a.network.Load().Updated != stamp {
		t.Fatal("cached feed was not restored")
	}
	if _, err := a.db.Exec("UPDATE network_cache SET addresses=X'00'"); err != nil {
		t.Fatal(err)
	}
	a.network.Store(original)
	a.loadFeeds(&a.sys)
	if a.network.Load() != original || a.sys.FeedStatus.State != "error" {
		t.Fatal("bad cache should keep embedded lists")
	}
}
