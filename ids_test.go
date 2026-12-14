package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSnort3RecordedOutput(t *testing.T) {
	a := testMonitor(t, Options{})
	data, err := os.ReadFile("examples/snort3.ndjson")
	if err != nil {
		t.Fatal(err)
	}
	e, err := a.parseAlert(data, time.Now())
	if err != nil || e.Src != "192.0.2.25" || e.Dst != "192.0.2.53" || e.Port != 53 || e.SPort != 55040 || e.Protocol != "DNS" || e.Title != "NetScope offline DNS check" || e.Signature != "1:1001001:1" || e.Verdict != "flagged" {
		t.Fatalf("Snort fixture mismatch: %+v %v", e, err)
	}
}
func TestIDSFormatsAndPriorities(t *testing.T) {
	a := testMonitor(t, Options{})
	clock := time.Date(2026, 1, 1, 4, 0, 0, 0, time.Local)
	snort := `{"timestamp":"12/31-22:47:05.123456","proto":"TCP","src_ap":"203.0.113.4:45000","dst_ap":"192.168.1.24:443","rule":"1:7005:2","action":"would_drop","priority":1}`
	event, err := a.parseAlert([]byte(snort), clock)
	if err != nil || event.Verdict != "flagged" || event.Direction != "inbound" || event.Severity != "critical" || event.Signature != "1:7005:2" || time.UnixMilli(event.TS).Year() != 2025 {
		t.Fatalf("unexpected Snort record: %+v (%v)", event, err)
	}
	fast := `01/01-00:00:00.012345 [**] [1:10011:2] Example alert [**] [Classification: Local] [Priority: 2] {TCP} 192.168.1.24:52001 -> 198.51.100.45:443`
	event, err = a.parseAlert([]byte(fast), clock)
	if err != nil || event.Origin != "Snort" || event.Direction != "outbound" || event.Title != "Example alert" || event.Score != 80 {
		t.Fatalf("unexpected fast alert: %+v (%v)", event, err)
	}
	eve := `{"timestamp":"2026-01-01T00:45:10.123456+0000","event_type":"alert","src_ip":"2001:db8::1","src_port":1900,"dest_ip":"fd00::25","dest_port":443,"proto":"TCP","alert":{"gid":1,"signature_id":199,"rev":4,"signature":"Example","severity":2,"action":"blocked"}}`
	event, err = a.parseAlert([]byte(eve), clock)
	if err != nil || event.Origin != "Suricata" || event.Signature != "1:199:4" || event.Verdict != "blocked" || event.Direction != "inbound" {
		t.Fatalf("unexpected Suricata record: %+v (%v)", event, err)
	}
	for _, line := range []string{"", `{"event_type":"dns"}`} {
		if _, err = a.parseAlert([]byte(line), clock); !errors.Is(err, errSkip) {
			t.Fatal("non-alert parsed as IDS", err)
		}
	}
	for _, line := range []string{"{", "abc", `{"rule":"x","src_ap":"invalid","dst_ap":"bad"}`, strings.Repeat("y", 300000)} {
		if _, err = a.parseAlert([]byte(line), clock); err == nil {
			t.Fatal("accepted invalid data")
		}
	}
}
func TestImportDoesNotEnforce(t *testing.T) {
	a := testMonitor(t, Options{})
	b := []byte(`{"proto":"TCP","src_ap":"203.0.113.4:45000","dst_ap":"192.168.1.24:443","rule":"1:7005:2","action":"would_drop","priority":1}` + "\n")
	input := append(append(append([]byte{}, b...), b...), []byte("not JSON\n{\"event_type\":\"dns\"}\n")...)
	stats, err := a.readAlerts(input, false)
	if err != nil || stats.Added != 2 || stats.Invalid != 1 || stats.Skipped != 1 || len(a.blocks) > 0 {
		t.Fatalf("import failed %+v %v", stats, err)
	}
}
func TestTailIgnoresHistoryAndHandlesPartialLines(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sample.log")
	if err := os.WriteFile(path, checkAlerts, 0600); err != nil {
		t.Fatal(err)
	}
	a := testMonitor(t, Options{IDSLog: path})
	ctx, cancel := context.WithCancel(context.Background())
	end := make(chan error, 1)
	go func() { end <- a.tail(ctx) }()
	defer func() {
		cancel()
		if err := <-end; err != nil {
			t.Error(err)
		}
	}()
	until := func(test func() bool) {
		t.Helper()
		for stop := time.Now().Add(5 * time.Second); time.Now().Before(stop); {
			if test() {
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
		t.Fatal("timed out waiting for IDS input")
	}
	until(func() bool { return strings.Contains(a.system().IDS.Message, "end of the log") })
	num := func() int {
		var n int
		if err := a.db.QueryRow("SELECT count(*) FROM events").Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if num() != 0 {
		t.Fatal("historical file triggered events")
	}
	emit := func(chunk []byte) {
		f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0600)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if _, err = f.Write(chunk); err != nil {
			t.Fatal(err)
		}
	}
	emit(checkAlerts[:42])
	time.Sleep(600 * time.Millisecond)
	if num() != 0 || a.invalid.Load() > 0 {
		t.Fatal("processed an incomplete line")
	}
	emit(checkAlerts[42:])
	until(func() bool { return num() == 2 })
	if err := os.WriteFile(path, checkAlerts, 0600); err != nil {
		t.Fatal(err)
	}
	until(func() bool { return num() == 4 })
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal("watcher prevented log rotation", err)
	}
	if err := os.WriteFile(path, checkAlerts, 0600); err != nil {
		t.Fatal(err)
	}
	until(func() bool { return num() == 6 })
}

// Set these two variables to exercise an installed Snort 3 exclusively on the
// bundled PCAP. Ordinary builds run the recorded-output test without Snort.
func TestOfflineSnortIntegration(t *testing.T) {
	bin, config := os.Getenv("NETSCOPE_TEST_SNORT"), os.Getenv("NETSCOPE_TEST_SNORT_CONFIG")
	if bin == "" || config == "" {
		t.Skip("optional Snort 3 binary and config not set")
	}
	opt := Options{Pcap: "examples/offline.pcap", Snort: bin, SnortConfig: config, SnortRules: "examples/offline.rules"}
	if err := parseList(&opt, "192.0.2.25,2001:db8::25", ""); err != nil {
		t.Fatal(err)
	}
	a := testMonitor(t, opt)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := a.replay(ctx); err != nil {
		t.Fatal(err)
	}
	if err := a.runSnort(ctx); err != nil {
		t.Fatal(err)
	}
	var ts int64
	if err := a.db.QueryRow("SELECT ts FROM events WHERE origin='Snort' AND signature='1:1001001:1' AND title='NetScope offline DNS check'").Scan(&ts); err != nil {
		t.Fatal(err)
	}
	var packetTime int64
	if err := a.db.QueryRow("SELECT ts FROM events WHERE iface='PCAP' AND sport=55040").Scan(&packetTime); err != nil || ts != packetTime {
		t.Fatal("Snort event and packet timestamp differ", ts, packetTime, err)
	}
	if a.system().Firewall || len(a.blocks) != 0 || a.system().IDS.State != "complete" {
		t.Fatal("unexpected replay state")
	}
}

func TestLogSelectionIsSessionScoped(t *testing.T) {
	a := testMonitor(t, Options{Pcap: "offline"})
	called := false
	if _, err := a.chooseLog(func() (string, error) { called = true; return "", nil }); err == nil || called {
		t.Fatal("file picker available in replay")
	}
	a.sys.CanChooseLog = true
	if connected, err := a.chooseLog(func() (string, error) { return "", nil }); err != nil || connected || !a.system().CanChooseLog {
		t.Fatal("cancel changed the configuration")
	}
	path := filepath.Join(t.TempDir(), "alert.ids")
	if err := os.WriteFile(path, checkAlerts, 0600); err != nil {
		t.Fatal(err)
	}
	if connected, err := a.chooseLog(func() (string, error) { return path, nil }); err != nil || !connected {
		t.Fatal(err)
	}
	if !a.settings().IDS || a.system().CanChooseLog || a.system().IDSInput != path {
		t.Fatal("new source not selected")
	}
	b, err := newApp(a.db, Options{Pcap: "offline"})
	if err != nil || b.system().IDSInput != "" || b.settings().IDS {
		t.Fatal("path persisted across restart", err)
	}
}
