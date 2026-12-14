package main

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

func TestSystemCheck(t *testing.T) {
	root := t.TempDir()
	opt := Options{Snort: filepath.Join(root, "absent"), WatchDir: root}
	opt.Live = true
	r := dependencies(opt, true)
	text, err := r.report()
	if err != nil || !strings.Contains(text, "[Optional] Snort sensor") || !strings.Contains(text, "[Detected] Download checks") || strings.Contains(text, root) || !strings.Contains(text, "[Verified] Threat database") {
		t.Fatalf("%s %v", text, err)
	}
	r.add("Test", "Failed", "expected")
	if _, err := r.report(); err == nil {
		t.Fatal("required errors must fail")
	}
}
func TestDemoRequirementsStayGeneric(t *testing.T) {
	m := testMonitor(t, Options{})
	w := call(m.handler(""), "GET", "/api/dependencies", "", nil)
	var r prerequisites
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &r) != nil || r.Platform != "Windows and Linux x64" {
		t.Fatal(w.Body.String())
	}
	for _, n := range r.Items {
		if n.State == "Detected" || n.State == "Check" {
			t.Fatal("demo probed system state")
		}
	}
}

func TestMigratedLearningPreservesExistingAndTrainsAdditionalFeatures(t *testing.T) {
	var a arm
	if err := json.Unmarshal([]byte("{\"n\":2,\"rewards\":[0.5],\"inverse\":[[0.2]]}"), &a); err != nil {
		t.Fatal(err)
	}
	if a.N != 2 || a.B[0] != .5 || a.Inv[0][0] != .2 || a.Inv[dim-1][dim-1] != 1.0/3 {
		t.Fatal("migration did not preserve history and initialize the new dimension")
	}
	var sample vector
	sample[dim-1] = 1
	v := a.value(sample)
	a.update(sample, 1)
	if a.value(sample) <= v {
		t.Fatal("migrated policy could not learn")
	}
}
func TestAutoNeverUsesManualBackend(t *testing.T) {
	a := testMonitor(t, Options{})
	fw := &pretendFirewall{}
	a.firewall = fw
	if err := a.changeRule("192.0.2.31", "block", "test", "Automatic"); err != nil || len(fw.applied) != 0 || len(a.rules) != 0 {
		t.Fatal("unexpected persistent rule")
	}
}

func TestStoredProfileMigrationAndReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "existing profile.sqlite")
	db, err := openStore(path)
	if err != nil {
		t.Fatal(err)
	}
	e := normalFlow()
	e.Program = "sample.exe"
	e.PID = 77
	e.Review = "safe"
	if err = saveEvents(db, []Event{e}); err != nil {
		t.Fatal(err)
	}
	// Reconstruct the old on-disk schema using only a temporary fixture.
	_, err = db.Exec(`DROP TABLE network_cache; DROP TABLE decisions; DROP TABLE examples;
	ALTER TABLE events DROP COLUMN sha256; ALTER TABLE events DROP COLUMN decision;
	ALTER TABLE events DROP COLUMN matched; ALTER TABLE events DROP COLUMN evidence;
	INSERT INTO labels VALUES ('ip 198.51.100.10','safe',999);
	INSERT INTO rules VALUES ('198.51.100.12','block','fixture',1000,'Manual');
	INSERT INTO prefs VALUES ('model','{"samples":52,"services":{},"peers":{}}');`)
	if err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		db, err = openStore(path)
		if err != nil {
			t.Fatal(err)
		}
		a, err := newApp(db, Options{Pcap: "offline"})
		if err != nil {
			t.Fatal(err)
		}
		got, err := scanEvent(db.QueryRow("SELECT id," + cols + " FROM events WHERE id=1"))
		if err != nil || got.Remote != e.Remote || got.Program != e.Program || got.PID != e.PID || got.Review != "safe" || got.Evidence != "" || got.Match != "" || got.List != "" || got.FileHash != "" {
			t.Fatal(got, err)
		}
		list := a.listDecisions()
		if len(list) != 1 || list[0].Choice != "safe" || list[0].Trained || a.rules["198.51.100.12"].Reason != "fixture" || a.model.Samples != 52 || a.report().Decisions != 0 {
			t.Fatal("old state lost, duplicate training or missing rule", list)
		}
		if err = db.Close(); err != nil {
			t.Fatal(err)
		}
	}
}
