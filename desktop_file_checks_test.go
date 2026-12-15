package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"netscope/threatdb"
)

// Blank, non-runnable memory records for the PE reader contract. The UI
// builds the same pair independently in web/scripts/check-file.mjs.
func simulatedHeader(wide bool) []byte {
	b := make([]byte, 1536)
	put := func(pos, n int) { binary.LittleEndian.PutUint32(b[pos:], uint32(n)) }
	half := func(pos, n int) { binary.LittleEndian.PutUint16(b[pos:], uint16(n)) }
	pe, base, opt, step, dirs := 128, 152, 224, 4, 96
	half(0, 0x5a4d)
	put(60, pe)
	put(pe, 0x4550)
	half(pe+6, 2)
	if wide {
		opt, step, dirs = 240, 8, 112
		half(pe+4, 0x8664)
		half(pe+22, 0x2022)
		half(base, 0x20b)
	} else {
		half(pe+4, 0x14c)
		half(pe+22, 0x10e)
		half(base, 0x10b)
	}
	half(pe+20, opt)
	b[base+2] = 14
	b[base+3] = 38
	for i, v := range map[int]int{4: 512, 8: 512, 16: 4096, 20: 4096, 32: 4096, 36: 512, 56: 12288, 60: 512} {
		put(base+i, v)
	}
	half(base+40, 6)
	half(base+48, 6)
	half(base+68, 3)
	half(base+70, 0x8160)
	for i, v := range []int{1048576, 4096, 262144, 2048} {
		put(base+72+i*step, v)
	}
	put(base+dirs-4, 16)
	put(base+dirs+12, 30)
	put(base+dirs+20, 65)
	for n, name := range []string{".text", ".rsrc"} {
		at := base + opt + 40*n
		copy(b[at:], name)
		put(at+8, []int{192, 365}[n])
		put(at+12, 4096*(n+1))
		put(at+16, 512)
		put(at+20, 512*(n+1))
		put(at+36, []int{0x60000020, 0x40000040}[n])
	}
	return b
}

func TestStreamingProgramCheck(t *testing.T) {
	ctx := context.Background()
	a := testMonitor(t, Options{})
	for _, wide := range []bool{false, true} {
		b := simulatedHeader(wide)
		f, err := summarizeProgram(ctx, bytes.NewReader(b), int64(len(b)))
		sum := sha256.Sum256(b)
		if err != nil || f.digest != hex.EncodeToString(sum[:]) || len(f.shape) != 132 || f.shape[5] != bit(wide) || f.shape[45] != 30 || f.shape[46] != 65 || f.shape[63] != 1 {
			t.Fatal("file summary", err)
		}
		r, err := a.checkSummary(f.digest, f.shape)
		if err != nil || r.Found || r.Assessment == nil || len(a.decisions) > 0 {
			t.Fatal("unknown file bypassed the advisory", err)
		}
		r, err = a.checkSummary(threatdb.TestDigest, f.shape)
		if err != nil || !r.Found || !r.Test || r.Assessment != nil {
			t.Fatal("exact match diluted")
		}
		if _, err = a.checkSummary("198.51.100.2", f.shape); err == nil {
			t.Fatal("file summary for IP")
		}
		for _, i := range []int{0, 60, 128, 132, 134, 148, 152, 208} {
			malformed := bytes.Clone(b)
			clear(malformed[i : i+4])
			if i == 60 {
				binary.LittleEndian.PutUint32(malformed[i:], 0xffffffff)
			}
			r, err := summarizeProgram(ctx, bytes.NewReader(malformed), int64(len(b)))
			if err != nil || r.shape != nil || r.digest == "" {
				t.Fatal("malformed program was analyzed", i)
			}
		}
	}
	if _, err := summarizeProgram(ctx, bytes.NewReader(nil), maximumAppSize+1); err == nil {
		t.Fatal("oversize")
	}
	if _, err := summarizeProgram(ctx, bytes.NewReader(nil), 512); err == nil {
		t.Fatal("short read")
	}
	stopped, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := summarizeProgram(stopped, bytes.NewReader(nil), 512); err == nil {
		t.Fatal("ignored cancellation")
	}
}

func TestAppCheckOptInAndIdentity(t *testing.T) {
	d, _, e := sourceFixture(t)
	a := d.app
	reads := 0
	d.files.summarize = func(ctx context.Context, path, stamp string) (fileSummary, error) {
		reads++
		if path != sampleFile || stamp != d.files.stamp(path) {
			t.Fatal("wrong app")
		}
		return fileSummary{digest: threatdb.TestDigest}, nil
	}
	d.onConnections([]Event{e}, false, e.TS)
	if a.settings().AppChecks || reads > 0 || len(d.appJobs.requests) > 0 {
		t.Fatal("automatic file reads must be opt-in")
	}
	h := a.handler("")
	post := func(body string) int {
		r := httptest.NewRequest("POST", "/api/app-check", strings.NewReader(body))
		r.Header.Set("X-NetScope", "1")
		r.Host = "127.0.0.1"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	for _, body := range []string{`{"id":-1,"confirm":true}`, `{"id":1}`, `{"id":1,"confirm":true,"path":"fake.exe"}`, `{"id":1,"confirm":false}`} {
		if post(body) == 200 || reads != 0 {
			t.Fatal("accepted untrusted source input")
		}
	}
	if _, err := d.checkObservedApp(context.Background(), e.ID, "changed"); err == nil || reads != 0 {
		t.Fatal("stale stamp accepted")
	}
	r, err := d.checkObservedApp(context.Background(), e.ID, "")
	if err != nil || !r.Test || reads != 1 || !r.Found || len(d.active) != 0 {
		t.Fatal(r, err, reads)
	}
	raw, _ := json.Marshal(r)
	if bytes.Contains(raw, []byte("Program Files")) {
		t.Fatal("path leaked")
	}
	if err = a.updateSettings([]byte(`{"appChecks":true}`)); err != nil {
		t.Fatal(err)
	}
	d.onConnections([]Event{e, e, e}, false, e.TS+1)
	if len(d.appJobs.requests) != 1 || reads != 1 {
		t.Fatal("queue did not deduplicate a program", len(d.appJobs.requests))
	}
	if err = a.updateSettings([]byte(`{"appChecks":false}`)); err != nil || len(d.appJobs.requests) != 0 {
		t.Fatal("queue not cancelled", err)
	}
}

func TestAutomaticAppCheckCancel(t *testing.T) {
	d, _, e := sourceFixture(t)
	called := make(chan bool, 1)
	d.files.summarize = func(ctx context.Context, _, _ string) (fileSummary, error) {
		called <- true
		<-ctx.Done()
		return fileSummary{digest: threatdb.TestDigest}, ctx.Err()
	}
	if err := d.app.updateSettings([]byte(`{"appChecks":true}`)); err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	done := make(chan bool, 1)
	go func() { d.runAppChecks(ctx); done <- true }()
	d.onConnections([]Event{e}, false, e.TS)
	select {
	case <-called:
	case <-time.After(3 * time.Second):
		t.Fatal("missing app request")
	}
	if err := d.app.updateSettings([]byte(`{"appChecks":false}`)); err != nil {
		t.Fatal(err)
	}
	stop()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("worker failed to stop")
	}
	if d.state.FileWarnings != 0 || d.state.FilesChecked != 0 || d.state.FilesSkipped != 0 {
		t.Fatal("cancelled result was published")
	}
}

func TestFileEvidenceHasNoPeerOrEnforcement(t *testing.T) {
	d, g := testDesktop(t)
	if err := d.start(context.Background()); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile("threatdb/data/research.json.gz")
	if err != nil {
		t.Fatal(err)
	}
	data, err := threatdb.Inflate(b, 8<<20)
	if err != nil {
		t.Fatal(err)
	}
	var refs struct{ Indicators map[string][]string }
	if err = json.Unmarshal(data, &refs); err != nil {
		t.Fatal(err)
	}
	var digest string
	for k := range refs.Indicators {
		digest = k
		break
	}
	a := d.app
	result, err := a.checkTarget(digest)
	if err != nil || result.Source != "ESET" || !result.Found {
		t.Fatal(result, err)
	}
	ids := normalFlow()
	ids.Origin = "Suricata"
	ids.FileHash = digest
	if sig := a.inspect(&ids, false); sig.key != "" || ids.Match != "sha256" || ids.Severity != "high" {
		t.Fatal("research indicator became automatic block evidence", sig)
	}
	if err = d.reportAppCheck(appFileResult{Lookup: result, Program: "sample.exe", Digest: digest}); err != nil {
		t.Fatal(err)
	}
	last, err := scanEvent(a.db.QueryRow("SELECT id," + cols + " FROM events ORDER BY id DESC LIMIT 1"))
	if err != nil || last.Remote != "" || last.FileHash != digest || last.Direction != "local" || last.Review != "pending" || last.Match != "sha256" || d.state.FileWarnings != 1 {
		t.Fatal(last, err)
	}
	if err = a.review(last.ID, "safe"); err != nil {
		t.Fatal(err)
	}
	if err = d.reportAppCheck(appFileResult{Lookup: result, Program: "sample.exe", Digest: digest}); err != nil {
		t.Fatal(err)
	}
	if d.state.FileWarnings != 1 || len(g.adds) != 0 || len(a.temporary) > 0 || len(d.memory) > 0 {
		t.Fatal("incorrect re-alert or network enforcement")
	}
}

func TestRansomwareIssueContext(t *testing.T) {
	a := testMonitor(t, Options{})
	p, err := a.library.Search("issues", "ransomware", "", 0, 1)
	if err != nil || p.Total < 350 {
		t.Fatal(err, p.Total)
	}
	e := normalFlow()
	e.Title = fmt.Sprint("Sample advisory ", p.Records[0].ID)
	e.Origin = "Snort"
	if sig := a.inspect(&e, false); sig.key != "" || e.Match != "cve" || !strings.Contains(e.Evidence, "ransomware campaigns") {
		t.Fatal(e)
	}
}

func TestHeaderFeatureReaderNeverPanics(t *testing.T) {
	b := simulatedHeader(true)
	for i := 0; i < len(b); i++ {
		test := bytes.Clone(b)
		test[i] = 255
		if _, err := summarizeProgram(context.Background(), io.LimitReader(bytes.NewReader(test), int64(len(test))), int64(len(test))); err != nil {
			t.Fatal(err)
		}
	}
}
