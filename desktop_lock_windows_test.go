//go:build windows && amd64

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDesktopSecretPolicy(t *testing.T) {
	for _, s := range []string{"", strings.Repeat("1", 11), strings.Repeat("é", 12), strings.Repeat("x", 12), strings.Repeat(" ", 14), "12345678901a", "123456789012\n", strings.Repeat("f", 257)} {
		if validSecret(s) {
			t.Fatal("accepted invalid secret format")
		}
	}
	for _, s := range []string{strings.Repeat("0", 12), strings.Repeat("é", 13), strings.Repeat("0", 15), strings.Repeat("f", 256)} {
		if !validSecret(s) {
			t.Fatal("rejected valid secret format")
		}
	}
}

func TestDesktopAccessLifecycle(t *testing.T) {
	now := time.Now()
	secret := strings.Repeat("3", 12)
	var record accessRecord
	var loads, enrolls int
	var vault dataProtector
	lock := &desktopAccess{
		load:  func() (accessRecord, bool, error) { return record, record.Version > 0, nil },
		clock: func() time.Time { return now },
		enroll: func(_ context.Context, v accessRecord) error {
			enrolls++
			if record.Version > 0 || !v.valid() {
				t.Fatal("replaced or malformed verifier")
			}
			record = v
			return nil
		},
		first: func(k []byte) error {
			loads++
			var err error
			vault, err = secureStorage(k, "test", protectProfile)
			return err
		},
	}
	h := desktopHTTP(context.Background(), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200); w.Write([]byte("private traffic")) }), lock)
	do := func(method, endpoint, token, body string, want int) accessState {
		t.Helper()
		req := httptest.NewRequest(method, "http://wails.localhost/api/"+endpoint, strings.NewReader(body))
		req.Header.Set("X-NetScope", "1")
		req.Header.Set("X-NetScope-Session", token)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("%s returned %d, expected %d", endpoint, rec.Code, want)
		}
		if rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("cacheable private content")
		}
		if strings.Contains(rec.Body.String(), secret) || (want != 200 && strings.Contains(rec.Body.String(), "private traffic")) {
			t.Fatal("sensitive response")
		}
		var s accessState
		if want == 200 && (endpoint == "session" || endpoint == "lock" || endpoint == "unlock") {
			if json.Unmarshal(rec.Body.Bytes(), &s) != nil {
				t.Fatal("bad session status")
			}
			if endpoint != "unlock" && s.Token != "" {
				t.Fatal("exposed existing key")
			}
		}
		return s
	}
	for _, p := range []string{"system", "events", "export", "context?id=1", "learning", "devices", "filters", "app-source?id=1", "neighbors", "research", "endpoints"} {
		do("GET", p, "", "", 401)
	}
	for _, p := range []string{"app-folder", "settings", "clear-history", "devices", "review", "desktop", "lock", "registry"} {
		do("POST", p, "", "{}", 401)
	}
	status := do("GET", "session", "", "", 200)
	if loads != 0 || !status.Locked || !status.Setup {
		t.Fatal("initial gate")
	}
	do("POST", "unlock", "", "{}", 403)
	do("POST", "unlock", "", "{}{}", 400)
	do("POST", "unlock", "", `{"override":true}`, 400)
	do("POST", "unlock?secret=ignored", "", "{}", 400)
	form := func(s, c string, setup bool) string {
		b, _ := json.Marshal(accessForm{Secret: s, Confirm: c, Setup: setup})
		return string(b)
	}
	do("POST", "unlock", "", form(secret, "", true), 403)
	if enrolls > 0 {
		t.Fatal("unconfirmed enrollment")
	}
	setup := form(secret, secret, true)
	auth := form(secret, "", false)
	one := do("POST", "unlock", "", setup, 200)
	if one.Locked || len(one.Token) != 64 || loads != 1 || enrolls != 1 || !lock.unlocked.Load() {
		t.Fatal("setup failed")
	}
	do("GET", "events", one.Token, "", 200)
	do("GET", "events", "", "", 401)
	do("POST", "unlock", "", setup, 403)
	do("POST", "lock", one.Token, "{}", 200)
	do("GET", "events", one.Token, "", 401)
	for i := 0; i < 3; i++ {
		do("POST", "unlock", "", form(strings.Repeat("7", 12), "", false), 403)
	}
	if do("GET", "session", "", "", 200).Wait < 1 {
		t.Fatal("no delay")
	}
	do("POST", "unlock", "", auth, 429)
	now = now.Add(10 * time.Second)
	two := do("POST", "unlock", "", auth, 200)
	if one.Token == two.Token || loads != 1 || enrolls != 1 {
		t.Fatal("reused token or repeated setup")
	}
	do("GET", "system", one.Token, "", 401)
	do("GET", "system", two.Token, "", 200)
	lock.relock()
	do("GET", "system", two.Token, "", 401)
	sealed, err := vault([]byte("local data"), true)
	if err != nil {
		t.Fatal(err)
	}
	lock.close()
	do("GET", "system", two.Token, "", 401)
	if _, err = lock.unlock(context.Background(), accessForm{Secret: secret}); err == nil {
		t.Fatal("reopened after shutdown")
	}
	next := &desktopAccess{load: lock.load, first: lock.first}
	if _, err = next.unlock(context.Background(), accessForm{Secret: secret}); err != nil {
		t.Fatal(err)
	}
	raw, err := vault(sealed, false)
	if err != nil || string(raw) != "local data" {
		t.Fatal("vault did not survive restart")
	}
	next.close()
}

func TestDesktopAccessFailureClosed(t *testing.T) {
	secret := strings.Repeat("z", 13)
	denied := errors.New("cancelled")
	l := &desktopAccess{load: func() (accessRecord, bool, error) { return accessRecord{}, false, nil }, enroll: func(context.Context, accessRecord) error { return denied }}
	if _, err := l.unlock(context.Background(), accessForm{Setup: true, Secret: secret, Confirm: secret}); !errors.Is(err, denied) || l.unlocked.Load() || l.opened {
		t.Fatal("cancelled setup")
	}
	l.load = func() (accessRecord, bool, error) { return accessRecord{}, true, nil }
	if _, err := l.state(""); err == nil {
		t.Fatal("damaged record treated as missing")
	}
	l.load = func() (accessRecord, bool, error) { return accessRecord{}, false, denied }
	if _, err := l.state(""); err == nil {
		t.Fatal("unavailable record treated as missing")
	}
	if registeredDesktop() {
		t.Fatal("test runner could register access as installed app")
	}
	if runAccessHelper("invalid", "invalid") == nil {
		t.Fatal("invalid setup context")
	}
	_ = sessionLocked() // local query only
}

func TestDesktopLearningUpgrade(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "learning.v1.dpapi")
	d, _ := testDesktop(t)
	if err := d.restoreProfile(nil); err != nil {
		t.Fatal(err)
	}
	if err := d.addApproval(approval{Application: sampleOwner}); err != nil {
		t.Fatal(err)
	}
	raw, err := d.encodeProfile()
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := protectProfile(raw, true)
	if err != nil {
		t.Fatal(err)
	}
	if err = writePrivateFile(path, legacy); err != nil {
		t.Fatal(err)
	}
	key := bytes.Repeat([]byte{4}, 32)
	protect, err := secureStorage(key, "learning", protectProfile)
	if err != nil {
		t.Fatal(err)
	}
	next, _ := testDesktop(t)
	if err = next.connectStorage(path, protect); err != nil || len(next.approved) != 1 {
		t.Fatal("upgrade", err)
	}
	encrypted, err := os.ReadFile(path)
	if err != nil || bytes.Contains(encrypted, raw) || !bytes.HasPrefix(encrypted, []byte(protectedProfileHeader)) {
		t.Fatal("bad upgrade")
	}
	wrongPurpose, _ := secureStorage(key, "connections", protectProfile)
	wrongSecret, _ := secureStorage(bytes.Repeat([]byte{1}, 32), "learning", protectProfile)
	for _, fn := range []dataProtector{wrongPurpose, wrongSecret} {
		bad, _ := testDesktop(t)
		if bad.connectStorage(path, fn) == nil {
			t.Fatal("incorrect vault key accepted")
		}
		after, _ := os.ReadFile(path)
		if !bytes.Equal(after, encrypted) {
			t.Fatal("replaced unreadable profile")
		}
	}
	final, _ := testDesktop(t)
	if err = final.connectStorage(path, protect); err != nil || len(final.approved) != 1 {
		t.Fatal("could not open upgraded file", err)
	}
}
