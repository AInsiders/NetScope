//go:build windows && amd64

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestDesktopSourceWindowsIdentityAndSelection(t *testing.T) {
	path, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	owner := windowsOwner(uint32(os.Getpid()))
	if owner.Started <= 0 || owner.Started > time.Now().UnixNano() || !strings.EqualFold(owner.Path, path) || owner.Program != filepath.Base(path) {
		t.Fatal("process lookup", owner.Reason)
	}
	stamp := sourceStamp(path)
	if stamp == "" {
		t.Fatal("file identity")
	}
	if info, ok := describeSource(path, stamp); !ok || info.Size <= 0 || info.Modified <= 0 {
		t.Fatal("file details")
	}
	if s, err := localAppID(path); err != nil || !strings.EqualFold(firewallLocation(s), path) {
		t.Fatal("native ID mapping", err)
	}
	parsed := false
	_, err = verifiedSource(path, stamp, func(windows.ByHandleFileInformation) error {
		return withShellItem(path, func(p unsafe.Pointer) error { parsed = p != nil; return nil })
	})
	if err != nil || !parsed {
		t.Fatal("parse shell item without launch", err)
	}
	dir, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatal(err)
	}
	path = filepath.Join(dir, "cmd.exe")
	info, ok := describeSource(path, sourceStamp(path))
	if !ok || info.Product == "" || info.Company == "" || info.Version == "" {
		t.Fatal("version strings", info, ok)
	}
	if windowsOwner(4).Program != "System" || windowsOwner(0).Path != "" {
		t.Fatal("system ownership")
	}
}
func TestDesktopSourceWindowsPathGuards(t *testing.T) {
	for _, bad := range []string{"", `\\server\share\a.exe`, `\\?\C:\app.exe`, `\Device\HarddiskVolume1\a.exe`, `C:\..\a.exe`, `C:\folder.\app.exe`, `C:\a\..\b.exe`, `C:\NUL.exe`, `C:\app.exe:stream.exe`, `C:\a.exe.lnk`, `C:\a.url`, `C:\a.bat`, `C:\b/a.exe`, `C:\a:foo.exe`, `C:\abc \a.exe`, "C:\\x\u202Eexe.exe", "C:\\x\n.exe", "C:\\x\x00.exe"} {
		if sourcePathSyntax(bad) {
			t.Fatal("accepted path", bad)
		}
	}
	path := filepath.Join(t.TempDir(), "v1 & é.exe")
	if err := os.WriteFile(path, []byte("file for test only"), 0600); err != nil {
		t.Fatal(err)
	}
	stamp := sourceStamp(path)
	if stamp == "" {
		t.Fatal("missing identity")
	}
	if e := os.WriteFile(path, []byte("different bytes for testing"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, ok := describeSource(path, stamp); ok {
		t.Fatal("replaced file accepted")
	}
	if _, err := verifiedSource(path, stamp, func(windows.ByHandleFileInformation) error { t.Fatal("selected changed file"); return nil }); err == nil {
		t.Fatal("stamp not checked")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, ok := describeSource(path, stamp); ok {
		t.Fatal("vanished file accepted")
	}
	if r := reportAppID(sampleOwner); r != sampleOwner {
		t.Fatal("native report")
	}
	if r := reportAppID(`\\host\remote\other.exe`); r != "other.exe" || firewallLocation(r) != "" {
		t.Fatal("remote path")
	}
	var frame shieldResult
	for i := 0; i < 256; i++ {
		frame.Batch = append(frame.Batch, networkSignal{Drop: true, Program: reportAppID(`\device\harddiskvolume3\` + strings.Repeat("&", 190) + `\name.exe`)})
	}
	raw, _ := json.Marshal(frame)
	if len(raw) >= maxWire {
		t.Fatal("wire size", len(raw))
	}
}
func TestDesktopSourceWindowsRequestBoundary(t *testing.T) {
	d, _, e := sourceFixture(t)
	n := 0
	d.files.reveal = func(path, stamp string) error {
		if path != sampleFile || stamp != e.owner.Stamp {
			t.Fatal("renderer supplied path")
		}
		n++
		return nil
	}
	h := desktopHTTP(context.Background(), d.app.handler(""), &desktopAccess{token: strings.Repeat("c", 64)})
	body := fmt.Sprintf(`{"id":%d,"confirm":true}`, e.ID)
	for _, v := range []struct {
		method, url, body, origin string
		status                    int
	}{
		{"GET", "app-source?id=1", "", "", 200},
		{"GET", "app-source?id=1", "", "https://example.invalid", 403},
		{"GET", "app-folder?id=1", "", "", 404},
		{"POST", "app-folder", `{"id":1}`, "", 400},
		{"POST", "app-folder", `{"confirm":true,"path":"C:\\other.exe"}`, "", 400},
		{"POST", "app-folder", `{"id":1,"confirm":true,"path":"C:\\other.exe"}`, "", 400},
		{"POST", "app-folder", body, "https://example.invalid", 403},
		{"POST", "app-folder", body, "", 200},
	} {
		req := httptest.NewRequest(v.method, "http://wails.localhost/api/"+v.url, strings.NewReader(v.body))
		req.Header.Set("X-NetScope", "1")
		req.Header.Set("Origin", v.origin)
		req.Header.Set("X-NetScope-Session", strings.Repeat("c", 64))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != v.status {
			t.Fatalf("%s %s got %d expected %d", v.method, v.url, w.Code, v.status)
		}
	}
	if n != 1 {
		t.Fatal("unexpected shell requests", n)
	}
}
