//go:build windows && amd64

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"

	"github.com/tailscale/wf"
	"golang.org/x/sys/windows"
)

func TestDesktopWindowsNativeLayouts(t *testing.T) {
	var r traceRecord
	var f traceFile
	var p traceProps
	var s shellExecuteInfo
	if unsafe.Sizeof(r) != 112 || unsafe.Offsetof(r.Data) != 96 || unsafe.Offsetof(r.Length) != 86 || unsafe.Offsetof(r.Provider) != 24 || unsafe.Offsetof(r.ID) != 40 || unsafe.Offsetof(r.Version) != 42 || unsafe.Offsetof(r.Timestamp) != 16 || unsafe.Sizeof(f) != 448 || unsafe.Offsetof(f.Callback) != 424 || unsafe.Offsetof(f.Context) != 440 || unsafe.Offsetof(p.Names) != 120 || unsafe.Offsetof(p.Lost) != 88 || unsafe.Offsetof(p.RealtimeLost) != 100 || unsafe.Sizeof(s) != 112 || unsafe.Offsetof(s.Process) != 104 {
		t.Fatal("Windows SDK ABI mismatch")
	}
}
func TestDesktopWindowsEventDecoding(t *testing.T) {
	for _, id := range []uint16{12, 15, 28, 31, 42, 43, 58, 59} {
		ipv6, inbound, udp, valid := networkEvent(id)
		if !valid {
			t.Fatal("unsupported event")
		}
		width := 4
		src, dst := netip.MustParseAddr("192.0.2.9"), netip.MustParseAddr("198.51.100.1")
		if ipv6 {
			width = 16
			src = netip.MustParseAddr("2001:db8::1")
			dst = netip.MustParseAddr("2001:db8::2")
		}
		b := make([]byte, 12+2*width)
		binary.LittleEndian.PutUint32(b, 9945)
		copy(b[8:], dst.AsSlice())
		copy(b[8+width:], src.AsSlice())
		binary.BigEndian.PutUint16(b[8+2*width:], 443)
		binary.BigEndian.PutUint16(b[10+2*width:], 45067)
		e, ok := decodeNetworkEvent(id, b, 15)
		if !ok || e.UDP != udp || e.Inbound != inbound || e.PID != 9945 || e.Src.Addr() != src || e.Dst.Addr() != dst || e.Src.Port() != 45067 || e.Dst.Port() != 443 {
			t.Fatal("incorrect Windows event mapping")
		}
		if _, ok = decodeNetworkEvent(id, b[:len(b)-1], 1); ok {
			t.Fatal("truncation")
		}
		l := liveTrace{queue: make(chan networkSignal, 1)}
		r := traceRecord{ID: id, Provider: kernelNetwork, Timestamp: 116444736000150000, Data: &b[0], Length: uint16(len(b))}
		l.record(&r)
		l.record(&r)
		if len(l.queue) != 1 || (<-l.queue).TS != 15 || l.missed.Load() != 1 {
			t.Fatal("timestamp or queue loss accounting")
		}
		r.Version = 1
		l.record(&r)
		if l.malformed.Load() != 1 {
			t.Fatal("new event versions must not be interpreted as version zero")
		}
	}
	if _, ok := decodeNetworkEvent(10, make([]byte, 64), 1); ok {
		t.Fatal("TCP payload activity should not create new flows")
	}
}
func TestDesktopWFPPlansNeverTouchOperatingSystem(t *testing.T) {
	f := applicationFilter{scope{netip.MustParseAddr("8.8.8.8"), "outbound", 443}, sampleOwner}
	r, err := applicationRule(&windowsGuard{}, f, wf.RuleID{})
	if err != nil || len(r.Conditions) != 5 || r.Conditions[4].Field != wf.FieldALEAppID || r.Conditions[4].Value != sampleOwner || r.Action != wf.ActionBlock || r.Persistent || r.BootTime || r.HardAction {
		t.Fatal("incorrect application-limited rule")
	}
	invalid := f
	invalid.Application = ""
	if _, err = applicationRule(&windowsGuard{}, invalid, wf.RuleID{}); err == nil {
		t.Fatal("never broaden to all applications")
	}
	if _, err = restrictedRules("both", nil, wf.SublayerID{}); err == nil {
		t.Fatal("empty approvals")
	}
	approved := []approval{{Application: sampleOwner}, {Address: netip.MustParseAddr("2001:db8::2"), Direction: "inbound", Port: 4444, Protocol: "UDP"}}
	for _, mode := range []string{"inbound", "both"} {
		plan, err := restrictedRules(mode, approved, wf.SublayerID{})
		if err != nil {
			t.Fatal(err)
		}
		want := 4
		if mode == "inbound" {
			want = 2
		}
		permitted, blocked, specific := 0, 0, 0
		for _, r := range plan {
			if r.Persistent || r.BootTime || r.HardAction {
				t.Fatal("rule could outlive the session or override another policy")
			}
			if mode == "inbound" && (r.Layer == wf.LayerALEAuthConnectV4 || r.Layer == wf.LayerALEAuthConnectV6) {
				t.Fatal("outbound included")
			}
			if r.Action == wf.ActionBlock {
				blocked++
				if len(r.Conditions) != 1 || r.Conditions[0].Value != wf.ConditionFlagIsLoopback || r.Weight >= 200 {
					t.Fatal("loopback exception or priority")
				}
			} else if r.Action == wf.ActionPermit {
				if len(r.Conditions) == 1 && r.Conditions[0].Field == wf.FieldALEAppID {
					permitted++
				} else {
					if r.Layer != wf.LayerALEAuthRecvAcceptV6 || len(r.Conditions) != 3 || r.Conditions[0].Value != approved[1].Address || r.Conditions[1].Value != wf.IPProtoUDP || r.Conditions[2].Field != wf.FieldIPLocalPort || r.Conditions[2].Value != uint16(4444) {
						t.Fatal("endpoint approval widened")
					}
					specific++
				}
			} else {
				t.Fatal("unexpected action")
			}
		}
		if blocked != want || permitted != want || specific != 1 {
			t.Fatal("unexpected layer count")
		}
	}
}
func TestDesktopEncryptedProfile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "profile")
	d, _ := testDesktop(t)
	protector, err := secureStorage(make([]byte, 32), "learning", protectProfile)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.connectStorage(path, protector); err != nil {
		t.Fatal(err)
	}
	if err := d.addApproval(approval{Application: sampleOwner}); err != nil {
		t.Fatal(err)
	}
	d.save()
	data, err := os.ReadFile(path)
	if err != nil || len(data) < 100 || bytes.Contains(data, []byte("sample.exe")) {
		t.Fatal("profile was not encrypted")
	}
	next, _ := testDesktop(t)
	if err := next.connectStorage(path, protector); err != nil || len(next.approved) != 1 {
		t.Fatal("profile recovery", err)
	}
	data[len(data)/2] ^= 1
	if _, err := protector(data[len(protectedProfileHeader):], false); err == nil {
		t.Fatal("tampering accepted")
	}
}
func TestDesktopWindowsPipeAndIdentity(t *testing.T) {
	// Same-process test. No elevation, Windows firewall or trace calls.
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	id := hex.EncodeToString(b)
	if _, err := pipeName("malformed"); err == nil {
		t.Fatal("accepted invalid name")
	}
	p, err := newPipeServer(id)
	if err != nil {
		t.Fatal(err)
	}
	defer p.close()
	if bad, err := newPipeServer(id); err == nil {
		bad.close()
		t.Fatal("second server")
	}
	result := make(chan error, 1)
	go func() {
		q, openErr := openPipeClient(id, uint32(os.Getpid()))
		if openErr != nil {
			result <- openErr
			return
		}
		defer q.close()
		var request shieldRequest
		if err := q.read(&request); err != nil {
			result <- err
			return
		}
		if request.Action != "poll" {
			result <- io.ErrUnexpectedEOF
			return
		}
		batch := make([]networkSignal, 256)
		for i := range batch {
			batch[i].Program = strings.Repeat("x", 170)
		}
		result <- q.write(shieldResult{State: streamHealth{Live: true}, Batch: batch})
	}()
	if _, err := p.step("connect", nil, 3000); err != nil {
		t.Fatal(err)
	}
	var pid uint32
	if windows.GetNamedPipeClientProcessId(p.handle, &pid) != nil || pid != uint32(os.Getpid()) {
		t.Fatal("process identity")
	}
	c := &windowsClient{p: p}
	batch, state, err := c.Poll()
	if err != nil || !state.Live || len(batch) != 256 {
		t.Fatal("bad poll", err, <-result)
	}
	if err := <-result; err != nil {
		t.Fatal(err)
	}
}
func TestDesktopApplicationResolution(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	id := processIdentity(uint32(os.Getpid()), filepath.Base(exe))
	if id == "" {
		t.Fatal("could not resolve the running application")
	}
	if got := processIdentity(uint32(os.Getpid()), "other.exe"); got != "" {
		t.Fatal("identity mismatch")
	}
	if _, err := localAppID(`\\example.invalid\share\app.exe`); err == nil {
		t.Fatal("network path accepted")
	}
}
func TestDesktopWebViewAPI(t *testing.T) {
	d, _ := testDesktop(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	h := desktopHTTP(ctx, d.app.handler(""), &desktopAccess{token: strings.Repeat("c", 64)})
	observeForTest(t, d, socketSample("192.0.2.21", 50123, 100))
	for _, tc := range []struct {
		method, path, host, origin, body string
		header                           bool
		want                             int
	}{
		{"GET", "/api/system", "wails.localhost", "", "", true, 200},
		{"GET", "/api/programs", "wails.localhost", "", "", true, 200},
		{"GET", "/api/access-preview?mode=both", "wails.localhost", "", "", true, 200},
		{"GET", "/api/access-preview?mode=inbound", "wails.localhost", "", "", true, 200},
		{"GET", "/api/access-preview?mode=bad", "wails.localhost", "", "", true, 400},
		{"GET", "/api/access-preview?mode=both", "wails.localhost", "", "", false, 403},
		{"POST", "/api/access-preview", "wails.localhost", "", "{}", true, 404},
		{"GET", "/api/flow-explanation?id=1", "wails.localhost", "", "", true, 200},
		{"GET", "/api/flow-explanation?id=-1", "wails.localhost", "", "", true, 400},
		{"GET", "/api/flow-explanation?id=1", "wails.localhost", "https://other.invalid", "", true, 403},
		{"POST", "/api/settings", "wails.localhost", "", `{"AutoBlock":false}`, true, 400},
		{"POST", "/api/settings", "wails.localhost", "", `{"Downloads":true}`, true, 400},
		{"GET", "/api/system", "other.localhost", "", "", true, 403},
		{"GET", "/api/system", "wails.localhost", "https://untrusted.invalid", "", true, 403},
		{"GET", "/api/system", "wails.localhost", "", "", false, 403},
		{"POST", "/api/drill", "wails.localhost", "", "{}", true, 404},
		{"POST", "/api/rule", "wails.localhost", "", "{}", true, 404},
		{"POST", "/api/settings", "wails.localhost", "", `{"autoBlock":true}`, true, 400},
		{"POST", "/api/desktop", "wails.localhost", "", `{"action":"enable"}`, true, 400},
		{"POST", "/api/desktop", "wails.localhost", "", `{"action":"arbitrary","confirm":true}`, true, 400},
		{"POST", "/api/home", "wails.localhost", "", "{}", true, 404},
		{"GET", "/api/family", "wails.localhost", "", "", true, 404},
	} {
		req := httptest.NewRequest(tc.method, "http://"+tc.host+tc.path, strings.NewReader(tc.body))
		req.Header.Set("Origin", tc.origin)
		req.Header.Set("X-NetScope-Session", strings.Repeat("c", 64))
		if tc.header {
			req.Header.Set("X-NetScope", "1")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != tc.want {
			t.Errorf("%s %s got %d expected %d", tc.method, tc.path, w.Code, tc.want)
		}
		if w.Code == 200 && (w.Header().Get("Cache-Control") != "no-store" || !strings.Contains(w.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'")) {
			t.Fatal("desktop response leaked cache or framing")
		}
	}
	cancel()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://wails.localhost/", nil))
	if w.Code != 503 {
		t.Fatal("request after shutdown")
	}
}
