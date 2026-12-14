package main

import (
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

type mockManaged struct {
	*mockShield
	calls [][]string
}

func (s *mockManaged) SetManaged(names []string) error {
	s.calls = append(s.calls, slices.Clone(names))
	return nil
}

func TestDesktopDeviceWindowsLocalPermissions(t *testing.T) {
	d, live, e := sourceFixture(t)
	helper := &mockManaged{mockShield: &mockShield{}}
	d.session = helper
	d.snapshot = func() (snapshot, error) {
		return snapshot{sockets: []socketEntry{{tcpPair: tcpPair{Local: netip.MustParseAddrPort("10.2.3.4:50001"), Peer: netip.MustParseAddrPort("192.0.2.10:443")}, pid: e.PID, state: "outbound"}}}, nil
	}
	token := randomHex(32)
	link := &deviceLink{desktop: d, view: pairedView{Accepted: true, Online: true, Control: true, Name: "Test laptop", Platform: "Windows"}, selected: map[string]localProgram{}, paused: map[string]bool{}}
	out := link.report(1, token)
	if !out.valid() || len(out.Apps) != 1 || out.Status != "ready" || !out.Apps[0].Eligible || out.Apps[0].Allowed ||
		out.Apps[0].Connections != 1 || out.Apps[0].Recent != 1 {
		t.Fatalf("inventory %+v", out)
	}
	row := out.Apps[0]
	data, _ := json.Marshal(out)
	for _, bad := range []string{"Program Files", "192.0.2.", "10.2.3.", token, sampleOwner, imageKey(sampleFile)} {
		if strings.Contains(string(data), bad) {
			t.Fatal("sensitive data in report")
		}
	}
	if row.ID == managedID(randomHex(32), sampleFile, e.owner.Stamp) {
		t.Fatal("cross-session tracking")
	}
	ask := deviceReply{Accepted: true, Pause: []string{row.ID}}
	if err := link.handle(ask, time.Now()); err != nil || len(link.paused) > 0 {
		t.Fatal("unapproved app", err)
	}
	if err := link.selectApp(row.ID, true); err != nil {
		t.Fatal(err)
	}
	out = link.report(2, token)
	if !out.Apps[0].Allowed {
		t.Fatal("missing local approval")
	}
	if err := link.handle(ask, time.Now()); err != nil || !slices.Equal(helper.calls[len(helper.calls)-1], []string{sampleOwner}) {
		t.Fatal("missing managed block", err)
	}
	out = link.report(3, token)
	if !out.Apps[0].Paused {
		t.Fatal("no confirmation")
	}
	if err := link.selectApp(row.ID, false); err != nil || len(helper.calls[len(helper.calls)-1]) != 0 {
		t.Fatal("local revocation failed")
	}
	if err := link.handle(ask, time.Now()); err != nil || len(link.paused) > 0 {
		t.Fatal("late block bypassed local revocation")
	}
	if err := link.selectApp(row.ID, true); err != nil {
		t.Fatal(err)
	}
	live.Path = otherFile
	d.files.stamp = func(string) string { return "changed" }
	if err := link.handle(ask, time.Now()); err != nil || len(link.paused) > 0 || len(link.selected) > 0 {
		t.Fatal("file identity changed")
	}
	d.app.sys.Config.Programs = false
	out = link.report(4, token)
	if len(out.Apps) != 0 || out.Status != "no-monitor" {
		t.Fatal("sharing with identification off")
	}
}
func TestDesktopDeviceLocalBoundary(t *testing.T) {
	d, _ := testDesktop(t)
	if _, err := d.devicePage(); err == nil {
		t.Fatal("unavailable route")
	}
	d.devices = &deviceCenter{desktop: d}
	for _, body := range []string{`{"action":"start","ip":"0.0.0.0","confirm":true}`, `{"action":"start"}`, `{"action":"allow","path":"other.exe","confirm":true}`, `{"action":"join","confirm":true,"code":"wrong","name":"Laptop"}`, `{"action":"block","confirm":true,"app":"calc.exe"}`, `{"action":"start","confirm":true,"ip":"203.0.113.1"}`, `{"action":"exec","confirm":true}`} {
		if _, err := d.deviceAction([]byte(body)); err == nil {
			t.Fatal("bad action", body)
		}
	}
	if d.devices.link != nil || d.devices.channel != nil {
		t.Fatal("started session from invalid input")
	}
	d.devices.close()
	if _, err := d.devicePage(); err == nil {
		t.Fatal("session remained after exit")
	}
}
