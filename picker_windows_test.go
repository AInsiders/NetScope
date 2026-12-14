package main

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestLogDialogLayout(t *testing.T) {
	var ofn openFileName
	if runtime.GOARCH == "amd64" && (unsafe.Sizeof(ofn) != 152 || unsafe.Offsetof(ofn.file) != 48 || unsafe.Offsetof(ofn.flags) != 96) {
		t.Fatalf("OPENFILENAMEW layout %d %d %d", unsafe.Sizeof(ofn), unsafe.Offsetof(ofn.file), unsafe.Offsetof(ofn.flags))
	}
}

// An opt-in GUI integration test. Only interact with the exact file dialog
// owned by this test process inside the isolated Windows compatibility test.
func TestWindowsLogPicker(t *testing.T) {
	if os.Getenv("NETSCOPE_TEST_DIALOG") != "1" {
		t.Skip("interactive dialog test not enabled")
	}
	path := filepath.Join(t.TempDir(), "NetScope test log.ndjson")
	if err := os.WriteFile(path, checkAlerts, 0600); err != nil {
		t.Fatal(err)
	}
	a := testMonitor(t, Options{Pcap: "offline"})
	a.sys.CanChooseLog = true
	user32 := windows.NewLazySystemDLL("user32.dll")
	title, _ := windows.UTF16PtrFromString("NetScope - Select the local Snort or Suricata alert log")
	selected, _ := windows.UTF16PtrFromString(path)
	done := make(chan bool, 1)
	go func() {
		for i := 0; i < 200; i++ {
			time.Sleep(50 * time.Millisecond)
			h, _, _ := user32.NewProc("FindWindowW").Call(0, uintptr(unsafe.Pointer(title)))
			var pid uint32
			if h == 0 || !windows.IsWindowVisible(windows.HWND(h)) {
				continue
			}
			windows.GetWindowThreadProcessId(windows.HWND(h), &pid)
			if pid != uint32(os.Getpid()) {
				continue
			}
			t.Log("Found this test process's file picker")
			var fileEdit windows.HWND
			enum := windows.NewCallback(func(child windows.HWND, param uintptr) uintptr {
				if windows.IsWindowVisible(child) {
					var class [100]uint16
					user32.NewProc("GetClassNameW").Call(uintptr(child), uintptr(unsafe.Pointer(&class[0])), 100)
					if strings.EqualFold(windows.UTF16ToString(class[:]), "Edit") {
						fileEdit = child
					}
				}
				return 1
			})
			windows.EnumChildWindows(windows.HWND(h), enum, nil)
			if fileEdit == 0 {
				t.Log("No file name edit field")
				continue
			}
			const wmCommand = 0x111
			r, _, _ := user32.NewProc("SetWindowTextW").Call(uintptr(fileEdit), uintptr(unsafe.Pointer(selected)))
			t.Logf("set file name: %d", r)
			user32.NewProc("PostMessageW").Call(h, wmCommand, 1, 0)
			runtime.KeepAlive(selected)
			done <- true
			return
		}
		t.Log("File picker was not found")
		done <- false
	}()
	ok, err := a.chooseLog(nativeLogPicker)
	if !ok || err != nil || !<-done || !strings.EqualFold(a.system().IDSInput, path) {
		t.Fatalf("failed to select isolated local file: %v %v", ok, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	result := make(chan error, 1)
	go func() { result <- a.tail(ctx) }()
	for a.system().IDS.State != "running" && ctx.Err() == nil {
		time.Sleep(20 * time.Millisecond)
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.Write(checkAlerts); err != nil {
		t.Fatal(err)
	}
	f.Close()
	var count int
	for ctx.Err() == nil {
		if err := a.db.QueryRow("SELECT count(*) FROM events").Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	if err = <-result; err != nil || count != 2 {
		t.Fatal("unexpected selected log count", count, err)
	}
}
