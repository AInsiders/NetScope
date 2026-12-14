//go:build windows && amd64

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const setupFlag = "--enroll-access"
const machineInstall = `SOFTWARE\NetScope`
const machineAccess = machineInstall + `\Access`
const valueAccess = "Verifier"

// Enrollment is available only to the copy installed in protected Program
// Files by the machine MSI. Do not allow a loose binary or a current-user
// registry override to initialize the shared machine lock.
func registeredDesktop() bool {
	exe, err := os.Executable()
	if err != nil {
		return false
	}
	programFiles, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFilesX64, 0)
	if err != nil {
		return false
	}
	expected := filepath.Join(programFiles, "NetScope", "NetScope.exe")
	if !strings.EqualFold(filepath.Clean(exe), expected) {
		return false
	}
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, machineInstall, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return false
	}
	defer k.Close()
	where, _, err := k.GetStringValue("InstallPath")
	return err == nil && strings.EqualFold(filepath.Join(where, "NetScope.exe"), expected)
}
func readAccessRecord() (accessRecord, bool, error) {
	var rec accessRecord
	if !registeredDesktop() {
		return rec, false, errAccessStore
	}
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, machineAccess, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if errors.Is(err, registry.ErrNotExist) {
		return rec, false, nil
	}
	if err != nil {
		return rec, false, errAccessStore
	}
	defer k.Close()
	data, typ, err := k.GetBinaryValue(valueAccess)
	if err != nil || typ != registry.BINARY || len(data) != 49 {
		return rec, false, errAccessStore
	}
	rec.Version = data[0]
	copy(rec.Salt[:], data[1:17])
	copy(rec.Check[:], data[17:])
	if !rec.valid() {
		return accessRecord{}, false, errAccessStore
	}
	return rec, true, nil
}
func createAccessRecord(rec accessRecord) error {
	if !rec.valid() || !registeredDesktop() || !windows.GetCurrentProcessToken().IsElevated() {
		return errAccessStore
	}
	// HKLM\SOFTWARE inherits the standard administrator-only write ACL.
	// The child is created once, outside the MSI's removable components.
	k, exists, err := registry.CreateKey(registry.LOCAL_MACHINE, machineAccess, registry.SET_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return errAccessStore
	}
	defer k.Close()
	if exists {
		return errAccessChange
	}
	data := append([]byte{rec.Version}, rec.Salt[:]...)
	data = append(data, rec.Check[:]...)
	if err := k.SetBinaryValue(valueAccess, data); err != nil {
		return errAccessStore
	}
	return nil
}
func enrollAccess(ctx context.Context, rec accessRecord) error {
	c, err := openDesktopHelper(ctx, setupFlag)
	if err != nil {
		return err
	}
	defer c.Close()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var result shieldResult
	if c.p.write(rec) != nil || c.p.read(&result) != nil {
		return errAccessStore
	}
	if result.Error != "" {
		return errors.New(result.Error)
	}
	return nil
}

// This short-lived setup helper accepts exactly one enrollment, never the
// password, and has no IPC commands to change, reset, read or delete it.
func runAccessHelper(id, pidText string) error {
	if !windows.GetCurrentProcessToken().IsElevated() || !registeredDesktop() {
		return errAccessStore
	}
	pid, err := strconv.ParseUint(pidText, 10, 32)
	if err != nil || pid == 0 {
		return errAccessStore
	}
	pipe, err := openPipeClient(id, uint32(pid))
	if err != nil {
		return err
	}
	defer pipe.close()
	if err = pipe.write(shieldResult{}); err != nil {
		return err
	}
	var rec accessRecord
	if err = pipe.read(&rec); err != nil {
		return err
	}
	var out shieldResult
	if err = createAccessRecord(rec); err != nil {
		out.Error = err.Error()
	}
	return pipe.write(out)
}

// WTSINFOEX Level 1 on Windows 10/11 amd64. Query only this process's
// Windows session. A switch to the UAC secure desktop is not a sign-out.
func sessionLocked() bool {
	var ptr *struct{ Level, Padding, SessionID, State, Flags uint32 }
	var size uint32
	proc := windows.NewLazySystemDLL("wtsapi32.dll").NewProc("WTSQuerySessionInformationW")
	ok, _, _ := proc.Call(0, 0xffffffff, 25, uintptr(unsafe.Pointer(&ptr)), uintptr(unsafe.Pointer(&size)))
	if ok == 0 || ptr == nil {
		return false
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(ptr)))
	if size < 20 {
		return false
	}
	head := ptr
	return head.Level == 1 && (head.State != 0 || head.Flags == 0)
}
func (l *desktopAccess) watchDesktop(ctx context.Context, hide func()) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if l.unlocked.Load() && sessionLocked() {
				l.relock()
				hide()
			}
		}
	}
}
