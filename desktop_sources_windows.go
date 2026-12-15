//go:build windows && amd64

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"
	"unsafe"

	"golang.org/x/sys/windows"
)

func windowsSourceOps() *sourceOps {
	return &sourceOps{summarize: summarizeLocalApp, process: windowsOwner, firewall: firewallLocation, stamp: sourceStamp,
		describe: describeSource, reveal: revealSource, identity: localAppID, services: hostedServices}
}

// These values must come from the same handle. Looking up an executable
// by the PID a second time could return an unrelated process.
func windowsOwner(pid uint32) processSource {
	if pid == 0 {
		return processSource{Reason: "Windows did not identify a process."}
	}
	if pid == 4 {
		return processSource{Program: "System", Reason: "Windows attributed this traffic to the system kernel. It did not identify a separate app."}
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			return processSource{Reason: "Windows restricted access to this process."}
		}
		return processSource{Reason: "The process may have ended before Windows could report its location."}
	}
	defer windows.CloseHandle(h)
	var created, exit, kernel, user windows.Filetime
	if windows.GetProcessTimes(h, &created, &exit, &kernel, &user) != nil || created.Nanoseconds() <= 0 {
		return processSource{Reason: "Windows could not verify when this process started."}
	}
	src := processSource{Started: created.Nanoseconds()}
	buf := make([]uint16, 512)
	n := uint32(len(buf))
	if err = windows.QueryFullProcessImageName(h, 0, &buf[0], &n); errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) {
		buf = make([]uint16, 32768)
		n = uint32(len(buf))
		err = windows.QueryFullProcessImageName(h, 0, &buf[0], &n)
	}
	if err != nil || n == 0 || n > uint32(len(buf)) {
		src.Reason = "Windows did not provide the executable location."
		return src
	}
	path := windows.UTF16ToString(buf[:n])
	name := filepath.Base(path)
	if safeSourceText(name) && len(name) <= 1024 {
		src.Program = name
	}
	if !sourcePathSyntax(path) || !localSourceDrive(path[:2]) {
		src.Reason = "The app is outside a supported local executable location."
		return src
	}
	src.Path = path
	return src
}

func safeSourceText(s string) bool {
	return utf8.ValidString(s) && strings.IndexFunc(s, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == utf8.RuneError }) < 0
}

func sourcePathSyntax(path string) bool {
	if len(path) < 8 || len(path) > 4096 || !(path[0] >= 'A' && path[0] <= 'Z' || path[0] >= 'a' && path[0] <= 'z') ||
		path[1:3] != ":\\" || !strings.EqualFold(filepath.Ext(path), ".exe") ||
		!safeSourceText(path) || strings.ContainsAny(path[3:], ":/*?\"<>|") || !filepath.IsLocal(path[3:]) ||
		filepath.Clean(path) != path {
		return false
	}
	for part := range strings.SplitSeq(path[3:], "\\") {
		base, _, _ := strings.Cut(part, ".")
		base = strings.ToUpper(strings.TrimRight(base, " "))
		switch base {
		case "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "CLOCK$":
			return false
		}
		if strings.HasPrefix(base, "COM") || strings.HasPrefix(base, "LPT") {
			digits := base[3:]
			if utf8.RuneCountInString(digits) == 1 && strings.Contains("0123456789¹²³", digits) {
				return false
			}
		}
		if part == "" || strings.HasSuffix(part, ".") || strings.HasSuffix(part, " ") {
			return false
		}
	}
	return true
}

func sourceVolume(drive string) string {
	if len(drive) != 2 || drive[1] != ':' {
		return ""
	}
	name, err := windows.UTF16PtrFromString(drive)
	if err != nil {
		return ""
	}
	var buf [1024]uint16
	n, err := windows.QueryDosDevice(name, &buf[0], uint32(len(buf)))
	if err != nil || n < 2 || n > uint32(len(buf)) {
		return ""
	}
	volume := strings.ToLower(windows.UTF16ToString(buf[:n]))
	const prefix = `\device\harddiskvolume`
	digits, ok := strings.CutPrefix(volume, prefix)
	if !ok || len(digits) < 1 || len(digits) > 6 || strings.IndexFunc(digits, func(r rune) bool { return r < '0' || r > '9' }) >= 0 {
		return ""
	}
	return volume
}
func localSourceDrive(drive string) bool {
	if sourceVolume(drive) == "" {
		return false
	}
	root, err := windows.UTF16PtrFromString(drive + "\\")
	return err == nil && windows.GetDriveType(root) == windows.DRIVE_FIXED
}

// Only put a bounded, local Windows app ID on the existing private pipe.
// Escaped names must still fit in the largest 256-event response.
func reportAppID(raw string) string {
	raw = strings.TrimRight(raw, "\x00")
	if raw == "" || !safeSourceText(raw) {
		return ""
	}
	if (approval{Application: strings.ToLower(raw)}).valid() {
		if encoded, err := json.Marshal(raw); err == nil && len(encoded) <= 1152 {
			return raw
		}
	}
	base := filepath.Base(raw)
	if len(base) > 200 || strings.ContainsAny(base, "/:\\") || base == "." || base == ".." {
		return ""
	}
	return base
}

func firewallLocation(raw string) string {
	if !(approval{Application: strings.ToLower(raw)}).valid() {
		return ""
	}
	index := strings.IndexByte(raw[len(`\device\harddiskvolume`):], '\\')
	if index < 0 {
		return ""
	}
	index += len(`\device\harddiskvolume`)
	for letter := 'A'; letter <= 'Z'; letter++ {
		drive := string(letter) + ":"
		if strings.EqualFold(sourceVolume(drive), raw[:index]) && localSourceDrive(drive) {
			path := drive + raw[index:]
			if sourcePathSyntax(path) {
				return path
			}
		}
	}
	return ""
}

const unsafeSourceFlags = windows.FILE_ATTRIBUTE_REPARSE_POINT | windows.FILE_ATTRIBUTE_OFFLINE |
	windows.FILE_ATTRIBUTE_RECALL_ON_OPEN | windows.FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS

// Avoid UNC, devices, alternate streams, cloud placeholders and junctions.
// For a user-initiated action keep directories and file pinned without delete
// sharing while Windows reads resource strings or selects the file.
func verifiedSource(path, want string, action func(windows.ByHandleFileInformation) error) (string, error) {
	if action == nil {
		return sourceHandle(path, want, false, nil)
	}
	return sourceHandle(path, want, false, func(_ windows.Handle, info windows.ByHandleFileInformation) error { return action(info) })
}

type appHandleReader windows.Handle

func (h appHandleReader) Read(p []byte) (int, error) {
	var n uint32
	if err := windows.ReadFile(windows.Handle(h), p, &n, nil); err != nil {
		return 0, err
	}
	if n == 0 {
		return 0, errors.New("short app read")
	}
	return int(n), nil
}

func summarizeLocalApp(ctx context.Context, path, want string) (fileSummary, error) {
	var result fileSummary
	if want == "" || ctx.Err() != nil {
		return result, errors.New("no verified app identity for this connection")
	}
	_, err := sourceHandle(path, want, true, func(h windows.Handle, info windows.ByHandleFileInformation) error {
		var err error
		result, err = summarizeProgram(ctx, appHandleReader(h), int64(info.FileSizeHigh)<<32|int64(info.FileSizeLow))
		return err
	})
	if err != nil {
		return fileSummary{}, err
	}
	return result, nil
}

func sourceHandle(path, want string, read bool, action func(windows.Handle, windows.ByHandleFileInformation) error) (string, error) {
	fail := errors.New("the recorded app file moved, changed or could not be verified")
	if !sourcePathSyntax(path) || !localSourceDrive(path[:2]) {
		return "", fail
	}
	if action != nil && want == "" || read && action == nil {
		return "", fail
	}
	var handles []windows.Handle
	defer func() {
		for i := len(handles) - 1; i >= 0; i-- {
			windows.CloseHandle(handles[i])
		}
	}()
	for i := 3; i <= len(path); i++ {
		if i != len(path) && path[i] != '\\' {
			continue
		}
		last := i == len(path)
		name, err := windows.UTF16PtrFromString(path[:i])
		if err != nil {
			return "", fail
		}
		if !last && action == nil {
			attrs, err := windows.GetFileAttributes(name)
			if err != nil || attrs&unsafeSourceFlags != 0 || attrs&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
				return "", fail
			}
			continue
		}
		flags := uint32(windows.FILE_FLAG_OPEN_REPARSE_POINT)
		share := uint32(windows.FILE_SHARE_READ)
		if !last {
			flags |= windows.FILE_FLAG_BACKUP_SEMANTICS
			share |= windows.FILE_SHARE_WRITE
		}
		if action == nil {
			share |= windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE
		}
		access := uint32(windows.FILE_READ_ATTRIBUTES)
		if last && read {
			attrs, err := windows.GetFileAttributes(name)
			if err != nil || attrs&(unsafeSourceFlags|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
				return "", fail
			}
			access |= windows.GENERIC_READ
			flags |= windows.FILE_FLAG_SEQUENTIAL_SCAN
		}
		h, err := windows.CreateFile(name, access, share, nil, windows.OPEN_EXISTING, flags, 0)
		if err != nil {
			return "", fail
		}
		handles = append(handles, h)
		var info windows.ByHandleFileInformation
		if windows.GetFileInformationByHandle(h, &info) != nil || info.FileAttributes&unsafeSourceFlags != 0 ||
			(info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0) == last {
			return "", fail
		}
		if !last {
			continue
		}
		if typ, err := windows.GetFileType(h); err != nil || typ != windows.FILE_TYPE_DISK {
			return "", fail
		}
		final := make([]uint16, len(path)+8)
		n, err := windows.GetFinalPathNameByHandle(h, &final[0], uint32(len(final)), 0)
		if err != nil || n == 0 || n >= uint32(len(final)) || !strings.EqualFold(windows.UTF16ToString(final[:n]), `\\?\`+path) {
			return "", fail
		}
		if info.FileIndexHigh == 0 && info.FileIndexLow == 0 {
			return "", fail
		}
		stamp := fmt.Sprintf("%x-%x-%x-%x-%x-%x-%x", info.VolumeSerialNumber, info.FileIndexHigh, info.FileIndexLow,
			info.CreationTime.Nanoseconds(), info.LastWriteTime.Nanoseconds(), info.FileSizeHigh, info.FileSizeLow)
		if want != "" && stamp != want {
			return "", fail
		}
		if action != nil {
			return stamp, action(h, info)
		}
		return stamp, nil
	}
	return "", fail
}
func sourceStamp(path string) string {
	stamp, _ := verifiedSource(path, "", nil)
	return stamp
}
func describeSource(path, stamp string) (fileInfo, bool) {
	var result fileInfo
	_, err := verifiedSource(path, stamp, func(i windows.ByHandleFileInformation) error {
		result.Size = int64(i.FileSizeHigh)<<32 | int64(i.FileSizeLow)
		result.Modified = i.LastWriteTime.Nanoseconds() / int64(time.Millisecond)
		readVersionStrings(path, &result)
		return nil
	})
	return result, err == nil
}

// Version-resource strings are file-provided labels. They do not prove
// who signed an executable, and must never influence protection decisions.
func readVersionStrings(path string, out *fileInfo) {
	n, err := windows.GetFileVersionInfoSize(path, nil)
	if err != nil || n < 4 || n > 2<<20 {
		return
	}
	data := make([]byte, n)
	block := unsafe.Pointer(&data[0])
	if windows.GetFileVersionInfo(path, 0, n, block) != nil {
		return
	}
	var translations [][2]uint16
	query := func(key string, binary bool) []uint16 {
		var p *uint16
		var count uint32
		if windows.VerQueryValue(block, key, unsafe.Pointer(&p), &count) != nil || p == nil {
			return nil
		}
		if binary {
			count /= 2
		}
		offset := uintptr(unsafe.Pointer(p)) - uintptr(block)
		if offset >= uintptr(n) || offset%2 != 0 || uintptr(count) > (uintptr(n)-offset)/2 {
			return nil
		}
		return unsafe.Slice(p, count)
	}
	values := query(`\VarFileInfo\Translation`, true)
	for i := 0; i+1 < len(values) && len(translations) < 8; i += 2 {
		translations = append(translations, [2]uint16{values[i], values[i+1]})
	}
	translations = append(translations, [2]uint16{0x0409, 0x04b0}, [2]uint16{0x0409, 0x04e4})
	field := func(key string) string {
		for _, pair := range translations {
			v := query(fmt.Sprintf(`\StringFileInfo\%04x%04x\%s`, pair[0], pair[1], key), false)
			if len(v) == 0 || len(v) > 512 {
				continue
			}
			s := strings.TrimSpace(windows.UTF16ToString(v))
			if s != "" && safeSourceText(s) {
				return s
			}
		}
		return ""
	}
	out.Product = field("ProductName")
	out.Description = field("FileDescription")
	out.Company = field("CompanyName")
	out.Version = field("FileVersion")
	runtime.KeepAlive(data)
}

var sourceShell = windows.NewLazySystemDLL("shell32.dll")
var sourceParse = sourceShell.NewProc("SHParseDisplayName")
var sourceSelect = sourceShell.NewProc("SHOpenFolderAndSelectItems")

func withShellItem(path string, selectItem func(unsafe.Pointer) error) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	failure := errors.New("Windows could not show this file. You can copy its path instead")
	if err := windows.CoInitializeEx(0, windows.COINIT_APARTMENTTHREADED); err != nil && err != syscall.Errno(1) {
		return failure
	}
	defer windows.CoUninitialize()
	ptr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return failure
	}
	var item unsafe.Pointer
	hr, _, _ := sourceParse.Call(uintptr(unsafe.Pointer(ptr)), 0, uintptr(unsafe.Pointer(&item)), 0, 0)
	if int32(hr) < 0 || item == nil {
		return failure
	}
	defer windows.CoTaskMemFree(item)
	return selectItem(item)
}

func revealSource(path, stamp string) error {
	_, err := verifiedSource(path, stamp, func(_ windows.ByHandleFileInformation) error {
		return withShellItem(path, func(item unsafe.Pointer) error {
			// cidl=0 selects this item in its parent. Do not execute the file.
			hr, _, _ := sourceSelect.Call(uintptr(item), 0, 0, 0)
			if int32(hr) < 0 {
				return errors.New("File Explorer could not show this app. Try Copy path")
			}
			return nil
		})
	})
	return err
}

// Only query the local Service Control Manager on demand for a live service
// host. These names describe the host now, not the service that sent traffic.
func hostedServices(pid uint32, started int64) []string {
	if pid <= 4 || started <= 0 {
		return nil
	}
	mgr, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_ENUMERATE_SERVICE)
	if err != nil {
		return nil
	}
	defer windows.CloseServiceHandle(mgr)
	buf := make([]byte, 256<<10)
	var resume, needed, count uint32
	var names []string
	for page := 0; page < 4; page++ {
		err = windows.EnumServicesStatusEx(mgr, windows.SC_ENUM_PROCESS_INFO, windows.SERVICE_WIN32, windows.SERVICE_ACTIVE,
			&buf[0], uint32(len(buf)), &needed, &count, &resume, nil)
		if err != nil && err != windows.ERROR_MORE_DATA {
			return nil
		}
		if uintptr(count) > uintptr(len(buf))/unsafe.Sizeof(windows.ENUM_SERVICE_STATUS_PROCESS{}) {
			return nil
		}
		items := unsafe.Slice((*windows.ENUM_SERVICE_STATUS_PROCESS)(unsafe.Pointer(&buf[0])), count)
		for _, v := range items {
			if v.ServiceStatusProcess.ProcessId != pid || v.ServiceStatusProcess.CurrentState != windows.SERVICE_RUNNING || len(names) >= 32 {
				continue
			}
			name := windows.UTF16PtrToString(v.ServiceName)
			label := windows.UTF16PtrToString(v.DisplayName)
			if name == "" || !safeSourceText(name) {
				continue
			}
			if label != "" && label != name && safeSourceText(label) {
				name = label + " (" + name + ")"
			}
			names = append(names, name)
		}
		if err == nil {
			break
		}
	}
	if current := windowsOwner(pid); current.Started != started || !strings.EqualFold(current.Program, "svchost.exe") {
		return nil
	}
	sort.Strings(names)
	return names
}
