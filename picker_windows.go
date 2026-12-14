package main

import (
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Native OPENFILENAMEW from commdlg.h. Only the locally selected file can be
// connected. The browser cannot pass a path, command line, or executable.
type openFileName struct {
	size                             uint32
	owner, instance                  uintptr
	filter, customFilter             *uint16
	maxFilter, filterIndex           uint32
	file                             *uint16
	maxFile                          uint32
	fileTitle                        *uint16
	maxTitle                         uint32
	initialDir, title                *uint16
	flags                            uint32
	fileOffset, extension            uint16
	defExt                           *uint16
	custom, hook, template, reserved uintptr
	reserved2, flagsEx               uint32
}

var nativeLogPicker = chooseWindowsLog

func chooseWindowsLog() (string, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	dialogs := windows.NewLazySystemDLL("comdlg32.dll")
	var file [32768]uint16
	filter := utf16.Encode([]rune("IDS alerts (*.log, *.ids, *.json, *.ndjson, *.txt)\x00*.log;*.ids;*.json;*.ndjson;*.txt\x00All files\x00*.*\x00\x00"))
	title, _ := windows.UTF16PtrFromString("NetScope - Select the local Snort or Suricata alert log")
	const fileMustExist = 0x1000
	const pathMustExist = 0x800
	const noChangeDir = 0x8
	const hideReadonly = 0x4
	const explorer = 0x80000
	const dontAddToRecent = 0x02000000
	req := openFileName{size: uint32(unsafe.Sizeof(openFileName{})), filter: &filter[0], filterIndex: 1,
		file: &file[0], maxFile: uint32(len(file)), title: title, flags: fileMustExist | pathMustExist | noChangeDir | hideReadonly | explorer | dontAddToRecent}
	ok, _, _ := dialogs.NewProc("GetOpenFileNameW").Call(uintptr(unsafe.Pointer(&req)))
	runtime.KeepAlive(req)
	if ok == 0 {
		code, _, _ := dialogs.NewProc("CommDlgExtendedError").Call()
		if code == 0 {
			return "", nil
		}
		return "", fmt.Errorf("Windows file dialog returned error %#x", code)
	}
	path := windows.UTF16ToString(file[:])
	volume := filepath.VolumeName(path)
	if len(volume) != 2 || strings.HasPrefix(path, `\\`) || !filepath.IsAbs(path) {
		return "", errors.New("choose a file on a local drive")
	}
	drive, _ := windows.UTF16PtrFromString(volume + `\`)
	if windows.GetDriveType(drive) != windows.DRIVE_FIXED {
		return "", errors.New("choose a log on a local fixed drive")
	}
	return path, nil
}
