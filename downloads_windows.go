package main

import (
	"errors"
	"golang.org/x/sys/windows"
	"os"
	"path/filepath"
	"syscall"
)

const extraOpenFlags = 0

func plainFile(f os.FileInfo) bool {
	v, ok := f.Sys().(*syscall.Win32FileAttributeData)
	return ok && v.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_OFFLINE) == 0
}
func downloadsPath(selected string) (string, error) {
	if selected == "" {
		path, err := windows.KnownFolderPath(windows.FOLDERID_Downloads, windows.KF_FLAG_DONT_VERIFY)
		if err != nil {
			return "", err
		}
		selected = path
	}
	vol := filepath.VolumeName(selected)
	if len(vol) != 2 || !filepath.IsAbs(selected) {
		return "", errors.New("choose a folder on a fixed local drive")
	}
	drive, err := windows.UTF16PtrFromString(vol + "\\")
	if err != nil || windows.GetDriveType(drive) != windows.DRIVE_FIXED {
		return "", errors.New("choose a folder on a fixed local drive")
	}
	for folder := filepath.Clean(selected); len(folder) > 3; folder = filepath.Dir(folder) {
		ptr, err := windows.UTF16PtrFromString(folder)
		if err != nil {
			return "", err
		}
		flags, err := windows.GetFileAttributes(ptr)
		if err != nil || flags&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return "", errors.New("choose an existing folder without junctions or symbolic links")
		}
	}
	return filepath.Clean(selected), nil
}
