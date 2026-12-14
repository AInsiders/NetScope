package main

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

const extraOpenFlags = unix.O_NOFOLLOW | unix.O_NONBLOCK

func plainFile(f os.FileInfo) bool {
	st, ok := f.Sys().(*syscall.Stat_t)
	return ok && st.Nlink == 1
}
func downloadsPath(selected string) (string, error) {
	if selected == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		selected = filepath.Join(home, "Downloads")
	}
	if !filepath.IsAbs(selected) {
		return "", errors.New("choose an absolute local folder path")
	}
	var st unix.Statfs_t
	if err := unix.Statfs(selected, &st); err == nil {
		switch st.Type {
		case unix.NFS_SUPER_MAGIC, unix.CIFS_SUPER_MAGIC, unix.SMB_SUPER_MAGIC, unix.SMB2_SUPER_MAGIC, unix.PROC_SUPER_MAGIC, unix.SYSFS_MAGIC:
			return "", errors.New("choose a local downloads folder")
		}
	}
	return filepath.Clean(selected), nil
}
