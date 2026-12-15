//go:build windows && amd64

package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Only the test binary and temporary inert data are read here.
func TestWindowsVerifiedFileReader(t *testing.T) {
	path, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	stamp := sourceStamp(path)
	r, err := summarizeLocalApp(ctx, path, stamp)
	if err != nil || len(r.shape) != 132 || len(r.digest) != 64 {
		t.Fatal("local PE check", err)
	}
	temp := filepath.Join(t.TempDir(), "blank.exe")
	if err = os.WriteFile(temp, []byte("no executable content"), 0600); err != nil {
		t.Fatal(err)
	}
	before := sourceStamp(temp)
	if before == "" {
		t.Fatal("missing identity")
	}
	if err = os.WriteFile(temp, []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = summarizeLocalApp(ctx, temp, before); err == nil {
		t.Fatal("accepted changed app")
	}
	if _, err = summarizeLocalApp(ctx, path, ""); err == nil {
		t.Fatal("accepted absent identity")
	}
	if _, err = summarizeLocalApp(ctx, path+":data", stamp); err == nil {
		t.Fatal("accepted alternate data stream")
	}
	if _, err = summarizeLocalApp(ctx, strings.Repeat("\\", 2)+"invalid.example.invalid\\file.exe", stamp); err == nil {
		t.Fatal("accepted nonlocal path")
	}
}
