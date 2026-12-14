//go:build windows && amd64

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestDesktopDeviceWindowsProfiles(t *testing.T) {
	// Only inspect this machine's adapter classifications. Do not open any
	// discovery sockets or dial another computer in automated tests.
	networks, err := windowsDeviceNetworks()
	if err != nil {
		t.Fatal("could not read Windows profile categories")
	}
	counts := map[string]int{}
	for _, n := range networks {
		counts[n.Category]++
		if n.Category == "Public" && n.trusted(deviceConfig{}) {
			t.Fatal("Public automatically trusted")
		}
		if !isID(n.Key) || n.Index <= 0 || !n.Network.IsValid() || n.IP == "" {
			t.Fatal("invalid adapter metadata")
		}
		if n.Category != "Private" && n.Category != "Domain" && n.Category != "Public" {
			t.Fatal("unknown profile")
		}
	}
	t.Logf("Local eligible physical profiles only: %d private, %d domain, %d public", counts["Private"], counts["Domain"], counts["Public"])
}
func TestDesktopDeviceEncryptedTrust(t *testing.T) {
	d, _ := testDesktop(t)
	temp := filepath.Join(t.TempDir(), "test.dpapi")
	key := bytes.Repeat([]byte{3}, 32)
	protect, _ := secureStorage(key, "devices", protectProfile)
	open := func(p dataProtector) (*deviceCenter, error) {
		return storedDeviceCenter(d, temp, p, func() bool { return true })
	}
	c, err := open(protect)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.action(deviceAction{Action: "name", Name: "Personal laptop fixture", Confirm: true}); err != nil {
		t.Fatal(err)
	}
	if _, err = c.action(deviceAction{Action: "disable", Confirm: true}); err != nil {
		t.Fatal(err)
	}
	id := c.id
	c.close()
	raw, err := os.ReadFile(temp)
	if err != nil || bytes.Contains(raw, c.cfg.Seed) || bytes.Contains(raw, []byte("Personal laptop fixture")) || json.Valid(raw) {
		t.Fatal("private file not encrypted")
	}
	wrong, _ := secureStorage(key, "learning", protectProfile)
	if _, err = open(wrong); err == nil {
		t.Fatal("invalid store type")
	}
	other, _ := secureStorage(bytes.Repeat([]byte{7}, 32), "devices", protectProfile)
	if _, err = open(other); err == nil {
		t.Fatal("wrong key")
	}
	loaded, err := open(protect)
	if err != nil || loaded.id != id || !loaded.cfg.Disabled || loaded.cfg.Name != "Personal laptop fixture" {
		t.Fatal("missing device record")
	}
	loaded.close()
	raw[len(raw)/2] ^= 0x4
	if err = os.WriteFile(temp, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = open(protect); err == nil {
		t.Fatal("corrupted store was replaced")
	}
	unchanged, _ := os.ReadFile(temp)
	if !bytes.Equal(raw, unchanged) {
		t.Fatal("overwrote unreadable store")
	}
}
