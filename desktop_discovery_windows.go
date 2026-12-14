//go:build windows && amd64

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"

	"github.com/yusufpapurcu/wmi"
	"golang.org/x/sys/windows"
)

type deviceProfile struct {
	InterfaceIndex, NetworkCategory uint32
	InstanceID, Name                string
}

// Only enumerate this machine's configured adapter profiles. Require an
// unambiguous profile and a physical Ethernet or Wi-Fi interface. The
// optional public-network exception is scoped to this exact Windows profile,
// adapter, name and subnet. It never changes Windows network classification.
func windowsDeviceNetworks() ([]deviceNetwork, error) {
	client := wmi.Client{NonePtrZero: true}
	var rows []deviceProfile
	if err := client.Query("SELECT InterfaceIndex,NetworkCategory,InstanceID,Name FROM MSFT_NetConnectionProfile", &rows, nil, `root\StandardCimv2`); err != nil {
		return nil, err
	}
	byIndex := map[uint32]deviceProfile{}
	for _, row := range rows {
		if _, exists := byIndex[row.InterfaceIndex]; exists {
			byIndex[row.InterfaceIndex] = deviceProfile{}
			continue
		}
		byIndex[row.InterfaceIndex] = row
	}
	nics, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []deviceNetwork
	seen := map[netip.Addr]bool{}
	for _, nic := range nics {
		idx := uint32(nic.Index)
		profile := byIndex[idx]
		if nic.Flags&net.FlagUp == 0 || nic.Flags&net.FlagMulticast == 0 || nic.Flags&(net.FlagLoopback|net.FlagPointToPoint) != 0 || profile.InterfaceIndex == 0 || profile.InstanceID == "" || profile.Name == "" {
			continue
		}
		cat := map[uint32]string{0: "Public", 1: "Private", 2: "Domain"}[profile.NetworkCategory]
		row := windows.MibIfRow2{InterfaceIndex: idx}
		if cat == "" || windows.GetIfEntry2Ex(windows.MibIfTableNormal, &row) != nil || row.InterfaceAndOperStatusFlags&1 == 0 || row.Type != 6 && row.Type != 71 {
			continue
		}
		addrs, err := nic.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			prefix, err := netip.ParsePrefix(a.String())
			if err != nil || !privateLAN(prefix.Addr()) || prefix.Bits() < 8 || prefix.Bits() > 30 || seen[prefix.Addr()] {
				continue
			}
			seen[prefix.Addr()] = true
			hash := sha256.Sum256([]byte(strings.Join([]string{row.InterfaceGuid.String(), profile.InstanceID, profile.Name, prefix.Masked().String()}, "\x00")))
			out = append(out, deviceNetwork{localLAN: localLAN{IP: prefix.Addr().String(), Name: nic.Name, Network: prefix.Masked()}, Key: hex.EncodeToString(hash[:16]), Index: nic.Index, Category: cat})
		}
	}
	return out, nil
}
func storedDeviceCenter(d *desktopShield, path string, protect dataProtector, unlocked func() bool) (*deviceCenter, error) {
	var config deviceConfig
	f, err := os.Open(path)
	if err == nil {
		data, readErr := io.ReadAll(io.LimitReader(f, 2<<20))
		f.Close()
		if readErr != nil || len(data) == 0 || len(data) >= 2<<20 {
			return nil, errAccessStore
		}
		plain, openErr := protect(data, false)
		if openErr != nil {
			return nil, errAccessStore
		}
		defer clear(plain)
		if json.Unmarshal(plain, &config) != nil || config.Version != 1 || len(config.Seed) != 32 {
			return nil, errAccessStore
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, errAccessStore
	}
	save := func(v deviceConfig) error {
		raw, err := json.Marshal(v)
		if err != nil {
			return err
		}
		defer clear(raw)
		data, err := protect(raw, true)
		if err != nil || len(data) >= 2<<20 {
			return errAccessStore
		}
		return writePrivateFile(path, data)
	}
	return initDeviceCenter(d, config, save, unlocked)
}
