package home

import (
	"encoding/hex"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

func systemTables(all []adapter) ([]gateway, []neighbor, error) {
	routes, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return nil, nil, err
	}
	cache, _ := os.ReadFile("/proc/net/arp")
	g, n := linuxRows(string(routes), string(cache), all)
	return g, n, nil
}
func linuxRows(routes, arp string, all []adapter) ([]gateway, []neighbor) {
	names := map[string]uint32{}
	for _, i := range all {
		names[i.name] = i.index
	}
	var gates []gateway
	var peers []neighbor
	for line := range strings.Lines(routes) {
		f := strings.Fields(line)
		if len(f) < 8 || f[1] != "00000000" || f[7] != "00000000" || names[f[0]] == 0 {
			continue
		}
		flags, err := strconv.ParseUint(f[3], 16, 32)
		if err != nil || flags&3 != 3 || flags&0x200 != 0 {
			continue
		}
		b, err := hex.DecodeString(f[2])
		if err != nil || len(b) != 4 {
			continue
		}
		ip := netip.AddrFrom4([4]byte{b[3], b[2], b[1], b[0]})
		metric, err := strconv.ParseUint(f[6], 10, 32)
		if err != nil || !ip.IsPrivate() {
			continue
		}
		gates = append(gates, gateway{names[f[0]], uint32(metric), ip.String()})
	}
	for line := range strings.Lines(arp) {
		f := strings.Fields(line)
		if len(f) != 6 || names[f[5]] == 0 {
			continue
		}
		flags, err := strconv.ParseUint(f[2], 0, 32)
		if err != nil || flags&2 == 0 || flags&8 != 0 {
			continue
		}
		peers = append(peers, neighbor{names[f[5]], f[0], f[3]})
	}
	return gates, peers
}
