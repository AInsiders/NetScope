package main

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

func procAddress(text string) (netip.AddrPort, bool) {
	ipHex, portHex, ok := strings.Cut(text, ":")
	if !ok {
		return netip.AddrPort{}, false
	}
	b, err := hex.DecodeString(ipHex)
	if err != nil || len(b) != 4 && len(b) != 16 {
		return netip.AddrPort{}, false
	}
	for i := 0; i < len(b); i += 4 {
		b[i], b[i+1], b[i+2], b[i+3] = b[i+3], b[i+2], b[i+1], b[i]
	}
	ip, _ := netip.AddrFromSlice(b)
	port, err := strconv.ParseUint(portHex, 16, 16)
	return netip.AddrPortFrom(ip.Unmap(), uint16(port)), err == nil
}
func readNetwork(iface string) (snapshot, error) {
	s := snapshot{counts: counters{}}
	if iface != "" {
		i, err := net.InterfaceByName(iface)
		if err != nil {
			return s, err
		}
		ips, err := i.Addrs()
		if err != nil {
			return s, err
		}
		s.allowed = map[netip.Addr]bool{}
		for _, ip := range ips {
			if prefix, e := netip.ParsePrefix(ip.String()); e == nil {
				s.allowed[prefix.Addr().Unmap()] = true
			}
		}
	}
	data, err := os.ReadFile("/proc/net/dev")
	if err != nil {
		return s, err
	}
	for _, line := range strings.Split(string(data), "\n") {
		name, values, ok := strings.Cut(line, ":")
		name = strings.TrimSpace(name)
		if !ok || name == "lo" || iface != "" && name != iface {
			continue
		}
		fields := strings.Fields(values)
		if len(fields) < 9 {
			continue
		}
		in, e := strconv.ParseUint(fields[0], 10, 64)
		out, e2 := strconv.ParseUint(fields[8], 10, 64)
		if e == nil && e2 == nil {
			s.counts[name] = volume{in, out}
		}
	}
	for _, path := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		f, err := os.Open(path)
		if err != nil {
			if os.IsNotExist(err) && strings.HasSuffix(path, "6") {
				continue
			}
			return s, err
		}
		scan := bufio.NewScanner(f)
		for scan.Scan() {
			fields := strings.Fields(scan.Text())
			if len(fields) < 4 {
				continue
			}
			state := map[string]string{"01": "established", "02": "outbound", "03": "inbound", "0A": "listen"}[fields[3]]
			if state == "" {
				continue
			}
			local, ok1 := procAddress(fields[1])
			remote, ok2 := procAddress(fields[2])
			if ok1 && ok2 {
				s.sockets = append(s.sockets, socketEntry{tcpPair{local, remote}, state, 0})
			}
		}
		f.Close()
		if err = scan.Err(); err != nil {
			return s, fmt.Errorf("TCP table: %w", err)
		}
	}
	return s, nil
}

// Linux /proc/net/tcp entries do not expose a process ID.
func processBaseName(uint32) string { return "" }
