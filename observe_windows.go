package main

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var tcpTable = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetExtendedTcpTable")

func windowsTCP(ipv6 bool) ([]socketEntry, error) {
	family := uintptr(windows.AF_INET)
	if ipv6 {
		family = windows.AF_INET6
	}
	buf := make([]byte, 32*1024)
	for n := 0; n < 5; n++ {
		size := uint32(len(buf))
		const ownerPIDAll = 5
		result, _, _ := tcpTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, family, ownerPIDAll, 0)
		if result == 0 {
			return decodeTCPTable(buf, ipv6)
		}
		if result != uintptr(windows.ERROR_INSUFFICIENT_BUFFER) || size > 64<<20 {
			return nil, syscall.Errno(result)
		}
		buf = make([]byte, int(size)+4096)
	}
	return nil, fmt.Errorf("the TCP table changed too quickly to read")
}
func readNetwork(iface string) (snapshot, error) {
	s := snapshot{counts: counters{}}
	interfaces, err := net.Interfaces()
	if err != nil {
		return s, err
	}
	for _, i := range interfaces {
		if i.Flags&net.FlagLoopback != 0 || i.Flags&net.FlagUp == 0 || iface != "" && !strings.EqualFold(i.Name, iface) {
			continue
		}
		row := windows.MibIfRow2{InterfaceIndex: uint32(i.Index)}
		if err = windows.GetIfEntry2Ex(windows.MibIfTableNormal, &row); err != nil {
			return s, err
		}
		s.counts[i.Name] = volume{row.InOctets, row.OutOctets}
		if iface != "" {
			ips, err := i.Addrs()
			if err != nil {
				return s, err
			}
			s.allowed = map[netip.Addr]bool{}
			for _, ip := range ips {
				if p, e := netip.ParsePrefix(ip.String()); e == nil {
					s.allowed[p.Addr().Unmap()] = true
				}
			}
		}
	}
	for _, v6 := range []bool{false, true} {
		rows, err := windowsTCP(v6)
		if err != nil {
			if v6 && err == windows.ERROR_NOT_SUPPORTED {
				continue
			}
			return s, err
		}
		s.sockets = append(s.sockets, rows...)
	}
	return s, nil
}

// Windows returns addresses and ports in network byte order, state in host order.
func decodeTCPTable(buf []byte, ipv6 bool) ([]socketEntry, error) {
	if len(buf) < 4 {
		return nil, fmt.Errorf("short TCP table")
	}
	n := int(binary.LittleEndian.Uint32(buf))
	buf = buf[4:]
	width, localIP, peerIP, addrLen, localPort, remotePort, stateAt := 24, 4, 12, 4, 8, 16, 0
	if ipv6 {
		width, localIP, peerIP, addrLen, localPort, remotePort, stateAt = 56, 0, 24, 16, 20, 44, 48
	}
	if n > len(buf)/width {
		return nil, fmt.Errorf("truncated TCP table")
	}
	out := make([]socketEntry, 0, n)
	for i := 0; i < n; i++ {
		row := buf[i*width : (i+1)*width]
		var state string
		switch binary.LittleEndian.Uint32(row[stateAt:]) {
		case 2:
			state = "listen"
		case 3:
			state = "outbound"
		case 4:
			state = "inbound"
		case 5:
			state = "established"
		default:
			continue
		}
		endpoint := func(addr, port int) netip.AddrPort {
			ip, _ := netip.AddrFromSlice(row[addr : addr+addrLen])
			return netip.AddrPortFrom(ip.Unmap(), binary.BigEndian.Uint16(row[port:]))
		}
		out = append(out, socketEntry{tcpPair{endpoint(localIP, localPort), endpoint(peerIP, remotePort)}, state, binary.LittleEndian.Uint32(row[width-4:])})
	}
	return out, nil
}

func processBaseName(pid uint32) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	var path [1024]uint16
	n := uint32(len(path))
	if windows.QueryFullProcessImageName(h, 0, &path[0], &n) != nil || n == 0 {
		return ""
	}
	return filepath.Base(windows.UTF16ToString(path[:n]))
}
