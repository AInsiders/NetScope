//go:build windows && amd64

package main

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var udpTable = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetExtendedUdpTable")

func windowsUDPPorts() ([]socketEntry, error) {
	var result []socketEntry
	for _, family := range []uintptr{windows.AF_INET, windows.AF_INET6} {
		size := uint32(32 << 10)
		done := false
		for retry := 0; retry < 5 && size > 0 && size <= 8<<20; retry++ {
			buf := make([]byte, size)
			const ownerPID = 1
			code, _, _ := udpTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, family, ownerPID, 0)
			if code == uintptr(windows.ERROR_INSUFFICIENT_BUFFER) {
				continue
			}
			if code == uintptr(windows.ERROR_NOT_SUPPORTED) && family == windows.AF_INET6 {
				done = true
				break
			}
			if code != 0 {
				return result, syscall.Errno(code)
			}
			entries, err := decodeUDPPorts(buf, family == windows.AF_INET6)
			if err != nil {
				return result, err
			}
			result = append(result, entries...)
			done = true
			break
		}
		if !done {
			return result, errors.New("UDP table changed too quickly")
		}
	}
	return result, nil
}
func decodeUDPPorts(buf []byte, v6 bool) ([]socketEntry, error) {
	width, ipSize, portOffset := 12, 4, 4
	if v6 {
		width, ipSize, portOffset = 28, 16, 20
	}
	if len(buf) < 4 || int(binary.LittleEndian.Uint32(buf)) > (len(buf)-4)/width {
		return nil, errors.New("truncated UDP table")
	}
	count := int(binary.LittleEndian.Uint32(buf))
	out := make([]socketEntry, 0, count)
	for i := 0; i < count; i++ {
		row := buf[4+i*width : 4+(i+1)*width]
		addr, _ := netip.AddrFromSlice(row[:ipSize])
		port := binary.BigEndian.Uint16(row[portOffset:])
		out = append(out, socketEntry{tcpPair: tcpPair{Local: netip.AddrPortFrom(addr.Unmap(), port)}, pid: binary.LittleEndian.Uint32(row[width-4:]), state: "bound"})
	}
	return out, nil
}
