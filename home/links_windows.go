package home

import (
	"encoding/binary"
	"errors"
	"golang.org/x/sys/windows"
	"net"
	"net/netip"
	"unsafe"
)

var ipv4Neighbors = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetIpNetTable")

func windowsRows(b []byte) []neighbor {
	// MIB_IPNETTABLE has a 4-byte count followed by MIB_IPNETROW entries.
	var result []neighbor
	if len(b) < 4 {
		return nil
	}
	n := int(binary.LittleEndian.Uint32(b))
	b = b[4:]
	if n > len(b)/24 {
		return nil
	}
	for i := 0; i < n; i++ {
		row := b[i*24 : (i+1)*24]
		size := binary.LittleEndian.Uint32(row[4:])
		kind := binary.LittleEndian.Uint32(row[20:])
		if size != 6 || kind != 3 && kind != 4 {
			continue
		}
		addr := netip.AddrFrom4([4]byte(row[16:20]))
		result = append(result, neighbor{binary.LittleEndian.Uint32(row), addr.String(), net.HardwareAddr(row[8:14]).String()})
	}
	return result
}
func windowsCache() []neighbor {
	if ipv4Neighbors.Find() != nil {
		return nil
	}
	size := uint32(16384)
	for i := 0; i < 4 && size > 0 && size <= 8<<20; i++ {
		buffer := make([]byte, size)
		code, _, _ := ipv4Neighbors.Call(uintptr(unsafe.Pointer(&buffer[0])), uintptr(unsafe.Pointer(&size)), 0)
		if code == 0 && size <= uint32(len(buffer)) {
			return windowsRows(buffer[:size])
		}
		if code != uintptr(windows.ERROR_INSUFFICIENT_BUFFER) {
			break
		}
	}
	return nil
}
func systemTables(_ []adapter) ([]gateway, []neighbor, error) {
	size := uint32(16384)
	for i := 0; i < 4 && size > 0 && size <= 8<<20; i++ {
		buf := make([]byte, size)
		head := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
		err := windows.GetAdaptersAddresses(windows.AF_INET, windows.GAA_FLAG_INCLUDE_GATEWAYS, 0, head, &size)
		if err == windows.ERROR_BUFFER_OVERFLOW {
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		var routes []gateway
		for row := head; row != nil; row = row.Next {
			if row.OperStatus != windows.IfOperStatusUp || row.IfType != windows.IF_TYPE_ETHERNET_CSMACD && row.IfType != windows.IF_TYPE_IEEE80211 {
				continue
			}
			for g := row.FirstGatewayAddress; g != nil; g = g.Next {
				ip := g.Address.IP().To4()
				if ip != nil && ip.IsPrivate() {
					routes = append(routes, gateway{row.IfIndex, row.Ipv4Metric, ip.String()})
				}
			}
		}
		return routes, windowsCache(), nil
	}
	return nil, nil, errors.New("network adapters changed while reading")
}
