//go:build windows && amd64

package main

import (
	"net"
	"net/netip"
	"strings"
	"time"
	"unsafe"

	"github.com/yusufpapurcu/wmi"
	"golang.org/x/sys/windows"
)

type cachedNeighbor struct {
	IPAddress, LinkLayerAddress string
	InterfaceIndex              uint32
	State                       uint8
}
type cachedAnswer struct {
	Entry, Name, Data  string
	TimeToLive, Status uint32
	Type               uint16
}

func adapterGateways() map[neighborID]bool {
	out := map[neighborID]bool{}
	size := uint32(32768)
	for i := 0; i < 4 && size > 0 && size <= 8<<20; i++ {
		buf := make([]byte, size)
		head := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, windows.GAA_FLAG_INCLUDE_GATEWAYS, 0, head, &size)
		if err == windows.ERROR_BUFFER_OVERFLOW {
			continue
		}
		if err != nil {
			return out
		}
		for a := head; a != nil; a = a.Next {
			if a.OperStatus != windows.IfOperStatusUp {
				continue
			}
			for g := a.FirstGatewayAddress; g != nil; g = g.Next {
				addr, ok := netip.AddrFromSlice(g.Address.IP())
				if !ok {
					continue
				}
				idx := a.IfIndex
				if addr.Unmap().Is6() {
					idx = a.Ipv6IfIndex
				}
				out[neighborID{idx, addr.Unmap()}] = true
			}
		}
		break
	}
	return out
}
func (n *networkContext) collectNeighbors(rows []cachedNeighbor, gateways map[neighborID]bool) {
	valid := map[uint32][]netip.Prefix{}
	for _, a := range n.Adapters {
		valid[a.Index] = append(valid[a.Index], a.Prefix)
	}
	conflicted := map[neighborID]bool{}
	for _, row := range rows {
		if len(n.Neighbors) >= 4096 {
			break
		}
		ip, err := netip.ParseAddr(row.IPAddress)
		if err != nil {
			continue
		}
		ip = ip.WithZone("").Unmap()
		if ip.IsLoopback() || ip.IsMulticast() || ip.IsUnspecified() || ip.String() == "255.255.255.255" {
			continue
		}
		if _, own := n.Adapters[ip]; own {
			continue
		}
		k := neighborID{row.InterfaceIndex, ip}
		onLink := false
		for _, prefix := range valid[k.Index] {
			if (prefix.Contains(ip) && !broadcastOn(prefix, ip)) || gateways[k] {
				onLink = true
				break
			}
		}
		if !onLink || conflicted[k] {
			continue
		}
		state := map[uint8]string{2: "Checking", 3: "Checking", 4: "Cached", 5: "Reachable", 6: "Static"}[row.State]
		mac := normalizeMAC(row.LinkLayerAddress)
		if state == "" || mac == "" {
			continue
		}
		if old, ok := n.Neighbors[k]; ok && old.MAC != mac {
			delete(n.Neighbors, k)
			conflicted[k] = true
			continue
		}
		n.Neighbors[k] = localNeighbor{MAC: mac, State: state, Gateway: gateways[k]}
	}
}
func (n *networkContext) collectAnswers(rows []cachedAnswer) {
	for _, row := range rows {
		if len(n.Names) >= 16384 {
			break
		}
		if row.Status != 0 || row.TimeToLive == 0 || row.Type != 1 && row.Type != 28 {
			continue
		}
		ip, err := netip.ParseAddr(row.Data)
		if err != nil || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLoopback() || row.Type == 1 && !ip.Is4() || row.Type == 28 && !ip.Is6() {
			continue
		}
		ip = ip.Unmap()
		for _, s := range []string{row.Entry, row.Name} {
			name := strings.ToLower(strings.TrimSuffix(s, "."))
			if !validDomain(name) || len(n.Names[ip]) >= 8 {
				continue
			}
			if _, err := netip.ParseAddr(name); err == nil {
				continue
			}
			n.Names[ip] = append(n.Names[ip], nameHint{name, n.At + int64(min(row.TimeToLive, 75))*1000})
		}
	}
}

// These are local, read-only Windows cache providers. No ARP broadcast,
// name resolution, ping or request to another computer is performed.
func windowsNetworkContext(dns bool) *networkContext {
	n := &networkContext{At: time.Now().UnixMilli(), Adapters: map[netip.Addr]localAdapter{}, Neighbors: map[neighborID]localNeighbor{}, Names: map[netip.Addr][]nameHint{}}
	nics, err := net.Interfaces()
	if err != nil {
		n.NeighborError = true
		return n
	}
	ambiguous := map[netip.Addr]bool{}
	for _, a := range nics {
		if a.Flags&net.FlagLoopback != 0 || a.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, _ := a.Addrs()
		for _, addr := range addrs {
			prefix, err := netip.ParsePrefix(addr.String())
			if err != nil || prefix.Bits() <= 0 {
				continue
			}
			ip := prefix.Addr().Unmap()
			if ambiguous[ip] {
				continue
			}
			if old, ok := n.Adapters[ip]; ok && old.Index != uint32(a.Index) {
				delete(n.Adapters, ip)
				ambiguous[ip] = true
				continue
			}
			n.Adapters[ip] = localAdapter{uint32(a.Index), a.Name, normalizeMAC(a.HardwareAddr.String()), prefix.Masked()}
		}
	}
	client := wmi.Client{NonePtrZero: true}
	var peers []cachedNeighbor
	if err = client.Query("SELECT IPAddress,LinkLayerAddress,InterfaceIndex,State FROM MSFT_NetNeighbor", &peers, nil, `root\StandardCimv2`); err != nil {
		n.NeighborError = true
	} else {
		n.collectNeighbors(peers, adapterGateways())
	}
	if dns {
		var answers []cachedAnswer
		if err = client.Query("SELECT Entry,Name,Data,Type,TimeToLive,Status FROM MSFT_DNSClientCache", &answers, nil, `root\StandardCimv2`); err != nil {
			n.DNSProblem = true
		} else {
			n.collectAnswers(answers)
		}
	}
	return n
}
