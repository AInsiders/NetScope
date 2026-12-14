// Package home reads the operating system's existing IPv4 gateway and
// neighbor tables. Discovery sends no probes, pings, broadcasts or DNS.
package home

import (
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/netip"
	"sort"
	"strings"
	"unicode"
)

type Peer struct {
	IP           string
	MAC          string
	Name         string
	Kind         string
	Connection   string
	Source       string
	Online       string
	Access       string
	Protected    bool
	Controllable bool
}
type Link struct {
	Gateway     string
	Interface   string
	InterfaceID uint32
	RouterMAC   string
	OwnMAC      string
	Local       string
	Prefix      netip.Prefix
	Metric      uint32
	Peers       []Peer
	LocalIPs    map[string]bool
	LocalMACs   map[string]bool
}

type gateway struct {
	index, metric uint32
	ip            string
}
type neighbor struct {
	index   uint32
	ip, mac string
}

func MAC(raw string) string {
	a, err := net.ParseMAC(raw)
	if err != nil || len(a) != 6 || a[0]&1 != 0 {
		return ""
	}
	s := a.String()
	if s == "00:00:00:00:00:00" {
		return ""
	}
	return strings.ToUpper(s)
}
func Friendly(raw string) string {
	raw = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '<' || r == '>' {
			return -1
		}
		return r
	}, raw)
	runes := []rune(strings.Join(strings.Fields(raw), " "))
	return string(runes[:min(len(runes), 64)])
}
func address(s string) netip.Addr {
	x, _ := netip.ParseAddr(s)
	return x.Unmap()
}
func (l Link) Key() string {
	raw := sha256.Sum256([]byte(l.Gateway + "|" + l.RouterMAC + "|" + l.Interface + "|" + l.OwnMAC))
	return hex.EncodeToString(raw[:12])
}
func (l Link) SameNetwork(other Link) bool {
	return l.Key() == other.Key() && l.Local == other.Local && l.Prefix == other.Prefix && l.InterfaceID == other.InterfaceID
}
func (l Link) OnLink(ip string) bool {
	v := address(ip)
	// Exclude mapped aliases, the subnet address and directed broadcasts.
	return v.Is4() && v.IsPrivate() && ip == v.String() && l.Prefix.IsValid() &&
		l.Prefix.Contains(v) && v != l.Prefix.Masked().Addr() && l.Prefix.Contains(v.Next())
}
func (l Link) Ready() bool {
	return l.Gateway != l.Local && l.OnLink(l.Gateway) && l.OnLink(l.Local) && MAC(l.RouterMAC) != "" && MAC(l.RouterMAC) == l.RouterMAC && MAC(l.OwnMAC) != "" && MAC(l.OwnMAC) == l.OwnMAC && l.RouterMAC != l.OwnMAC
}
func (l Link) Reserved(p Peer) bool {
	ip, m := p.IP, MAC(p.MAC)
	return p.Protected || !l.OnLink(ip) || ip == l.Gateway || ip == l.Local || l.LocalIPs[ip] || m == "" || m == l.RouterMAC || m == l.OwnMAC || l.LocalMACs[m]
}
func (l Link) MayChange(p Peer) bool {
	if !l.Ready() || l.Reserved(p) || !p.Controllable || p.Online != "online" || p.Source != "FRITZ!Box" || p.Access != "allowed" && p.Access != "paused" {
		return false
	}
	low := strings.ToLower(p.Name + " " + p.Kind)
	for _, word := range []string{"router", "gateway", "switch", "bridge", "repeater", "mesh", "modem", "access point", "extender", "vpn", "firewall", "fritz!", "powerline", "server", "nas ", "printer", "camera", "alarm", "medical", "security"} {
		if strings.Contains(low, word) {
			return false
		}
	}
	return true
}

type adapter struct {
	index     uint32
	name, mac string
	ips       []netip.Prefix
}

func assemble(routes []gateway, cache []neighbor, interfaces []adapter) []Link {
	ips := map[string]bool{}
	macs := map[string]bool{}
	for _, i := range interfaces {
		for _, p := range i.ips {
			ips[p.Addr().Unmap().String()] = true
		}
		if m := MAC(i.mac); m != "" {
			macs[m] = true
		}
	}
	result := []Link{}
	seen := map[string]bool{}
	for _, g := range routes {
		if ips[g.ip] {
			continue
		}
		for _, i := range interfaces {
			if g.index != i.index || MAC(i.mac) == "" {
				continue
			}
			for _, p := range i.ips {
				if !p.Addr().Is4() || !p.Addr().IsPrivate() || !p.Contains(address(g.ip)) || p.Bits() < 8 || p.Bits() > 30 {
					continue
				}
				l := Link{Gateway: g.ip, Interface: Friendly(i.name), InterfaceID: i.index, Metric: g.metric, Local: p.Addr().String(), OwnMAC: MAC(i.mac), Prefix: p.Masked(), LocalIPs: ips, LocalMACs: macs}
				if !l.OnLink(l.Gateway) {
					continue
				}
				conflict := false
				for _, row := range cache {
					m := MAC(row.mac)
					if row.index != g.index || !l.OnLink(row.ip) || m == "" || ips[row.ip] || macs[m] {
						continue
					}
					if row.ip == l.Gateway {
						if l.RouterMAC != "" && l.RouterMAC != m {
							conflict = true
						}
						l.RouterMAC = m
					} else if len(l.Peers) < 1024 {
						l.Peers = append(l.Peers, Peer{IP: row.ip, MAC: m, Online: "seen", Source: "This computer"})
					}
				}
				if conflict {
					l.RouterMAC = ""
				}
				if !seen[l.Key()] {
					result = append(result, l)
					seen[l.Key()] = true
				}
				break
			}
		}
	}
	sort.SliceStable(result, func(i, j int) bool { return result[i].Metric < result[j].Metric })
	return result
}
func Discover() ([]Link, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var adapters []adapter
	for _, i := range interfaces {
		if i.Flags&net.FlagUp == 0 || i.Flags&(net.FlagLoopback|net.FlagPointToPoint) != 0 {
			continue
		}
		ips, err := i.Addrs()
		if err != nil {
			continue
		}
		a := adapter{index: uint32(i.Index), name: i.Name, mac: i.HardwareAddr.String()}
		for _, raw := range ips {
			if p, e := netip.ParsePrefix(raw.String()); e == nil && p.Addr().Is4() {
				a.ips = append(a.ips, p)
			}
		}
		adapters = append(adapters, a)
	}
	routes, table, err := systemTables(adapters)
	if err != nil {
		return nil, err
	}
	return assemble(routes, table, adapters), nil
}
