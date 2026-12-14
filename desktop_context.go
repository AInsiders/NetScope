package main

import (
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"
)

// Context is evidence for a person, separate from verified hostnames and
// protection policy. A cache association is never grounds for a block.
type connectionFacts struct {
	Area     string    `json:"area"`
	Adapter  string    `json:"adapter,omitempty"`
	LocalMAC string    `json:"localMAC,omitempty"`
	MAC      string    `json:"mac,omitempty"`
	Vendor   string    `json:"vendor,omitempty"`
	Neighbor string    `json:"neighbor,omitempty"`
	Gateway  bool      `json:"gateway,omitempty"`
	Names    []string  `json:"names,omitempty"`
	Operator string    `json:"operator,omitempty"`
	ASN      uint32    `json:"asn,omitempty"`
	Country  string    `json:"country,omitempty"`
	State    string    `json:"state,omitempty"`
	Reply    bool      `json:"reply,omitempty"`
	CachedAt int64     `json:"cachedAt,omitempty"`
	Traffic  flowMeter `json:"traffic"`
}
type localAdapter struct {
	Index     uint32
	Name, MAC string
	Prefix    netip.Prefix
}
type neighborID struct {
	Index uint32
	IP    netip.Addr
}
type localNeighbor struct {
	MAC     string
	State   string
	Gateway bool
}
type nameHint struct {
	Name    string
	Expires int64
}
type networkContext struct {
	At                        int64
	Adapters                  map[netip.Addr]localAdapter
	Neighbors                 map[neighborID]localNeighbor
	Names                     map[netip.Addr][]nameHint
	NeighborError, DNSProblem bool
}

func normalizeMAC(raw string) string {
	mac, err := net.ParseMAC(strings.TrimSpace(raw))
	if err != nil || len(mac) != 6 || mac[0]&1 != 0 || (mac[0]|mac[1]|mac[2]|mac[3]|mac[4]|mac[5]) == 0 {
		return ""
	}
	return strings.ToUpper(mac.String())
}
func localMAC(mac string) bool {
	addr, err := net.ParseMAC(mac)
	return err == nil && len(addr) == 6 && addr[0]&2 != 0
}
func (n *networkContext) hints(ip netip.Addr, at int64) []string {
	if n == nil || at-n.At > 75000 || n.At-at > 15000 {
		return nil
	}
	var out []string
	for _, h := range n.Names[ip] {
		if h.Expires >= at && !slices.Contains(out, h.Name) {
			out = append(out, h.Name)
		}
		if len(out) >= 4 {
			break
		}
	}
	sort.Strings(out)
	return out
}
func (n *networkContext) lookup(local, peer netip.Addr, at int64) *connectionFacts {
	peer, local = peer.Unmap(), local.Unmap()
	f := &connectionFacts{Area: "special"}
	if !peer.IsValid() {
		return f
	}
	current := n != nil && at-n.At <= 75000 && n.At-at <= 15000
	var adapter localAdapter
	var mine bool
	if current {
		adapter = n.Adapters[local]
		f.Adapter = adapter.Name
		f.LocalMAC = adapter.MAC
		_, mine = n.Adapters[peer]
		f.Names = n.hints(peer, at)
		f.CachedAt = n.At
	}
	switch {
	case peer.IsLoopback() || mine || local == peer:
		f.Area = "device"
		return f
	case peer.IsMulticast() || peer.String() == "255.255.255.255" || broadcastOn(adapter.Prefix, peer):
		f.Area = "group"
		return f
	case adapter.Prefix.Contains(peer) || peer.IsLinkLocalUnicast():
		f.Area = "lan"
	case peer.IsPrivate():
		f.Area = "private"
	case publicResearchIP(peer):
		f.Area = "internet"
	}
	if current && adapter.Index > 0 {
		// Match this exact interface and peer only. The next hop's hardware
		// address does not identify a remote server across a router.
		row, ok := n.Neighbors[neighborID{adapter.Index, peer}]
		if ok && row.MAC != "" && (adapter.Prefix.Contains(peer) || row.Gateway || peer.IsLinkLocalUnicast()) {
			f.MAC, f.Neighbor, f.Gateway = row.MAC, row.State, row.Gateway
			f.Vendor = hardwareVendor(row.MAC)
			f.Area = "lan"
		}
	}
	if f.Area == "internet" {
		owner := networkOwner(peer)
		f.Operator, f.ASN, f.Country = owner.Name, owner.ASN, owner.Country
	}
	return f
}
func broadcastOn(prefix netip.Prefix, peer netip.Addr) bool {
	if !prefix.IsValid() || !peer.Is4() || !prefix.Contains(peer) || prefix.Bits() >= 31 {
		return false
	}
	ip := peer.As4()
	for bit := prefix.Bits(); bit < 32; bit++ {
		if ip[bit/8]&(1<<uint(7-bit%8)) == 0 {
			return false
		}
	}
	return true
}
func (d *desktopShield) describeConnections(events []Event) {
	ctx := d.context.Load()
	dns := d.app.settings().DNS
	for i := range events {
		e := &events[i]
		if !localObservation(e.Interface) {
			continue
		}
		local, peer := e.Src, e.Dst
		if e.Direction == "inbound" {
			local, peer = peer, local
		}
		l, _ := netip.ParseAddr(local)
		p, _ := netip.ParseAddr(peer)
		f := ctx.lookup(l, p, e.TS)
		if !dns {
			f.Names = nil
		}
		f.State = e.socketState
		f.Reply = e.udpReply
		e.Facts = f
	}
}
func (d *desktopShield) refreshContext(ctx context.Context, read func(bool) *networkContext) {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		cfg := d.app.settings()
		if cfg.Capture {
			// WMI can be slow. It must not hold up the event reader, UI,
			// protection worker or shutdown.
			done := make(chan *networkContext, 1)
			go func() { done <- read(cfg.DNS) }()
			select {
			case <-ctx.Done():
				return
			case fresh := <-done:
				if current := d.app.settings(); current.Capture {
					if fresh != nil && !current.DNS {
						fresh.Names = nil
					}
					d.context.Store(fresh)
				}
			}
		} else {
			d.context.Store(nil)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

type localDeviceRow struct {
	IP         string   `json:"ip"`
	MAC        string   `json:"mac,omitempty"`
	Adapter    string   `json:"adapter,omitempty"`
	Vendor     string   `json:"vendor,omitempty"`
	State      string   `json:"state,omitempty"`
	Gateway    bool     `json:"gateway,omitempty"`
	Local      bool     `json:"local,omitempty"`
	PrivateMAC bool     `json:"privateMAC,omitempty"`
	Names      []string `json:"names,omitempty"`
	Inbound    int64    `json:"inbound"`
	Outbound   int64    `json:"outbound"`
	Denied     int64    `json:"denied"`
	Alerts     int64    `json:"alerts"`
	First      int64    `json:"first"`
	Last       int64    `json:"last"`
	Programs   []string `json:"programs,omitempty"`
	Changed    bool     `json:"changed,omitempty"`
}
type localDeviceList struct {
	Rows        []localDeviceRow `json:"rows"`
	Updated     int64            `json:"updated"`
	Unavailable bool             `json:"unavailable"`
	DNSProblem  bool             `json:"dnsProblem"`
	Truncated   bool             `json:"truncated"`
}

func (d *desktopShield) localDevices(ctx context.Context, history bool) (localDeviceList, error) {
	result := localDeviceList{Rows: []localDeviceRow{}}
	if d == nil {
		return result, nil
	}
	now := time.Now().UnixMilli()
	n := d.context.Load()
	type key struct{ ip, mac, adapter string }
	devices := map[key]*localDeviceRow{}
	known := map[[2]string]string{}
	if n == nil || now-n.At > 75000 || !d.app.settings().Capture {
		result.Unavailable = true
	} else {
		result.Updated, result.Unavailable, result.DNSProblem = n.At, n.NeighborError, n.DNSProblem
		names := map[uint32]string{}
		for ip, a := range n.Adapters {
			names[a.Index] = a.Name
			if a.MAC == "" || ip.IsLoopback() {
				continue
			}
			id := key{ip.String(), a.MAC, a.Name}
			devices[id] = &localDeviceRow{IP: id.ip, MAC: id.mac, Adapter: a.Name, Local: true, State: "This PC", Vendor: hardwareVendor(a.MAC), PrivateMAC: localMAC(a.MAC)}
		}
		for id, neighbor := range n.Neighbors {
			a := names[id.Index]
			if a == "" {
				continue
			}
			k := key{id.IP.String(), neighbor.MAC, a}
			known[[2]string{k.ip, k.adapter}] = k.mac
			devices[k] = &localDeviceRow{IP: k.ip, MAC: k.mac, Adapter: a, State: neighbor.State, Gateway: neighbor.Gateway, Names: n.hints(id.IP, now), Vendor: hardwareVendor(k.mac), PrivateMAC: localMAC(k.mac)}
		}
	}
	table := "events"
	if history {
		table = "desktop_log"
	}
	rows, err := d.app.db.QueryContext(ctx, `SELECT e.remote,e.direction,e.verdict,e.severity,e.ts,e.program,f.data FROM `+table+` e JOIN desktop_facts f ON f.event_id=e.id WHERE f.area IN ('lan','private') ORDER BY e.ts DESC`)
	if err != nil {
		return result, err
	}
	defer rows.Close()
	for rows.Next() {
		var ip, dir, verdict, severity, program string
		var ts int64
		var raw []byte
		if err := rows.Scan(&ip, &dir, &verdict, &severity, &ts, &program, &raw); err != nil {
			return result, err
		}
		var f connectionFacts
		if json.Unmarshal(raw, &f) != nil {
			continue
		}
		k := key{ip, f.MAC, f.Adapter}
		row := devices[k]
		if row == nil {
			if len(devices) >= 2048 {
				result.Truncated = true
				continue
			}
			row = &localDeviceRow{IP: ip, MAC: f.MAC, Adapter: f.Adapter, Vendor: f.Vendor, PrivateMAC: localMAC(f.MAC), Gateway: f.Gateway, Names: f.Names}
			devices[k] = row
		}
		if row.First == 0 || ts < row.First {
			row.First = ts
		}
		row.Last = max(row.Last, ts)
		if dir == "inbound" {
			row.Inbound++
		} else {
			row.Outbound++
		}
		if verdict == "blocked" {
			row.Denied++
		}
		if severity != "" {
			row.Alerts++
		}
		if len(row.Names) == 0 {
			row.Names = f.Names
		}
		if program != "" && len(row.Programs) < 6 && !slices.Contains(row.Programs, program) {
			row.Programs = append(row.Programs, program)
		}
		if f.MAC != "" {
			pair := [2]string{ip, k.adapter}
			if mac := known[pair]; mac != "" && mac != f.MAC {
				row.Changed = true
				if other := devices[key{ip, mac, k.adapter}]; other != nil {
					other.Changed = true
				}
			} else {
				known[pair] = f.MAC
			}
		}
	}
	for _, v := range devices {
		result.Rows = append(result.Rows, *v)
	}
	sort.Slice(result.Rows, func(i, j int) bool {
		a, b := result.Rows[i], result.Rows[j]
		if a.Last != b.Last {
			return a.Last > b.Last
		}
		if a.Gateway != b.Gateway {
			return a.Gateway
		}
		if a.Local != b.Local {
			return a.Local
		}
		return a.IP+a.Adapter+a.MAC < b.IP+b.Adapter+b.MAC
	})
	return result, rows.Err()
}
