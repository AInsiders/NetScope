package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	_ "embed"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
)

//go:embed networkdata/ipv4.bin.gz
var ranges4 []byte

//go:embed networkdata/ipv6.bin.gz
var ranges6 []byte

//go:embed networkdata/labels.json.gz
var labelsZip []byte

type networkLabel struct {
	ASN     uint32 `json:"asn"`
	Country string `json:"country"`
	Name    string `json:"name"`
}
type registryRange struct {
	Prefix netip.Prefix
	Label  string
}
type addressBook struct {
	Owners             []networkLabel    `json:"owners"`
	Vendors            map[string]string `json:"vendors"`
	Registries         map[string]string `json:"registries"`
	Special            map[string]string `json:"special"`
	ASNDate            string            `json:"asnDate"`
	VendorDate         string            `json:"vendorDate"`
	v4, v6             []byte
	reserved, registry []registryRange
}

func uncompressTable(b []byte, limit int64) []byte {
	z, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil
	}
	defer z.Close()
	data, err := io.ReadAll(io.LimitReader(z, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil
	}
	return data
}
func indexRanges(m map[string]string) []registryRange {
	entries := []registryRange{}
	for k, label := range m {
		if p, err := netip.ParsePrefix(k); err == nil {
			entries = append(entries, registryRange{p.Masked(), label})
		}
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Prefix.Bits() > entries[j].Prefix.Bits() })
	return entries
}

var referenceBook = sync.OnceValue(func() *addressBook {
	b := &addressBook{}
	if err := json.Unmarshal(uncompressTable(labelsZip, 24<<20), b); err != nil {
		return &addressBook{}
	}
	b.v4 = uncompressTable(ranges4, 16<<20)
	b.v6 = uncompressTable(ranges6, 16<<20)
	b.reserved = indexRanges(b.Special)
	b.registry = indexRanges(b.Registries)
	return b
})

func findPrefix(entries []registryRange, ip netip.Addr) string {
	for _, item := range entries {
		if item.Prefix.Contains(ip) {
			return item.Label
		}
	}
	return ""
}
func publicResearchIP(ip netip.Addr) bool {
	if !ip.IsValid() || ip.Is4In6() || ip.Zone() != "" || !publicCandidate(ip) || ip.Is6() && !globalIPv6.Contains(ip) {
		return false
	}
	book := referenceBook()
	return len(book.reserved) > 20 && findPrefix(book.reserved, ip) == ""
}
func hardwareVendor(mac string) string {
	mac = normalizeMAC(mac)
	if mac == "" || localMAC(mac) {
		return ""
	}
	key := strings.ReplaceAll(mac, ":", "")
	table := referenceBook().Vendors
	for _, n := range []int{9, 7, 6} {
		if name := table[key[:n]]; name != "" {
			return name
		}
	}
	return ""
}
func lookupNetwork(ip netip.Addr) (networkLabel, string, string) {
	var missing networkLabel
	if !ip.IsValid() {
		return missing, "", ""
	}
	ip = ip.Unmap()
	b := referenceBook()
	target := ip.AsSlice()
	data := b.v4
	if ip.Is6() {
		data = b.v6
	}
	width := len(target)
	stride := 2*width + 4
	total := len(data) / stride
	i := sort.Search(total, func(i int) bool { j := i*stride + width; return bytes.Compare(data[j:j+width], target) >= 0 })
	if i >= total {
		return missing, "", ""
	}
	row := data[i*stride : (i+1)*stride]
	if bytes.Compare(row[:width], target) > 0 {
		return missing, "", ""
	}
	index := binary.BigEndian.Uint32(row[width*2:])
	if int(index) >= len(b.Owners) {
		return missing, "", ""
	}
	first, _ := netip.AddrFromSlice(row[:width])
	last, _ := netip.AddrFromSlice(row[width : 2*width])
	return b.Owners[index], first.String(), last.String()
}
func networkOwner(ip netip.Addr) networkLabel {
	info, _, _ := lookupNetwork(ip)
	return info
}

var approvedRegistry = map[string]string{
	"https://rdap.arin.net/registry/": "ARIN",
	"https://rdap.apnic.net/":         "APNIC",
	"https://rdap.afrinic.net/rdap/":  "AFRINIC",
	"https://rdap.db.ripe.net/":       "RIPE NCC",
	"https://rdap.lacnic.net/rdap/":   "LACNIC",
}

func registrar(ip netip.Addr) string {
	if !publicResearchIP(ip) {
		return ""
	}
	base := findPrefix(referenceBook().registry, ip)
	if approvedRegistry[base] == "" {
		return ""
	}
	return base
}

type ipResearch struct {
	IP              string           `json:"ip"`
	Family          string           `json:"family"`
	Area            string           `json:"area"`
	Special         string           `json:"special,omitempty"`
	Owner           networkLabel     `json:"owner"`
	FirstIP         string           `json:"firstIP,omitempty"`
	LastIP          string           `json:"lastIP,omitempty"`
	Registry        string           `json:"registry,omitempty"`
	Names           []string         `json:"names,omitempty"`
	ASNDate         string           `json:"asnDate"`
	VendorDate      string           `json:"vendorDate"`
	Seen            int              `json:"seen"`
	Inbound         int              `json:"inbound"`
	Denied          int              `json:"denied"`
	Alerts          int              `json:"alerts"`
	First           int64            `json:"first"`
	Last            int64            `json:"last"`
	Programs        []string         `json:"programs"`
	Ports           []int            `json:"ports"`
	Listed          bool             `json:"listed"`
	Fresh           bool             `json:"fresh"`
	ListDate        int64            `json:"listDate"`
	MAC             string           `json:"mac,omitempty"`
	Vendor          string           `json:"vendor,omitempty"`
	LocallyAssigned bool             `json:"locallyAssigned,omitempty"`
	Matches         []localDeviceRow `json:"matches,omitempty"`
}

func (d *desktopShield) research(ctx context.Context, raw string) (ipResearch, error) {
	v := ipResearch{Programs: []string{}, Ports: []int{}}
	raw = strings.TrimSpace(raw)
	if d == nil || len(raw) > 64 || raw == "" {
		return v, errors.New("enter one IP or MAC address")
	}
	b := referenceBook()
	v.ASNDate, v.VendorDate = b.ASNDate, b.VendorDate
	ip, err := netip.ParseAddr(raw)
	if err != nil || ip.Zone() != "" {
		mac := normalizeMAC(raw)
		if mac == "" {
			return v, errors.New("enter an IPv4, IPv6 or unicast hardware address")
		}
		v.MAC, v.Vendor, v.LocallyAssigned = mac, hardwareVendor(mac), localMAC(mac)
		list, err := d.localDevices(ctx, true)
		if err != nil {
			return v, err
		}
		for _, r := range list.Rows {
			if r.MAC == mac {
				v.Matches = append(v.Matches, r)
			}
		}
		return v, nil
	}
	ip = ip.Unmap()
	v.IP = ip.String()
	v.Family = "IPv4"
	if ip.Is6() {
		v.Family = "IPv6"
	}
	n := d.context.Load()
	now := time.Now()
	v.Area = n.lookup(netip.Addr{}, ip, now.UnixMilli()).Area
	v.Special = findPrefix(b.reserved, ip)
	if n != nil && now.UnixMilli()-n.At < 75000 {
		for _, nic := range n.Adapters {
			if nic.Prefix.Contains(ip) && v.Area != "device" && v.Area != "group" {
				v.Area = "lan"
				break
			}
		}
	}
	if v.Area == "internet" {
		v.Owner, v.FirstIP, v.LastIP = lookupNetwork(ip)
		v.Registry = approvedRegistry[registrar(ip)]
	} else if v.Area != "group" {
		list, err := d.localDevices(ctx, true)
		if err != nil {
			return v, err
		}
		for _, row := range list.Rows {
			if row.IP == v.IP {
				v.Matches = append(v.Matches, row)
			}
		}
	}
	if d.app.settings().DNS {
		v.Names = n.hints(ip, now.UnixMilli())
	}
	if list := d.app.network.Load(); list != nil {
		v.Listed = list.HasIP(ip)
		v.Fresh = d.app.currentList(list, now)
		v.ListDate = list.Updated.UnixMilli()
	}
	err = d.app.db.QueryRowContext(ctx, `SELECT COUNT(*),COALESCE(SUM(direction='inbound'),0),COALESCE(SUM(id>0 AND `+openDenialSQL+`),0),COALESCE(SUM(id>0 AND `+openAlertSQL+`),0),COALESCE(MIN(ts),0),COALESCE(MAX(ts),0) FROM desktop_log WHERE remote=?`, v.IP).Scan(&v.Seen, &v.Inbound, &v.Denied, &v.Alerts, &v.First, &v.Last)
	if err != nil || v.Seen == 0 {
		return v, err
	}
	rows, err := d.app.db.QueryContext(ctx, `SELECT program,port FROM desktop_log WHERE remote=? GROUP BY program,port ORDER BY COUNT(*) DESC LIMIT 64`, v.IP)
	if err != nil {
		return v, err
	}
	defer rows.Close()
	programs, ports := map[string]bool{}, map[int]bool{}
	for rows.Next() {
		var p string
		var port int
		if err = rows.Scan(&p, &port); err != nil {
			return v, err
		}
		if p != "" && !programs[p] && len(v.Programs) < 10 {
			v.Programs = append(v.Programs, p)
			programs[p] = true
		}
		if port > 0 && !ports[port] && len(v.Ports) < 12 {
			v.Ports = append(v.Ports, port)
			ports[port] = true
		}
	}
	return v, rows.Err()
}

type registration struct {
	Registry string `json:"registry"`
	Handle   string `json:"handle"`
	Name     string `json:"name"`
	Country  string `json:"country"`
	Start    string `json:"start"`
	End      string `json:"end"`
	Type     string `json:"type"`
	Updated  string `json:"updated"`
	Checked  int64  `json:"checked"`
}

func registryLabel(v string) string {
	v = strings.TrimSpace(v)
	if len(v) > 220 || strings.IndexFunc(v, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }) >= 0 {
		return ""
	}
	return v
}
func parseRegistration(ip netip.Addr, base string, data []byte) (registration, error) {
	var r struct {
		ObjectClassName, Handle, Name, Country, StartAddress, EndAddress, Type string
		Events                                                                 []struct{ EventAction, EventDate string }
	}
	invalid := errors.New("the registry response did not verify this range")
	if approvedRegistry[base] == "" || len(data) > 1<<20 || json.Unmarshal(data, &r) != nil || r.ObjectClassName != "ip network" {
		return registration{}, invalid
	}
	start, e1 := netip.ParseAddr(r.StartAddress)
	end, e2 := netip.ParseAddr(r.EndAddress)
	if e1 != nil || e2 != nil || start.BitLen() != ip.BitLen() || end.BitLen() != ip.BitLen() || start.Zone() != "" || end.Zone() != "" || start.Compare(ip) > 0 || end.Compare(ip) < 0 {
		return registration{}, invalid
	}
	v := registration{Registry: approvedRegistry[base], Start: start.String(), End: end.String(), Country: registryLabel(r.Country), Name: registryLabel(r.Name), Handle: registryLabel(r.Handle), Type: registryLabel(r.Type), Checked: time.Now().UnixMilli()}
	for _, event := range r.Events {
		if event.EventAction == "last changed" {
			if t, err := time.Parse(time.RFC3339, event.EventDate); err == nil {
				v.Updated = t.Format("2006-01-02")
			}
		}
	}
	return v, nil
}

type registryCache struct {
	mu      sync.Mutex
	next    time.Time
	results map[netip.Addr]registration
}

func (d *desktopShield) queryRegistry(ctx context.Context, raw string) (registration, error) {
	var empty registration
	ip, err := netip.ParseAddr(raw)
	base := registrar(ip)
	if d == nil || err != nil || base == "" {
		return empty, errors.New("only public unicast IP addresses with a known registry can be queried")
	}
	if n := d.context.Load(); n != nil {
		for host, a := range n.Adapters {
			if ip == host || a.Prefix.Contains(ip) {
				return empty, errors.New("local addresses stay on this PC")
			}
		}
	}
	c := &d.registry
	c.mu.Lock()
	now := time.Now()
	if cached, ok := c.results[ip]; ok && now.UnixMilli()-cached.Checked < 3600000 {
		c.mu.Unlock()
		return cached, nil
	}
	if now.Before(c.next) {
		c.mu.Unlock()
		return empty, errors.New("wait a few seconds between registry requests")
	}
	c.next = now.Add(4 * time.Second)
	c.mu.Unlock()
	r, err := http.NewRequestWithContext(ctx, "GET", base+"ip/"+ip.String(), nil)
	if err != nil {
		return empty, err
	}
	r.Header.Set("Accept", "application/rdap+json, application/json")
	r.Header.Set("User-Agent", "NetScope/1.2")
	// Resolve only allowlisted registry hosts. Never connect to the looked-up
	// address, a private address, a proxy, a redirect or a response link.
	tr := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, DisableKeepAlives: true, MaxResponseHeaderBytes: 32768,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil || port != "443" || host != r.URL.Hostname() {
				return nil, errors.New("invalid registry destination")
			}
			ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if err != nil {
				return nil, err
			}
			dialer := net.Dialer{Timeout: 2500 * time.Millisecond}
			for _, a := range ips {
				a = a.Unmap()
				if !publicResearchIP(a) {
					continue
				}
				if conn, e := dialer.DialContext(ctx, "tcp", net.JoinHostPort(a.String(), "443")); e == nil {
					return conn, nil
				}
			}
			return nil, errors.New("no public registry address")
		}}
	defer tr.CloseIdleConnections()
	client := http.Client{Timeout: 9 * time.Second, Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(r)
	if err != nil {
		return empty, errors.New("the registry could not be reached securely. Local results are still available")
	}
	defer res.Body.Close()
	if res.StatusCode == 429 {
		return empty, errors.New("the registry has limited requests. Try again later")
	}
	if res.StatusCode != 200 {
		return empty, errors.New("no direct record was returned by this registry")
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, (1<<20)+1))
	if err != nil {
		return empty, errors.New("incomplete registry reply")
	}
	v, err := parseRegistration(ip, base, body)
	if err == nil {
		c.mu.Lock()
		if c.results == nil || len(c.results) >= 256 {
			c.results = map[netip.Addr]registration{}
		}
		c.results[ip] = v
		c.mu.Unlock()
	}
	return v, err
}
