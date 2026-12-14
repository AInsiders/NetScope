package threatdb

import (
	"bytes"
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	MaxDomainsBytes = 64 << 20
	MaxIPBytes      = 4 << 20
)

type Network struct {
	Updated time.Time
	domains []string
	ips     map[netip.Addr]struct{}
}

// EachDomain iterates over the immutable hostname index without exposing
// its backing slice to consumers such as the paired browser.
func (n *Network) EachDomain(yield func(string) bool) {
	for _, domain := range n.domains {
		if !yield(domain) {
			return
		}
	}
}
func (n *Network) Domains() int   { return len(n.domains) }
func (n *Network) Addresses() int { return len(n.ips) }
func (n *Network) Fresh(now time.Time) bool {
	elapsed := now.Sub(n.Updated)
	return elapsed >= -time.Hour && elapsed < 72*time.Hour
}
func (n *Network) HasIP(addr netip.Addr) bool {
	_, ok := n.ips[addr.Unmap()]
	return ok
}

// A wildcard covers the listed domain and its children only at label boundaries.
func (n *Network) FindDomain(raw string) (string, bool) {
	s := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if !ValidName(s) {
		return "", false
	}
	if s == TestDomain {
		return TestDomain, true
	}
	for strings.Contains(s, ".") {
		if _, ok := slices.BinarySearch(n.domains, s); ok {
			return s, true
		}
		_, s, _ = strings.Cut(s, ".")
	}
	return "", false
}

func ValidName(s string) bool {
	if len(s) < 3 || len(s) > 253 || !strings.Contains(s, ".") {
		return false
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return false
	}
	for part := range strings.SplitSeq(s, ".") {
		if len(part) == 0 || len(part) > 63 {
			return false
		}
		for _, c := range part {
			if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' {
				continue
			}
			return false
		}
	}
	return true
}

func (n *Network) verify() bool {
	for _, d := range []string{n.domains[0], n.domains[len(n.domains)/2], n.domains[len(n.domains)-1]} {
		if host, ok := n.FindDomain(d); !ok || host != d {
			return false
		}
	}
	for ip := range n.ips {
		return n.HasIP(ip)
	}
	return false
}

// Parse both address lists before publishing either. Reject HTML, syntax
// changes, truncation, duplicate domains and suspiciously small/large sets.
func ParseNetwork(hosts, ips []byte) (*Network, error) {
	if len(hosts) > MaxDomainsBytes || len(ips) > MaxIPBytes {
		return nil, errors.New("network feed exceeds expected size")
	}
	n := &Network{ips: map[netip.Addr]struct{}{}}
	expected := 0
	for raw := range strings.Lines(string(hosts)) {
		row := strings.TrimSpace(raw)
		if row == "" {
			continue
		}
		if strings.HasPrefix(row, "#") {
			if ts, ok := strings.CutPrefix(row, "# Last modified: "); ok {
				n.Updated, _ = time.Parse("2 Jan 2006 15:04 UTC", ts)
			}
			if count, ok := strings.CutPrefix(row, "# Number of entries: "); ok {
				expected, _ = strconv.Atoi(count)
				if expected < 100_000 || expected > 2_500_000 {
					return nil, errors.New("unexpected domain feed count")
				}
				n.domains = make([]string, 0, expected)
			}
			continue
		}
		d, ok := strings.CutPrefix(row, "*.")
		if !ok || !ValidName(d) || len(n.domains) >= expected {
			return nil, errors.New("invalid domain feed record")
		}
		n.domains = append(n.domains, strings.ToLower(d))
	}
	if n.Updated.IsZero() || expected == 0 || expected != n.Domains() {
		return nil, errors.New("incomplete domain feed")
	}
	slices.Sort(n.domains)
	if len(slices.Compact(n.domains)) != expected {
		return nil, errors.New("duplicate domain feed entries")
	}
	for raw := range bytes.Lines(ips) {
		row := strings.TrimSpace(string(raw))
		if row == "" || strings.HasPrefix(row, "#") {
			continue
		}
		ip, err := netip.ParseAddr(row)
		if err != nil || !ip.Is4() {
			return nil, errors.New("invalid IP feed record")
		}
		if n.HasIP(ip) {
			return nil, errors.New("duplicate IP feed entries")
		}
		n.ips[ip] = struct{}{}
	}
	if n.Addresses() < 5000 || n.Addresses() > 250000 {
		return nil, errors.New("unexpected IP feed count")
	}
	return n, nil
}
