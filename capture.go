package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
)

func localAddrs(extra []netip.Addr) map[netip.Addr]bool {
	m := map[netip.Addr]bool{}
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if ipnet, ok := a.(*net.IPNet); ok {
			if ip, valid := netip.AddrFromSlice(ipnet.IP); valid {
				m[ip.Unmap()] = true
			}
		}
	}
	for _, ip := range extra {
		m[ip.Unmap()] = true
	}
	return m
}
func (a *App) direction(src, dst netip.Addr, ids bool) string {
	a.mu.RLock()
	out, in := a.locals[src], a.locals[dst]
	a.mu.RUnlock()
	switch {
	case out && !in:
		return "outbound"
	case in && !out:
		return "inbound"
	case out && in:
		return ""
	case !ids && (dst.IsMulticast() || dst == netip.MustParseAddr("255.255.255.255")):
		return "inbound"
	case ids && src.IsPrivate() && !dst.IsPrivate():
		return "outbound"
	case ids && dst.IsPrivate() && !src.IsPrivate():
		return "inbound"
	case ids:
		return "unknown"
	}
	return ""
}
func validDomain(s string) bool {
	if len(s) > 253 || len(s) < 3 || !strings.Contains(s, ".") {
		return false
	}
	for _, p := range strings.Split(s, ".") {
		if p == "" || len(p) > 63 {
			return false
		}
		for _, c := range p {
			if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' {
				continue
			}
			return false
		}
	}
	return true
}

func hostname(data []byte, port int, tcp bool) (name string) {
	// Decode only an unencrypted DNS question or TLS ClientHello SNI. Do not
	// retain payloads, HTTP paths, or query parameters. Malformed names are ignored.
	defer func() {
		if recover() != nil {
			name = ""
		}
	}()
	if port == 53 {
		if tcp {
			if len(data) < 2 {
				return ""
			}
			data = data[2:]
		}
		if len(data) < 12 || data[4] != 0 || data[5] != 1 {
			return ""
		}
		// One question only. Avoid allocating response records from untrusted counts.
		end := 12
		for end < len(data) && end-12 < 254 {
			length := int(data[end])
			if length == 0 {
				break
			}
			if length > 63 || length+end+1 >= len(data) {
				return ""
			}
			if name != "" {
				name += "."
			}
			name += string(data[end+1 : end+length+1])
			end += length + 1
		}
		if end+5 > len(data) || data[end] != 0 {
			return ""
		}
	} else if port == 443 && tcp && len(data) > 8 && data[0] == 22 && data[5] == 1 {
		var t layers.TLS
		if err := t.DecodeFromBytes(data, gopacket.NilDecodeFeedback); err == nil && len(t.Handshake) > 0 {
			name = string(t.Handshake[0].ClientHello.SNI)
		}
	}
	if !validDomain(name) {
		return ""
	}
	return strings.ToLower(name)
}
func application(port int, transport string) string {
	if port == 443 && transport == "UDP" {
		return "QUIC"
	}
	switch port {
	case 53:
		return "DNS"
	case 80, 8080:
		return "HTTP"
	case 443:
		return "HTTPS"
	case 8443:
		return "TLS"
	case 22:
		return "SSH"
	case 25, 465, 587:
		return "SMTP"
	case 143, 993:
		return "IMAP"
	case 3389:
		return "RDP"
	case 123:
		return "NTP"
	case 445:
		return "SMB"
	case 853:
		return "DoT"
	case 5353:
		return "mDNS"
	case 67, 68:
		return "DHCP"
	}
	return transport
}
func (a *App) packet(data []byte, decoder gopacket.Decoder, size int, iface string, ts int64) (Event, bool) {
	p := gopacket.NewPacket(data, decoder, gopacket.DecodeOptions{Lazy: true, NoCopy: true})
	network := p.NetworkLayer()
	if network == nil {
		return Event{}, false
	}
	flow := network.NetworkFlow()
	src, ok1 := netip.AddrFromSlice(flow.Src().Raw())
	dst, ok2 := netip.AddrFromSlice(flow.Dst().Raw())
	if !ok1 || !ok2 {
		return Event{}, false
	}
	src, dst = src.Unmap(), dst.Unmap()
	direction := a.direction(src, dst, false)
	if direction == "" || src.IsLoopback() || dst.IsLoopback() {
		return Event{}, false
	}
	e := Event{TS: ts, Direction: direction, Src: src.String(), Dst: dst.String(), Bytes: int64(size), Packets: 1, Origin: "Capture", Interface: iface}
	switch ip := network.(type) {
	case *layers.IPv4:
		e.Transport = ip.Protocol.String()
	case *layers.IPv6:
		e.Transport = ip.NextHeader.String()
	default:
		return Event{}, false
	}
	var body []byte
	switch t := p.TransportLayer().(type) {
	case *layers.TCP:
		e.SPort = int(t.SrcPort)
		e.DPort = int(t.DstPort)
		e.Transport = "TCP"
		body = t.Payload
	case *layers.UDP:
		e.SPort = int(t.SrcPort)
		e.DPort = int(t.DstPort)
		e.Transport = "UDP"
		body = t.Payload
	case *layers.SCTP:
		e.SPort = int(t.SrcPort)
		e.DPort = int(t.DstPort)
		e.Transport = "SCTP"
	}
	e.derive()
	e.Protocol = application(e.Port, e.Transport)
	if len(body) > 0 && (e.Port == 53 || e.Port == 443) && a.settings().DNS {
		e.Domain = hostname(body, e.Port, e.Transport == "TCP")
	}
	return e, true
}

type flowID struct {
	src, dst, transport, iface, domain string
	sport, dport                       int
	sec                                int64
}
type flows map[flowID]Event

func (m flows) add(e Event) {
	k := flowID{e.Src, e.Dst, e.Transport, e.Interface, e.Domain, e.SPort, e.DPort, e.TS / 1000}
	if prior, ok := m[k]; ok {
		e.Bytes += prior.Bytes
		e.Packets += prior.Packets
	}
	m[k] = e
}
func (a *App) flush(m flows, actionable bool) error {
	if len(m) == 0 {
		return nil
	}
	events := make([]Event, 0, len(m))
	for _, e := range m {
		events = append(events, e)
	}
	clear(m)
	sort.Slice(events, func(i, j int) bool { return events[i].TS < events[j].TS })
	return a.ingest(events, actionable)
}
func (a *App) captureStatus(state, message string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.sys.Config.Capture {
		a.sys.Capture = Status{state, message}
	}
}
func (a *App) collect(events <-chan Event) {
	m := flows{}
	t := time.NewTicker(time.Second)
	defer t.Stop()
	flush := func() {
		if err := a.flush(m, true); err != nil {
			a.storageError(err)
		}
	}
	defer flush()
	for {
		select {
		case e, ok := <-events:
			if !ok {
				return
			}
			m.add(e)
			if len(m) >= 8192 {
				flush()
			}
		case <-t.C:
			flush()
		}
	}
}
func (a *App) monitor(ctx context.Context) {
	run := func(ctx context.Context) error {
		if a.opt.Observe {
			return a.observe(ctx, "Read-only OS monitoring.")
		}
		a.mu.Lock()
		a.sys.Passive = false
		a.mu.Unlock()
		events := make(chan Event, 16384)
		done := make(chan struct{})
		go func() { a.collect(events); close(done) }()
		err := a.captureNative(ctx, events)
		close(events)
		<-done
		if err != nil && ctx.Err() == nil && a.opt.Interface == "" {
			return a.observe(ctx, "Packet capture unavailable ("+err.Error()+").")
		}
		return err
	}
	a.supervise(ctx, func(s Settings) bool { return s.Capture }, run, a.captureStatus, 10*time.Second)
}

type fileReader interface {
	ReadPacketData() ([]byte, gopacket.CaptureInfo, error)
	LinkType() layers.LinkType
}

func (a *App) replay(ctx context.Context) error {
	f, err := os.Open(a.opt.Pcap)
	if err != nil {
		return err
	}
	defer f.Close()
	r := bufio.NewReader(f)
	magic, err := r.Peek(4)
	if err != nil {
		return err
	}
	var reader fileReader
	if bytes.Equal(magic, []byte{10, 13, 13, 10}) {
		ngOptions := pcapgo.DefaultNgReaderOptions
		ngOptions.WantMixedLinkType = true
		reader, err = pcapgo.NewNgReader(r, ngOptions)
	} else {
		dr, e := pcapgo.NewReader(r)
		if e != nil {
			return e
		}
		dr.SetSnaplen(min(dr.Snaplen(), 262144))
		reader = dr
	}
	if err != nil {
		return err
	}
	a.captureStatus("running", "Reading the capture file offline…")
	m := flows{}
	var count int
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		b, ci, err := reader.ReadPacketData()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		link := reader.LinkType()
		if len(ci.AncillaryData) > 0 {
			if kind, ok := ci.AncillaryData[0].(layers.LinkType); ok {
				link = kind
			}
		}
		if e, ok := a.packet(b, link, ci.Length, "PCAP", ci.Timestamp.UnixMilli()); ok {
			m.add(e)
			count++
			if len(m) > 4096 {
				if err = a.flush(m, false); err != nil {
					return err
				}
			}
		}
	}
	if err = a.flush(m, false); err != nil {
		return err
	}
	a.captureStatus("complete", fmt.Sprintf("Read %d device packets. Use All time in the traffic log for older captures.", count))
	return nil
}
