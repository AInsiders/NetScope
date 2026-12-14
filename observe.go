package main

import (
	"context"
	"fmt"
	"net/netip"
	"time"
)

// Driverless mode reads OS counters and the TCP table. Adapter totals are
// intentionally stored apart from connections. No per-peer bytes are invented.
type volume struct{ In, Out uint64 }
type counters map[string]volume
type tcpPair struct{ Local, Peer netip.AddrPort }
type socketEntry struct {
	tcpPair
	state string
	pid   uint32
}
type snapshot struct {
	counts  counters
	sockets []socketEntry
	allowed map[netip.Addr]bool
}

func delta(prev, cur counters) volume {
	var total volume
	for k, v := range cur {
		base, ok := prev[k]
		if !ok {
			continue
		}
		if v.In >= base.In {
			total.In += v.In - base.In
		}
		if v.Out >= base.Out {
			total.Out += v.Out - base.Out
		}
	}
	return total
}

func socketEvents(s snapshot, seen map[tcpPair]bool, now int64) ([]Event, map[tcpPair]bool) {
	return observeSockets(s, seen, now, false)
}
func observeSockets(s snapshot, seen map[tcpPair]bool, now int64, includeLocal bool) ([]Event, map[tcpPair]bool) {
	listeners := map[netip.AddrPort]bool{}
	for _, entry := range s.sockets {
		if entry.state == "listen" {
			listeners[entry.Local] = true
		}
	}
	current := map[tcpPair]bool{}
	var result []Event
	for _, entry := range s.sockets {
		ip, peer := entry.Local.Addr().Unmap(), entry.Peer.Addr().Unmap()
		if !ip.IsValid() || !peer.IsValid() || (!includeLocal && (ip.IsLoopback() || peer.IsLoopback() || ip == peer)) || peer.IsUnspecified() || ip.IsUnspecified() || entry.state == "listen" {
			continue
		}
		if s.allowed != nil && !s.allowed[ip] {
			continue
		}
		if current[entry.tcpPair] {
			continue
		}
		current[entry.tcpPair] = true
		if seen[entry.tcpPair] {
			continue
		}
		anyIP := netip.IPv4Unspecified()
		if ip.Is6() {
			anyIP = netip.IPv6Unspecified()
		}
		inbound := entry.state == "inbound" || (entry.state != "outbound" && (listeners[entry.Local] || listeners[netip.AddrPortFrom(anyIP, entry.Local.Port())]))
		localPort, remotePort := int(entry.Local.Port()), int(entry.Peer.Port())
		e := Event{socketState: entry.state, PID: entry.pid, TS: now, Src: ip.String(), Dst: peer.String(), SPort: localPort, DPort: remotePort, Direction: "outbound", Transport: "TCP", Port: remotePort, Interface: "TCP table", Origin: "Socket", Detail: "Observed in the OS connection table. Direction is inferred from TCP state and listeners. Per-connection volume is unavailable."}
		if inbound {
			e.Src, e.Dst = e.Dst, e.Src
			e.SPort, e.DPort = remotePort, localPort
			e.Direction = "inbound"
			e.Port = localPort
		}
		e.Protocol = application(e.Port, e.Transport)
		e.derive()
		result = append(result, e)
	}
	return result, current
}
func (a *App) observe(ctx context.Context, why string) error {
	var previous counters
	var seen map[tcpPair]bool
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for ctx.Err() == nil {
		snapshotAt := time.Now().UnixMilli()
		s, err := readNetwork(a.opt.Interface)
		if err != nil {
			return fmt.Errorf("OS statistics unavailable: %w", err)
		}
		if len(s.counts) == 0 {
			return fmt.Errorf("no active adapters found for %q", a.opt.Interface)
		}
		if previous == nil {
			a.mu.Lock()
			a.sys.Passive = true
			a.mu.Unlock()
			a.captureStatus("running", why+" Reading adapter byte totals and new TCP connections every two seconds.")
		}
		now := time.Now().UnixMilli()
		d := delta(previous, s.counts)
		if d.In+d.Out > 0 {
			if _, err = a.db.Exec("INSERT INTO counters VALUES (?,?,?)", now, d.In, d.Out); err != nil {
				return err
			}
		}
		events, next := observeSockets(s, seen, now, a.desktop != nil)
		if d := a.desktop; d != nil {
			filtered := events[:0]
			for _, e := range events {
				if d.capture.accept(e, false) {
					filtered = append(filtered, e)
				}
			}
			events = filtered
		}
		a.attributeDesktop(events, a.settings().Programs, snapshotAt)
		if err = a.ingest(events, a.opt.Firewall && previous != nil); err != nil {
			return err
		}
		if d := a.desktop; d != nil && len(events) > 0 {
			d.onConnections(events, previous == nil, now)
		}
		previous, seen = s.counts, next
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
	return nil
}

// Each source has one cancellable worker. Turning a switch off joins its worker
// before a replacement can start, including when a source is retrying.
func startWorker(ctx context.Context, run func(context.Context) error) (context.CancelFunc, <-chan error) {
	child, cancel := context.WithCancel(ctx)
	result := make(chan error, 1)
	go func() { result <- run(child) }()
	return cancel, result
}
func (a *App) supervise(ctx context.Context, enabled func(Settings) bool, run func(context.Context) error, status func(string, string), delay time.Duration) {
	ticker := time.NewTicker(350 * time.Millisecond)
	defer ticker.Stop()
	var cancel context.CancelFunc
	var end <-chan error
	var retry time.Time
	for {
		if enabled(a.settings()) {
			if end == nil && time.Now().After(retry) {
				cancel, end = startWorker(ctx, run)
			}
		} else {
			if end != nil {
				cancel()
				<-end
				end = nil
			}
			retry = time.Time{}
		}
		select {
		case <-ctx.Done():
			if end != nil {
				cancel()
				<-end
			}
			return
		case err := <-end:
			cancel()
			end = nil
			if err != nil {
				status("error", err.Error())
			}
			retry = time.Now().Add(delay)
		case <-ticker.C:
		}
	}
}

// Resolve each new Windows TCP owner's executable name at most once per
// snapshot. Never retain full file paths, arguments or process contents.
func attributeSockets(events []Event, enabled bool, lookup func(uint32) string) {
	names := map[uint32]string{}
	for i := range events {
		e := &events[i]
		if !enabled {
			e.PID = 0
			e.Program = ""
			continue
		}
		if e.PID == 0 {
			continue
		}
		if _, ok := names[e.PID]; !ok {
			names[e.PID] = lookup(e.PID)
		}
		e.Program = names[e.PID]
	}
}
