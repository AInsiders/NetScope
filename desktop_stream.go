package main

import (
	"context"
	"fmt"
	"net/netip"
	"sync"
	"time"
)

type flowKey struct {
	Local, Peer netip.AddrPort
	PID         uint32
	Inbound     bool
}
type recentFlow struct {
	at    int64
	event bool
}
type desktopInputs struct {
	mu   sync.Mutex
	tcp  map[flowKey]recentFlow
	udp  map[flowKey]int64
	last int64
}

func newDesktopInputs() *desktopInputs {
	return &desktopInputs{tcp: make(map[flowKey]recentFlow), udp: make(map[flowKey]int64)}
}

func (in *desktopInputs) accept(e Event, sourceEvent bool) bool {
	return in.noteFlow(&e, sourceEvent)
}
func (in *desktopInputs) noteFlow(e *Event, sourceEvent bool) bool {
	src, ok := netip.ParseAddr(e.Src)
	dst, err := netip.ParseAddr(e.Dst)
	if ok != nil || err != nil {
		return false
	}
	k := flowKey{netip.AddrPortFrom(src, uint16(e.SPort)), netip.AddrPortFrom(dst, uint16(e.DPort)), e.PID, e.Direction == "inbound"}
	if k.Inbound {
		k.Local, k.Peer = k.Peer, k.Local
	}
	in.mu.Lock()
	defer in.mu.Unlock()
	if e.TS-in.last >= 5000 {
		for key, v := range in.tcp {
			if e.TS-v.at > 6000 {
				delete(in.tcp, key)
			}
		}
		for key, when := range in.udp {
			if e.TS-when >= 30000 {
				delete(in.udp, key)
			}
		}
		in.last = e.TS
	}
	if e.Transport == "UDP" {
		// UDP is connectionless. Start a new record for each local/remote tuple,
		// direction and process, and again after 30 seconds without activity.
		prior := in.udp[k]
		if k.Inbound && k.PID > 4 {
			other := k
			other.Inbound = false
			last, seen := in.udp[other]
			if seen && e.TS >= last && e.TS-last < 30000 {
				// Keep the incoming direction and real local port for policy.
				// The correlation affects novelty ranking only, never exclusions.
				e.udpReply = true
				e.Protocol = application(e.SPort, "UDP")
				e.Detail = "Possible UDP reply. This process recently sent traffic to the same peer using these ports. The address and your decisions are still checked."
			}
		}
		if len(in.udp) > 65536 {
			clear(in.udp)
		}
		in.udp[k] = max(prior, e.TS)
		return prior == 0 || e.TS-prior >= 30000
	}
	if prior, seen := in.tcp[k]; seen && prior.event != sourceEvent && e.TS-prior.at >= -5000 && e.TS-prior.at <= 5000 {
		delete(in.tcp, k)
		return false
	}
	if len(in.tcp) > 65536 {
		clear(in.tcp)
	}
	in.tcp[k] = recentFlow{e.TS, sourceEvent}
	return true
}

func signalEvent(sig networkSignal, local map[netip.Addr]bool) (Event, bool) {
	src, dst := sig.Src, sig.Dst
	if !src.IsValid() || !dst.IsValid() || src.Port() == 0 || dst.Port() == 0 || src.Addr().IsUnspecified() || dst.Addr().IsUnspecified() {
		return Event{}, false
	}
	// Versions of the Windows provider can express accepts relative to the
	// endpoint instead of wire direction. Only infer which endpoint is local
	// when exactly one is a verified local address.
	ownSrc, ownDst := local[src.Addr()], local[dst.Addr()]
	if ownSrc != ownDst && sig.Inbound == ownSrc {
		src, dst = dst, src
	}
	protocol, direction := "TCP", "outbound"
	if sig.UDP {
		protocol = "UDP"
	}
	if sig.Inbound {
		direction = "inbound"
	}
	e := Event{PID: sig.PID, TS: sig.TS, SPort: int(src.Port()), DPort: int(dst.Port()), Src: src.Addr().String(), Dst: dst.Addr().String(), Transport: protocol, Direction: direction, Port: int(dst.Port()), Interface: "Windows events", Origin: "Socket", Detail: "Windows connection event. No packet content was collected."}
	if sig.UDP {
		e.Detail = "Windows UDP activity. Repeated datagrams on the same flow are grouped until 30 seconds of inactivity."
	}
	e.Protocol = application(e.Port, e.Transport)
	e.derive()
	return e, true
}
func (d *desktopShield) eventBatch(signals []networkSignal, gen uint64) {
	a := d.app
	a.mu.RLock()
	cfg := a.sys.Config
	locals := a.locals
	a.mu.RUnlock()
	if !cfg.Capture || gen != d.generation.Load() {
		return
	}
	events := make([]Event, 0, len(signals))
	var meters []networkSignal
	var drops []Event
	denials := map[string]processSource{}
	for _, item := range signals {
		if item.Meter != nil {
			if item.UDP && item.Meter.Receives > 0 && locals[item.Src.Addr()] && !locals[item.Dst.Addr()] {
				item.Src, item.Dst = item.Dst, item.Src
			}
			meters = append(meters, item)
			continue
		}
		e, ok := signalEvent(item, locals)
		if !ok {
			a.invalid.Add(1)
			continue
		}
		if item.Drop {
			e.Interface = "Windows firewall"
			e.Origin = "Firewall"
			e.Verdict = "blocked"
			e.Title = "Windows denied a connection"
			if cfg.Programs {
				d.attributeDenial(&e, item.Program, denials)
			} else {
				e.PID = 0
			}
			e.Detail = "Windows reported a denied connection. The blocking policy may be NetScope or another Windows filter."
			a.mu.Lock()
			a.inspect(&e, false)
			e.List = a.decisionFor(e).Choice
			if e.List == "threat" && e.Severity == "" {
				mark(&e, 99, "Denied connection matched your threat list", e.Detail)
			}
			if e.Severity == "" && item.Inbound && e.List != "safe" && publicCandidate(item.Src.Addr()) {
				mark(&e, 55, "Windows denied an incoming connection", e.Detail+" An attempt alone does not establish malicious intent.")
			}
			if e.List == "safe" {
				e.Review = "safe"
			}
			d.groupAlert(&e)
			if cfg.AI {
				a.model.Policy.recommend(&e)
			}
			a.mu.Unlock()
			e.Verdict = "blocked"
			drops = append(drops, e)
			continue
		}
		if d.capture.noteFlow(&e, true) {
			events = append(events, e)
		}
	}
	if len(drops) > 0 && gen == d.generation.Load() {
		d.describeConnections(drops)
		if err := a.saveAssessed(drops); err != nil {
			a.storageError(err)
			return
		}
		a.ops.Lock()
		for _, e := range drops {
			if e.Direction == "inbound" {
				if e.Review != "safe" && e.Review != "resolved" && e.Review != "grouped" && e.List != "safe" && (time.Now().UnixMilli()-d.lastAlert > 10000 || e.Severity == "critical") {
					d.noticeFor(e, "alert", fmt.Sprintf("Windows denied an incoming %s connection on port %d. Review the attempt in Traffic.", e.Transport, e.Port), time.Now().UnixMilli())
				}
			}
		}
		d.refreshDenials()
		d.publish()
		a.ops.Unlock()
	}
	if len(meters) > 0 {
		defer func() {
			if gen == d.generation.Load() {
				if err := d.metrics.update(a.db, meters); err != nil {
					a.storageError(err)
				}
			}
		}()
	}
	if len(events) == 0 {
		return
	}
	a.attributeDesktop(events, cfg.Programs, 0)
	if gen != d.generation.Load() {
		return
	}
	if err := a.ingest(events, false); err != nil {
		a.storageError(err)
		return
	}
	d.onConnections(events, false, time.Now().UnixMilli())
}

// A single poll worker serializes the local broker protocol with policy
// actions. Short-lived TCP connections come from ETW, independent of the
// slower adapter counter snapshots. Draining a full batch skips the delay.
func (d *desktopShield) run(ctx context.Context) {
	a := d.app
	tick := time.NewTicker(130 * time.Millisecond)
	defer tick.Stop()
	var next time.Time
	var prune time.Time
	for ctx.Err() == nil {
		var batch []networkSignal
		a.ops.Lock()
		gen := d.generation.Load()
		if d.session != nil {
			data, h, err := d.session.Poll()
			if err != nil {
				d.disconnect("The Windows helper stopped responding. Protection is off. "+err.Error(), false)
			} else {
				h.Missed += d.missedBefore
				h.Buffers += d.buffersBefore
				if d.state.Health.Live && !h.Live {
					d.notice("warning", "Windows connection events stopped. TCP snapshots are still available.", time.Now().UnixMilli())
				}
				d.state.Health = h
				batch = data
				if !h.Strict && d.state.Strict {
					d.state.Strict = false
					d.state.TrialUntil = 0
					d.notice("warning", "Approved-only mode ended. Windows released the restrictions.", time.Now().UnixMilli())
				}
			}
		}
		now := time.Now()
		if now.After(next) {
			next = now.Add(time.Second)
			if d.state.TrialUntil > 0 && d.state.TrialUntil <= now.UnixMilli() {
				_ = d.strictOff()
			}
			d.reconcile(now.UnixMilli())
			if d.dirty || now.After(d.nextSave) {
				d.save()
			}
			d.publish()
		}
		a.ops.Unlock()
		if now.After(prune) {
			prune = now.Add(45 * time.Second)
			// The UI retains bounded session history only. All events are assessed
			// before this display history is trimmed.
			if result, err := a.db.Exec("DELETE FROM events WHERE id <= (SELECT max(id)-100000 FROM events)"); err != nil {
				a.storageError(fmt.Errorf("event retention: %w", err))
			} else if count, _ := result.RowsAffected(); count > 0 {
				a.ops.Lock()
				d.refreshDenials()
				d.publish()
				a.ops.Unlock()
			}
		}
		if len(batch) > 0 {
			d.eventBatch(batch, gen)
		}
		if len(batch) >= 256 {
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
func (d *desktopShield) shutdown() {
	a := d.app
	a.ops.Lock()
	defer a.ops.Unlock()
	d.closed = true
	d.disconnect("", false)
	d.save()
}
