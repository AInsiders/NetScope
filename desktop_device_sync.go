package main

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"time"
)

func (c *deviceCenter) pairLocked(now time.Time, id string, p *requestPair) error {
	if c.pending[id] != p || !p.Confirmed || !now.Before(p.Until) || c.peers[id] != nil || p.Manager != c.id && c.manager != "" || len(c.peers) >= deviceLimit {
		return errPairDenied
	}
	t := savedPeer{Binding: p.Binding, Manager: p.Manager, Alias: peerLabel(id), ApprovedAt: now.UnixMilli()}
	if err := c.storeLocked(func(conf *deviceConfig) { conf.Peers[id] = t }); err != nil {
		c.problem = "Pairing could not be saved. Check Windows account storage."
		return err
	}
	c.addLocked(id, t)
	delete(c.pending, id)
	c.refreshMode()
	c.event(now, "Both PCs confirmed pairing with "+peerLabel(id)+".")
	return nil
}

func (c *deviceCenter) prepareLocked(id string) peerPacket {
	t := c.cfg.Peers[id]
	c.sequence++
	packet := peerPacket{Version: deviceProtocol, Kind: "sync", Binding: t.Binding, Name: c.cfg.Name, Manager: t.Manager, Revision: c.sequence, Run: c.runID}
	if t.Manager == c.id {
		packet.Pause = keysForDevice(c.peers[id].desired)
	} else if c.manager == id && c.link != nil {
		l := c.link
		l.mu.Lock()
		report := &deviceReport{Version: deviceProtocol, Sequence: int64(c.sequence), Name: c.cfg.Name, Platform: "Windows", Control: true, Apps: slices.Clone(l.view.Apps), Status: l.view.Status}
		l.mu.Unlock()
		settings := c.desktop.app.settings()
		if !settings.Capture || !settings.Programs {
			report.Apps = nil
			report.Status = "no-monitor"
		}
		packet.Report = report
	}
	return packet
}
func (c *deviceCenter) syncLocked(now time.Time, ip netip.Addr, id string, packet peerPacket) error {
	t, ok := c.cfg.Peers[id]
	p := c.peers[id]
	beacon, seen := c.nearby[id]
	if !ok || p == nil || !seen || beacon.Run != packet.Run || beacon.IP != ip || now.Sub(beacon.At) > deviceTimeout || !packet.valid(id, c.id) || packet.Kind != "sync" || packet.Manager != t.Manager || packet.Binding != t.Binding {
		return errPairDenied
	}
	if p.run == packet.Run && p.received >= packet.Revision {
		return errPairDenied
	}
	if p.run != packet.Run {
		if p.run != "" {
			c.forgetLiveLocked(id, p)
		}
		p.run = packet.Run
	}
	p.received = packet.Revision
	if !p.view.Online {
		c.event(now, "Connected to "+t.Alias+".")
	}
	p.last = now
	p.view.Last, p.view.Address = now.UnixMilli(), ip.String()
	p.view.Name, p.view.Online = packet.Name, true
	if t.Alias == peerLabel(id) && t.Alias != packet.Name {
		t.Alias = packet.Name
		if err := c.storeLocked(func(conf *deviceConfig) { conf.Peers[id] = t }); err != nil {
			c.problem = "The device name could not be saved."
		}
	}
	if t.Manager == c.id {
		r := packet.Report
		allowed := map[string]bool{}
		old := map[string]bool{}
		for _, a := range p.view.Apps {
			old[a.ID] = a.Paused
		}
		for _, a := range r.Apps {
			if r.Control && a.Eligible && a.Allowed && (r.Status == "ready" || r.Status == "limited") {
				allowed[a.ID] = true
			}
			if old[a.ID] != a.Paused {
				verb := " released "
				if a.Paused {
					verb = " paused "
				}
				c.event(now, t.Alias+verb+a.Name+".")
			}
		}
		for k := range p.desired {
			if !allowed[k] {
				delete(p.desired, k)
			}
		}
		p.view.Apps = slices.Clone(r.Apps)
		p.view.Control, p.view.Status = r.Control, r.Status
	} else {
		if id != c.manager || c.link == nil {
			return errPairDenied
		}
		if err := c.link.handle(deviceReply{Accepted: true, Pause: packet.Pause}, now); err != nil {
			return err
		}
		if err := c.saveLocalLocked(); err != nil {
			return err
		}
	}
	return nil
}

// Accept no app data during pairing. Both local approvals relate to the exact
// TLS exchange and manager choice. A reconnect uses a fresh mutual TLS proof
// of the original keys plus the stored binding, including across address changes.
func (c *deviceCenter) receive(ch *localChannel, now time.Time, ip netip.Addr, id string, req peerPacket, proof pairingProof) (peerPacket, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var no peerPacket
	if c.closed || ch == nil || ch != c.channel || !ch.usable(now) || !ch.network.allows(ip) || c.cfg.Disabled || !req.valid(id, c.id) {
		return no, errPairDenied
	}
	c.expireLocked(now)
	b, ok := c.nearby[id]
	if !ok || b.IP != ip {
		return no, errPairDenied
	}
	t, paired := c.cfg.Peers[id]
	p := c.pending[id]
	switch req.Kind {
	case "begin":
		if paired || c.busy[id] || p != nil || !c.unlocked() || len(c.pending) >= 4 || len(c.peers) >= deviceLimit || c.retry[id].After(now) || req.Manager != c.id && c.manager != "" || len(proof.Match) != 8 || !isID(proof.Binding) {
			return no, errPairDenied
		}
		c.pending[id] = &requestPair{pairingProof: proof, Manager: req.Manager, Until: now.Add(pairingLifetime), Incoming: true, Address: ip, Run: b.Run}
		c.refreshMode()
		return req, nil
	case "cancel", "confirm":
		if paired && req.Kind == "confirm" && req.Approved && req.Binding == t.Binding && req.Manager == t.Manager {
			return req, nil
		}
		if p == nil || p.Binding != req.Binding || !p.Incoming || p.Manager != req.Manager || p.Address != ip || b.Run != p.Run {
			return no, errPairDenied
		}
		if req.Kind == "cancel" {
			delete(c.pending, id)
			c.refreshMode()
			return req, nil
		}
		res := req
		res.Approved = p.Confirmed
		if req.Approved && p.Confirmed {
			if err := c.pairLocked(now, id, p); err != nil {
				return no, err
			}
			c.signal()
		}
		return res, nil
	case "sync":
		if err := c.syncLocked(now, ip, id, req); err != nil {
			return no, err
		}
		return c.prepareLocked(id), nil
	}
	return no, errPairDenied
}

// Inventory collection can involve a TCP snapshot and file identity checks.
// Keep it outside the protocol lock and never run it for an unpaired PC.
func (c *deviceCenter) refreshInventory() {
	c.mu.Lock()
	l := c.link
	if l == nil || c.cfg.Disabled || c.closed || c.channel == nil {
		c.mu.Unlock()
		return
	}
	secret := c.appSecret()
	c.mu.Unlock()
	l.report(1, secret)
	c.mu.Lock()
	defer c.mu.Unlock()
	if l == c.link && !c.closed {
		if err := c.saveLocalLocked(); err != nil {
			c.stopLocked()
			c.fatal = "Sharing stopped because local app permissions could not be saved."
		}
	}
}

type checkIn struct {
	id      string
	addr    netip.Addr
	request peerPacket
}

func (c *deviceCenter) tasks(now time.Time) (*localChannel, []checkIn) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.expireLocked(now)
	ch := c.channel
	if c.closed || c.cfg.Disabled || ch == nil || !ch.usable(now) {
		return nil, nil
	}
	var jobs []checkIn
	for id, p := range c.pending {
		if p.Incoming || c.busy[id] || c.nearby[id].Run != p.Run {
			continue
		}
		c.busy[id] = true
		jobs = append(jobs, checkIn{id, p.Address, peerPacket{Version: deviceProtocol, Kind: "confirm", Binding: p.Binding, Manager: p.Manager, Approved: p.Confirmed}})
	}
	for id, p := range c.peers {
		b, seen := c.nearby[id]
		if !seen || c.busy[id] || now.Sub(p.lastTry) < 3*time.Second {
			continue
		}
		// Give the sharing PC priority. A manager can also initiate when it
		// has not heard back, so either side may be the reachable listener.
		if c.cfg.Peers[id].Manager == c.id && now.Sub(p.last) < 7*time.Second {
			continue
		}
		c.busy[id] = true
		p.lastTry = now
		jobs = append(jobs, checkIn{id, b.IP, c.prepareLocked(id)})
	}
	return ch, jobs
}
func (c *deviceCenter) finishTask(now time.Time, ch *localChannel, job checkIn, res peerPacket, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	id := job.id
	delete(c.busy, id)
	if err != nil || c.closed || ch == nil || c.channel != ch || !ch.usable(now) || c.cfg.Disabled || res.Kind != job.request.Kind || res.Manager != job.request.Manager || res.Binding != job.request.Binding || !res.valid(id, c.id) {
		return
	}
	switch res.Kind {
	case "confirm":
		p := c.pending[id]
		if res.Approved && job.request.Approved && p != nil && !p.Incoming && p.Binding == res.Binding && p.Run == c.nearby[id].Run {
			_ = c.pairLocked(now, id, p)
		}
	case "sync":
		_ = c.syncLocked(now, job.addr, id, res)
	}
}
func (c *deviceCenter) checkIn(ctx context.Context) {
	ch, jobs := c.tasks(time.Now())
	for _, j := range jobs {
		go func() {
			var result peerPacket
			var err error
			select {
			case ch.outgoing <- struct{}{}:
				result, _, err = ch.send(ctx, j.addr, j.id, j.request)
				<-ch.outgoing
			case <-ctx.Done():
				err = ctx.Err()
			case <-ch.ctx.Done():
				err = errors.New("discovery stopped")
			}
			c.finishTask(time.Now(), ch, j, result, err)
		}()
	}
}
