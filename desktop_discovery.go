package main

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/ipv4"
)

// This application protocol is only for NetScope installations. There are no
// subnet sweeps, address lists, discovery probes, Internet relays or gateways.
// Advertise a pseudonymous key ID and a per-process nonce. Names and inventory
// are only released inside approved peer sessions.
const beaconPrefix = "NetScope-LAN/2 "
const beaconGroup = "239.255.42.83"
const beaconPort = 50973
const peerPort = 50974
const networkLease = 12 * time.Second

func decodeBeacon(b []byte) (string, string, bool) {
	if len(b) != len(beaconPrefix)+65 || !strings.HasPrefix(string(b), beaconPrefix) || b[len(beaconPrefix)+32] != ' ' {
		return "", "", false
	}
	id, run := string(b[len(beaconPrefix):len(beaconPrefix)+32]), string(b[len(beaconPrefix)+33:])
	return id, run, isID(id) && isID(run)
}

type localChannel struct {
	network  deviceNetwork
	center   *deviceCenter
	tcp      net.Listener
	socket   *net.UDPConn
	ctx      context.Context
	cancel   context.CancelFunc
	until    atomic.Int64
	active   sync.Once
	outgoing chan struct{}
	incoming chan struct{}
	dial     func(context.Context, netip.Addr) (net.Conn, error)
}

func (ch *localChannel) usable(now time.Time) bool {
	return ch != nil && ch.ctx.Err() == nil && ch.until.Load() > now.UnixMilli()
}
func (ch *localChannel) renew(now time.Time) { ch.until.Store(now.Add(networkLease).UnixMilli()) }
func (ch *localChannel) close() {
	ch.active.Do(func() {
		ch.cancel()
		if ch.tcp != nil {
			_ = ch.tcp.Close()
		}
		if ch.socket != nil {
			_ = ch.socket.Close()
		}
	})
}
func openLocalChannel(ctx context.Context, n deviceNetwork, c *deviceCenter) (*localChannel, error) {
	ip, err := netip.ParseAddr(n.IP)
	if err != nil || !privateLAN(ip) || !n.Network.Contains(ip) || !n.trusted(c.cfg) {
		return nil, errLAN
	}
	adapter, err := net.InterfaceByIndex(n.Index)
	if err != nil || adapter.Name != n.Name || adapter.Flags&net.FlagUp == 0 || adapter.Flags&net.FlagMulticast == 0 {
		return nil, errLAN
	}
	lc, stop := context.WithCancel(ctx)
	ch := &localChannel{network: n, center: c, ctx: lc, cancel: stop, outgoing: make(chan struct{}, 12), incoming: make(chan struct{}, 20)}
	complete := false
	defer func() {
		if !complete {
			ch.close()
		}
	}()
	listener, err := net.ListenTCP("tcp4", net.TCPAddrFromAddrPort(netip.AddrPortFrom(ip, peerPort)))
	if err != nil {
		return nil, errors.New("The NetScope device port is unavailable on this adapter. Check whether another Windows session is using it.")
	}
	ch.tcp = listener
	group := &net.UDPAddr{IP: net.ParseIP(beaconGroup).To4(), Port: beaconPort}
	socket, err := net.ListenMulticastUDP("udp4", adapter, group)
	if err != nil {
		return nil, errors.New("Local discovery is unavailable on this adapter. Check Windows network permissions.")
	}
	ch.socket = socket
	pkt := ipv4.NewPacketConn(socket)
	if pkt.SetMulticastInterface(adapter) != nil || pkt.SetMulticastTTL(1) != nil || pkt.SetMulticastLoopback(false) != nil {
		return nil, errLAN
	}
	ch.dial = func(ctx context.Context, peer netip.Addr) (net.Conn, error) {
		if !ch.network.allows(peer) {
			return nil, errPairDenied
		}
		d := net.Dialer{LocalAddr: net.TCPAddrFromAddrPort(netip.AddrPortFrom(ip, 0)), Timeout: 2 * time.Second}
		return d.DialContext(ctx, "tcp4", netip.AddrPortFrom(peer, peerPort).String())
	}
	ch.renew(time.Now())
	complete = true
	go ch.listen()
	go ch.collect()
	go ch.advertise(group)
	return ch, nil
}
func (ch *localChannel) advertise(group *net.UDPAddr) {
	payload := []byte(beaconPrefix + ch.center.id + " " + ch.center.runID)
	tick := time.NewTicker(6 * time.Second)
	defer tick.Stop()
	for {
		if !ch.usable(time.Now()) {
			ch.close()
			return
		}
		_ = ch.socket.SetWriteDeadline(time.Now().Add(time.Second))
		if _, err := ch.socket.WriteToUDP(payload, group); err != nil {
			ch.close()
			return
		}
		select {
		case <-ch.ctx.Done():
			return
		case <-tick.C:
		}
	}
}
func (ch *localChannel) record(now time.Time, ip netip.Addr, id, run string) {
	c := ch.center
	if !ch.usable(now) || !ch.network.allows(ip) || !isID(id) || !isID(run) || id == c.id {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.channel != ch || c.closed || c.cfg.Disabled {
		return
	}
	for _, n := range c.networks {
		if ip.String() == n.IP {
			return
		}
	}
	old, ok := c.nearby[id]
	if !ok && len(c.nearby) >= 128 && c.peers[id] == nil {
		return
	}
	if ok && (old.IP != ip || old.Run != run) && now.Sub(old.At) < 8*time.Second {
		return
	}
	if ok && old.IP == ip && old.Run == run && now.Sub(old.At) < time.Second {
		return
	}
	c.nearby[id] = beaconRecord{IP: ip, Run: run, At: now}
	if c.peers[id] != nil && !ok {
		c.signal()
	}
}
func (ch *localChannel) collect() {
	var buf [160]byte
	for {
		n, addr, err := ch.socket.ReadFromUDPAddrPort(buf[:])
		now := time.Now()
		if err != nil || !ch.usable(now) {
			ch.close()
			return
		}
		if addr.Port() != beaconPort {
			continue
		}
		id, run, ok := decodeBeacon(buf[:n])
		if ok {
			ch.record(now, addr.Addr().Unmap(), id, run)
		}
	}
}
func (ch *localChannel) accept(conn net.Conn, ip netip.Addr) {
	defer conn.Close()
	if !ch.usable(time.Now()) || !ch.network.allows(ip) {
		return
	}
	if conn.SetDeadline(time.Now().Add(5*time.Second)) != nil {
		return
	}
	server := tls.Server(conn, deviceTLS(ch.center.cert, "", true))
	if server.HandshakeContext(ch.ctx) != nil {
		return
	}
	state := server.ConnectionState()
	id, err := authenticatedPeer(state, "", time.Now())
	if err != nil {
		return
	}
	req, err := readPeer(server)
	if err != nil {
		return
	}
	var proof pairingProof
	if req.Kind == "begin" {
		proof, err = derivePairing(state, req.Manager)
		if err != nil {
			return
		}
	}
	result, err := ch.center.receive(ch, time.Now(), ip, id, req, proof)
	if err == nil && ch.usable(time.Now()) {
		_ = writePeer(server, result)
	}
}
func (ch *localChannel) listen() {
	for {
		conn, err := ch.tcp.Accept()
		if err != nil {
			ch.close()
			return
		}
		remote, err := netip.ParseAddrPort(conn.RemoteAddr().String())
		if err != nil || !ch.network.allows(remote.Addr().Unmap()) || !ch.usable(time.Now()) {
			conn.Close()
			continue
		}
		select {
		case ch.incoming <- struct{}{}:
			go func() { defer func() { <-ch.incoming }(); ch.accept(conn, remote.Addr().Unmap()) }()
		default:
			conn.Close()
		}
	}
}
func (ch *localChannel) send(ctx context.Context, ip netip.Addr, id string, req peerPacket) (peerPacket, pairingProof, error) {
	if !ch.usable(time.Now()) || !ch.network.allows(ip) || !isID(id) || ch.center.id == id {
		return peerPacket{}, pairingProof{}, errPairDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	stop := context.AfterFunc(ch.ctx, cancel)
	defer stop()
	conn, err := ch.dial(ctx, ip)
	if err != nil {
		return peerPacket{}, pairingProof{}, err
	}
	stopIO := context.AfterFunc(ctx, func() { conn.Close() })
	defer stopIO()
	return contactPeer(ctx, conn, ch.center.cert, ch.center.id, id, req)
}
func (ch *localChannel) cancelPending(ip netip.Addr, id string, p peerPacket) {
	go func() { _, _, _ = ch.send(ch.ctx, ip, id, p) }()
}
func chooseDeviceNetwork(nets []deviceNetwork, cfg deviceConfig) (deviceNetwork, bool) {
	if cfg.Disabled {
		return deviceNetwork{}, false
	}
	for _, n := range nets {
		if n.trusted(cfg) && (cfg.Preferred == "" || n.Key == cfg.Preferred) {
			return n, true
		}
	}
	return deviceNetwork{}, false
}
func (c *deviceCenter) configure(ctx context.Context, nets []deviceNetwork, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.fatal != "" || ctx.Err() != nil {
		return
	}
	if err != nil {
		c.stopLocked()
		c.problem = "Windows network status could not be verified. Discovery is paused."
		c.networks = nil
		return
	}
	sort.Slice(nets, func(i, j int) bool {
		if nets[i].Category != nets[j].Category {
			return nets[i].Category < nets[j].Category
		}
		if nets[i].Name != nets[j].Name {
			return nets[i].Name < nets[j].Name
		}
		return nets[i].IP < nets[j].IP
	})
	c.networks = nets
	n, ok := chooseDeviceNetwork(nets, c.cfg)
	if !ok {
		if c.channel != nil {
			c.stopLocked()
		}
		c.problem = ""
		return
	}
	now := time.Now()
	if c.channel != nil && c.channel.network == n && c.channel.usable(now) {
		c.channel.renew(now)
		return
	}
	c.stopLocked()
	c.channel, err = openLocalChannel(ctx, n, c)
	if err != nil {
		c.problem = err.Error()
		return
	}
	c.problem = ""
	c.event(now, "Finding NetScope PCs on "+n.Name+".")
}

func (c *deviceCenter) run(ctx context.Context, read func() ([]deviceNetwork, error)) {
	defer c.close()
	if c.fatal != "" {
		return
	}
	type netResult struct {
		nets []deviceNetwork
		err  error
	}
	results := make(chan netResult, 1)
	busyRead := false
	query := func() {
		if busyRead {
			return
		}
		busyRead = true
		go func() { n, err := read(); results <- netResult{n, err} }()
	}
	query()
	refresh := time.NewTicker(5 * time.Second)
	defer refresh.Stop()
	heartbeat := time.NewTicker(2 * time.Second)
	defer heartbeat.Stop()
	finished := make(chan struct{}, 1)
	inventory := false
	collect := func() {
		if inventory {
			return
		}
		inventory = true
		go func() { c.refreshInventory(); finished <- struct{}{} }()
	}
	defer func() {
		if inventory {
			<-finished
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return
		case result := <-results:
			busyRead = false
			c.configure(ctx, result.nets, result.err)
		case <-refresh.C:
			query()
			collect()
		case <-finished:
			inventory = false
		case <-c.wake:
			query()
			c.checkIn(ctx)
		case now := <-heartbeat.C:
			c.mu.Lock()
			if c.channel != nil && !c.channel.usable(now) {
				c.stopLocked()
				c.problem = "Network changed. Waiting for a verified local adapter."
			}
			c.mu.Unlock()
			c.checkIn(ctx)
		}
	}
}
