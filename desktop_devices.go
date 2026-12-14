package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type savedPeer struct {
	Binding    string
	Manager    string
	Alias      string
	Group      string
	ApprovedAt int64
	Selected   map[string]localProgram
}
type deviceConfig struct {
	Version        int
	Seed           []byte
	Disabled       bool
	Name           string
	Preferred      string
	TrustedNetwork string
	Peers          map[string]savedPeer
}

func (v deviceConfig) validate(id string) error {
	if v.Version != 1 || len(v.Seed) != ed25519.SeedSize || !cleanLabel(v.Name, 64) || len(v.Peers) > deviceLimit || v.Peers == nil || v.Preferred != "" && !isID(v.Preferred) || v.TrustedNetwork != "" && !isID(v.TrustedNetwork) {
		return errPairDenied
	}
	reporting := false
	for peer, t := range v.Peers {
		if !isID(peer) || peer == id || !isID(t.Binding) || t.Manager != id && t.Manager != peer || !cleanLabel(t.Alias, 64) || t.Group != "" && !cleanLabel(t.Group, 40) || t.ApprovedAt <= 0 || len(t.Selected) > appBlockLimit {
			return errPairDenied
		}
		if t.Manager == peer {
			if reporting {
				return errPairDenied
			}
			reporting = true
		} else if len(t.Selected) > 0 {
			return errPairDenied
		}
		for key, item := range t.Selected {
			if !isID(key) || item.Row.ID != key || !managedApplication(item.Native) || item.Stamp == "" || item.Path == "" {
				return errPairDenied
			}
		}
	}
	return nil
}

type deviceNetwork struct {
	localLAN
	Key      string `json:"key"`
	Index    int    `json:"-"`
	Category string `json:"category"`
}

func (n deviceNetwork) trusted(conf deviceConfig) bool {
	return isID(n.Key) && (n.Category == "Private" || n.Category == "Domain" || n.Category == "Public" && n.Key == conf.TrustedNetwork)
}

type deviceAction struct {
	Action  string `json:"action"`
	Confirm bool   `json:"confirm"`
	Device  string `json:"device"`
	Network string `json:"network"`
	Name    string `json:"name"`
	Group   string `json:"group"`
	Role    string `json:"role"`
	Match   string `json:"match"`
	App     string `json:"app"`
}
type deviceCard struct {
	pairedView
	Role       string `json:"role,omitempty"`
	Label      string `json:"label,omitempty"`
	Group      string `json:"group,omitempty"`
	ApprovedAt int64  `json:"approvedAt,omitempty"`
	Confirmed  bool   `json:"confirmed,omitempty"`
	Until      int64  `json:"until,omitempty"`
	Incoming   bool   `json:"incoming,omitempty"`
	Pending    bool   `json:"pending,omitempty"`
}
type devicePage struct {
	Name      string            `json:"name"`
	ID        string            `json:"id"`
	Enabled   bool              `json:"enabled"`
	Active    string            `json:"active,omitempty"`
	Trusted   string            `json:"trusted,omitempty"`
	Preferred string            `json:"preferred,omitempty"`
	Networks  []deviceNetwork   `json:"networks"`
	Problem   string            `json:"problem,omitempty"`
	Peers     []deviceCard      `json:"peers"`
	History   []centerEvent     `json:"history"`
	Local     *pairedView       `json:"local,omitempty"`
	Folders   map[string]string `json:"folders,omitempty"`
	Selected  []string          `json:"selected,omitempty"`
}
type beaconRecord struct {
	IP  netip.Addr
	At  time.Time
	Run string
}
type requestPair struct {
	pairingProof
	Manager             string
	Until               time.Time
	Confirmed, Incoming bool
	Address             netip.Addr
	Run                 string
}
type liveDevice struct {
	view     pairedView
	desired  map[string]bool
	received uint64
	run      string
	last     time.Time
	lastTry  time.Time
}
type deviceCenter struct {
	mode, requests atomic.Uint32
	mu             sync.Mutex
	desktop        *desktopShield
	unlocked       func() bool
	cfg            deviceConfig
	save           func(deviceConfig) error
	cert           tls.Certificate
	id, runID      string
	networks       []deviceNetwork
	channel        *localChannel
	nearby         map[string]beaconRecord
	pending        map[string]*requestPair
	peers          map[string]*liveDevice
	busy           map[string]bool
	retry          map[string]time.Time
	history        []centerEvent
	link           *deviceLink
	manager        string
	problem, fatal string
	sequence       uint64
	wake           chan struct{}
	closed         bool
}

func initDeviceCenter(d *desktopShield, conf deviceConfig, save func(deviceConfig) error, unlocked func() bool) (*deviceCenter, error) {
	if len(conf.Seed) == 0 && conf.Version == 0 {
		conf = deviceConfig{Version: 1, Seed: make([]byte, ed25519.SeedSize), Peers: map[string]savedPeer{}}
		if _, err := rand.Read(conf.Seed); err != nil {
			return nil, err
		}
		conf.Name = "PC " + strings.ToUpper(randomHex(2))
		if err := save(conf); err != nil {
			return nil, err
		}
	}
	cert, id, err := deviceCert(conf.Seed, time.Now())
	if err != nil || conf.validate(id) != nil {
		return nil, errPairDenied
	}
	c := &deviceCenter{desktop: d, cfg: conf, save: save, id: id, runID: randomHex(16), cert: cert, unlocked: unlocked,
		nearby: map[string]beaconRecord{}, pending: map[string]*requestPair{}, peers: map[string]*liveDevice{}, busy: map[string]bool{}, retry: map[string]time.Time{}, wake: make(chan struct{}, 1)}
	for id, peer := range conf.Peers {
		c.addLocked(id, peer)
	}
	c.refreshMode()
	return c, nil
}
func (c *deviceCenter) addLocked(id string, peer savedPeer) {
	c.peers[id] = &liveDevice{view: pairedView{ID: id, Name: peer.Alias, Platform: "Windows", Accepted: true, Control: true, Apps: []appReport{}}, desired: map[string]bool{}}
	if peer.Manager == id {
		chosen := maps.Clone(peer.Selected)
		if chosen == nil {
			chosen = map[string]localProgram{}
		}
		c.manager = id
		c.link = &deviceLink{desktop: c.desktop, view: pairedView{ID: c.id, Name: c.cfg.Name, Platform: "Windows", Accepted: true, Control: true}, selected: chosen, paused: map[string]bool{}, wake: c.wake}
	}
}
func (c *deviceCenter) refreshMode() {
	var mode uint32
	if !c.cfg.Disabled {
		if c.link != nil {
			mode = 2
		}
		if len(c.peers) > 0 && (len(c.peers) > 1 || c.link == nil) {
			mode |= 1
		}
	}
	c.mode.Store(mode)
	count := 0
	for _, p := range c.pending {
		if !p.Confirmed {
			count++
		}
	}
	c.requests.Store(uint32(count))
}
func (c *deviceCenter) event(now time.Time, msg string) {
	c.history = append(c.history, centerEvent{now.UnixMilli(), msg})
	if len(c.history) > 50 {
		c.history = c.history[len(c.history)-50:]
	}
}
func (c *deviceCenter) storeLocked(change func(*deviceConfig)) error {
	candidate := c.cfg
	candidate.Peers = maps.Clone(c.cfg.Peers)
	change(&candidate)
	if err := candidate.validate(c.id); err != nil {
		return err
	}
	if err := c.save(candidate); err != nil {
		return errors.New("Windows could not save the encrypted pairing settings")
	}
	c.cfg = candidate
	return nil
}
func (c *deviceCenter) signal() {
	select {
	case c.wake <- struct{}{}:
	default:
	}
}
func (c *deviceCenter) role(manager string) string {
	if manager == c.id {
		return "manager"
	}
	return "member"
}
func (c *deviceCenter) forgetLiveLocked(id string, p *liveDevice) {
	if id == c.manager && c.link != nil {
		c.link.stop(false)
	}
	clear(p.desired)
	p.view.Online = false
	p.view.Apps = nil
	p.view.Status = ""
}
func (c *deviceCenter) expireLocked(now time.Time) {
	for id, p := range c.nearby {
		if now.Sub(p.At) > deviceTimeout {
			delete(c.nearby, id)
		}
	}
	for id, p := range c.pending {
		if !now.Before(p.Until) {
			delete(c.pending, id)
		}
	}
	for id, p := range c.peers {
		if p.view.Online && now.Sub(p.last) > deviceTimeout {
			c.forgetLiveLocked(id, p)
			c.event(now, "Lost contact with "+c.cfg.Peers[id].Alias+". Temporary requests released.")
		}
	}
	for id, at := range c.retry {
		if !at.After(now) {
			delete(c.retry, id)
		}
	}
	c.refreshMode()
}
func (c *deviceCenter) stopLocked() {
	if c.channel != nil {
		c.channel.close()
		c.channel = nil
	}
	clear(c.nearby)
	clear(c.pending)
	for id, p := range c.peers {
		c.forgetLiveLocked(id, p)
	}
	c.refreshMode()
}
func (c *deviceCenter) close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	c.stopLocked()
	c.mode.Store(0)
}
func (d *desktopShield) devicePage() (devicePage, error) {
	if d == nil || d.devices == nil {
		return devicePage{}, errors.New("devices are available only in the Windows desktop")
	}
	return d.devices.page()
}

func (c *deviceCenter) page() (devicePage, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var v devicePage
	if c.closed {
		return v, errors.New("desktop closed")
	}
	if c.fatal != "" {
		return v, errors.New(c.fatal)
	}
	c.expireLocked(time.Now())
	v = devicePage{ID: c.id, Name: c.cfg.Name, Enabled: !c.cfg.Disabled, Networks: append([]deviceNetwork{}, c.networks...), Trusted: c.cfg.TrustedNetwork, Preferred: c.cfg.Preferred, Peers: []deviceCard{}, History: append([]centerEvent{}, c.history...), Problem: c.problem}
	if c.channel != nil {
		v.Active = c.channel.network.Key
	}
	for id, p := range c.peers {
		peer := c.cfg.Peers[id]
		view := p.view
		view.Apps = append([]appReport{}, p.view.Apps...)
		view.Requested = keysForDevice(p.desired)
		v.Peers = append(v.Peers, deviceCard{pairedView: view, Role: c.role(peer.Manager), Label: peer.Alias, Group: peer.Group, ApprovedAt: peer.ApprovedAt})
	}
	for id, p := range c.pending {
		v.Peers = append(v.Peers, deviceCard{pairedView: pairedView{ID: id, Address: p.Address.String(), Match: p.Match, Platform: "Windows", Name: peerLabel(id)}, Role: c.role(p.Manager), Confirmed: p.Confirmed, Until: p.Until.UnixMilli(), Incoming: p.Incoming, Pending: true})
	}
	for id, b := range c.nearby {
		if c.pending[id] != nil || c.peers[id] != nil {
			continue
		}
		v.Peers = append(v.Peers, deviceCard{pairedView: pairedView{ID: id, Address: b.IP.String(), Platform: "Windows", Name: peerLabel(id), Last: b.At.UnixMilli()}})
	}
	sort.Slice(v.Peers, func(i, j int) bool {
		a, b := v.Peers[i], v.Peers[j]
		if a.Pending != b.Pending {
			return a.Pending
		}
		if a.Accepted != b.Accepted {
			return a.Accepted
		}
		if a.Group != b.Group {
			return a.Group < b.Group
		}
		if a.Label != b.Label {
			return a.Label < b.Label
		}
		return a.ID < b.ID
	})
	if l := c.link; l != nil {
		l.mu.Lock()
		mine := l.view
		mine.Apps = append([]appReport{}, l.view.Apps...)
		v.Local = &mine
		v.Folders = map[string]string{}
		for id, a := range l.inventory {
			v.Folders[id] = imageFolder(a.Path)
		}
		for id, a := range l.selected {
			v.Selected = append(v.Selected, id)
			if _, ok := l.inventory[id]; !ok {
				r := a.Row
				r.Connections, r.Recent = 0, 0
				r.Eligible, r.Allowed, r.Paused = false, false, false
				mine.Apps = append(mine.Apps, r)
				v.Folders[id] = imageFolder(a.Path)
			}
		}
		if l.problem != "" {
			v.Problem = l.problem
		}
		l.mu.Unlock()
	}
	return v, nil
}
func peerLabel(id string) string { return "NetScope " + strings.ToUpper(id[:min(len(id), 6)]) }

func (d *desktopShield) deviceAction(raw []byte) (any, error) {
	if d == nil || d.devices == nil {
		return nil, errors.New("devices require the Windows desktop")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var req deviceAction
	if len(raw) > 2048 || dec.Decode(&req) != nil || dec.Decode(&struct{}{}) != io.EOF || !req.Confirm {
		return nil, errors.New("confirm this device action")
	}
	return d.devices.action(req)
}

func (c *deviceCenter) action(req deviceAction) (any, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.fatal != "" || !req.Confirm || c.unlocked == nil || !c.unlocked() {
		return nil, errPairDenied
	}
	now := time.Now()
	c.expireLocked(now)
	id := req.Device
	ok := map[string]bool{"ok": true}
	defer c.signal()
	switch req.Action {
	case "disable", "enable", "trust-network", "untrust-network", "choose-network":
		var network deviceNetwork
		for _, n := range c.networks {
			if n.Key == req.Network {
				network = n
				break
			}
		}
		if req.Action == "trust-network" && (network.Key == "" || network.Category != "Public") {
			return nil, errLAN
		}
		if req.Action == "choose-network" && req.Network != "" && !network.trusted(c.cfg) {
			return nil, errLAN
		}
		if err := c.storeLocked(func(conf *deviceConfig) {
			switch req.Action {
			case "disable":
				conf.Disabled = true
			case "enable":
				conf.Disabled = false
			case "trust-network":
				conf.TrustedNetwork = network.Key
				conf.Preferred = network.Key
			case "untrust-network":
				if conf.Preferred == conf.TrustedNetwork {
					conf.Preferred = ""
				}
				conf.TrustedNetwork = ""
			case "choose-network":
				conf.Preferred = req.Network
			}
		}); err != nil {
			return nil, err
		}
		c.stopLocked()
		c.problem = ""
		c.event(now, "Updated local discovery settings.")
		return ok, nil
	case "name":
		if !cleanLabel(req.Name, 64) {
			return nil, errors.New("use a short descriptive PC name")
		}
		if err := c.storeLocked(func(conf *deviceConfig) { conf.Name = req.Name }); err != nil {
			return nil, err
		}
		if c.link != nil {
			c.link.mu.Lock()
			c.link.view.Name = req.Name
			c.link.mu.Unlock()
		}
		return ok, nil
	case "pair":
		if c.channel == nil || !c.channel.usable(now) || !isID(id) || c.cfg.Disabled || c.peers[id] != nil || c.pending[id] != nil || len(c.pending) >= 4 || len(c.peers) >= deviceLimit || c.busy[id] || c.retry[id].After(now) {
			return nil, errPairDenied
		}
		beacon, exists := c.nearby[id]
		if !exists {
			return nil, errOffline
		}
		manager := c.id
		if req.Role == "member" {
			manager = id
		} else if req.Role != "manager" {
			return nil, errPairDenied
		}
		if manager != c.id && c.manager != "" {
			return nil, errors.New("this PC already shares with one manager")
		}
		channel := c.channel
		c.busy[id] = true
		c.mu.Unlock()
		_, proof, err := channel.send(context.Background(), beacon.IP, id, peerPacket{Version: deviceProtocol, Kind: "begin", Manager: manager})
		c.mu.Lock()
		delete(c.busy, id)
		if err != nil || c.closed || channel != c.channel || c.cfg.Disabled || !c.unlocked() || c.nearby[id].Run != beacon.Run || c.pending[id] != nil || c.peers[id] != nil {
			return nil, errors.New("Could not start pairing. Keep both PCs unlocked and check the selected network on both screens.")
		}
		c.pending[id] = &requestPair{pairingProof: proof, Manager: manager, Until: now.Add(pairingLifetime), Address: beacon.IP, Run: beacon.Run}
		c.refreshMode()
		return ok, nil
	case "accept", "reject":
		p := c.pending[id]
		if p == nil || p.Match == "" || p.Match != req.Match {
			return nil, errPairDenied
		}
		if req.Action == "reject" {
			delete(c.pending, id)
			c.retry[id] = now.Add(45 * time.Second)
			c.event(now, "Canceled pairing with "+peerLabel(id)+".")
			if c.channel != nil && !p.Incoming {
				c.channel.cancelPending(p.Address, id, peerPacket{Version: deviceProtocol, Kind: "cancel", Binding: p.Binding, Manager: p.Manager})
			}
		} else {
			if p.Manager != c.id && c.manager != "" {
				return nil, errPairDenied
			}
			p.Confirmed = true
		}
		c.refreshMode()
		return ok, nil
	}
	t, known := c.cfg.Peers[id]
	p := c.peers[id]
	if !known || p == nil {
		return nil, errOffline
	}
	switch req.Action {
	case "label":
		if !cleanLabel(req.Name, 64) || req.Group != "" && !cleanLabel(req.Group, 40) {
			return nil, errors.New("choose a device name and a short group name")
		}
		t.Alias, t.Group = req.Name, req.Group
		if err := c.storeLocked(func(conf *deviceConfig) { conf.Peers[id] = t }); err != nil {
			return nil, err
		}
	case "forget":
		if err := c.storeLocked(func(conf *deviceConfig) { delete(conf.Peers, id) }); err != nil {
			return nil, err
		}
		if c.manager == id {
			c.link.stop(true)
			c.link = nil
			c.manager = ""
		}
		delete(c.peers, id)
		c.retry[id] = now.Add(45 * time.Second)
		c.refreshMode()
		c.event(now, "Removed trust for "+t.Alias+".")
	case "grant", "revoke":
		if id != c.manager || !isID(req.App) || c.link == nil {
			return nil, errPairDenied
		}
		l := c.link
		if req.Action == "grant" && (!p.view.Online || c.cfg.Disabled) {
			return nil, errOffline
		}
		if err := l.selectApp(req.App, req.Action == "grant"); err != nil {
			return nil, err
		}
		if err := c.saveLocalLocked(); err != nil {
			_ = l.selectApp(req.App, false)
			c.stopLocked()
			c.fatal = "Could not save local app permissions. Sharing stopped. Check disk access and review the permissions after restarting."
			return nil, err
		}
		c.event(now, "Updated local app permissions for "+t.Alias+".")
	case "block", "allow":
		if t.Manager != c.id || !p.view.Online || c.cfg.Disabled || !isID(req.App) {
			return nil, errOffline
		}
		for _, a := range p.view.Apps {
			if a.ID != req.App {
				continue
			}
			if req.Action == "block" {
				if !a.Allowed || !a.Eligible || !p.view.Control || (p.view.Status != "ready" && p.view.Status != "limited") {
					return nil, errors.New("this app has not been approved on the other PC")
				}
				if !p.desired[a.ID] && len(p.desired) >= appBlockLimit {
					return nil, errors.New("release a paused app first")
				}
				p.desired[a.ID] = true
				c.event(now, "Requested a pause for "+a.Name+" on "+t.Alias+".")
			} else {
				delete(p.desired, a.ID)
				c.event(now, "Requested release of "+a.Name+" on "+t.Alias+".")
			}
			return ok, nil
		}
		return nil, errPairDenied
	default:
		return nil, errPairDenied
	}
	return ok, nil
}

func (c *deviceCenter) saveLocalLocked() error {
	l := c.link
	if l == nil {
		return nil
	}
	l.mu.Lock()
	selected := maps.Clone(l.selected)
	l.mu.Unlock()
	peer := c.cfg.Peers[c.manager]
	if maps.EqualFunc(peer.Selected, selected, func(a, b localProgram) bool { return a.Path == b.Path && a.Native == b.Native && a.Stamp == b.Stamp }) {
		return nil
	}
	for id, a := range selected {
		a.Row = appReport{ID: id, Name: a.Row.Name}
		selected[id] = a
	}
	peer.Selected = selected
	return c.storeLocked(func(conf *deviceConfig) { conf.Peers[c.manager] = peer })
}
func (c *deviceCenter) appSecret() string {
	hash := sha256.Sum256(append(slices.Clone(c.cfg.Seed), []byte("apps/"+c.manager)...))
	return hex.EncodeToString(hash[:])
}
