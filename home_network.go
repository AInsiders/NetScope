package main

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"netscope/home"
)

type localDevice struct {
	Label     string `json:"label"`
	Known     bool   `json:"known"`
	Essential bool   `json:"essential"`
	Owned     bool   `json:"owned"`
	PauseIP   string `json:"pauseIP,omitempty"`
	Requested int64  `json:"requested,omitempty"`
	Confirmed bool   `json:"confirmed,omitempty"`
}
type homePrefs struct {
	Profiles map[string]localDevice `json:"profiles"`
	Watch    bool                   `json:"watch"`
}
type networkCard struct {
	Key       string `json:"key"`
	Gateway   string `json:"gateway"`
	Interface string `json:"interface"`
}
type clientCard struct {
	localDevice
	IP         string `json:"ip"`
	MAC        string `json:"mac"`
	Name       string `json:"name"`
	Kind       string `json:"kind"`
	Connection string `json:"connection"`
	Source     string `json:"source"`
	Online     string `json:"online"`
	Access     string `json:"access"`
	Protected  bool   `json:"protected"`
	CanPause   bool   `json:"canPause"`
	CanResume  bool   `json:"canResume"`
}
type homeView struct {
	Network   string        `json:"network"`
	Networks  []networkCard `json:"networks"`
	Gateway   string        `json:"gateway"`
	Interface string        `json:"interface"`
	Local     string        `json:"local"`
	Users     []clientCard  `json:"users"`
	Driver    string        `json:"driver"`
	Watch     bool          `json:"watch"`
	Manager   bool          `json:"manager"`
	Ready     bool          `json:"ready"`
	Updated   int64         `json:"updated"`
	Problem   string        `json:"problem"`
}
type homeInput struct {
	Action    string     `json:"action"`
	Network   string     `json:"network"`
	Session   string     `json:"session"`
	IP        string     `json:"ip"`
	MAC       string     `json:"mac"`
	Label     string     `json:"label"`
	Known     bool       `json:"known"`
	Essential bool       `json:"essential"`
	Watch     bool       `json:"watch"`
	Confirm   bool       `json:"confirm"`
	Login     home.Login `json:"login"`
}
type homeState struct {
	mu          sync.Mutex
	prefs       homePrefs
	discover    func() ([]home.Link, error)
	pair        func(context.Context, home.Link, home.Login) (home.Controller, error)
	busyPeer    func(string) bool
	selected    string
	current     home.Link
	controller  home.Controller
	clients     []home.Peer
	latest      homeView
	demo        bool
	practice    *practiceRouter
	lastConnect int64
}

func (a *App) initHome() error {
	h := &a.lan
	h.prefs = homePrefs{Watch: true, Profiles: map[string]localDevice{}}
	h.demo = a.sys.Demo
	if h.demo {
		h.discover = func() ([]home.Link, error) { return []home.Link{sampleLink()}, nil }
		h.practice = sampleRouter()
		h.controller = h.practice
		h.current = sampleLink()
		for _, d := range h.controller.(*practiceRouter).peers {
			if d.Name != "" {
				h.prefs.Profiles[h.current.Key()+d.MAC] = localDevice{Known: true, Essential: d.Protected}
			}
		}
		h.busyPeer = func(string) bool { return false }
		a.homeData(context.Background())
	} else if a.opt.Live {
		h.discover = home.Discover
		h.pair = home.Pair
		h.busyPeer = connectedPeer
		if err := readValue(a.db, "home-v1", &h.prefs); err != nil {
			return err
		}
		if h.prefs.Profiles == nil {
			h.prefs.Profiles = map[string]localDevice{}
		}
	}
	return nil
}

// Refuse a pause when this PC has an established or connecting TCP session
// to the target. If the OS table is unavailable, fail closed for this action.
func connectedPeer(ip string) bool {
	snap, err := readNetwork("")
	if err != nil {
		return true
	}
	for _, x := range snap.sockets {
		if x.state != "listen" && x.Peer.Addr().Unmap().String() == ip {
			return true
		}
	}
	return false
}
func (h *homeState) closeLocked() {
	if h.controller != nil {
		h.controller.Close()
		h.controller = nil
	}
	h.clients = nil
	h.latest = homeView{}
}
func (a *App) closeHome() {
	a.lan.mu.Lock()
	defer a.lan.mu.Unlock()
	a.lan.closeLocked()
}
func (a *App) homeLoop(ctx context.Context) {
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	for {
		h := &a.lan
		h.mu.Lock()
		if h.prefs.Watch && ctx.Err() == nil {
			a.refreshHomeLocked(ctx)
		}
		h.mu.Unlock()
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
func (a *App) homeData(ctx context.Context) homeView {
	h := &a.lan
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.latest.Updated == 0 || (h.prefs.Watch || !a.managedHome()) && time.Now().UnixMilli()-h.latest.Updated >= 32000 {
		return a.refreshHomeLocked(ctx)
	}
	return h.latest
}
func (a *App) managedHome() bool { return a.lan.demo || a.opt.Live && a.opt.Home }
func (a *App) protectedClient(peer home.Peer) bool {
	ip, err := netip.ParseAddr(peer.IP)
	if err != nil {
		return true
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.protectedPeer(ip)
}
func (a *App) publishHomeLocked(v homeView) homeView {
	h := &a.lan
	v.Updated = time.Now().UnixMilli()
	h.latest = v
	n := 0
	if v.Watch {
		for _, d := range v.Users {
			if !d.Known && d.Online != "offline" {
				n++
			}
		}
	}
	a.mu.Lock()
	a.sys.NewDevices = n
	a.mu.Unlock()
	return v
}
func (a *App) refreshHomeLocked(ctx context.Context) homeView {
	h := &a.lan
	v := homeView{Users: []clientCard{}, Networks: []networkCard{}, Manager: a.managedHome(), Watch: h.prefs.Watch && a.managedHome()}
	if h.discover == nil {
		v.Problem = "An offline replay has no router access. Use NetScope Home Network on your computer."
		return a.publishHomeLocked(v)
	}
	links, err := h.discover()
	if err != nil || len(links) == 0 {
		v.Problem = "No home router found. Check that this computer is connected to your home Wi-Fi or Ethernet. Some VPNs and IPv6-only connections do not expose a local IPv4 gateway."
		h.closeLocked()
		h.current = home.Link{}
		return a.publishHomeLocked(v)
	}
	link := links[0]
	for _, l := range links {
		v.Networks = append(v.Networks, networkCard{l.Key(), l.Gateway, l.Interface})
		if l.Key() == h.selected {
			link = l
		}
	}
	if h.controller != nil && !h.current.SameNetwork(link) {
		h.closeLocked()
		v.Problem = "The network changed. Pair again on the home network you own."
	}
	h.current = link
	v.Gateway, v.Local, v.Interface, v.Network, v.Ready = link.Gateway, link.Local, link.Interface, link.Key(), link.Ready()
	if h.controller != nil {
		remote, err := h.controller.Clients(ctx)
		if err != nil {
			v.Problem = err.Error()
			h.closeLocked()
		} else {
			v.Driver = h.controller.Name()
			h.clients = remote
		}
	}
	peers := mergePeers(link, h.clients)
	if err := a.reconcilePauses(v.Network, peers, time.Now().UnixMilli()); err != nil {
		v.Problem = "Could not save device access status. Check your router before making changes."
	}
	for _, p := range peers {
		prefs := h.prefs.Profiles[v.Network+p.MAC]
		protect := a.protectedClient(p)
		locked := link.Reserved(p) || protect || prefs.Essential
		allow := v.Manager && v.Problem == "" && h.controller != nil && link.MayChange(p) && !locked
		name := home.Friendly(p.Name)
		if name == "" {
			name = "Device " + p.MAC[len(p.MAC)-5:]
		}
		v.Users = append(v.Users, clientCard{localDevice: prefs, IP: p.IP, MAC: p.MAC, Name: name, Kind: home.Friendly(p.Kind), Connection: p.Connection, Online: p.Online, Access: p.Access, Source: p.Source, Protected: p.Protected || protect, CanPause: allow && p.Access == "allowed" && !prefs.Owned, CanResume: allow && p.Access == "paused" && prefs.Owned && prefs.Confirmed && prefs.PauseIP == p.IP})
	}
	slices.SortFunc(v.Users, func(i, j clientCard) int {
		if i.Known != j.Known {
			if i.Known {
				return 1
			}
			return -1
		}
		return strings.Compare(i.Label+i.Name, j.Label+j.Name)
	})
	return a.publishHomeLocked(v)
}

// A FRITZ!Box write is asynchronous. Remember a pause only while the
// router confirms the same client and address. Discard ownership after an
// external release so a later restriction cannot be undone as our own.
func (a *App) reconcilePauses(network string, peers []home.Peer, now int64) error {
	h := &a.lan
	if h.controller == nil || h.controller.Name() != home.Fritz {
		return nil
	}
	var pending map[string]localDevice
	for _, p := range peers {
		if p.Source != home.Fritz {
			continue
		}
		key := network + p.MAC
		profile := h.prefs.Profiles[key]
		if !profile.Owned {
			continue
		}
		switch {
		case profile.PauseIP != p.IP || !profile.Confirmed && (profile.Requested > now || now-profile.Requested > 120000) || profile.Confirmed && (p.Access == "allowed" || p.Access == "profile"):
			profile.Owned, profile.PauseIP, profile.Requested, profile.Confirmed = false, "", 0, false
		case !profile.Confirmed && p.Access == "paused" && !p.Protected:
			profile.Confirmed = true
		default:
			continue
		}
		if pending == nil {
			pending = maps.Clone(h.prefs.Profiles)
		}
		if profile == (localDevice{}) {
			delete(pending, key)
		} else {
			pending[key] = profile
		}
	}
	if pending != nil {
		updated := homePrefs{Profiles: pending, Watch: h.prefs.Watch}
		if err := a.saveHomeLocked(updated); err != nil {
			h.prefs = updated
			return err
		}
	}
	return nil
}

// Prefer the router's report. Multiple IPs for the same MAC, or multiple
// identities at the same address, are visible for review but never actionable.
func mergePeers(l home.Link, remote []home.Peer) []home.Peer {
	rows := make([]home.Peer, 0, len(remote)+len(l.Peers))
	byMAC := map[string]int{}
	byIP := map[string]string{}
	conflicts := map[string]bool{}
	all := slices.Concat(remote, l.Peers)
	// Compute conflicts before hiding this PC or folding duplicate MAC addresses.
	for _, p := range all {
		m := home.MAC(p.MAC)
		if m == "" || !l.OnLink(p.IP) {
			continue
		}
		if owner, found := byIP[p.IP]; found && owner != m {
			conflicts[m] = true
			conflicts[owner] = true
		}
		byIP[p.IP] = m
	}
	for _, p := range all {
		p.MAC = home.MAC(p.MAC)
		if p.MAC == "" || !l.OnLink(p.IP) || p.IP == l.Local || p.IP == l.Gateway || p.MAC == l.OwnMAC || p.MAC == l.RouterMAC || l.LocalIPs[p.IP] || l.LocalMACs[p.MAC] {
			continue
		}
		index, found := byMAC[p.MAC]
		p.Protected = p.Protected || conflicts[p.MAC]
		if found {
			if rows[index].IP != p.IP || p.Protected {
				rows[index].Protected = true
			}
			continue
		}
		byMAC[p.MAC] = len(rows)
		rows = append(rows, p)
	}
	return rows
}
func (a *App) saveHomeLocked(next homePrefs) error {
	if len(next.Profiles) > 4096 {
		return errors.New("too many saved devices. Remove an old device label first")
	}
	if a.opt.Live {
		if err := saveValue(a.db, "home-v1", next); err != nil {
			return err
		}
	}
	a.lan.prefs = next
	return nil
}
func (a *App) parentAllowed(token string) bool {
	if a.lan.demo {
		return true
	}
	f := &a.family
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.authorized(token, time.Now().UnixMilli())
}
func (a *App) homeAction(ctx context.Context, in homeInput) (homeView, error) {
	h := &a.lan
	h.mu.Lock()
	defer h.mu.Unlock()
	var empty homeView
	if h.discover == nil {
		return empty, errors.New("router access is unavailable during replay")
	}
	if in.Action == "refresh" {
		return a.refreshHomeLocked(ctx), nil
	}
	if in.Action == "disconnect" {
		if !a.managedHome() || !a.parentAllowed(in.Session) || !in.Confirm || in.Network != h.latest.Network {
			return empty, errors.New("unlock network controls with your parent PIN and confirm ending this pairing")
		}
		h.closeLocked()
		return a.refreshHomeLocked(ctx), nil
	}
	if in.Action == "select" {
		if h.controller != nil {
			return empty, errors.New("end pairing first before changing the network")
		}
		if !slices.ContainsFunc(h.latest.Networks, func(n networkCard) bool { return n.Key == in.Network }) {
			return empty, home.ErrChanged
		}
		h.selected = in.Network
		return a.refreshHomeLocked(ctx), nil
	}
	if !a.managedHome() {
		return empty, errors.New("start NetScope Home Network for device controls")
	}
	if !a.parentAllowed(in.Session) {
		return empty, errors.New("unlock network controls with your parent PIN")
	}
	if in.Network == "" || in.Network != h.latest.Network {
		return empty, home.ErrChanged
	}
	original := h.current
	v := a.refreshHomeLocked(ctx)
	if in.Network != v.Network || !original.SameNetwork(h.current) || v.Problem != "" {
		return empty, home.ErrChanged
	}
	if !v.Ready {
		return empty, errors.New("the router could not be identified safely. Use its own settings page")
	}
	next := homePrefs{Profiles: maps.Clone(h.prefs.Profiles), Watch: h.prefs.Watch}
	switch in.Action {
	case "connect":
		if !in.Confirm || h.controller != nil {
			return empty, errors.New("confirm ownership and disconnect an existing router session first")
		}
		if h.demo {
			if in.Login.Secret != "" || in.Login.User != "" || in.Login.Certificate != "" {
				return empty, errors.New("do not enter private details in demo mode")
			}
			h.controller = h.practice
		} else {
			now := time.Now().UnixMilli()
			if now-h.lastConnect < 5000 {
				return empty, errors.New("wait a few seconds before reconnecting")
			}
			h.lastConnect = now
			c, err := h.pair(ctx, h.current, in.Login)
			if err != nil {
				return empty, err
			}
			h.controller = c
		}
		res := a.refreshHomeLocked(ctx)
		if res.Problem != "" {
			return empty, errors.New(res.Problem)
		}
		a.audit("Home network · " + res.Driver + " connected")
		return res, nil
	case "watch":
		next.Watch = in.Watch
		if err := a.saveHomeLocked(next); err != nil {
			return empty, err
		}
		v.Watch = next.Watch
		return a.publishHomeLocked(v), nil
	case "save", "pause", "resume":
		i := slices.IndexFunc(v.Users, func(p clientCard) bool { return p.MAC == in.MAC && p.IP == in.IP })
		if i < 0 {
			return empty, home.ErrChanged
		}
		item := v.Users[i]
		key := v.Network + item.MAC
		profile := next.Profiles[key]
		if in.Action == "save" {
			name := strings.TrimSpace(in.Label)
			if utf8.RuneCountInString(name) > 48 || name != home.Friendly(name) {
				return empty, errors.New("use up to 48 plain characters and single spaces for the device name")
			}
			if profile.Owned && in.Essential {
				return empty, errors.New("resume this device before protecting it")
			}
			profile.Label, profile.Known, profile.Essential = name, in.Known || in.Essential, in.Essential
			next.Profiles[key] = profile
			if profile == (localDevice{}) {
				delete(next.Profiles, key)
			}
			if err := a.saveHomeLocked(next); err != nil {
				return empty, err
			}
			a.audit("Home network · device preferences updated")
		} else {
			pause := in.Action == "pause"
			if !in.Confirm || pause && !item.CanPause || !pause && !item.CanResume || h.controller == nil || !a.parentAllowed(in.Session) {
				return empty, errors.New("access change unavailable. Check the device and confirm the action")
			}
			if pause && h.busyPeer(item.IP) {
				return empty, errors.New("this computer may be using that device. Its connection is protected")
			}
			pi := slices.IndexFunc(h.clients, func(p home.Peer) bool { return p.MAC == item.MAC && p.IP == item.IP })
			if pi < 0 || !h.current.MayChange(h.clients[pi]) {
				return empty, home.ErrChanged
			}
			if err := h.controller.SetPaused(ctx, h.clients[pi], pause); err != nil {
				h.latest.Updated = 0
				return empty, fmt.Errorf("router change unconfirmed. Check the router before retrying. %w", err)
			}
			profile.Owned, profile.PauseIP, profile.Requested, profile.Confirmed = pause, "", 0, false
			if pause {
				profile.PauseIP, profile.Requested = item.IP, time.Now().UnixMilli()
			}
			next.Profiles[key] = profile
			if profile == (localDevice{}) {
				delete(next.Profiles, key)
			}
			if err := a.saveHomeLocked(next); err != nil {
				return empty, errors.New("request sent but the local record could not be saved. Check internet access in your router")
			}
			a.audit("Home network · requested " + in.Action + " for " + item.IP)
		}
		return a.refreshHomeLocked(ctx), nil
	default:
		return empty, errors.New("unknown home network action")
	}
}
