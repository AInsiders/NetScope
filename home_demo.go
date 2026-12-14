package main

import (
	"context"
	"net/netip"
	"netscope/home"
)

type practiceRouter struct{ peers []home.Peer }

func sampleLink() home.Link {
	l := home.Link{Gateway: "192.168.1.1", RouterMAC: "02:00:00:00:01:01", Local: demoIP, OwnMAC: "02:00:00:00:01:24", Interface: "Home Wi-Fi", Prefix: netip.MustParsePrefix("192.168.1.0/24")}
	for _, d := range sampleRouter().peers {
		if d.Online == "online" {
			l.Peers = append(l.Peers, home.Peer{IP: d.IP, MAC: d.MAC, Online: "seen", Source: "This computer"})
		}
	}
	return l
}
func sampleRouter() *practiceRouter {
	var devices = []home.Peer{
		{Name: "Living room TV", IP: "192.168.1.12", MAC: "02:32:51:40:70:12", Kind: "TV", Connection: "Ethernet"},
		{Name: "Kitchen speaker", IP: "192.168.1.14", MAC: "02:49:72:66:31:14", Kind: "Speaker"},
		{Name: "Family tablet", IP: "192.168.1.18", MAC: "02:00:56:97:12:18", Kind: "Tablet"},
		{Name: "Office laptop", IP: "192.168.1.23", MAC: "02:59:12:40:72:23", Kind: "Computer", Online: "offline"},
		{Name: "Hall thermostat", IP: "192.168.1.27", MAC: "02:43:16:41:19:27", Kind: "Thermostat", Protected: true},
		{Name: "", IP: "192.168.1.31", MAC: "02:90:08:53:26:31", Kind: "Phone"},
	}
	for i := range devices {
		p := &devices[i]
		p.Source = home.Fritz
		p.Controllable = !p.Protected
		p.Access = "allowed"
		if p.Online == "" {
			p.Online = "online"
		}
		if p.Connection == "" {
			p.Connection = "Wi-Fi"
		}
	}
	return &practiceRouter{devices}
}
func (p *practiceRouter) Name() string                                 { return home.Fritz }
func (p *practiceRouter) Close()                                       {}
func (p *practiceRouter) Clients(context.Context) ([]home.Peer, error) { return p.peers, nil }
func (p *practiceRouter) SetPaused(_ context.Context, d home.Peer, paused bool) error {
	for i, peer := range p.peers {
		if peer.IP == d.IP && peer.MAC == d.MAC && sampleLink().MayChange(peer) {
			if paused {
				p.peers[i].Access = "paused"
			} else {
				p.peers[i].Access = "allowed"
			}
			return nil
		}
	}
	return home.ErrChanged
}
