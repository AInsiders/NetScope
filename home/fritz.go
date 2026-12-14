package home

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"strings"
)

const hostService = "urn:dslforum-org:service:Hosts:1"
const filterService = "urn:dslforum-org:service:X_AVM-DE_HostFilter:1"

var controlPath = regexp.MustCompile("^/upnp/control/[A-Za-z0-9_-]{1,64}$")

// Consult the appliance description only for the two documented services.
// Ignore all other URLs in a device description or host record.
func (c *controller) findServices(ctx context.Context) error {
	b, err := c.request(ctx, "/tr64desc.xml", "", "", nil)
	if err != nil {
		return err
	}
	reader := xml.NewDecoder(bytes.NewReader(b))
	for {
		token, err := reader.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return errProtocol
		}
		start, ok := token.(xml.StartElement)
		if !ok || start.Name.Local != "service" {
			continue
		}
		var service struct {
			Type    string `xml:"serviceType"`
			Control string `xml:"controlURL"`
		}
		if reader.DecodeElement(&service, &start) != nil {
			return errProtocol
		}
		if !controlPath.MatchString(service.Control) {
			continue
		}
		switch service.Type {
		case hostService:
			c.hosts = service.Control
		case filterService:
			c.filter = service.Control
		}
	}
	if c.hosts == "" {
		return errors.New("FRITZ!Box device list unavailable. Check app access in the router guide")
	}
	return nil
}
func (c *controller) soap(ctx context.Context, action, inputs string, out any) error {
	var path, service string
	switch action {
	case "X_AVM-DE_GetHostListPath", "X_AVM-DE_GetSpecificHostEntryByIP":
		path, service = c.hosts, hostService
	case "DisallowWANAccessByIP":
		path, service = c.filter, filterService
	default:
		return errProtocol
	}
	if path == "" {
		return ErrReadOnly
	}
	body := fmt.Sprintf(`<?xml version="1.0"?>
<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body><u:%s xmlns:u="%s">%s</u:%s></s:Body></s:Envelope>`, action, service, inputs, action)
	b, err := c.request(ctx, path, "text/xml; charset=\"utf-8\"", service+"#"+action, []byte(body))
	if err != nil {
		return err
	}
	reader := xml.NewDecoder(bytes.NewReader(b))
	for {
		token, err := reader.Token()
		if err != nil {
			return errProtocol
		}
		if element, ok := token.(xml.StartElement); ok && element.Name.Local == action+"Response" && element.Name.Space == service {
			if reader.DecodeElement(out, &element) != nil {
				return errProtocol
			}
			return nil
		}
	}
}

type hostRecord struct {
	IP        string `xml:"IPAddress"`
	MAC       string `xml:"MACAddress"`
	Name      string `xml:"HostName"`
	Nick      string `xml:"X_AVM-DE_FriendlyName"`
	Class     string `xml:"X_AVM-DE_DeviceClass"`
	UserClass string `xml:"X_AVM-DE_DeviceClassUser"`
	Interface string `xml:"InterfaceType"`
	Online    string `xml:"Active"`
	WAN       string `xml:"X_AVM-DE_WANAccess"`
	Denied    string `xml:"X_AVM-DE_Disallow"`
	Hide      string `xml:"X_AVM-DE_HostFilterEditHide"`
	Self      string `xml:"X_AVM-DE_RequestClient"`
	VPN       string `xml:"X_AVM-DE_VPN"`
	Mesh      string `xml:"X_AVM-DE_IsMeshable"`
	Hub       string `xml:"X_AVM-DE_MACAddressList"`
}

func yes(s string) bool { return s == "1" || strings.EqualFold(s, "true") }
func no(s string) bool  { return s == "0" || strings.EqualFold(s, "false") }
func (h hostRecord) peer(filter bool) Peer {
	p := Peer{IP: h.IP, MAC: MAC(h.MAC), Name: Friendly(h.Nick), Kind: Friendly(h.UserClass), Source: Fritz, Online: "offline"}
	if p.Name == "" {
		p.Name = Friendly(h.Name)
	}
	if p.Kind == "" || p.Kind == "Generic" {
		p.Kind = Friendly(h.Class)
	}
	if p.Kind == "Generic" {
		p.Kind = ""
	}
	switch h.Interface {
	case "802.11", "WLAN":
		p.Connection = "Wi-Fi"
	case "Ethernet":
		p.Connection = "Ethernet"
	}
	if yes(h.Online) {
		p.Online = "online"
	}
	p.Protected = yes(h.Self) || yes(h.VPN) || yes(h.Mesh) || h.Hub != "" || yes(h.Hide)
	switch {
	case yes(h.Denied):
		p.Access = "paused"
	case h.WAN == "denied":
		p.Access = "profile"
	case no(h.Denied) && h.WAN == "granted":
		p.Access = "allowed"
	}
	p.Controllable = filter && no(h.Hide) && no(h.Self) && !p.Protected && p.Connection != ""
	return p
}
func (c *controller) fritzClients(ctx context.Context) ([]Peer, error) {
	var result struct {
		Path string `xml:"NewX_AVM-DE_HostListPath"`
	}
	if err := c.soap(ctx, "X_AVM-DE_GetHostListPath", "", &result); err != nil {
		return nil, err
	}
	u, err := url.ParseRequestURI(result.Path)
	if err != nil || u.IsAbs() || u.Host != "" || u.EscapedPath() != "/hosts.lua" || u.Fragment != "" {
		return nil, errProtocol
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil || len(q) > 1 || len(q) == 1 && (len(q["sid"]) != 1 || !allowedToken.MatchString(q.Get("sid"))) {
		return nil, errProtocol
	}
	b, err := c.request(ctx, u.RequestURI(), "", "", nil)
	if err != nil {
		return nil, err
	}
	var list struct {
		XMLName xml.Name     `xml:"List"`
		Items   []hostRecord `xml:"Item"`
	}
	if xml.Unmarshal(b, &list) != nil || len(list.Items) > 4096 {
		return nil, errProtocol
	}
	out := []Peer{}
	for _, row := range list.Items {
		p := row.peer(c.filter != "")
		if p.MAC != "" && c.link.OnLink(p.IP) {
			out = append(out, p)
		}
	}
	return out, nil
}

// Revalidate the individual host at the router immediately before the only
// supported write. Never change a profile, device name, wireless radio or WAN.
func (c *controller) fritzPause(ctx context.Context, p Peer, pause bool) error {
	var state struct {
		MAC    string `xml:"NewMACAddress"`
		Active string `xml:"NewActive"`
		Self   string `xml:"NewX_AVM-DE_RequestClient"`
		Hidden string `xml:"NewX_AVM-DE_HostFilterEditHide"`
		Mesh   string `xml:"NewX_AVM-DE_IsMeshable"`
		VPN    string `xml:"NewX_AVM-DE_VPN"`
		Denied string `xml:"NewX_AVM-DE_Disallow"`
		WAN    string `xml:"NewX_AVM-DE_WANAccess"`
	}
	// Only a canonical, validated on-link IPv4 address can reach this code.
	if !c.link.OnLink(p.IP) || address(p.IP).String() != p.IP {
		return ErrChanged
	}
	if err := c.soap(ctx, "X_AVM-DE_GetSpecificHostEntryByIP", "<NewIPAddress>"+p.IP+"</NewIPAddress>", &state); err != nil {
		return err
	}
	if MAC(state.MAC) != p.MAC || !yes(state.Active) || !no(state.Self) || !no(state.Hidden) || yes(state.Mesh) || yes(state.VPN) {
		return ErrChanged
	}
	if pause && (!no(state.Denied) || state.WAN != "granted") || !pause && !yes(state.Denied) {
		return ErrChanged
	}
	target := 0
	if pause {
		target = 1
	}
	input := fmt.Sprintf("<NewIPv4Address>%s</NewIPv4Address><NewDisallow>%d</NewDisallow>", p.IP, target)
	return c.soap(ctx, "DisallowWANAccessByIP", input, &struct{}{})
}
