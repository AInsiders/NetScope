package home

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func fixture() Link {
	return Link{Gateway: "192.168.33.1", RouterMAC: "02:00:00:00:00:01", Local: "192.168.33.2", OwnMAC: "02:00:00:00:00:02", Interface: "My Wi-Fi", Prefix: netip.MustParsePrefix("192.168.33.0/24")}
}
func child() Peer {
	return Peer{IP: "192.168.33.6", MAC: "02:00:00:00:00:06", Name: "Living room tablet", Online: "online", Access: "allowed", Source: Fritz, Controllable: true}
}

type mockRequest func(*http.Request) (string, int)

func (f mockRequest) RoundTrip(r *http.Request) (*http.Response, error) {
	result, code := f(r)
	h := http.Header{}
	if code == 302 {
		h.Set("Location", "https://redirect.invalid")
	}
	if code == 401 {
		h.Set("WWW-Authenticate", `Digest realm="mock", nonce="1234567890", qop="auth"`)
	}
	return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(result)), Header: h, Request: r}, nil
}
func TestGatewayIdentity(t *testing.T) {
	v := fixture()
	if !v.Ready() || !v.MayChange(child()) {
		t.Fatal("expected a valid client")
	}
	for _, ip := range []string{"192.168.33.1", "192.168.33.2", "172.16.2.3", "192.168.33.0", "::1", "239.1.1.1", "198.51.100.1", "0.0.0.0", "10.1.1.1"} {
		c := child()
		c.IP = ip
		if v.MayChange(c) {
			t.Fatal("unsafe endpoint", ip)
		}
	}
	for _, mac := range []string{v.RouterMAC, v.OwnMAC, "", "00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF", "01:00:5E:0A:00:01"} {
		c := child()
		c.MAC = mac
		if v.MayChange(c) {
			t.Fatal("unsafe hardware address", mac)
		}
	}
	for _, mutate := range []func(*Peer){
		func(p *Peer) { p.Name = "Front Door Camera" }, func(p *Peer) { p.Protected = true }, func(p *Peer) { p.Source = UniFi },
		func(p *Peer) { p.Access = "profile" }, func(p *Peer) { p.Online = "offline" }, func(p *Peer) { p.Controllable = false },
	} {
		p := child()
		mutate(&p)
		if v.MayChange(p) {
			t.Fatal(p)
		}
	}
	if Friendly("\u202e <joe>\n  phone") != "joe phone" {
		t.Fatal("unsafe blank/control characters")
	}
	link := v
	link.Local = "192.168.33.9"
	if link.SameNetwork(v) {
		t.Fatal("host changed")
	}
}
func TestPinnedGatewayTLS(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	cert := srv.Certificate()
	cfg, err := routerTLS("router.invalid", "")
	if err != nil || cfg.InsecureSkipVerify || cfg.MinVersion != tls.VersionTLS12 {
		t.Fatal("insecure default")
	}
	if _, err = routerTLS("router.invalid", base64.StdEncoding.EncodeToString([]byte("not a certificate"))); err == nil {
		t.Fatal("accepted bad cert")
	}
	cfg, err = routerTLS("router.invalid", base64.StdEncoding.EncodeToString(cert.Raw))
	if err != nil || cfg.VerifyConnection == nil {
		t.Fatal(err)
	}
	state := tls.ConnectionState{}
	if cfg.VerifyConnection(state) == nil {
		t.Fatal("accepted missing cert")
	}
	state.PeerCertificates = append(state.PeerCertificates, cert)
	if err = cfg.VerifyConnection(state); err != nil {
		t.Fatal(err)
	}
	other := *cert
	other.Raw = append([]byte{}, cert.Raw...)
	other.Raw[0] ^= 1
	state.PeerCertificates[0] = &other
	if cfg.VerifyConnection(state) == nil {
		t.Fatal("accepted wrong certificate")
	}
}
func TestRouterAdapters(t *testing.T) {
	ctx := context.Background()
	const id = "00000000-0000-4000-8000-000000000099"
	n := 0
	c, err := start(ctx, fixture(), Login{Driver: UniFi, Secret: "test"}, "https://mock.invalid", mockRequest(func(req *http.Request) (string, int) {
		n++
		if req.Method != "GET" || req.Header.Get("X-API-Key") != "test" || req.URL.Host != "mock.invalid" {
			t.Fatal("invalid uni request")
		}
		if req.URL.Path == uniBase {
			return `{"data":[{"id":"` + id + `"}],"totalCount":1}`, 200
		}
		if req.URL.Path != uniBase+"/"+id+"/clients" {
			t.Fatal(req.URL)
		}
		if req.URL.Query().Get("offset") == "0" {
			return `{"data":[{"type":"WIRELESS","ipAddress":"192.168.33.6","macAddress":"02:00:00:00:00:06","name":"Tablet"}],"totalCount":2,"offset":0}`, 200
		}
		return `{"data":[{"type":"VPN","name":"VPN"}],"totalCount":2,"offset":1}`, 200
	}))
	if err != nil {
		t.Fatal(err)
	}
	peers, err := c.Clients(ctx)
	if err != nil || len(peers) != 1 || peers[0].Connection != "Wi-Fi" || n != 3 {
		t.Fatal(peers, err)
	}
	if !errors.Is(c.SetPaused(ctx, child(), true), ErrReadOnly) {
		t.Fatal("expected read-only")
	}
	c.Close()
	n = 0
	c, err = start(ctx, fixture(), Login{Driver: OpenWrt, User: "home", Secret: "test-only"}, "https://mock.invalid", mockRequest(func(req *http.Request) (string, int) {
		n++
		if req.URL.Path != "/ubus" || req.Method != "POST" {
			t.Fatal(req.URL)
		}
		b, _ := io.ReadAll(req.Body)
		if !json.Valid(b) {
			t.Fatal("invalid JSON")
		}
		if n == 1 {
			if !strings.Contains(string(b), `"session","login"`) {
				t.Fatal("missing session login")
			}
			return `{"result":[0,{"ubus_rpc_session":"aaaabbbbccccddddeeeeffff00001111"}]}`, 200
		}
		if strings.Contains(string(b), "test-only") || !strings.Contains(string(b), `"luci-rpc","getDHCPLeases"`) {
			t.Fatal("invalid lease request")
		}
		return `{"result":[0,{"dhcp_leases":[{"ipaddr":"192.168.33.7","macaddr":"02:00:00:00:00:07","hostname":"Home"}]}]}`, 200
	}))
	if err != nil {
		t.Fatal(err)
	}
	peers, err = c.Clients(ctx)
	if err != nil || len(peers) != 1 || peers[0].Online != "leased" || n != 2 {
		t.Fatal(peers, err)
	}
	c.Close()
}
func TestNoUnknownDestination(t *testing.T) {
	ctx := context.Background()
	n := 0
	_, err := start(ctx, fixture(), Login{Driver: UniFi, Secret: "test"}, "https://mock.invalid", mockRequest(func(req *http.Request) (string, int) { n++; return "redirect", 302 }))
	if err == nil || n != 1 {
		t.Fatal("followed redirect")
	}
	_, err = Pair(ctx, Link{}, Login{Driver: Fritz, Secret: "testing"})
	if !errors.Is(err, ErrChanged) {
		t.Fatal("no route accepted")
	}
	_, err = Pair(ctx, fixture(), Login{Driver: "https://external.invalid", Secret: "testing"})
	if err == nil {
		t.Fatal("arbitrary endpoint")
	}
}
func TestHostFilterVerification(t *testing.T) {
	ctx := context.Background()
	hostPath := "/hosts.lua?sid=0a12345678922222"
	deviceMAC := child().MAC
	writes, auth := 0, 0
	body := func(service, action, body string) string {
		return `<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:` + action + `Response xmlns:u="` + service + `">` + body + `</u:` + action + `Response></s:Body></s:Envelope>`
	}
	c, err := start(ctx, fixture(), Login{Driver: Fritz, User: "test", Secret: "local-test-only"}, "https://mock.invalid", mockRequest(func(req *http.Request) (string, int) {
		if req.URL.Host != "mock.invalid" {
			t.Fatal("changed origin")
		}
		switch req.URL.Path {
		case "/tr64desc.xml":
			return `<root><device><serviceList><service><serviceType>` + hostService + `</serviceType><controlURL>/upnp/control/hosts</controlURL></service><service><serviceType>` + filterService + `</serviceType><controlURL>/upnp/control/x_hostfilter</controlURL></service></serviceList></device></root>`, 200
		case "/upnp/control/hosts":
			if req.Header.Get("Authorization") == "" {
				auth++
				return "", 401
			}
			if strings.Contains(req.Header.Get("Authorization"), "local-test-only") {
				t.Fatal("secret exposed")
			}
			if strings.Contains(req.Header.Get("SOAPAction"), "X_AVM-DE_GetHostListPath") {
				return body(hostService, "X_AVM-DE_GetHostListPath", "<NewX_AVM-DE_HostListPath>"+hostPath+"</NewX_AVM-DE_HostListPath>"), 200
			}
			return body(hostService, "X_AVM-DE_GetSpecificHostEntryByIP", `<NewMACAddress>`+deviceMAC+`</NewMACAddress><NewActive>1</NewActive><NewX_AVM-DE_Disallow>0</NewX_AVM-DE_Disallow><NewX_AVM-DE_WANAccess>granted</NewX_AVM-DE_WANAccess><NewX_AVM-DE_RequestClient>0</NewX_AVM-DE_RequestClient><NewX_AVM-DE_HostFilterEditHide>0</NewX_AVM-DE_HostFilterEditHide>`), 200
		case "/hosts.lua":
			return `<List><Item><HostName>Tablet</HostName><IPAddress>192.168.33.6</IPAddress><MACAddress>02:00:00:00:00:06</MACAddress><Active>1</Active><InterfaceType>802.11</InterfaceType><X_AVM-DE_Disallow>0</X_AVM-DE_Disallow><X_AVM-DE_WANAccess>granted</X_AVM-DE_WANAccess><X_AVM-DE_RequestClient>0</X_AVM-DE_RequestClient><X_AVM-DE_HostFilterEditHide>0</X_AVM-DE_HostFilterEditHide></Item></List>`, 200
		case "/upnp/control/x_hostfilter":
			writes++
			b, _ := io.ReadAll(req.Body)
			if !strings.Contains(string(b), "<NewIPv4Address>192.168.33.6</NewIPv4Address><NewDisallow>1</NewDisallow>") {
				t.Fatal("wrong target")
			}
			return body(filterService, "DisallowWANAccessByIP", ""), 200
		}
		t.Fatal(req.URL)
		return "", 400
	}))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	peers, err := c.Clients(ctx)
	if err != nil || len(peers) != 1 || !fixture().MayChange(peers[0]) || auth != 1 {
		t.Fatal(peers, err)
	}
	if err = c.SetPaused(ctx, peers[0], true); err != nil || writes != 1 {
		t.Fatal(writes, err)
	}
	deviceMAC = "02:00:00:00:00:09"
	if err = c.SetPaused(ctx, peers[0], true); !errors.Is(err, ErrChanged) || writes != 1 {
		t.Fatal("identity changed", err)
	}
	hostPath = "https://external.invalid/hosts.lua"
	if _, err = c.Clients(ctx); err == nil {
		t.Fatal("accepted untrusted list URL")
	}
}

func TestDisallowNonHostAddress(t *testing.T) {
	l := Link{Prefix: netip.MustParsePrefix("192.168.32.0/23")}
	for _, ip := range []string{"192.168.32.0", "192.168.33.255", "::ffff:192.168.32.1", "192.168.34.1", "127.0.0.1", "192.168.032.2"} {
		if l.OnLink(ip) {
			t.Fatal("invalid client accepted", ip)
		}
	}
	for _, ip := range []string{"192.168.32.1", "192.168.32.255", "192.168.33.254"} {
		if !l.OnLink(ip) {
			t.Fatal("valid client rejected", ip)
		}
	}
}
