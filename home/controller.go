package home

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/icholy/digest"
)

// A paired session always uses one explicit driver on the verified, on-link
// gateway. There is no endpoint for arbitrary URLs, commands or router rules.
type Login struct {
	Driver      string `json:"driver"`
	User        string `json:"user"`
	Secret      string `json:"secret"`
	Certificate string `json:"certificate"`
}
type Controller interface {
	Name() string
	Clients(context.Context) ([]Peer, error)
	SetPaused(context.Context, Peer, bool) error
	Close()
}

const (
	Fritz   = "FRITZ!Box"
	OpenWrt = "OpenWrt"
	UniFi   = "UniFi"
)

var (
	ErrReadOnly    = errors.New("use your router app to change access for this device")
	ErrChanged     = errors.New("device or connection changed. Refresh and check its identity again")
	errAuth        = errors.New("the router did not accept this session. Check its app permissions and credentials, then reconnect")
	errProtocol    = errors.New("the router did not return a compatible response. Use the router guide")
	errCert        = errors.New("the router certificate could not be verified. Use an exported public certificate from a trusted source or the router’s own app")
	errUnreachable = errors.New("the router integration could not connect. Check that you are on your own home network and the selected feature is available")
)
var allowedToken = regexp.MustCompile("^[A-Za-z0-9_.=-]{8,512}$")

type controller struct {
	driver        string
	http          *http.Client
	origin        string
	link          Link
	token         string
	site          string
	hosts, filter string
}

func (c *controller) Name() string { return c.driver }
func (c *controller) Close() {
	if c.http != nil {
		c.http.CloseIdleConnections()
		c.http = nil
	}
	c.token = ""
}

// Normal connections use the OS trust store and gateway IP or fritz.box.
// For a self-signed device the owner may explicitly supply a public leaf
// certificate. Only that exact, currently valid certificate is accepted.
// The application never fetches a certificate and silently trusts it.
func routerTLS(name, cert string) (*tls.Config, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: name}
	if cert == "" {
		return cfg, nil
	}
	b, err := base64.StdEncoding.DecodeString(cert)
	if err != nil || len(b) > 16384 {
		return nil, errCert
	}
	if block, rest := pem.Decode(b); block != nil {
		if block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
			return nil, errCert
		}
		b = block.Bytes
	}
	x, err := x509.ParseCertificate(b)
	if err != nil || x.IsCA && !bytes.Equal(x.RawIssuer, x.RawSubject) {
		return nil, errCert
	}
	valid := func() bool { now := time.Now(); return now.Before(x.NotAfter) && !now.Before(x.NotBefore) }
	if !valid() {
		return nil, errCert
	}
	// A pinned leaf must match byte for byte even if a different certificate
	// might otherwise be globally trusted. No unverified connection is allowed.
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) == 0 || !valid() || !x.Equal(cs.PeerCertificates[0]) {
			return errCert
		}
		return nil
	}
	// Peer validation is handled exclusively by the exact pin above, including
	// on private appliances without a DNS name listed in their certificate.
	cfg.InsecureSkipVerify = true
	return cfg, nil
}
func Pair(ctx context.Context, l Link, in Login) (Controller, error) {
	if !l.Ready() {
		return nil, ErrChanged
	}
	name, port := l.Gateway, "443"
	switch in.Driver {
	case Fritz:
		name, port = "fritz.box", "49443"
	case OpenWrt:
	case UniFi:
	default:
		return nil, errors.New("choose a supported local router")
	}
	if len(in.Secret) < 1 || len(in.Secret) > 512 || strings.ContainsAny(in.Secret, "\x00\r\n") || in.Driver != UniFi && (in.User == "" || len(in.User) > 128 || strings.ContainsAny(in.User, "\"\r\n\x00")) {
		return nil, errors.New("enter the credentials for the selected router")
	}
	cfg, err := routerTLS(name, in.Certificate)
	if err != nil {
		return nil, err
	}
	target := net.JoinHostPort(l.Gateway, port)
	dialer := net.Dialer{Timeout: 3500 * time.Millisecond, LocalAddr: &net.TCPAddr{IP: net.ParseIP(l.Local)}}
	base := &http.Transport{TLSClientConfig: cfg, MaxConnsPerHost: 1, IdleConnTimeout: 20 * time.Second, MaxResponseHeaderBytes: 64 << 10,
		TLSHandshakeTimeout: 4 * time.Second, ResponseHeaderTimeout: 6 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr != target {
				return nil, ErrChanged
			}
			return dialer.DialContext(ctx, "tcp4", target)
		},
	}
	return start(ctx, l, in, "https://"+target, base)
}
func start(ctx context.Context, l Link, in Login, origin string, base http.RoundTripper) (Controller, error) {
	httpc := &http.Client{Transport: base, Timeout: 9 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	c := &controller{driver: in.Driver, http: httpc, origin: origin, link: l}
	var err error
	switch in.Driver {
	case Fritz:
		httpc.Transport = &digest.Transport{Username: in.User, Password: in.Secret, Transport: base}
		err = c.findServices(ctx)
	case OpenWrt:
		err = c.openWrtLogin(ctx, in.User, in.Secret)
	case UniFi:
		c.token = in.Secret
		err = c.findSite(ctx)
	default:
		err = errProtocol
	}
	if err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

func (c *controller) request(ctx context.Context, path, media, soap string, body []byte) ([]byte, error) {
	if c.http == nil || len(path) > 1024 || !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") || strings.ContainsAny(path, "\\#\r\n") || strings.Contains(path, "..") {
		return nil, errProtocol
	}
	method := "GET"
	if body != nil {
		method = "POST"
	}
	req, err := http.NewRequestWithContext(ctx, method, c.origin+path, bytes.NewReader(body))
	if err != nil {
		return nil, errProtocol
	}
	req.Header.Set("Cache-Control", "no-store")
	if media != "" {
		req.Header.Set("Content-Type", media)
	}
	if soap != "" {
		req.Header.Set("SOAPAction", "\""+soap+"\"")
	}
	if c.driver == UniFi {
		req.Header.Set("X-API-Key", c.token)
	}
	response, err := c.http.Do(req)
	if err != nil {
		var badCert *tls.CertificateVerificationError
		if errors.As(err, &badCert) || errors.Is(err, errCert) {
			return nil, errCert
		}
		return nil, errUnreachable
	}
	defer response.Body.Close()
	switch response.StatusCode {
	case 200:
	case 401, 403:
		return nil, errAuth
	default:
		return nil, errProtocol
	}
	const limit = 4 << 20
	b, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil || len(b) > limit {
		return nil, errProtocol
	}
	return b, nil
}
func (c *controller) Clients(ctx context.Context) ([]Peer, error) {
	switch c.driver {
	case Fritz:
		return c.fritzClients(ctx)
	case OpenWrt:
		return c.openWrtClients(ctx)
	case UniFi:
		return c.uniFiClients(ctx)
	}
	return nil, errProtocol
}
func (c *controller) SetPaused(ctx context.Context, p Peer, paused bool) error {
	if c.driver != Fritz || c.filter == "" {
		return ErrReadOnly
	}
	if !c.link.MayChange(p) || paused != (p.Access == "allowed") {
		return ErrChanged
	}
	return c.fritzPause(ctx, p, paused)
}
