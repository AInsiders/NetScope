package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const deviceLimit = 64
const appReportLimit = 96
const appBlockLimit = 16
const deviceTimeout = 24 * time.Second
const pairingLifetime = 2 * time.Minute
const deviceProtocol = 2
const maxReportBytes = 65536
const deviceALPN = "netscope-local/2"

var errPairDenied = errors.New("pairing unavailable or no longer confirmed")
var errOffline = errors.New("this PC is offline or no longer paired")
var errLAN = errors.New("choose the same trusted private IPv4 network on both PCs")

type localLAN struct {
	IP      string       `json:"ip"`
	Name    string       `json:"name"`
	Network netip.Prefix `json:"-"`
}

func privateLAN(ip netip.Addr) bool { return ip.Is4() && ip.IsPrivate() && ip.IsGlobalUnicast() }

func (lan localLAN) allows(ip netip.Addr) bool {
	if !privateLAN(ip) || !lan.Network.Contains(ip) || ip.String() == lan.IP || lan.Network.Addr() == ip {
		return false
	}
	b := ip.As4()
	mask := ^uint32(0) >> lan.Network.Bits()
	return binary.BigEndian.Uint32(b[:])&mask != mask
}
func sharedLAN(ip netip.Addr, networks []localLAN) (localLAN, error) {
	var best localLAN
	for _, lan := range networks {
		if ip.String() == lan.IP {
			return localLAN{}, errLAN
		}
		if lan.allows(ip) && lan.Network.Bits() > best.Network.Bits() {
			best = lan
		}
	}
	if best.IP == "" {
		return best, errLAN
	}
	return best, nil
}
func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
func isID(s string) bool {
	if len(s) != 32 || s != strings.ToLower(s) {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}
func cleanLabel(v string, max int) bool {
	return v != "" && len(v) <= max && utf8.ValidString(v) && strings.TrimSpace(v) == v &&
		!strings.ContainsAny(v, `\/:<>|`) && strings.IndexFunc(v, func(r rune) bool {
		return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == utf8.RuneError
	}) < 0
}

type appReport struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Connections int    `json:"connections"`
	Recent      int    `json:"recent"`
	Bytes       int64  `json:"bytes"`
	Eligible    bool   `json:"eligible"`
	Allowed     bool   `json:"allowed"`
	Paused      bool   `json:"paused"`
}
type deviceReport struct {
	Version  int         `json:"version"`
	Sequence int64       `json:"sequence"`
	Name     string      `json:"name"`
	Platform string      `json:"platform"`
	Control  bool        `json:"control"`
	Apps     []appReport `json:"apps"`
	Status   string      `json:"status,omitempty"`
}

func (r deviceReport) valid() bool {
	if r.Version != deviceProtocol || r.Sequence < 1 || !cleanLabel(r.Name, 64) || r.Platform != "Windows" || len(r.Apps) > appReportLimit {
		return false
	}
	switch r.Status {
	case "", "ready", "limited", "no-permission", "no-protection", "rule-error", "no-stats", "no-monitor":
	default:
		return false
	}
	seen := map[string]bool{}
	count := 0
	for _, row := range r.Apps {
		if !isID(row.ID) || seen[row.ID] || !cleanLabel(row.Name, 160) || row.Connections < 0 || row.Connections > 1000000 ||
			row.Recent < 0 || row.Recent > 1000000 || row.Bytes < 0 || row.Bytes > 1<<52 ||
			row.Allowed && (!r.Control || !row.Eligible) || row.Paused && !row.Allowed {
			return false
		}
		if row.Paused {
			count++
		}
		seen[row.ID] = true
	}
	return count <= appBlockLimit
}

type deviceReply struct {
	Accepted bool     `json:"accepted"`
	Pause    []string `json:"pause"`
}
type pairedView struct {
	ID        string      `json:"id"`
	Name      string      `json:"name"`
	Platform  string      `json:"platform"`
	Address   string      `json:"address"`
	Match     string      `json:"match,omitempty"`
	Control   bool        `json:"control"`
	Accepted  bool        `json:"accepted"`
	Online    bool        `json:"online"`
	Last      int64       `json:"last"`
	Apps      []appReport `json:"apps"`
	Requested []string    `json:"requested"`
	Status    string      `json:"status"`
}

type centerEvent struct {
	At   int64  `json:"at"`
	Text string `json:"text"`
}

func keysForDevice(desired map[string]bool) []string {
	keys := []string{}
	for id := range desired {
		keys = append(keys, id)
	}
	sort.Strings(keys)
	return keys
}

// A device identity is a pinned Ed25519 public key. Each process creates a
// fresh, self-signed certificate using the same locally encrypted seed. Names,
// IP addresses, MAC addresses and discovery beacons are never trust anchors.
func peerID(pub ed25519.PublicKey) string {
	h := sha256.Sum256(pub)
	return hex.EncodeToString(h[:16])
}
func deviceCert(seed []byte, now time.Time) (tls.Certificate, string, error) {
	if len(seed) != ed25519.SeedSize {
		return tls.Certificate{}, "", errPairDenied
	}
	key := ed25519.NewKeyFromSeed(seed)
	pub := key.Public().(ed25519.PublicKey)
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, "", err
	}
	tpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "NetScope local device"}, NotBefore: now.Add(-24 * time.Hour), NotAfter: now.AddDate(2, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, pub, key)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, peerID(pub), nil
}
func authenticatedPeer(s tls.ConnectionState, expected string, now time.Time) (string, error) {
	if s.Version != tls.VersionTLS13 || s.NegotiatedProtocol != deviceALPN || len(s.PeerCertificates) != 1 {
		return "", errPairDenied
	}
	cert := s.PeerCertificates[0]
	pub, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize || cert.SignatureAlgorithm != x509.PureEd25519 || cert.KeyUsage&x509.KeyUsageDigitalSignature == 0 || now.Before(cert.NotBefore) || now.After(cert.NotAfter) || cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) != nil {
		return "", errPairDenied
	}
	id := peerID(pub)
	if expected != "" && expected != id {
		return "", errPairDenied
	}
	return id, nil
}
func deviceTLS(cert tls.Certificate, expected string, server bool) *tls.Config {
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, NextProtos: []string{deviceALPN}, SessionTicketsDisabled: true}
	if server {
		cfg.ClientAuth = tls.RequireAnyClientCert
	} else {
		// No public CA or DNS identity is involved. VerifyConnection checks
		// the exact advertised (then persistently paired) Ed25519 key.
		cfg.InsecureSkipVerify = true
	}
	cfg.VerifyConnection = func(state tls.ConnectionState) error {
		if !server && !isID(expected) {
			return errPairDenied
		}
		_, err := authenticatedPeer(state, expected, time.Now())
		return err
	}
	return cfg
}

type pairingProof struct{ Binding, Match string }

func derivePairing(state tls.ConnectionState, manager string) (pairingProof, error) {
	if !isID(manager) {
		return pairingProof{}, errPairDenied
	}
	// Both devices independently derive these values from the same fresh TLS
	// transcript. The eight displayed digits are never sent on the wire.
	key, err := state.ExportKeyingMaterial("EXPORTER-NetScope-pair-v2", []byte(manager), 24)
	if err != nil {
		return pairingProof{}, err
	}
	defer clear(key)
	return pairingProof{hex.EncodeToString(key[:16]), fmt.Sprintf("%08d", binary.BigEndian.Uint64(key[16:])%100000000)}, nil
}

// One length-delimited JSON request and reply per authenticated TLS connection.
// Unknown fields, extra values, oversized frames and cross-role data are refused.
type peerPacket struct {
	Version  int           `json:"version"`
	Kind     string        `json:"kind"`
	Manager  string        `json:"manager"`
	Binding  string        `json:"binding,omitempty"`
	Approved bool          `json:"approved,omitempty"`
	Name     string        `json:"name,omitempty"`
	Report   *deviceReport `json:"report,omitempty"`
	Pause    []string      `json:"pause,omitempty"`
	Revision uint64        `json:"revision,omitempty"`
	Run      string        `json:"run,omitempty"`
}

func (p peerPacket) valid(sender, receiver string) bool {
	if p.Version != deviceProtocol || sender == receiver || !isID(sender) || !isID(receiver) || p.Manager != sender && p.Manager != receiver {
		return false
	}
	switch p.Kind {
	case "begin", "confirm", "cancel":
		if p.Report != nil || len(p.Pause) != 0 || p.Name != "" || p.Revision != 0 || p.Run != "" {
			return false
		}
		if p.Kind == "begin" {
			return p.Binding == "" && !p.Approved
		}
		return isID(p.Binding) && (p.Kind == "confirm" || !p.Approved)
	case "sync":
		if p.Approved || !isID(p.Binding) || !cleanLabel(p.Name, 64) || !isID(p.Run) || p.Revision == 0 {
			return false
		}
		if sender != p.Manager {
			return p.Report != nil && p.Report.valid() && p.Report.Name == p.Name && len(p.Pause) == 0
		}
		if p.Report != nil || len(p.Pause) > appBlockLimit {
			return false
		}
		seen := map[string]bool{}
		for _, id := range p.Pause {
			if !isID(id) || seen[id] {
				return false
			}
			seen[id] = true
		}
		return true
	}
	return false
}
func readPeer(r io.Reader) (peerPacket, error) {
	var result peerPacket
	var size [4]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return result, err
	}
	n := binary.BigEndian.Uint32(size[:])
	if n < 2 || n > maxReportBytes {
		return result, errPairDenied
	}
	data := make([]byte, int(n))
	if _, err := io.ReadFull(r, data); err != nil {
		return result, err
	}
	if !utf8.Valid(data) {
		return result, errPairDenied
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if dec.Decode(&result) != nil || dec.Decode(&struct{}{}) != io.EOF {
		return peerPacket{}, errPairDenied
	}
	return result, nil
}
func writePeer(w io.Writer, p peerPacket) error {
	data, err := json.Marshal(p)
	if err != nil || len(data) > maxReportBytes {
		return errPairDenied
	}
	n, err := w.Write(binary.BigEndian.AppendUint32(nil, uint32(len(data))))
	if err != nil {
		return err
	}
	if n != 4 {
		return io.ErrShortWrite
	}
	n, err = w.Write(data)
	if err != nil {
		return err
	}
	if n != len(data) {
		return io.ErrShortWrite
	}
	return nil
}

func contactPeer(ctx context.Context, conn net.Conn, cert tls.Certificate, own, remote string, p peerPacket) (peerPacket, pairingProof, error) {
	var empty peerPacket
	var proof pairingProof
	defer conn.Close()
	if !p.valid(own, remote) {
		return empty, proof, errPairDenied
	}
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return empty, proof, err
	}
	c := tls.Client(conn, deviceTLS(cert, remote, false))
	if err := c.HandshakeContext(ctx); err != nil {
		return empty, proof, err
	}
	if p.Kind == "begin" {
		var err error
		proof, err = derivePairing(c.ConnectionState(), p.Manager)
		if err != nil {
			return empty, proof, err
		}
	}
	if err := writePeer(c, p); err != nil {
		return empty, proof, err
	}
	result, err := readPeer(c)
	if err != nil || !result.valid(remote, own) || result.Manager != p.Manager || result.Kind != p.Kind || result.Binding != p.Binding {
		return empty, proof, errPairDenied
	}
	return result, proof, nil
}
