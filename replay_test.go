package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestVisibleServerName(t *testing.T) {
	// Produce a genuine ClientHello in an in-memory pipe with no IP listener
	// and no connection to the example domain.
	client, peer := net.Pipe()
	defer peer.Close()
	client.SetDeadline(time.Now().Add(5 * time.Second))
	peer.SetDeadline(time.Now().Add(5 * time.Second))
	hello := tls.Client(client, &tls.Config{ServerName: "billing-verify-account.example", MinVersion: tls.VersionTLS12})
	done := make(chan struct{})
	go func() { defer close(done); _ = hello.Handshake(); client.Close() }()
	head := make([]byte, 5)
	if _, err := io.ReadFull(peer, head); err != nil {
		t.Fatal(err)
	}
	rest := make([]byte, binary.BigEndian.Uint16(head[3:]))
	if _, err := io.ReadFull(peer, rest); err != nil {
		t.Fatal(err)
	}
	peer.Close()
	<-done
	data := append(head, rest...)
	if got := hostname(data, 443, true); got != "billing-verify-account.example" {
		t.Fatalf("TLS server name %q", got)
	}
	if got := hostname(data[:12], 443, true); got != "" {
		t.Fatal("unexpected name for partial handshake", got)
	}
	if got := hostname(data, 443, false); got != "" {
		t.Fatal("treated UDP as TCP ClientHello")
	}
}
func TestMultiInterfacePCAPNG(t *testing.T) {
	var output bytes.Buffer
	w, err := pcapgo.NewNgWriter(&output, layers.LinkTypeEthernet)
	if err != nil {
		t.Fatal(err)
	}
	other := pcapgo.DefaultNgInterface
	other.LinkType = layers.LinkTypeRaw
	raw, err := w.AddInterface(other)
	if err != nil {
		t.Fatal(err)
	}
	r, err := pcapgo.NewReader(bytes.NewReader(fixture))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; ; i++ {
		d, info, err := r.ReadPacketData()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if i%2 == 1 {
			d = d[14:]
			info.Length -= 14
			info.CaptureLength -= 14
			info.InterfaceIndex = raw
		}
		if err = w.WritePacket(info, d); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	opt := Options{Pcap: filepath.Join(t.TempDir(), "traffic.pcapng")}
	if err := os.WriteFile(opt.Pcap, output.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	if err := parseList(&opt, "192.0.2.25,2001:db8::25", ""); err != nil {
		t.Fatal(err)
	}
	a := testMonitor(t, opt)
	if err := a.replay(context.Background()); err != nil {
		t.Fatal(err)
	}
	var packets int
	if err := a.db.QueryRow("SELECT sum(packets) FROM events").Scan(&packets); err != nil || packets != 86 {
		t.Fatal("mixed capture was incomplete", packets, err)
	}
}
