package main

import (
	"encoding/binary"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"
)

func TestWindowsIPv4Table(t *testing.T) {
	b := make([]byte, 4+24*5)
	binary.LittleEndian.PutUint32(b, 5)
	for i, state := range []uint32{2, 3, 4, 5, 11} {
		row := b[4+24*i:]
		binary.LittleEndian.PutUint32(row, state)
		copy(row[4:], []byte{192, 0, 2, 25})
		binary.BigEndian.PutUint16(row[8:], 52340)
		copy(row[12:], []byte{203, 0, 113, 44})
		binary.BigEndian.PutUint16(row[16:], 443)
		binary.LittleEndian.PutUint32(row[20:], 65536)
	}
	got, err := decodeTCPTable(b, false)
	if err != nil || len(got) != 4 {
		t.Fatal("state filtering", err, len(got))
	}
	for i, name := range []string{"listen", "outbound", "inbound", "established"} {
		row := got[i]
		if row.Local.String() != "192.0.2.25:52340" || row.Peer.String() != "203.0.113.44:443" || row.state != name || row.pid != 65536 {
			t.Errorf("row %d: %v", i, row)
		}
	}
	for _, bad := range [][]byte{nil, b[:2], b[:len(b)-1]} {
		if _, err = decodeTCPTable(bad, false); err == nil {
			t.Error("truncated IPv4 table accepted")
		}
	}
}
func TestWindowsIPv6Table(t *testing.T) {
	b := make([]byte, 4+56*2)
	binary.LittleEndian.PutUint32(b, 2)
	for i, pair := range [][2]string{{"2001:db8::25", "2001:db8::9"}, {"::ffff:192.0.2.25", "::ffff:192.0.2.40"}} {
		row := b[4+56*i:]
		copy(row, netip.MustParseAddr(pair[0]).AsSlice())
		binary.BigEndian.PutUint16(row[20:], 8443)
		copy(row[24:], netip.MustParseAddr(pair[1]).AsSlice())
		binary.BigEndian.PutUint16(row[44:], 61893)
		binary.LittleEndian.PutUint32(row[48:], 4)
	}
	got, err := decodeTCPTable(b, true)
	if err != nil || len(got) != 2 || got[0].Local.String() != "[2001:db8::25]:8443" || got[0].Peer.String() != "[2001:db8::9]:61893" || got[1].Peer.String() != "192.0.2.40:61893" || got[0].state != "inbound" {
		t.Fatal(got, err)
	}
	if _, err = decodeTCPTable(b[:len(b)-1], true); err == nil {
		t.Error("truncated IPv6 table accepted")
	}
}
func TestWindowsPacketHeaderABI(t *testing.T) {
	var hdr packetHeader
	// On Windows timeval is two 32-bit longs on both x86 and x64.
	if unsafe.Sizeof(hdr) != 16 || unsafe.Offsetof(hdr.Captured) != 8 || unsafe.Offsetof(hdr.Length) != 12 {
		t.Fatal("incorrect Npcap layout")
	}
}
func TestOwnWindowsProgramName(t *testing.T) {
	// A self-query confirms executable attribution without enumerating the PC.
	path, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	name := processBaseName(uint32(os.Getpid()))
	if !strings.EqualFold(name, filepath.Base(path)) || strings.ContainsAny(name, `/\`) {
		t.Fatal("unexpected executable name", name)
	}
}
