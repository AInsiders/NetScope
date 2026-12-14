//go:build windows && amd64

package main

import (
	"context"
	"encoding/binary"
	"net/netip"
	"strconv"
	"testing"
	"time"
)

func TestDesktopNativeCacheRead(t *testing.T) {
	// Read only aggregate availability. Do not print local names or addresses.
	n := windowsNetworkContext(true)
	if n.At == 0 || n.NeighborError {
		t.Fatal("Windows neighbor provider unavailable")
	}
	t.Logf("Read local caches. Adapters with IPs %d, on-link entries %d, DNS provider available %t", len(n.Adapters), len(n.Neighbors), !n.DNSProblem)
	if _, err := windowsUDPPorts(); err != nil {
		t.Fatal("UDP table unavailable", err)
	}
	now := time.Now().UnixMilli()
	n = contextFixture(now)
	n.collectNeighbors([]cachedNeighbor{
		{"192.168.2.6", "02-04-06-08-0A-0C", 7, 5},
		{"192.168.2.7", "FF-FF-FF-FF-FF-FF", 7, 5},
		{"192.168.2.8", "00-FF-FF-FF-FF-FF", 7, 0},
		{"192.168.2.9", "00-FF-FF-FF-FF-FF", 7, 4},
		{"192.168.2.9", "00-00-00-11-22-33", 7, 5},
	}, map[neighborID]bool{})
	for i := 6; i <= 9; i++ {
		if _, ok := n.Neighbors[neighborID{7, netip.MustParseAddr("192.168.2." + strconv.Itoa(i))}]; ok != (i == 6) {
			t.Fatal("invalid neighbor mapping", i)
		}
	}
	n.collectAnswers([]cachedAnswer{{Entry: "example.org", Name: "edge.example.org", Data: "192.168.2.6", TimeToLive: 30, Type: 1}})
	if len(n.hints(netip.MustParseAddr("192.168.2.6"), now)) != 2 {
		t.Fatal("DNS labels missed")
	}
}
func TestDesktopNativeUsageAndPorts(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		width, size, off := 12, 4, 4
		src, dst := netip.MustParseAddr("10.2.3.4"), netip.MustParseAddr("192.0.2.2")
		id := uint16(10)
		if v6 {
			width, size, off = 28, 16, 20
			id = 26
			src = netip.MustParseAddr("2001:db8::1")
			dst = netip.MustParseAddr("2001:db8::2")
		}
		buf := make([]byte, 4+width)
		binary.LittleEndian.PutUint32(buf, 1)
		copy(buf[4:], src.AsSlice())
		binary.BigEndian.PutUint16(buf[4+off:], 12345)
		binary.LittleEndian.PutUint32(buf[width:], 123456)
		entries, err := decodeUDPPorts(buf, v6)
		if err != nil || len(entries) != 1 || entries[0].pid != 123456 || entries[0].Local.Addr() != src || entries[0].Local.Port() != 12345 {
			t.Fatal("UDP table decode")
		}
		if _, err = decodeUDPPorts(buf[:len(buf)-1], v6); err == nil {
			t.Fatal("truncated UDP table")
		}
		data := make([]byte, 12+size*2)
		binary.LittleEndian.PutUint32(data, 123456)
		binary.LittleEndian.PutUint32(data[4:], 512)
		copy(data[8:], dst.AsSlice())
		copy(data[8+size:], src.AsSlice())
		binary.BigEndian.PutUint16(data[8+2*size:], 443)
		binary.BigEndian.PutUint16(data[10+2*size:], 12345)
		var m meterBuffer
		for _, kind := range []uint16{id, id, id + 1, id + 4, id + 6, id + 3} {
			k, v, ok := decodeMeasurement(kind, data, 1000)
			if !ok || !m.add(k, v) {
				t.Fatal("usage measurement", kind)
			}
		}
		samples := m.drain(100)
		if len(samples) != 1 || len(m.drain(100)) != 0 {
			t.Fatal("activity coalescing")
		}
		sample := samples[0]
		if sample.Meter.Sent != 1024 || sample.Meter.Received != 512 || sample.Meter.Closed != 1000 || sample.Meter.Retries != 1 || sample.Meter.Reconnects != 1 || sample.Meter.Sends != 2 {
			t.Fatal("summary", sample.Meter)
		}
		d, _ := testDesktop(t)
		e := socketSample(dst.String(), 12345, 999)
		e.Src = src.String()
		e.Facts = &connectionFacts{Area: "special"}
		batch := []Event{e}
		if err = saveEvents(d.app.db, batch); err != nil {
			t.Fatal(err)
		}
		d.metrics.record(batch)
		if err = d.metrics.update(d.app.db, samples); err != nil {
			t.Fatal(err)
		}
		v, err := d.connectionContext(context.Background(), strconv.FormatInt(batch[0].ID, 10))
		if err != nil || v.Facts == nil || v.Facts.Traffic.Sent != 1024 || v.Facts.Traffic.Received != 512 {
			t.Fatal("measurement not linked", err)
		}
		samples[0].PID++
		if len(d.metrics.resolve(samples)) != 0 {
			t.Fatal("cross-process measurement")
		}
	}
}
