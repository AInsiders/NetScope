package home

import (
	"net/netip"
	"testing"
)

func TestLinuxGatewayCache(t *testing.T) {
	a := []adapter{{4, "Wired", "10:11:22:33:44:55", []netip.Prefix{netip.MustParsePrefix("192.168.1.8/24")}}}
	routes := "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n" +
		"Wired 00000000 0101A8C0 0003 0 0 1024 00000000 0 0 0\nWired 00000000 0101A8C0 0000 0 0 1 00000000 0 0 0\n" +
		"Wired 00000000 0108F8C0 0003 0 0 2 00000000 0 0 0\nWrong 00000000 0101A8C0 0003 0 0 75 00000000 0 0 0\n"
	arp := "192.168.1.1 0x1 0x2 00:01:02:03:04:05 * Wired\n192.168.1.20 0x1 0x2 0a:01:02:03:04:05 * Wired\n" +
		"192.168.1.21 0x1 0x0 02:01:02:03:04:05 * Wired\n192.168.1.22 0x1 0x2 01:01:02:03:04:05 * Wired\n192.168.20.21 0x1 0x2 02:01:02:03:04:05 * Wired\n"
	g, n := linuxRows(routes, arp, a)
	links := assemble(g, n, a)
	if len(links) != 1 || !links[0].Ready() || links[0].RouterMAC != "00:01:02:03:04:05" || len(links[0].Peers) != 1 || links[0].Peers[0].IP != "192.168.1.20" {
		t.Fatal(links)
	}
	n = append(n, neighbor{4, "192.168.1.1", "00:01:02:03:04:15"})
	if assemble(g, n, a)[0].Ready() {
		t.Fatal("conflicting gateway identity")
	}
}
