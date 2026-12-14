package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"time"

	"github.com/gopacket/gopacket/layers"
	"golang.org/x/sys/unix"
)

func (a *App) captureNative(ctx context.Context, events chan<- Event) error {
	// SOCK_DGRAM returns the network layer without any Ethernet header and
	// handles non-Ethernet adapters. Never enable promiscuous mode.
	protocol := int(binary.NativeEndian.Uint16([]byte{0, unix.ETH_P_ALL}))
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, protocol)
	if err != nil {
		return fmt.Errorf("capture unavailable: %w. Grant CAP_NET_RAW or run with capture permissions", err)
	}
	defer unix.Close(fd)
	if a.opt.Interface != "" {
		iface, err := net.InterfaceByName(a.opt.Interface)
		if err != nil {
			return err
		}
		if err = unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: uint16(protocol), Ifindex: iface.Index}); err != nil {
			return err
		}
	}
	if err = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Usec: 250000}); err != nil {
		return err
	}
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 4*1024*1024)
	names := map[int]string{}
	buffer := make([]byte, 65536)
	last := time.Now()
	a.captureStatus("running", "Capturing local IPv4 and IPv6 flows.")
	for ctx.Err() == nil {
		if time.Since(last) > 5*time.Second {
			if stats, e := unix.GetsockoptTpacketStats(fd, unix.SOL_PACKET, unix.PACKET_STATISTICS); e == nil {
				a.dropped.Add(uint64(stats.Drops))
			}
			last = time.Now()
		}
		n, from, err := unix.Recvfrom(fd, buffer, 0)
		if err == unix.EAGAIN || err == unix.EINTR {
			continue
		}
		if err != nil {
			return err
		}
		link, ok := from.(*unix.SockaddrLinklayer)
		if !ok || n == 0 {
			continue
		}
		name, ok := names[link.Ifindex]
		if !ok {
			if iface, e := net.InterfaceByIndex(link.Ifindex); e == nil {
				name = iface.Name
			}
			names[link.Ifindex] = name
		}
		if name == "lo" {
			continue
		}
		var proto = layers.LayerTypeIPv4
		if buffer[0]>>4 == 6 {
			proto = layers.LayerTypeIPv6
		} else if buffer[0]>>4 != 4 {
			continue
		}
		if ev, ok := a.packet(buffer[:n], proto, n, name, time.Now().UnixMilli()); ok {
			select {
			case events <- ev:
			default:
				a.dropped.Add(1)
			}
		}
	}
	return nil
}
