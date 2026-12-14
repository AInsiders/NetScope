package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/gopacket/gopacket/layers"
	"golang.org/x/sys/windows"
)

// Load Npcap only for an explicit packet capture, never during startup,
// installation, self-test, offline replay, or driverless observation. A DLL
// with the same name in Downloads or the current directory is never considered.
type npcap struct {
	lib                                      *windows.DLL
	open, nonblock, read, link, stats, close *windows.Proc
}

func loadNpcap() (*npcap, error) {
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return nil, err
	}
	path := filepath.Join(system, "Npcap", "wpcap.dll")
	h, err := windows.LoadLibraryEx(path, 0, windows.LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR|windows.LOAD_LIBRARY_SEARCH_SYSTEM32)
	if err != nil {
		return nil, fmt.Errorf("Npcap is not available: %w", err)
	}
	c := &npcap{lib: &windows.DLL{Name: path, Handle: h}}
	for dst, name := range map[**windows.Proc]string{&c.open: "pcap_open_live", &c.nonblock: "pcap_setnonblock", &c.read: "pcap_next_ex", &c.link: "pcap_datalink", &c.stats: "pcap_stats", &c.close: "pcap_close"} {
		*dst, err = c.lib.FindProc(name)
		if err != nil {
			c.lib.Release()
			return nil, err
		}
	}
	return c, nil
}

type packetHeader struct {
	Sec, Usec        int32
	Captured, Length uint32
}
type adapter struct {
	id   uintptr
	link layers.LinkType
	name string
}

func (c *npcap) openAdapter(device, name string) (adapter, error) {
	var info [256]byte
	raw, err := windows.BytePtrFromString(device)
	if err != nil {
		return adapter{}, err
	}
	// snaplen=65535, promiscuous=false, timeout=250 ms.
	h, _, _ := c.open.Call(uintptr(unsafe.Pointer(raw)), 65535, 0, 250, uintptr(unsafe.Pointer(&info[0])))
	if h == 0 {
		return adapter{}, errors.New(windows.ByteSliceToString(info[:]))
	}
	r, _, _ := c.nonblock.Call(h, 1, uintptr(unsafe.Pointer(&info[0])))
	if int32(r) < 0 {
		c.close.Call(h)
		return adapter{}, errors.New(windows.ByteSliceToString(info[:]))
	}
	link, _, _ := c.link.Call(h)
	if int32(link) < 0 || link > 255 {
		c.close.Call(h)
		return adapter{}, errors.New("unrecognized Npcap link type")
	}
	return adapter{h, layers.LinkType(link), name}, nil
}

func (a *App) readAdapter(ctx context.Context, c *npcap, dev adapter, events chan<- Event) error {
	defer c.close.Call(dev.id)
	last := time.Now()
	var previous uint32
	tick := time.NewTicker(25 * time.Millisecond)
	defer tick.Stop()
	for ctx.Err() == nil {
		if time.Since(last) > 5*time.Second {
			var stats [8]uint32
			result, _, _ := c.stats.Call(dev.id, uintptr(unsafe.Pointer(&stats[0])))
			if result == 0 && stats[1] >= previous {
				a.dropped.Add(uint64(stats[1] - previous))
				previous = stats[1]
			}
			last = time.Now()
		}
		var hdr *packetHeader
		var data *byte
		result, _, _ := c.read.Call(dev.id, uintptr(unsafe.Pointer(&hdr)), uintptr(unsafe.Pointer(&data)))
		switch int32(result) {
		case 0:
			select {
			case <-ctx.Done():
				return nil
			case <-tick.C:
				continue
			}
		case 1:
			if hdr == nil || data == nil || hdr.Captured == 0 || hdr.Captured > 65535 || hdr.Length < hdr.Captured {
				a.dropped.Add(1)
				continue
			}
			ts := int64(hdr.Sec)*1000 + int64(hdr.Usec)/1000
			if ev, ok := a.packet(unsafe.Slice(data, hdr.Captured), dev.link, int(hdr.Length), dev.name, ts); ok {
				select {
				case events <- ev:
				default:
					a.dropped.Add(1)
				}
			}
		default:
			return fmt.Errorf("Npcap stopped reading %s", dev.name)
		}
	}
	return nil
}

func (a *App) captureNative(ctx context.Context, events chan<- Event) error {
	c, err := loadNpcap()
	if err != nil {
		return err
	}
	defer c.lib.Release()
	all, err := net.Interfaces()
	if err != nil {
		return err
	}
	child, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	defer func() { cancel(); wg.Wait() }()
	errs := make(chan error, len(all))
	count := 0
	var failed []string
	for _, i := range all {
		if i.Flags&net.FlagLoopback != 0 || i.Flags&net.FlagUp == 0 {
			continue
		}
		row := windows.MibIfRow2{InterfaceIndex: uint32(i.Index)}
		if err := windows.GetIfEntry2Ex(windows.MibIfTableNormal, &row); err != nil {
			continue
		}
		device := "\\Device\\NPF_" + row.InterfaceGuid.String()
		if a.opt.Interface != "" && !strings.EqualFold(i.Name, a.opt.Interface) && !strings.EqualFold(device, a.opt.Interface) {
			continue
		}
		addrs, err := i.Addrs()
		if err != nil || len(addrs) == 0 {
			continue
		}
		handle, err := c.openAdapter(device, i.Name)
		if err != nil {
			failed = append(failed, i.Name+": "+err.Error())
			continue
		}
		count++
		wg.Add(1)
		go func() { defer wg.Done(); errs <- a.readAdapter(child, c, handle, events) }()
	}
	if count == 0 {
		return errors.New("no readable Npcap adapter. Check the interface and capture permissions. " + strings.Join(failed, " · "))
	}
	a.captureStatus("running", fmt.Sprintf("Capturing local IPv4 and IPv6 flows on %d adapters.", count))
	if len(failed) > 0 {
		a.captureStatus("partial", "Some adapters unavailable: "+strings.Join(failed, " · "))
	}
	select {
	case <-ctx.Done():
		return nil
	case err := <-errs:
		return err
	}
}
