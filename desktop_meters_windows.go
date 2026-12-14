//go:build windows && amd64

package main

import (
	"encoding/binary"
	"net/netip"
	"sync"
)

type meterBuffer struct {
	mu    sync.Mutex
	flows map[meterKey]flowMeter
}

func measureID(id uint16) bool {
	switch id {
	case 10, 11, 13, 14, 16, 26, 27, 29, 30, 32, 42, 43, 58, 59:
		return true
	}
	return false
}

// KERNEL_NETWORK v0 transfers use a PID, size, destination and source
// addresses, then their network-order ports. Do not read past these fields.
func decodeMeasurement(id uint16, data []byte, when int64) (meterKey, flowMeter, bool) {
	var key meterKey
	var v flowMeter
	if !measureID(id) || when <= 0 {
		return key, v, false
	}
	family := (id - 10) / 16
	width := 4
	if family&1 != 0 {
		width = 16
	}
	off := 8 + 2*width
	if len(data) < off+4 {
		return key, v, false
	}
	dst, _ := netip.AddrFromSlice(data[8 : 8+width])
	src, _ := netip.AddrFromSlice(data[8+width : off])
	key.Src = netip.AddrPortFrom(src.Unmap(), binary.BigEndian.Uint16(data[off+2:]))
	key.Dst = netip.AddrPortFrom(dst.Unmap(), binary.BigEndian.Uint16(data[off:]))
	key.PID = binary.LittleEndian.Uint32(data)
	key.UDP = id >= 42
	if !key.Src.IsValid() || !key.Dst.IsValid() || key.Src.Port() == 0 || key.Dst.Port() == 0 {
		return meterKey{}, v, false
	}
	size := uint64(binary.LittleEndian.Uint32(data[4:]))
	v.First, v.Last = when, when
	switch id {
	case 10, 26, 42, 58:
		v.Sends = 1
		v.Sent = size
	case 11, 27, 43, 59:
		v.Receives = 1
		v.Received = size
	case 13, 29:
		v.Closed = when
	case 14, 30:
		v.Retries = 1
	case 16, 32:
		v.Reconnects = 1
	}
	return key, v, true
}

// Fold repeated activity before crossing the helper pipe. A busy file
// transfer must not queue one UI request per send or receive.
func (m *meterBuffer) add(key meterKey, v flowMeter) bool {
	if key.PID == 0 {
		return true
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.flows == nil {
		m.flows = map[meterKey]flowMeter{}
	}
	old, ok := m.flows[key]
	if !ok && len(m.flows) >= 16384 {
		return false
	}
	if old.Closed > 0 && v.First > old.Closed {
		old = flowMeter{}
	}
	old.merge(v)
	m.flows[key] = old
	return true
}
func (m *meterBuffer) drain(limit int) []networkSignal {
	m.mu.Lock()
	defer m.mu.Unlock()
	result := make([]networkSignal, 0, min(len(m.flows), limit))
	for k, v := range m.flows {
		if len(result) >= limit {
			break
		}
		result = append(result, networkSignal{TS: v.Last, Src: k.Src, Dst: k.Dst, PID: k.PID, UDP: k.UDP, Meter: &v})
		delete(m.flows, k)
	}
	return result
}
