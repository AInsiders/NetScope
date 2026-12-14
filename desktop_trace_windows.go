//go:build windows && amd64

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"runtime"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// This real-time ETW session receives Windows' connection metadata only.
// No packet driver, payload capture, system audit setting or ETL file.
var (
	advapi        = windows.NewLazySystemDLL("advapi32.dll")
	traceStart    = advapi.NewProc("StartTraceW")
	traceControl  = advapi.NewProc("ControlTraceW")
	traceEnable   = advapi.NewProc("EnableTraceEx2")
	traceOpen     = advapi.NewProc("OpenTraceW")
	traceProcess  = advapi.NewProc("ProcessTrace")
	traceClose    = advapi.NewProc("CloseTrace")
	kernelNetwork = windows.GUID{Data1: 0x7dd42a49, Data2: 0x5329, Data3: 0x4832, Data4: [8]byte{0x8d, 0xfd, 0x43, 0xd9, 0x79, 0x15, 0x3a, 0x88}}
)

// Windows SDK x64 EVENT_TRACE_PROPERTIES with trailing room for the names.
// The sizes and field offsets used here are also checked in the desktop tests.
type traceProps struct {
	Size, Provider                                               uint32
	History, Stamp                                               uint64
	Guid                                                         windows.GUID
	Clock, Flags, KB, Min, Max, FileMB, Mode, Flush, Enable, Age uint32
	Buffers, Free, Lost, Written, DiskLost, RealtimeLost         uint32
	Thread                                                       uintptr
	FileOffset, NameOffset                                       uint32
	Names                                                        [2048]uint16
}
type traceFile struct {
	FileName, Logger   *uint16
	CurrentTime        uint64
	Buffers, Mode      uint32
	_                  [368]byte
	BufferCallback     uintptr
	Size, Filled, Lost uint32
	Callback           uintptr
	Kernel             uint32
	Context            uintptr
}
type traceRecord struct {
	_         [16]byte
	Timestamp uint64
	Provider  windows.GUID
	ID        uint16
	Version   uint8
	_         [43]byte
	Length    uint16
	Extended  uintptr
	Data      *byte
	Context   uintptr
}

type liveTrace struct {
	meters                   meterBuffer
	handle, reader           uintptr
	name                     *uint16
	props                    traceProps
	file                     traceFile
	queue                    chan networkSignal
	missed                   atomic.Uint64
	malformed                atomic.Uint64
	windowsLost, buffersLost uint64
	nextCheck                time.Time
	done                     chan struct{}
	issue                    string
}

func networkEvent(id uint16) (v6, incoming, udp, valid bool) {
	switch id {
	case 12, 15, 28, 31: // TCP connection and accept
		return id >= 28, id == 15 || id == 31, false, true
	case 42, 43, 58, 59: // UDP send and receive
		return id >= 58, id == 43 || id == 59, true, true
	}
	return
}
func decodeNetworkEvent(id uint16, data []byte, when int64) (networkSignal, bool) {
	v6, incoming, udp, valid := networkEvent(id)
	width := 4
	if v6 {
		width = 16
	}
	off := 8 + 2*width
	if !valid || len(data) < off+4 {
		return networkSignal{}, false
	}
	dst, _ := netip.AddrFromSlice(data[8 : 8+width])
	src, _ := netip.AddrFromSlice(data[8+width : off])
	dport := binary.BigEndian.Uint16(data[off:])
	sport := binary.BigEndian.Uint16(data[off+2:])
	if dport == 0 || sport == 0 {
		return networkSignal{}, false
	}
	return networkSignal{TS: when, PID: binary.LittleEndian.Uint32(data[:4]), Src: netip.AddrPortFrom(src.Unmap(), sport), Dst: netip.AddrPortFrom(dst.Unmap(), dport), Inbound: incoming, UDP: udp}, true
}

func (t *liveTrace) record(e *traceRecord) uintptr {
	if e == nil || e.Provider != kernelNetwork {
		return 0
	}
	_, _, _, connection := networkEvent(e.ID)
	if !connection && !measureID(e.ID) {
		return 0
	}
	if e.Version != 0 || e.Data == nil || e.Timestamp < 116444736000000000 {
		t.malformed.Add(1)
		return 0
	}
	raw := unsafe.Slice(e.Data, int(e.Length))
	when := int64((e.Timestamp - 116444736000000000) / 10000)
	if measureID(e.ID) {
		key, v, ok := decodeMeasurement(e.ID, raw, when)
		if ok && !t.meters.add(key, v) {
			t.missed.Add(1)
		}
		if !connection {
			if !ok {
				t.malformed.Add(1)
			}
			return 0
		}
	}
	item, ok := decodeNetworkEvent(e.ID, raw, when)
	if !ok {
		t.malformed.Add(1)
		return 0
	}
	select {
	case t.queue <- item:
	default:
		t.missed.Add(1)
	}
	return 0
}
func newTraceProps() traceProps {
	var p traceProps
	p.Size = uint32(unsafe.Sizeof(p))
	p.Flags = 0x00020000 // WNODE_FLAG_TRACED_GUID
	p.Clock = 1          // QPC. ProcessTrace converts it to FILETIME.
	p.KB = 64
	p.Min = 32
	p.Max = 128
	p.Mode = 0x100 | 0x08000000 // real time, independent session
	p.Flush = 1
	p.NameOffset = uint32(unsafe.Offsetof(p.Names))
	return p
}
func startConnectionTrace() (*liveTrace, error) {
	t := &liveTrace{props: newTraceProps(), queue: make(chan networkSignal, 32768), done: make(chan struct{})}
	name, err := windows.UTF16PtrFromString(fmt.Sprintf("NetScope-Connections-%d", os.Getpid()))
	if err != nil {
		return nil, err
	}
	t.name = name
	code, _, _ := traceStart.Call(uintptr(unsafe.Pointer(&t.handle)), uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(&t.props)))
	if code != 0 {
		return nil, fmt.Errorf("Windows event session could not start (%d)", code)
	}
	good := false
	defer func() {
		if !good {
			t.close()
		}
	}()
	t.file.Logger = name
	t.file.Mode = 0x100 | 0x10000000 // PROCESS_TRACE_MODE_REAL_TIME | EVENT_RECORD
	t.file.Callback = windows.NewCallback(t.record)
	handle, _, openErr := traceOpen.Call(uintptr(unsafe.Pointer(&t.file)))
	if handle == ^uintptr(0) || handle == 0 {
		return nil, fmt.Errorf("Windows event stream unavailable (%v)", openErr)
	}
	t.reader = handle
	// Ask ETW for just the IP families, then select connect/accept and UDP
	// metadata in the callback. The provider does not report network payloads.
	code, _, _ = traceEnable.Call(t.handle, uintptr(unsafe.Pointer(&kernelNetwork)), 1, 5, 0x30, 0, 5000, 0)
	if code != 0 {
		return nil, fmt.Errorf("Windows network events unavailable (%d)", code)
	}
	good = true
	go func() {
		defer close(t.done)
		reader := t.reader
		traceProcess.Call(uintptr(unsafe.Pointer(&reader)), 1, 0, 0)
		runtime.KeepAlive(t)
	}()
	return t, nil
}

func (t *liveTrace) status() streamHealth {
	select {
	case <-t.done:
		t.issue = "Windows stopped delivering events. TCP snapshots continue. Restart protection to reconnect."
	default:
		if time.Now().After(t.nextCheck) {
			t.nextCheck = time.Now().Add(3 * time.Second)
			p := newTraceProps()
			result, _, _ := traceControl.Call(t.handle, 0, uintptr(unsafe.Pointer(&p)), 0)
			if result == 0 {
				t.windowsLost = uint64(p.Lost)
				t.buffersLost = uint64(p.RealtimeLost)
				t.issue = ""
			} else {
				t.issue = "Windows event statistics are unavailable."
			}
		}
	}
	return streamHealth{Live: t.issue == "", Issue: t.issue, Missed: t.missed.Load() + t.malformed.Load() + t.windowsLost, Buffers: t.buffersLost}
}
func (t *liveTrace) close() error {
	if t == nil {
		return nil
	}
	var err error
	if t.handle != 0 {
		p := newTraceProps()
		if code, _, _ := traceControl.Call(t.handle, 0, uintptr(unsafe.Pointer(&p)), 1); code != 0 && code != uintptr(windows.ERROR_WMI_INSTANCE_NOT_FOUND) {
			err = syscall.Errno(code)
		}
		t.handle = 0
	}
	if t.reader != 0 {
		if code, _, _ := traceClose.Call(t.reader); code != 0 && code != uintptr(windows.ERROR_CTX_CLOSE_PENDING) {
			err = errors.Join(err, syscall.Errno(code))
		}
	}
	runtime.KeepAlive(t)
	return err
}
