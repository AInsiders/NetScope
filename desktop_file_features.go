package main

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"math"
	"strings"
)

const maximumAppSize = 256 << 20

type fileSummary struct {
	digest string
	shape  []float64
}

// Read once from an already verified local file handle. Hold at most 1 MiB
// of headers and a 128 KiB transfer buffer. No PE loader, shell or mapping.
func summarizeProgram(ctx context.Context, rd io.Reader, size int64) (fileSummary, error) {
	if size <= 0 || size > maximumAppSize {
		return fileSummary{}, errors.New("choose an app between 1 byte and 256 MiB")
	}
	head := make([]byte, 0, min(size, 1<<20))
	buf := make([]byte, 128<<10)
	defer func() { clear(head); clear(buf) }()
	var hist [256]int
	h := sha256.New()
	for left := size; left > 0; {
		if err := ctx.Err(); err != nil {
			return fileSummary{}, err
		}
		n, err := io.ReadFull(rd, buf[:min(left, int64(len(buf)))])
		if err != nil {
			return fileSummary{}, errors.New("could not finish reading the verified app")
		}
		h.Write(buf[:n])
		for _, v := range buf[:n] {
			hist[v]++
		}
		head = append(head, buf[:min(n, cap(head)-len(head))]...)
		left -= int64(n)
	}
	if err := ctx.Err(); err != nil {
		return fileSummary{}, err
	}
	return fileSummary{hex.EncodeToString(h.Sum(nil)), programFeatures(head, int(size), hist)}, nil
}

// Mirrors the 132 numeric fields used by the dashboard and the training
// extractor. Deliberately supports only ordinary x86 and x64 PE headers.
// A malformed or unsupported layout gets an exact hash check only.
func programFeatures(data []byte, size int, hist [256]int) []float64 {
	if size < 512 || size > maximumAppSize || len(data) < 64 || data[0] != 'M' || data[1] != 'Z' {
		return nil
	}
	u16 := func(i int) int { return int(binary.LittleEndian.Uint16(data[i:])) }
	u32 := func(i int) int { return int(binary.LittleEndian.Uint32(data[i:])) }
	offset := binary.LittleEndian.Uint32(data[60:])
	if offset < 64 || uint64(offset)+26 > uint64(len(data)) {
		return nil
	}
	pe := int(offset)
	if u32(pe) != 0x4550 {
		return nil
	}
	machine, sections, opt, flags := u16(pe+4), u16(pe+6), u16(pe+20), u16(pe+22)
	base := pe + 24
	magic := u16(base)
	wide := magic == 0x20b
	if !(wide && machine == 0x8664 || magic == 0x10b && machine == 0x14c) {
		return nil
	}
	dirs, step := 96, 4
	if wide {
		dirs, step = 112, 8
	}
	table := base + opt
	if opt < dirs || sections < 1 || sections > 96 || table+40*sections > len(data) {
		return nil
	}
	image := u32(base + 56)
	sub, dll, nDirs := u16(base+68), u16(base+70), u32(base+dirs-4)
	if image <= 0 || nDirs < 0 || dirs+8*min(16, nDirs) > opt {
		return nil
	}
	var names [4]bool
	largest, virtual, wx, exec, writes := 0, 0, 0, 0, 0
	packed := false
	for i := 0; i < sections; i++ {
		at := table + 40*i
		raw, loc := u32(at+16), u32(at+20)
		if raw < 0 || raw > size || raw > 0 && (loc <= 0 || loc > size-raw) {
			return nil
		}
		name, _, _ := strings.Cut(strings.ToLower(string(data[at:at+8])), "\x00")
		for k, s := range []string{"", ".text", ".rsrc", ".data"} {
			names[k] = names[k] || name == s
		}
		for _, s := range []string{"upx", ".upx", ".aspack", ".vmp"} {
			packed = packed || strings.HasPrefix(name, s)
		}
		largest = max(largest, raw)
		virtual = max(virtual, u32(at+8))
		mode := binary.LittleEndian.Uint32(data[at+36:])
		x, w := int(mode>>29&1), int(mode>>31)
		exec += x
		writes += w
		wx += x * w
	}
	entropy := 0.
	used := 0
	var bands [32]int
	total := float64(size)
	for i, n := range hist {
		bands[i>>3] += n
		if n != 0 {
			used++
			p := float64(n) / total
			entropy -= p * math.Log2(p)
		}
	}
	code, init, entry := u32(base+4), u32(base+8), u32(base+16)
	out := make([]float64, 0, 132)
	out = append(out, total, math.Round(entropy*1e5)/1e5, float64(used), float64(pe), float64(sections), bit(wide), bit(sub == 2), bit(sub == 3), bit(sub == 1), bit(u32(base+64) != 0), float64(data[base+2]), float64(data[base+3]))
	for _, k := range []int{4, 8, 12, 16, 20, 32} {
		out = append(out, float64(u32(base+k)))
	}
	for _, k := range []int{40, 42, 44, 46, 48, 50} {
		out = append(out, float64(u16(base+k)))
	}
	out = append(out, float64(image), float64(u32(base+60)))
	for i := 0; i < 4; i++ {
		off := base + 72 + i*step
		if wide {
			out = append(out, float64(binary.LittleEndian.Uint64(data[off:])))
		} else {
			out = append(out, float64(u32(off)))
		}
	}
	out = append(out, float64(nDirs))
	for _, mask := range []int{1, 4, 8, 32, 256, 512, 8192} {
		out = append(out, bit(flags&mask != 0))
	}
	for _, mask := range []int{32, 64, 256, 1024, 16384, 32768} {
		out = append(out, bit(dll&mask != 0))
	}
	for _, i := range []int{0, 1, 2, 3, 4, 5, 6, 9, 10, 12, 13, 14} {
		sz := 0
		if i < nDirs {
			sz = u32(base + dirs + 8*i + 4)
		}
		out = append(out, float64(sz))
	}
	out = append(out, float64(code)/total, float64(image)/total, float64(init)/total, float64(entry)/float64(image), float64(largest)/total, float64(virtual)/float64(image), float64(wx), float64(exec), float64(writes))
	for _, v := range names {
		out = append(out, bit(v))
	}
	out = append(out, bit(packed))
	for _, n := range bands {
		out = append(out, float64(n)/total)
	}
	for _, i := range []int{0, 1, 2, 3, 4, 8, 10, 13, 16, 32, 46, 48, 64, 65, 77, 80, 85, 90, 97, 101, 111, 116, 127, 128, 144, 195, 204, 232, 233, 255} {
		out = append(out, float64(hist[i])/total)
	}
	for i, v := range out {
		out[i] = float64(float32(v))
	}
	return out
}
