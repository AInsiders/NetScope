package home

import (
	"encoding/binary"
	"testing"
)

func TestWindowsIPHelperNeighbors(t *testing.T) {
	b := make([]byte, 4+3*24)
	put := binary.LittleEndian.PutUint32
	put(b, 3)
	for i := 0; i < 3; i++ {
		row := b[4+i*24:]
		put(row, 12)
		put(row[4:], 6)
		copy(row[8:], []byte{0, 1, 2, 3, 4, byte(i)})
		copy(row[16:], []byte{192, 168, 12, byte(1 + i)})
		put(row[20:], uint32(i+2))
	}
	result := windowsRows(b)
	if len(result) != 2 || result[0].ip != "192.168.12.2" || result[1].mac != "00:01:02:03:04:02" || result[0].index != 12 {
		t.Fatal(result)
	}
	for _, n := range []int{0, 1, 3, 20, 47, len(b) - 1} {
		if len(windowsRows(b[:n])) > 0 {
			t.Fatal("short table accepted")
		}
	}
}
