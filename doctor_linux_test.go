package main

import "testing"

func TestSystemCapabilities(t *testing.T) {
	for v, want := range map[string]uint64{"CapEff:\t0000000000003000\n": 12288, "CapBnd:\tfff\nCapEff:\t1000\n": 4096, "CapInh: fff": 0, "CapEff: invalid": 0, "CapEff: 10000000000000000": 0} {
		if got := effectiveBits(v); got != want {
			t.Fatal(v, got, want)
		}
	}
}
