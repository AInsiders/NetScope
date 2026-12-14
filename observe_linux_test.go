package main

import "testing"

func TestProcAddresses(t *testing.T) {
	for input, want := range map[string]string{
		"190200C0:01BB":                         "192.0.2.25:443",
		"0100007F:1F90":                         "127.0.0.1:8080",
		"00000000000000000000000001000000:0035": "[::1]:53",
		"B80D0120000000000000000025000000:20FB": "[2001:db8::25]:8443",
		"0000000000000000FFFF0000190200C0:01BB": "192.0.2.25:443",
	} {
		got, ok := procAddress(input)
		if !ok || got.String() != want {
			t.Errorf("parsed %s as %s, expected %s", input, got, want)
		}
	}
	for _, bad := range []string{"", "0100ABCD:1FFFF", "G123:ABC", "00:01", "300A0000"} {
		if _, ok := procAddress(bad); ok {
			t.Fatal("unexpected address", bad)
		}
	}
}
