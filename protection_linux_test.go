package main

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
)

func TestTransientSetsWithMockExecutor(t *testing.T) {
	var calls []string
	g := linuxGuard{table: "netscope_test", run: func(v string) error { calls = append(calls, v); return nil }}
	v4 := scope{netip.MustParseAddr("192.0.2.20"), "inbound", 443}
	v6 := scope{netip.MustParseAddr("2001:db8::70"), "outbound", 9443}
	if err := g.SetScope(v4, true); err != nil {
		t.Fatal(err)
	}
	if err := g.SetScope(v6, true); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 2 || strings.Count(calls[0], "flags timeout; timeout 600s") != 4 || strings.Count(calls[0], "ct state new") != 4 || !strings.Contains(calls[0], "input4 { 192.0.2.20 . 443 }") || !strings.Contains(calls[1], "output6 { 2001:db8::70 . 9443 }") {
		t.Fatal("timeout or scope missing")
	}
	if strings.Contains(calls[0], "flush") || strings.Contains(calls[1], "create table") {
		t.Fatal("table lifecycle mismatch")
	}
	if err := g.SetScope(v4, false); err != nil || !strings.Contains(calls[2], "delete element") {
		t.Fatal("element not removed")
	}
	if err := g.Close(); err != nil || calls[3] != "delete table inet netscope_test\n" {
		t.Fatal("cleanup failed")
	}
	g.run = func(string) error { return errors.New("permission failure") }
	if err := g.SetScope(v6, true); err == nil || g.created {
		t.Fatal("permission failure ignored")
	}
}
