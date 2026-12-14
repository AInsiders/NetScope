package main

import (
	"github.com/tailscale/wf"
	"net/netip"
	"testing"
)

func TestDynamicWFPConditionsWithoutOSAccess(t *testing.T) {
	g := &windowsGuard{}
	for _, pair := range []struct {
		ip, dir string
		layer   wf.LayerID
		port    wf.FieldID
	}{
		{"192.0.2.94", "inbound", wf.LayerALEAuthRecvAcceptV4, wf.FieldIPLocalPort},
		{"192.0.2.94", "outbound", wf.LayerALEAuthConnectV4, wf.FieldIPRemotePort},
		{"2001:db8::93", "inbound", wf.LayerALEAuthRecvAcceptV6, wf.FieldIPLocalPort},
		{"2001:db8::93", "outbound", wf.LayerALEAuthConnectV6, wf.FieldIPRemotePort},
	} {
		s := scope{netip.MustParseAddr(pair.ip), pair.dir, 443}
		r := g.rule(s, wf.RuleID{})
		if r.Persistent || r.Action != wf.ActionBlock || r.BootTime || r.Layer != pair.layer || len(r.Conditions) != 4 {
			t.Fatal("overbroad WFP rule")
		}
		v := r.Conditions
		if v[0].Field != wf.FieldIPRemoteAddress || v[0].Value != s.Peer || v[1].Value != wf.IPProtoTCP || v[2].Field != pair.port || v[2].Value != s.Port || v[3].Field != wf.FieldFlags || v[3].Op != wf.MatchTypeFlagsNoneSet || v[3].Value != wf.ConditionFlagIsLoopback|wf.ConditionFlagIsReauthorize {
			t.Fatal("automatic scope mismatch")
		}
	}
}
