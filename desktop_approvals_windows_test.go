//go:build windows && amd64

package main

import (
	"errors"
	"github.com/tailscale/wf"
	"net/netip"
	"slices"
	"testing"
)

// A recorder rather than a real WFP session. No Windows policy changes.
type permitRecorder struct {
	add                    []*wf.Rule
	removed                []wf.RuleID
	failInsert, failDelete bool
}

func (r *permitRecorder) AddRule(v *wf.Rule) error {
	if r.failInsert || len(r.removed) > 0 {
		return errors.New("insert rejected")
	}
	r.add = append(r.add, v)
	return nil
}
func (r *permitRecorder) DeleteRule(id wf.RuleID) error {
	if r.failDelete {
		return errors.New("delete rejected")
	}
	r.removed = append(r.removed, id)
	return nil
}

func TestApprovalWindowsPermitSwap(t *testing.T) {
	items := []approval{
		{Application: sampleOwner},
		{Address: netip.MustParseAddr("192.168.2.45"), Direction: "inbound", Protocol: "UDP", Port: 3345},
		{Address: netip.MustParseAddr("2001:db8::2"), Direction: "outbound", Protocol: "TCP", Port: 443},
	}
	previous := []wf.RuleID{{Data1: 1}, {Data1: 2}}
	layer := wf.SublayerID{Data1: 99}
	for _, mode := range []string{"both", "inbound"} {
		rules, err := restrictedRules(mode, items, layer)
		if err != nil {
			t.Fatal(err)
		}
		log := &permitRecorder{}
		next, err := swapPermits(log, previous, rules)
		expected := 6
		if mode == "inbound" {
			expected = 3
		}
		if err != nil || !slices.Equal(previous, log.removed) || len(next) != expected || len(log.add) != expected {
			t.Fatal(mode, len(next), log.removed, err)
		}
		seen := map[wf.LayerID]bool{}
		inbound, outbound := false, false
		for i, r := range log.add {
			if r.Sublayer != layer || r.Action != wf.ActionPermit || r.ID != next[i] || slices.Contains(previous, r.ID) || slices.Contains(next[:i], r.ID) {
				t.Fatal("replaced wrong rule", r)
			}
			c := r.Conditions
			switch len(c) {
			case 1:
				if c[0].Field != wf.FieldALEAppID || c[0].Value != sampleOwner || c[0].Op != wf.MatchTypeEqual || seen[r.Layer] {
					t.Fatal("wrong application match", r)
				}
				if mode == "inbound" && r.Layer != wf.LayerALEAuthRecvAcceptV4 && r.Layer != wf.LayerALEAuthRecvAcceptV6 {
					t.Fatal("unexpected outbound permit")
				}
				seen[r.Layer] = true
			case 3:
				if c[0].Field != wf.FieldIPRemoteAddress || c[1].Field != wf.FieldIPProtocol || c[0].Op != wf.MatchTypeEqual || c[1].Op != wf.MatchTypeEqual || c[2].Op != wf.MatchTypeEqual {
					t.Fatal("incomplete connection match", r)
				}
				switch r.Layer {
				case wf.LayerALEAuthRecvAcceptV4:
					inbound = c[0].Value == items[1].Address && c[1].Value == wf.IPProtoUDP && c[2].Field == wf.FieldIPLocalPort && c[2].Value == items[1].Port
				case wf.LayerALEAuthConnectV6:
					outbound = c[0].Value == items[2].Address && c[1].Value == wf.IPProtoTCP && c[2].Field == wf.FieldIPRemotePort && c[2].Value == items[2].Port
				default:
					t.Fatal("unexpected address family or direction")
				}
			default:
				t.Fatal("default block touched", r)
			}
		}
		if len(seen) != len(rules)-len(next) || !inbound || outbound != (mode == "both") {
			t.Fatal(mode, "incomplete rules", seen, inbound, outbound)
		}
		for _, failed := range []*permitRecorder{{failInsert: true}, {failDelete: true}} {
			if got, err := swapPermits(failed, previous, rules); err == nil || got != nil || len(failed.removed) > 0 {
				t.Fatal("partial result on failure", err)
			}
		}
	}
}
