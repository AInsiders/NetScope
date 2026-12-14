package main

import (
	"errors"
	"fmt"
	"time"

	"github.com/tailscale/wf"
	"golang.org/x/sys/windows"
)

// A WFP dynamic session removes its filters even if the user closes the
// console or the process crashes. Only initial TCP authorizations are affected.
type windowsGuard struct {
	session *wf.Session
	layer   wf.SublayerID
	ids     map[scope]wf.RuleID
}

func openTemporaryFirewall() (temporaryFirewall, error) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return nil, errors.New("Automatic blocking needs Windows administrator rights. Monitoring remains active")
	}
	s, err := wf.New(&wf.Options{Name: "NetScope protection", Description: "Temporary TCP protection for this session", Dynamic: true, TransactionStartTimeout: 3 * time.Second})
	if err != nil {
		return nil, fmt.Errorf("Windows Filtering Platform unavailable: %w", err)
	}
	guid, err := windows.GenerateGUID()
	if err != nil {
		s.Close()
		return nil, err
	}
	layer := wf.SublayerID(guid)
	if err = s.AddSublayer(&wf.Sublayer{ID: layer, Name: "NetScope temporary blocks", Weight: 100}); err != nil {
		s.Close()
		return nil, err
	}
	return &windowsGuard{s, layer, map[scope]wf.RuleID{}}, nil
}
func (w *windowsGuard) Name() string { return "Windows Filtering Platform" }
func (w *windowsGuard) Close() error { return w.session.Close() }

func (w *windowsGuard) rule(target scope, id wf.RuleID) *wf.Rule {
	layer := wf.LayerALEAuthConnectV4
	port := wf.FieldIPRemotePort
	if target.Peer.Is6() {
		layer = wf.LayerALEAuthConnectV6
	}
	if target.Direction == "inbound" {
		layer = wf.LayerALEAuthRecvAcceptV4
		if target.Peer.Is6() {
			layer = wf.LayerALEAuthRecvAcceptV6
		}
		port = wf.FieldIPLocalPort
	}
	return &wf.Rule{ID: id, Name: fmt.Sprintf("NetScope · %s %s TCP/%d", target.Peer, target.Direction, target.Port),
		Layer: layer, Sublayer: w.layer, Weight: 100, Action: wf.ActionBlock,
		Conditions: []*wf.Match{
			{Field: wf.FieldIPRemoteAddress, Op: wf.MatchTypeEqual, Value: target.Peer},
			{Field: wf.FieldIPProtocol, Op: wf.MatchTypeEqual, Value: wf.IPProtoTCP},
			{Field: port, Op: wf.MatchTypeEqual, Value: target.Port},
			{Field: wf.FieldFlags, Op: wf.MatchTypeFlagsNoneSet, Value: wf.ConditionFlagIsLoopback | wf.ConditionFlagIsReauthorize},
		},
	}
}
func (w *windowsGuard) SetScope(target scope, add bool) error {
	id, exists := w.ids[target]
	if exists == add {
		return nil
	}
	if add {
		guid, err := windows.GenerateGUID()
		if err != nil {
			return err
		}
		id = wf.RuleID(guid)
		if err = w.session.AddRule(w.rule(target, id)); err != nil {
			return err
		}
		w.ids[target] = id
	} else {
		if err := w.session.DeleteRule(id); err != nil {
			return err
		}
		delete(w.ids, target)
	}
	return nil
}
