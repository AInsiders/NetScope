//go:build windows && amd64

package main

import (
	"errors"
	"slices"
	"time"

	"github.com/tailscale/wf"
	"golang.org/x/sys/windows"
)

// Pauses live in their own dynamic WFP session. Removing a pause cannot
// release an automatic threat rule, alter strict mode or grant a new permit.
func managedPlan(apps []string, layer wf.SublayerID) ([]*wf.Rule, error) {
	if len(apps) < 1 || len(apps) > appBlockLimit {
		return nil, errors.New("invalid number of managed apps")
	}
	seen := map[string]bool{}
	rules := make([]*wf.Rule, 0, 4*len(apps))
	for _, app := range apps {
		if seen[app] || !managedApplication(app) {
			return nil, errors.New("app is protected or unavailable")
		}
		seen[app] = true
		for _, spec := range connectionLayers {
			r := &wf.Rule{Name: "NetScope · paired app pause", Layer: spec.id, Sublayer: layer, Weight: 120, Action: wf.ActionBlock,
				Conditions: []*wf.Match{
					{Field: wf.FieldALEAppID, Op: wf.MatchTypeEqual, Value: app},
					{Field: wf.FieldFlags, Op: wf.MatchTypeFlagsNoneSet, Value: wf.ConditionFlagIsLoopback},
				}}
			rules = append(rules, r)
		}
	}
	return rules, nil
}
func openManagedSession(apps []string) (*wf.Session, error) {
	guid, err := windows.GenerateGUID()
	if err != nil {
		return nil, err
	}
	layer := wf.SublayerID(guid)
	rules, err := managedPlan(apps, layer)
	if err != nil {
		return nil, err
	}
	s, err := wf.New(&wf.Options{Name: "NetScope paired applications", Dynamic: true, TransactionStartTimeout: 2 * time.Second})
	if err != nil {
		return nil, err
	}
	committed := false
	defer func() {
		if !committed {
			s.Close()
		}
	}()
	tx, err := s.BeginTransaction()
	if err != nil {
		return nil, err
	}
	defer tx.Abort()
	if err = s.AddSublayer(&wf.Sublayer{ID: layer, Name: "NetScope paired applications", Weight: 79}); err != nil {
		return nil, err
	}
	for _, rule := range rules {
		id, err := windows.GenerateGUID()
		if err != nil {
			return nil, err
		}
		rule.ID = wf.RuleID(id)
		if err = s.AddRule(rule); err != nil {
			return nil, err
		}
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	committed = true
	return s, nil
}
func (w *windowsShield) setManaged(apps []string, now time.Time) error {
	if slices.Equal(w.managedApps, apps) && w.managed != nil {
		w.managedUntil = now.Add(deviceTimeout)
		return nil
	}
	var next *wf.Session
	var err error
	if len(apps) > 0 {
		next, err = openManagedSession(apps)
		if err != nil {
			return err
		}
	}
	if w.managed != nil {
		if err = w.managed.Close(); err != nil {
			if next != nil {
				_ = next.Close()
			}
			return err
		}
	}
	w.managed = next
	w.managedApps = slices.Clone(apps)
	w.managedUntil = now.Add(deviceTimeout)
	return nil
}
