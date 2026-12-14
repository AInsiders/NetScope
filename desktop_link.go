package main

import (
	"errors"
	"maps"
	"slices"
	"sort"
	"sync"
	"time"
)

type deviceLink struct {
	mu        sync.Mutex
	desktop   *desktopShield
	wake      chan struct{}
	view      pairedView
	problem   string
	ended     bool
	inventory map[string]localProgram
	selected  map[string]localProgram
	paused    map[string]bool
}

func (l *deviceLink) selectApp(id string, on bool) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.view.Accepted || !l.view.Control || l.ended {
		return errPairDenied
	}
	app, ok := l.inventory[id]
	if on {
		if !ok || !app.Row.Eligible || !l.view.Online || !managedApplication(app.Native) {
			return errors.New("this app is unavailable for management")
		}
		if len(l.selected) >= appBlockLimit {
			return errors.New("remove an app before allowing more than 16")
		}
		l.selected[id] = app
	} else {
		delete(l.selected, id)
		if l.paused[id] {
			// A local revocation releases the current set immediately.
			// Other approved rules can be restored on the next heartbeat.
			if err := l.releaseLocked(); err != nil {
				return err
			}
		}
	}
	l.redrawLocked()
	select {
	case l.wake <- struct{}{}:
	default:
	}
	return nil
}
func (l *deviceLink) releaseLocked() error {
	if len(l.paused) == 0 {
		return nil
	}
	if err := l.desktop.setManaged(nil); err != nil {
		l.view.Status = "rule-error"
		l.problem = "Could not confirm release. The helper expires paired rules after a missed heartbeat."
		return err
	}
	clear(l.paused)
	return nil
}
func (l *deviceLink) redrawLocked() {
	rows := make([]appReport, 0, len(l.inventory))
	for key, app := range l.inventory {
		app.Row.Paused = l.paused[key]
		_, chosen := l.selected[key]
		app.Row.Allowed = chosen && app.Row.Eligible
		l.inventory[key] = app
		rows = append(rows, app.Row)
	}
	sort.Slice(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if a.Paused != b.Paused {
			return a.Paused
		}
		if a.Allowed != b.Allowed {
			return a.Allowed
		}
		if a.Connections != b.Connections {
			return a.Connections > b.Connections
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.ID < b.ID
	})
	l.view.Apps = rows
}
func (l *deviceLink) report(seq int64, secret string) deviceReport {
	l.mu.Lock()
	r := deviceReport{Version: deviceProtocol, Sequence: seq, Name: l.view.Name, Platform: "Windows", Control: l.view.Control, Apps: []appReport{}}
	if !l.view.Accepted {
		l.mu.Unlock()
		return r
	}
	selected := maps.Clone(l.selected)
	l.mu.Unlock()
	inventory, status := l.desktop.devicePrograms(secret, selected, r.Control)
	l.mu.Lock()
	defer l.mu.Unlock()
	l.inventory = inventory
	l.view.Status = status
	for id, prior := range selected {
		if status == "no-protection" || status == "no-monitor" {
			if l.paused[id] {
				_ = l.releaseLocked()
			}
			continue
		}
		if row, ok := inventory[id]; !ok || !row.Row.Eligible || row.Native != prior.Native || row.Stamp != prior.Stamp {
			delete(l.selected, id)
			if l.paused[id] {
				_ = l.releaseLocked()
			}
		}
	}
	l.redrawLocked()
	r.Apps = slices.Clone(l.view.Apps)
	r.Status = l.view.Status
	return r
}

func (l *deviceLink) handle(resp deviceReply, now time.Time) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.ended || (!resp.Accepted && l.view.Accepted) {
		return errPairDenied
	}
	l.problem = ""
	l.view.Online, l.view.Last = true, now.UnixMilli()
	if !resp.Accepted {
		return nil
	}
	l.view.Accepted = true
	l.view.Match = ""
	if !l.view.Control && len(resp.Pause) > 0 {
		return errPairDenied
	}
	if len(resp.Pause) > 0 || len(l.paused) > 0 {
		// Ignore a response referring to a program just revoked locally.
		ids := []string{}
		for _, key := range resp.Pause {
			if _, ok := l.selected[key]; ok {
				ids = append(ids, key)
			}
		}
		apps, err := validatePauses(ids, l.inventory, l.selected, l.desktop.files)
		if err == nil {
			err = l.desktop.setManaged(apps)
		}
		if err != nil {
			_ = l.releaseLocked()
			l.problem = "Windows could not verify or apply the requested block. Review protection and local app permissions."
			l.view.Status = "rule-error"
			clear(l.selected)
		} else {
			clear(l.paused)
			for _, key := range ids {
				l.paused[key] = true
			}
		}
		l.redrawLocked()
	}
	return nil
}

func (l *deviceLink) stop(permanent bool) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.view.Online = false
	if permanent {
		l.ended = true
	}
	_ = l.releaseLocked()
	l.redrawLocked()
}
