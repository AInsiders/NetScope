package main

import (
	"context"
	"errors"
	"net/netip"
	"sort"
	"strings"
	"time"
)

// This is a point-in-time estimate for the approvals panel. It cannot
// open the Windows helper, make rules, approve anything or touch learning.
// It reports counts by display name. Only an exact native path can match
// an application approval. Unknown identities never count as a match.
type accessEstimate struct {
	Mode      string      `json:"mode"`
	At        int64       `json:"at"`
	Checked   int         `json:"checked"`
	Matched   int         `json:"matched"`
	Unmatched int         `json:"unmatched"`
	Unknown   int         `json:"unknown"`
	Groups    int         `json:"groups"`
	Apps      []impactRow `json:"apps"`
}
type impactRow struct {
	Program   string `json:"program"`
	Unmatched int    `json:"unmatched"`
	Unknown   int    `json:"unknown"`
}

func (d *desktopShield) preview(ctx context.Context, mode string) (accessEstimate, error) {
	if d == nil || d.snapshot == nil || (mode != "both" && mode != "inbound") {
		return accessEstimate{}, errors.New("choose incoming only or both directions")
	}
	a := d.app
	a.ops.Lock()
	cfg := a.settings()
	if d.closed || d.state.Strict || d.state.Starting || !cfg.Capture {
		a.ops.Unlock()
		return accessEstimate{}, errors.New("preview requires monitoring with approved-only mode off")
	}
	chosen := make([]approval, 0, len(d.approved))
	for _, v := range d.approved {
		if v.valid() {
			chosen = append(chosen, v)
		}
	}
	a.ops.Unlock()
	// Never hold the policy or helper lock while waiting on Windows.
	if err := ctx.Err(); err != nil {
		return accessEstimate{}, err
	}
	s, err := d.snapshot()
	if err != nil {
		return accessEstimate{}, errors.New("Windows could not read the current TCP table")
	}
	if len(s.sockets) > 100000 {
		return accessEstimate{}, errors.New("the TCP table is too large to preview safely")
	}
	now := time.Now().UnixMilli()
	events, _ := socketEvents(s, nil, now)
	if cfg.Programs {
		attributeSockets(events, true, processBaseName)
	}
	result, err := estimateAccess(ctx, mode, now, events, chosen, d.identify)
	if err != nil {
		return accessEstimate{}, err
	}
	if end := a.settings(); !end.Capture || end.Programs != cfg.Programs {
		return accessEstimate{}, errors.New("monitoring changed. Refresh the preview")
	}
	return result, nil
}
func estimateAccess(ctx context.Context, mode string, now int64, events []Event, items []approval, identify func(uint32, string) string) (accessEstimate, error) {
	result := accessEstimate{Mode: mode, At: now, Apps: []impactRow{}}
	byApp := map[string]bool{}
	byEndpoint := map[approval]bool{}
	for _, v := range items {
		if !v.valid() {
			continue
		}
		if v.Application != "" {
			byApp[v.Application] = true
		} else {
			byEndpoint[v] = true
		}
	}
	type owner struct {
		pid  uint32
		name string
	}
	identities := make(map[owner]string)
	groups := map[string]impactRow{}
	for _, e := range events {
		if err := ctx.Err(); err != nil {
			return accessEstimate{}, err
		}
		if e.Transport != "TCP" || e.Direction != "inbound" && e.Direction != "outbound" || mode == "inbound" && e.Direction != "inbound" || e.Port < 1 || e.Port > 65535 {
			continue
		}
		peer, err := netip.ParseAddr(e.Remote)
		if err != nil || peer.Unmap().IsLoopback() || peer.IsUnspecified() {
			continue
		}
		result.Checked++
		if byEndpoint[approval{Address: peer.Unmap(), Direction: e.Direction, Protocol: e.Transport, Port: uint16(e.Port)}] {
			result.Matched++
			continue
		}
		k := owner{e.PID, e.Program}
		path, found := identities[k]
		if !found && len(byApp) > 0 && identify != nil && k.pid > 4 && k.name != "" {
			path = identify(k.pid, k.name)
			if !(approval{Application: path}).valid() || !strings.EqualFold(path[strings.LastIndexByte(path, '\\')+1:], k.name) {
				path = ""
			}
			identities[k] = path
		}
		if byApp[path] {
			result.Matched++
			continue
		}
		key := strings.ToLower(e.Program)
		row := groups[key]
		row.Program = e.Program
		if len(byApp) > 0 && path == "" {
			result.Unknown++
			row.Unknown++
		} else {
			result.Unmatched++
			row.Unmatched++
		}
		groups[key] = row
	}
	for _, row := range groups {
		result.Apps = append(result.Apps, row)
	}
	sort.Slice(result.Apps, func(i, j int) bool {
		a, b := result.Apps[i], result.Apps[j]
		if a.Unmatched != b.Unmatched {
			return a.Unmatched > b.Unmatched
		}
		if a.Unknown != b.Unknown {
			return a.Unknown > b.Unknown
		}
		return a.Program < b.Program
	})
	result.Groups = len(result.Apps)
	if result.Groups > 8 {
		result.Apps = result.Apps[:8]
	}
	return result, nil
}
