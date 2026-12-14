package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"sort"
	"strings"
	"time"
)

// Remote state only ever contains opaque IDs. The mapping to a Windows app
// remains on the reporting PC and requires local selection for each program.
type managedSession interface{ SetManaged([]string) error }

type localProgram struct {
	Row                 appReport
	Path, Stamp, Native string
}

func managedID(secret, path, stamp string) string {
	h := hmac.New(sha256.New, []byte(secret))
	h.Write([]byte(strings.ToLower(path)))
	h.Write([]byte{0})
	h.Write([]byte(stamp))
	return hex.EncodeToString(h.Sum(nil)[:16])
}
func managedApplication(app string) bool {
	if !(approval{Application: app}).valid() {
		return false
	}
	_, rest, _ := strings.Cut(strings.TrimPrefix(app, `\device\harddiskvolume`), `\`)
	if strings.HasPrefix(rest, `windows\`) || strings.HasPrefix(rest, `system volume information\`) || strings.Contains(rest, `\windowsapps\`) ||
		strings.Contains(rest, `\.\`) || strings.Contains(rest, `\\`) || strings.Contains(rest, `\..\`) || strings.HasPrefix(rest, `..\`) {
		return false
	}
	name := imageName(app)
	switch name {
	case "net.exe", "netsh.exe", "cmd.exe", "powershell.exe", "pwsh.exe", "msiexec.exe", "wsl.exe", "ssh.exe", "sshd.exe", "mstsc.exe", "rdpclip.exe", "rustdesk.exe", "winlogon.exe", "system.exe", "msmpeng.exe", "lsass.exe", "services.exe", "svchost.exe", "msedgewebview2.exe", "explorer.exe", "anydesk.exe":
		return false
	}
	for _, part := range []string{"netscope", "security", "antivirus", "defender", "firewall", "wireguard", "tailscale", "zerotier", "teamviewer", "crowdstrike", "sentinelone", "vpn", "remote desktop", "malwarebytes", "endpoint protection", "falcon sensor"} {
		if strings.Contains(rest, part) {
			return false
		}
	}
	return true
}

func (d *desktopShield) managedAvailable() bool {
	a := d.app
	a.ops.Lock()
	defer a.ops.Unlock()
	_, ok := d.session.(managedSession)
	return ok && !d.closed
}
func (d *desktopShield) setManaged(apps []string) error {
	a := d.app
	a.ops.Lock()
	defer a.ops.Unlock()
	session, ok := d.session.(managedSession)
	if !ok {
		if len(apps) == 0 {
			return nil
		}
		return errors.New("enable Windows protection on this computer first")
	}
	if len(apps) > 0 && (d.closed || !a.settings().Capture || !a.settings().Programs) {
		return errors.New("monitoring stopped")
	}
	return session.SetManaged(apps)
}

// A fresh TCP snapshot covers long-lived connections. Local log counts
// include short-lived connections and UDP events seen in the last 5 minutes.
// No IP, DNS name, port, command line, path or payload crosses the network.
func (d *desktopShield) devicePrograms(secret string, selected map[string]localProgram, control bool) (map[string]localProgram, string) {
	a := d.app
	cfg := a.settings()
	if !cfg.Programs || !cfg.Capture || d.files == nil || d.snapshot == nil {
		return nil, "no-monitor"
	}
	before := time.Now().UnixMilli()
	snap, err := d.snapshot()
	if err != nil || len(snap.sockets) > 100000 {
		return nil, "no-monitor"
	}
	events, _ := socketEvents(snap, nil, time.Now().UnixMilli())
	a.attributeDesktop(events, true, before)
	inventory := map[string]localProgram{}
	add := func(name, path, stamp string, current, recent int) {
		if !cleanLabel(name, 160) || path == "" || !strings.EqualFold(imageName(path), name) {
			return
		}
		id := managedID(secret, path, stamp)
		item := inventory[id]
		item.Path, item.Stamp = path, stamp
		item.Row.ID, item.Row.Name = id, name
		item.Row.Connections += current
		item.Row.Recent += recent
		inventory[id] = item
	}
	for _, e := range events {
		if e.owner != nil {
			add(e.Program, e.owner.Path, e.owner.Stamp, 1, 0)
		}
	}
	rows, err := a.db.Query(`SELECT e.program,s.location,s.stamp,COUNT(*) FROM events e JOIN desktop_sources s ON s.event_id=e.id
        WHERE e.ts>=? AND e.iface IN ('TCP table','Windows events') AND s.location<>''
        GROUP BY s.image_key,s.stamp ORDER BY MAX(e.ts) DESC LIMIT 256`, before-300000)
	if err != nil {
		return nil, "no-monitor"
	}
	for rows.Next() {
		var name, path, stamp string
		var count int
		if err = rows.Scan(&name, &path, &stamp, &count); err != nil {
			break
		}
		add(name, path, stamp, 0, count)
	}
	rows.Close()
	if err != nil || rows.Err() != nil {
		return nil, "no-monitor"
	}
	// Keep a locally approved file visible while a block prevents activity.
	for id, item := range selected {
		if _, exists := inventory[id]; !exists {
			item.Row.Connections, item.Row.Recent = 0, 0
			inventory[id] = item
		}
	}
	keys := make([]string, 0, len(inventory))
	for id := range inventory {
		keys = append(keys, id)
	}
	sort.Slice(keys, func(i, j int) bool {
		_, ai := selected[keys[i]]
		_, aj := selected[keys[j]]
		if ai != aj {
			return ai
		}
		a, b := inventory[keys[i]].Row, inventory[keys[j]].Row
		if a.Connections != b.Connections {
			return a.Connections > b.Connections
		}
		if a.Recent != b.Recent {
			return a.Recent > b.Recent
		}
		return keys[i] < keys[j]
	})
	status := "ready"
	if len(keys) > appReportLimit {
		for _, k := range keys[appReportLimit:] {
			delete(inventory, k)
		}
		keys = keys[:appReportLimit]
		status = "limited"
	}
	can := control && d.managedAvailable()
	if control && !can {
		status = "no-protection"
	}
	for _, id := range keys {
		item := inventory[id]
		item.Row.Allowed, item.Row.Eligible, item.Row.Paused = false, false, false
		item.Native = ""
		if can && item.Stamp != "" && d.files.identity != nil {
			native, err := d.files.identity(item.Path)
			if err == nil && managedApplication(native) && strings.EqualFold(imageName(native), item.Row.Name) && d.files.stamp(item.Path) == item.Stamp {
				item.Native = native
				item.Row.Eligible = true
				prior, ok := selected[id]
				item.Row.Allowed = ok && prior.Native == native && prior.Stamp == item.Stamp && strings.EqualFold(prior.Path, item.Path)
			}
		}
		inventory[id] = item
	}
	if cfg = a.settings(); !cfg.Programs || !cfg.Capture {
		return nil, "no-monitor"
	}
	return inventory, status
}

func validatePauses(ids []string, apps, approved map[string]localProgram, ops *sourceOps) ([]string, error) {
	if len(ids) > appBlockLimit {
		return nil, errPairDenied
	}
	var targets []string
	seen := map[string]bool{}
	for _, id := range ids {
		app, ok := apps[id]
		chosen, consented := approved[id]
		if !ok || !consented || !isID(id) || !app.Row.Allowed || !app.Row.Eligible || seen[id] || !managedApplication(app.Native) ||
			app.Native != chosen.Native || app.Stamp == "" || app.Stamp != chosen.Stamp || !strings.EqualFold(app.Path, chosen.Path) || ops == nil || ops.identity == nil ||
			ops.stamp(app.Path) != app.Stamp {
			return nil, errPairDenied
		}
		native, err := ops.identity(app.Path)
		if err != nil || native != app.Native {
			return nil, errPairDenied
		}
		seen[id] = true
		targets = append(targets, native)
	}
	slices.Sort(targets)
	return slices.Compact(targets), nil
}
