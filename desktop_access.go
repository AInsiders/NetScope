package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const maxApprovals = 80
const trialDuration = 30 * time.Second

type approval struct {
	Application string     `json:"application,omitempty"`
	Address     netip.Addr `json:"address,omitempty"`
	Direction   string     `json:"direction,omitempty"`
	Protocol    string     `json:"protocol,omitempty"`
	Port        uint16     `json:"port,omitempty"`
}

func (v approval) id() string {
	data, _ := json.Marshal(v)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:16])
}
func (v approval) valid() bool {
	if v.Application != "" {
		name := v.Application
		if len(name) > 2048 || !strings.HasPrefix(name, `\device\harddiskvolume`) || !strings.HasSuffix(name, ".exe") || strings.ContainsAny(name, ":/*?\"<>|") || strings.Contains(name, `\..\`) || strings.IndexFunc(name, unicode.IsControl) >= 0 {
			return false
		}
		vol, rest, found := strings.Cut(strings.TrimPrefix(name, `\device\harddiskvolume`), `\`)
		if !found || len(vol) < 1 || len(vol) > 6 || len(rest) < 5 || strings.IndexFunc(vol, func(r rune) bool { return r < '0' || r > '9' }) >= 0 {
			return false
		}
		return !v.Address.IsValid() && v.Port == 0 && v.Direction == "" && v.Protocol == ""
	}
	return v.Address.IsValid() && !v.Address.Is4In6() && v.Address.Zone() == "" && !v.Address.IsUnspecified() && !v.Address.IsLoopback() && !v.Address.IsMulticast() &&
		(v.Direction == "inbound" || v.Direction == "outbound") && (v.Protocol == "TCP" || v.Protocol == "UDP") && v.Port > 0
}

type allowedItem struct {
	ID          string `json:"id"`
	Title       string `json:"title"`
	Description string `json:"description"`
	App         bool   `json:"app"`
}

func (d *desktopShield) items() []allowedItem {
	list := make([]allowedItem, 0, len(d.approved))
	for id, v := range d.approved {
		row := allowedItem{ID: id, App: v.Application != ""}
		if row.App {
			row.Title = v.Application[strings.LastIndexByte(v.Application, '\\')+1:]
			row.Description = v.Application
		} else {
			row.Title = v.Address.String()
			row.Description = fmt.Sprintf("%s · %s/%d · all apps", v.Direction, v.Protocol, v.Port)
		}
		list = append(list, row)
	}
	sort.Slice(list, func(i, j int) bool {
		return list[i].Title < list[j].Title || list[i].Title == list[j].Title && list[i].ID < list[j].ID
	})
	return list
}
func (d *desktopShield) selectProgram() error {
	// This dialog returns a local executable name. The selected program is
	// never run. Only a native OS-derived identity can be added as an app.
	if d.chooseProgram == nil {
		return errors.New("Windows file picker unavailable")
	}
	app, err := d.chooseProgram()
	if err != nil || app == "" {
		return err
	}
	d.app.ops.Lock()
	defer d.app.ops.Unlock()
	if d.closed || d.state.Strict || d.state.Starting {
		return errors.New("turn off restrictions before editing approvals")
	}
	return d.addApproval(approval{Application: app})
}
func (d *desktopShield) addApproval(v approval) error {
	if !v.valid() {
		return errors.New("choose a local executable or one specific TCP or UDP connection")
	}
	if _, ok := d.approved[v.id()]; ok {
		return errors.New("already approved")
	}
	if len(d.approved) >= maxApprovals {
		return errors.New("remove an unused approval first")
	}
	d.approved[v.id()] = v
	d.dirty = true
	d.save()
	d.publish()
	d.app.audit("Added an approval for restricted mode")
	return nil
}
func (d *desktopShield) strictOff() error {
	if d.session != nil {
		if err := d.session.Restrict("", nil); err != nil {
			d.disconnect("Could not verify release. The protection session was closed.", false)
			return err
		}
	}
	d.state.Strict = false
	d.state.TrialUntil = 0
	d.state.StrictMode = ""
	d.app.audit("Released approved-only restrictions")
	d.publish()
	return nil
}
func (d *desktopShield) access(op, id string) error {
	a := d.app
	switch op {
	case "release-restrictions":
		return d.strictOff()
	case "keep":
		if !d.state.Strict || d.session == nil || d.state.TrialUntil <= time.Now().UnixMilli() {
			return errors.New("the trial ended. Check your approvals before trying again")
		}
		if err := d.session.Keep(); err != nil {
			_ = d.strictOff()
			return err
		}
		d.state.TrialUntil = 0
		a.audit("Confirmed approved-only restrictions until this session ends")
		d.publish()
		return nil
	case "restrict-inbound", "restrict-both":
		if d.session == nil || d.state.Strict {
			return errors.New("enable automatic protection first and turn off any existing restrictions")
		}
		mode := strings.TrimPrefix(op, "restrict-")
		items := make([]approval, 0, len(d.approved))
		for _, v := range d.approved {
			if !v.valid() {
				return errors.New("remove invalid approvals before applying restrictions")
			}
			if v.Application != "" || v.Direction == "inbound" || mode == "both" {
				items = append(items, v)
			}
		}
		if len(items) == 0 {
			return errors.New("approve at least one matching app or connection first")
		}
		if err := d.session.Restrict(mode, items); err != nil {
			return err
		}
		d.state.Strict = true
		d.state.StrictMode = mode
		d.state.TrialUntil = time.Now().Add(trialDuration).UnixMilli()
		a.audit("Started 30-second approved-only trial · " + mode)
		d.publish()
		return nil
	}
	if d.state.Strict {
		return errors.New("turn off restrictions before editing approvals")
	}
	switch op {
	case "remove-approval":
		if _, ok := d.approved[id]; !ok {
			return errors.New("already removed")
		}
		delete(d.approved, id)
		d.dirty = true
		d.save()
		d.publish()
		a.audit("Removed a restricted-mode approval")
	case "approve-event", "approve-app":
		n, err := strconv.ParseInt(id, 10, 64)
		if err != nil || n < 1 {
			return errors.New("select an observed connection")
		}
		e, err := scanEvent(a.db.QueryRow("SELECT id,"+cols+" FROM events WHERE id=?", n))
		if err != nil || (e.Interface != "Windows events" && e.Interface != "TCP table" && e.Interface != "Windows firewall") {
			return errors.New("choose a connection from this device")
		}
		if ip, parseErr := netip.ParseAddr(e.Remote); parseErr != nil || ip.Unmap().IsLoopback() {
			return errors.New("choose a non-loopback connection")
		}
		if op == "approve-app" {
			if d.identify == nil || e.PID <= 4 || e.Program == "" {
				return errors.New("use Choose app to verify this executable")
			}
			app := d.observedIdentity(e)
			if app == "" {
				return errors.New("that process ended or changed. Use Choose app to verify the executable")
			}
			return d.addApproval(approval{Application: app})
		}
		peer, err := netip.ParseAddr(e.Remote)
		if err != nil || e.Port < 1 || e.Port > 65535 {
			return errors.New("invalid peer or service")
		}
		return d.addApproval(approval{Address: peer.Unmap(), Direction: e.Direction, Protocol: e.Transport, Port: uint16(e.Port)})
	default:
		return errors.New("unsupported approval action")
	}
	return nil
}
