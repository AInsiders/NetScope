package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"net/netip"
	"sort"
	"strings"
	"time"
	"unicode"
)

const maxApprovals = 256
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
	Image       string `json:"image,omitempty"`
}

func (d *desktopShield) items() []allowedItem {
	list := make([]allowedItem, 0, len(d.approved))
	for _, v := range d.approved {
		list = append(list, d.approvalLabel(v))
	}
	sort.Slice(list, func(i, j int) bool {
		return list[i].Title < list[j].Title || list[i].Title == list[j].Title && list[i].ID < list[j].ID
	})
	return list
}
func (d *desktopShield) addApproval(v approval) error {
	if !v.valid() {
		return errors.New("choose a local executable or one specific TCP or UDP connection")
	}
	if _, ok := d.approved[v.id()]; ok {
		return errors.New("already approved")
	}
	next := maps.Clone(d.approved)
	next[v.id()] = v
	return d.commitApprovals(next, "Added an approval for restricted mode")
}
func (d *desktopShield) clearRestrictions() {
	d.state.Strict = false
	d.state.TrialUntil = 0
	d.state.StrictMode = ""
	d.state.Health.Strict = false
}

func (d *desktopShield) strictOff() error {
	if d.session != nil {
		if err := d.session.Restrict("", nil); err != nil {
			d.disconnect("Could not verify release. The protection session was closed.", false)
			return err
		}
	}
	d.clearRestrictions()
	d.app.audit("Released approved-only restrictions")
	d.publish()
	return nil
}
func (d *desktopShield) access(op string) error {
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
		if err := validateApprovals(d.approved, ""); err != nil {
			return err
		}
		items := approvalSet(d.approved, mode)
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
	return errors.New("unsupported approval action")
}
