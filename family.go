package main

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
	"netscope/threatdb"
)

const samplePIN = "246810"
const parentTTL = 5 * time.Minute
const maxPinAttempts = 5

type familyWindow struct {
	Days  []int  `json:"days"`
	Start string `json:"start"`
	End   string `json:"end"`
}
type familyPolicy struct {
	WebGuard   bool           `json:"webGuard"`
	Enabled    bool           `json:"enabled"`
	Categories []string       `json:"categories"`
	Allow      []string       `json:"allow"`
	Deny       []string       `json:"deny"`
	Scheduled  bool           `json:"scheduled"`
	Windows    []familyWindow `json:"windows"`
	Version    int64          `json:"version"`
}
type familyState struct {
	Salt, Verifier []byte
	Pair           string
	Failed         int
	LockedUntil    int64
	Policy         familyPolicy
}
type familyControl struct {
	mu           sync.Mutex
	saved        familyState
	groups       []threatdb.Category
	session      string
	expiry       int64
	lastSync     int64
	applied      int64
	syncProblem  bool
	nonces       map[string]int64
	appliedSites string
	sending      sync.Mutex
}
type familyStatus struct {
	WebGuard    bool                `json:"webGuard"`
	WebReady    bool                `json:"webReady"`
	WebCurrent  bool                `json:"webCurrent"`
	WebCount    int                 `json:"webCount"`
	Configured  bool                `json:"configured"`
	Enabled     bool                `json:"enabled"`
	Active      bool                `json:"active"`
	Categories  []threatdb.Category `json:"categories"`
	Version     int64               `json:"version"`
	LockedUntil int64               `json:"lockedUntil"`
	LastSync    int64               `json:"lastSync"`
	Applied     int64               `json:"applied"`
	Problem     bool                `json:"problem"`
	Paired      bool                `json:"paired"`
}
type familyInput struct {
	Action  string       `json:"action"`
	PIN     string       `json:"pin"`
	NewPIN  string       `json:"newPin"`
	Session string       `json:"session"`
	Policy  familyPolicy `json:"policy"`
	Site    string       `json:"site"`
	Day     int          `json:"day"`
	At      string       `json:"at"`
}
type familyResponse struct {
	Session     string       `json:"session"`
	Expiry      int64        `json:"expiry"`
	Policy      familyPolicy `json:"policy"`
	Blocked     bool         `json:"blocked"`
	Explanation string       `json:"explanation"`
}

func defaultFamily() familyPolicy {
	return familyPolicy{WebGuard: true, Categories: []string{}, Allow: []string{}, Deny: []string{}, Windows: []familyWindow{{Days: []int{0, 1, 2, 3, 4}, Start: "21:00", End: "07:00"}}, Version: 1}
}
func (a *App) initFamily() error {
	groups, err := threatdb.OpenCategories()
	if err != nil {
		return err
	}
	f := &a.family
	f.groups = groups
	f.saved.Policy = defaultFamily()
	if !a.opt.Live {
		return nil
	}
	if err = readValue(a.db, "family-v1", &f.saved); err != nil {
		return err
	}
	if len(f.saved.Verifier) != 0 && (len(f.saved.Salt) != 16 || len(f.saved.Verifier) != 32 || len(f.saved.Pair) != 64) {
		return errors.New("invalid family credentials in the local profile")
	}
	_, err = normalizeFamily(f.saved.Policy, groups)
	return err
}
func (a *App) familyStatus() familyStatus {
	f := &a.family
	f.mu.Lock()
	defer f.mu.Unlock()
	now := time.Now()
	p := f.saved.Policy
	plan := a.planSites(p.WebGuard, now)
	return familyStatus{WebGuard: p.WebGuard, WebReady: p.WebGuard && f.appliedSites == plan.Key && f.applied == p.Version && !f.syncProblem && now.UnixMilli()-f.lastSync < 150000, WebCurrent: plan.Listed > 0, WebCount: plan.Listed, Configured: len(f.saved.Verifier) > 0 || !a.opt.Live, Enabled: p.Enabled, Active: p.active(int(now.Weekday()), now.Format("15:04")), Categories: f.groups, Version: p.Version, LockedUntil: f.saved.LockedUntil, LastSync: f.lastSync, Applied: f.applied, Problem: f.syncProblem, Paired: len(f.saved.Pair) > 0 && f.lastSync > 0}
}

func minuteText(v string) bool {
	if len(v) != 5 {
		return false
	}
	t, err := time.Parse("15:04", v)
	return err == nil && v == t.Format("15:04")
}
func (p familyPolicy) active(day int, at string) bool {
	if !p.Enabled {
		return false
	}
	if !p.Scheduled {
		return true
	}
	for _, w := range p.Windows {
		today := slices.Contains(w.Days, day)
		if w.Start < w.End {
			if today && at >= w.Start && at < w.End {
				return true
			}
		} else if today && at >= w.Start || slices.Contains(w.Days, (day+6)%7) && at < w.End {
			return true
		}
	}
	return false
}

func familyDomain(text string) (string, error) {
	name, err := idna.Lookup.ToASCII(strings.ToLower(strings.TrimSuffix(strings.TrimSpace(text), ".")))
	if err != nil || !threatdb.ValidName(name) || len(text) > 1024 || strings.HasSuffix(name, ".localhost") {
		return "", errors.New("enter a website hostname without a URL, path, wildcard or port")
	}
	suffix, _ := publicsuffix.PublicSuffix(name)
	if suffix == name {
		return "", errors.New("a public suffix cannot be a website rule")
	}
	return name, nil
}
func familyNames(raw []string) ([]string, error) {
	if len(raw) > 100 {
		return nil, errors.New("use up to 100 websites per list")
	}
	values := []string{}
	for _, s := range raw {
		if strings.TrimSpace(s) == "" {
			continue
		}
		v, err := familyDomain(s)
		if err != nil {
			return nil, err
		}
		values = append(values, v)
	}
	slices.Sort(values)
	return slices.Compact(values), nil
}
func normalizeFamily(p familyPolicy, groups []threatdb.Category) (familyPolicy, error) {
	var err error
	if p.Allow, err = familyNames(p.Allow); err != nil {
		return p, err
	}
	if p.Deny, err = familyNames(p.Deny); err != nil {
		return p, err
	}
	for _, entry := range p.Deny {
		if slices.Contains(p.Allow, entry) {
			return p, errors.New("remove duplicate sites that appear on both lists")
		}
	}
	if p.Categories == nil {
		p.Categories = []string{}
	}
	slices.Sort(p.Categories)
	p.Categories = slices.Compact(p.Categories)
	for _, key := range p.Categories {
		if !slices.ContainsFunc(groups, func(g threatdb.Category) bool { return key == g.ID }) {
			return p, errors.New("invalid category")
		}
	}
	if p.Enabled && len(p.Categories) == 0 && len(p.Deny) == 0 {
		return p, errors.New("select a category or add a restricted site first")
	}
	if p.Scheduled && len(p.Windows) == 0 || len(p.Windows) > 8 {
		return p, errors.New("choose 1 to 8 time windows")
	}
	for i, w := range p.Windows {
		if !minuteText(w.Start) || !minuteText(w.End) || w.Start == w.End {
			return p, errors.New("choose valid, different start and end times")
		}
		if len(w.Days) < 1 || len(w.Days) > 7 {
			return p, errors.New("select a day for every schedule")
		}
		for _, day := range w.Days {
			if day < 0 || day > 6 {
				return p, errors.New("invalid day")
			}
		}
		slices.Sort(w.Days)
		p.Windows[i].Days = slices.Compact(w.Days)
	}
	if p.Windows == nil {
		p.Windows = []familyWindow{}
	}
	return p, nil
}

func (p familyPolicy) checkSite(host string, day int, at string, groups []threatdb.Category) (bool, string) {
	if !p.Enabled {
		return false, "Family restrictions are off."
	}
	if !p.active(day, at) {
		return false, "This time is outside the selected schedule."
	}
	for _, d := range p.Allow {
		if inDomain(host, d) {
			return false, "An allowed site takes priority over family restrictions."
		}
	}
	for _, d := range p.Deny {
		if inDomain(host, d) {
			return true, "This hostname is on the restricted sites list."
		}
	}
	for _, g := range groups {
		if slices.Contains(p.Categories, g.ID) && g.Contains(host) {
			return true, "Matched the " + strings.ToLower(g.Name) + " category."
		}
	}
	return false, "No family restriction matches this hostname."
}
func randomKey() string {
	var key [32]byte
	rand.Read(key[:])
	return hex.EncodeToString(key[:])
}
func derivePIN(pin string, salt []byte) ([]byte, error) {
	return pbkdf2.Key(sha256.New, pin, salt, 600000, 32)
}
func setPIN(state *familyState, pin string) error {
	if len(pin) < 6 || len(pin) > 12 || strings.Trim(pin, "0123456789") != "" {
		return errors.New("choose a parent PIN of 6 to 12 digits")
	}
	state.Salt = make([]byte, 16)
	rand.Read(state.Salt)
	var err error
	state.Verifier, err = derivePIN(pin, state.Salt)
	if state.Pair == "" {
		state.Pair = randomKey()
	}
	state.LockedUntil, state.Failed = 0, 0
	return err
}
func (f *familyControl) authorized(key string, now int64) bool {
	return f.expiry > now && len(key) == 64 && subtle.ConstantTimeCompare([]byte(key), []byte(f.session)) == 1
}
func (a *App) saveFamily(next familyState) error {
	if a.opt.Live {
		if err := saveValue(a.db, "family-v1", next); err != nil {
			return err
		}
	}
	a.family.saved = next
	return nil
}

// Parent credentials authorize management only. The paired browser receives
// a distinct read-only key, never the parent session or dashboard credential.
func (a *App) familyAction(in familyInput) (familyResponse, error) {
	var resp familyResponse
	f := &a.family
	f.mu.Lock()
	defer f.mu.Unlock()
	next := f.saved
	now := time.Now().UnixMilli()
	if in.Action == "setup" || in.Action == "unlock" {
		if !a.opt.Live {
			if in.Action != "unlock" || in.PIN != samplePIN {
				return resp, errors.New("use the sample code shown for this offline session")
			}
		} else if in.Action == "setup" {
			if len(next.Verifier) != 0 {
				return resp, errors.New("the parent PIN is already set")
			}
			if err := setPIN(&next, in.NewPIN); err != nil {
				return resp, err
			}
			if err := a.saveFamily(next); err != nil {
				return resp, err
			}
			a.audit("Family controls · parent PIN set")
		} else {
			if len(next.Verifier) == 0 {
				return resp, errors.New("set a parent PIN first")
			}
			if next.LockedUntil > now {
				return resp, errors.New("too many attempts. Wait five minutes before trying again")
			}
			actual, err := derivePIN(in.PIN, next.Salt)
			if err != nil {
				return resp, err
			}
			if subtle.ConstantTimeCompare(next.Verifier, actual) != 1 {
				next.Failed++
				if next.Failed >= maxPinAttempts {
					next.Failed = 0
					next.LockedUntil = now + 5*time.Minute.Milliseconds()
				}
				if err = a.saveFamily(next); err != nil {
					return resp, err
				}
				return resp, errors.New("incorrect parent PIN")
			}
			next.Failed, next.LockedUntil = 0, 0
			if err := a.saveFamily(next); err != nil {
				return resp, err
			}
		}
		f.session = randomKey()
		f.expiry = now + parentTTL.Milliseconds()
	} else {
		if !f.authorized(in.Session, now) {
			return resp, errors.New("parent session locked. Unlock with your PIN")
		}
		switch in.Action {
		case "lock":
			f.expiry, f.session = 0, ""
			return resp, nil
		case "pin":
			if !a.opt.Live {
				return resp, errors.New("PIN changes require a private live session")
			}
			if err := setPIN(&next, in.NewPIN); err != nil {
				return resp, err
			}
			if err := a.saveFamily(next); err != nil {
				return resp, err
			}
			a.audit("Family controls · parent PIN changed")
			f.session = randomKey()
		case "test", "save":
			policy, err := normalizeFamily(in.Policy, f.groups)
			if err != nil {
				return resp, err
			}
			if in.Action == "test" {
				host, err := familyDomain(in.Site)
				if err != nil {
					return resp, err
				}
				if !minuteText(in.At) || in.Day < 0 || in.Day > 6 {
					return resp, errors.New("choose a valid test time")
				}
				resp.Blocked, resp.Explanation = policy.checkSite(host, in.Day, in.At, f.groups)
			} else {
				if policy.Version != next.Policy.Version {
					return resp, errors.New("family settings changed. Unlock again to reload")
				}
				policy.Version++
				next.Policy = policy
				if err = a.saveFamily(next); err != nil {
					return resp, err
				}
				a.audit(fmt.Sprintf("Family policy updated · enabled %t · %d categories · %d scheduled windows", policy.Enabled, len(policy.Categories), len(policy.Windows)))
			}
		default:
			return resp, errors.New("invalid family action")
		}
	}
	resp.Session, resp.Expiry, resp.Policy = f.session, f.expiry, f.saved.Policy
	return resp, nil
}
