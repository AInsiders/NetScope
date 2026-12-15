package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"netscope/threatdb"

	"github.com/oschwald/maxminddb-golang/v2"
)

type Options struct {
	Home                                                                       bool
	Autopilot, Release                                                         bool
	WatchDir                                                                   string
	Live, Firewall, Observe                                                    bool
	Interface, IDSLog, Snort, SnortConfig, SnortRules, GeoFile, FeedFile, Pcap string
	Location                                                                   *Place
	ExtraLocal                                                                 []netip.Addr
	Protected                                                                  []netip.Prefix
	Port                                                                       int
}
type Settings struct {
	AppChecks   bool   `json:"appChecks"`
	Intel       bool   `json:"intel"`
	Refresh     bool   `json:"refresh"`
	Downloads   bool   `json:"downloads"`
	Programs    bool   `json:"programs"`
	Feedback    bool   `json:"feedback"`
	Capture     bool   `json:"capture"`
	AI          bool   `json:"ai"`
	AutoBlock   bool   `json:"autoBlock"`
	IDS         bool   `json:"ids"`
	Learning    bool   `json:"learning"`
	Phishing    bool   `json:"phishing"`
	DNS         bool   `json:"dns"`
	Sensitivity string `json:"sensitivity"`
	Retention   int    `json:"retention"`
}
type Status struct {
	State   string `json:"state"`
	Message string `json:"message"`
}
type System struct {
	Desktop          *desktopState `json:"desktop,omitempty"`
	NewDevices       int           `json:"newDevices"`
	Autopilot        bool          `json:"autopilot"`
	GuardIssue       string        `json:"guardIssue"`
	Protection       string        `json:"protection"`
	StartupProtected int           `json:"startupProtected"`
	Watch            Status        `json:"watch"`
	Checked          uint64        `json:"checked"`
	SkippedFiles     uint64        `json:"skippedFiles"`
	FeedStatus       Status        `json:"feedStatus"`
	FeedTime         int64         `json:"feedTime"`
	FeedFresh        bool          `json:"feedFresh"`
	Blacklist        int           `json:"blacklist"`
	Whitelist        int           `json:"whitelist"`
	ActiveAuto       int           `json:"activeAuto"`
	CanChooseLog     bool          `json:"canChooseLog"`
	Passive          bool          `json:"passive"`
	Demo             bool          `json:"demo"`
	Replay           bool          `json:"replay"`
	Host             string        `json:"host"`
	OS               string        `json:"os"`
	IPs              []string      `json:"ips"`
	Interface        string        `json:"iface"`
	Start            int64         `json:"start"`
	Config           Settings      `json:"config"`
	Capture          Status        `json:"capture"`
	IDS              Status        `json:"ids"`
	IDSInput         string        `json:"idsInput"`
	Firewall         bool          `json:"firewall"`
	FirewallName     string        `json:"firewallName"`
	Protected        []string      `json:"protected"`
	StorageError     string        `json:"storageError"`
	LastRuleError    string        `json:"lastRuleError"`
	Home             *Place        `json:"home"`
	Geo              bool          `json:"geo"`
	Peers            int           `json:"peers"`
	Services         int           `json:"services"`
	Samples          int64         `json:"samples"`
	Reviews          int64         `json:"reviews"`
	Blocked          int           `json:"blocked"`
	Trusted          int           `json:"trusted"`
	Indicators       int           `json:"indicators"`
	Dropped          uint64        `json:"dropped"`
	Invalid          uint64        `json:"invalid"`
}

type App struct {
	desktop               *desktopShield
	lan                   homeState
	family                familyControl
	library               *threatdb.Library
	network               atomic.Pointer[threatdb.Network]
	decisions             map[string]Decision
	guard                 temporaryFirewall
	queued                map[string]blockRequest
	temporary             map[string]lease
	pinned                map[netip.Addr]bool
	exempt                map[string]int64
	revision              uint64
	recentBlocks          []int64
	checked, skippedFiles atomic.Uint64
	refreshNow            chan struct{}
	picking               atomic.Bool
	opt                   Options
	db                    *sql.DB
	geo                   *maxminddb.Reader
	feed                  map[string]bool
	mu                    sync.RWMutex
	ops                   sync.Mutex
	sys                   System
	locals                map[netip.Addr]bool
	model                 *Model
	rules                 map[string]Rule
	labels                map[string]Label
	errors                atomic.Value
	dropped, invalid      atomic.Uint64
	firewall              Firewall
	candidates            map[string]int64
	blocks                chan string
}

func newApp(db *sql.DB, opt Options) (*App, error) {
	lib, err := threatdb.Open()
	if err != nil {
		return nil, fmt.Errorf("cannot verify local threat database: %w", err)
	}
	a := &App{db: db, opt: opt, library: lib, decisions: map[string]Decision{}, queued: map[string]blockRequest{}, temporary: map[string]lease{}, pinned: map[netip.Addr]bool{}, exempt: map[string]int64{}, refreshNow: make(chan struct{}, 1), feed: map[string]bool{}, model: newModel(), rules: map[string]Rule{}, labels: map[string]Label{},
		locals: map[netip.Addr]bool{}, candidates: map[string]int64{}, blocks: make(chan string, 64)}
	a.network.Store(lib.Offline)
	demo := !opt.Live && opt.Pcap == ""
	host := "Offline capture"
	if opt.Live {
		host, _ = os.Hostname()
	}
	s := System{Autopilot: opt.Autopilot, Watch: Status{"idle", "Download checks are off."}, FeedStatus: Status{"offline", "Using the preloaded network lists."}, Passive: opt.Observe, Host: host, OS: map[string]string{"windows": "Windows", "linux": "Linux"}[runtime.GOOS],
		Demo: demo, Replay: opt.Pcap != "", Interface: opt.Interface, Start: time.Now().UnixMilli(), Home: opt.Location,
		Geo: opt.GeoFile != "", Capture: Status{"starting", "Opening packet capture…"}, IDS: Status{"idle", "Import a log or configure a Snort or Suricata source."}}
	s.Protected = []string{}
	for _, p := range opt.Protected {
		s.Protected = append(s.Protected, p.String())
	}
	if s.Replay {
		s.Interface = "PCAP"
		s.Capture = Status{"starting", "Opening the local capture file…"}
	}
	if s.Passive {
		s.Capture = Status{"starting", "Opening read-only adapter statistics…"}
	}
	if s.Interface == "" {
		s.Interface = "All interfaces"
	}
	s.Config = Settings{Intel: true, Refresh: opt.Autopilot, Downloads: opt.Autopilot || opt.WatchDir != "", Programs: runtime.GOOS == "windows" && !demo && !s.Replay, Feedback: true, Capture: true, AI: true, Learning: true, Phishing: true, IDS: opt.IDSLog != "" || opt.SnortConfig != "", DNS: true, Sensitivity: "balanced", Retention: 7}
	s.CanChooseLog = nativeLogPicker != nil && opt.Observe && opt.Live && !opt.Firewall && opt.IDSLog == "" && opt.SnortConfig == ""
	if opt.IDSLog != "" {
		s.IDSInput = opt.IDSLog
	}
	if opt.SnortConfig != "" {
		s.IDSInput = "Snort 3 · " + opt.SnortConfig
		if s.Replay {
			s.IDS = Status{"waiting", "Waiting for packet replay to finish."}
		}
	}
	if demo {
		s.Config.IDS = true
		s.Config.AutoBlock = true
		s.Host = "Workstation-01"
		s.OS = "Linux"
		s.Interface = "eth0"
		s.Geo = true
		s.Home = &Place{"US", "Chicago", 41.88, -87.63}
		s.Capture = Status{"running", "Simulated inbound and outbound traffic."}
		s.IDS = Status{"running", "Sample Snort 3 alerts."}
		s.IDSInput = "Simulated Snort 3"
		a.locals[netip.MustParseAddr(demoIP)] = true
	} else if s.Replay {
		for _, ip := range opt.ExtraLocal {
			a.locals[ip.Unmap()] = true
		}
	} else {
		a.locals = localAddrs(opt.ExtraLocal)
	}
	initialized := false
	defer func() {
		if !initialized && a.guard != nil {
			a.guard.Close()
		}
		if !initialized && a.geo != nil {
			a.geo.Close()
		}
	}()
	if opt.GeoFile != "" {
		geo, err := maxminddb.Open(opt.GeoFile)
		if err != nil {
			return nil, err
		}
		a.geo = geo
	}
	if opt.FeedFile != "" {
		data, err := os.ReadFile(opt.FeedFile)
		if err != nil {
			return nil, err
		}
		for _, line := range strings.Split(string(data), "\n") {
			v, _, _ := strings.Cut(line, "#")
			v = strings.ToLower(strings.TrimSpace(v))
			if v == "" {
				continue
			}
			if ip, e := netip.ParseAddr(v); e == nil {
				v = ip.Unmap().String()
			} else if !validDomain(v) {
				return nil, fmt.Errorf("invalid indicator %q", v)
			}
			a.feed[v] = true
		}
		s.Indicators = len(a.feed)
	}
	if demo {
		s.Firewall = true
		s.FirewallName = "Simulation"
	} else if opt.Firewall && opt.Live {
		fw, err := hostFirewall()
		if err != nil && !opt.Autopilot {
			return nil, err
		}
		if fw != nil {
			a.firewall = fw
			s.Firewall = true
			s.FirewallName = fw.Name()
		} else {
			s.FirewallName = "Manual controls unavailable"
		}
	} else {
		s.FirewallName = "Read only"
	}
	if err := readValue(db, "settings", &s.Config); err != nil {
		return nil, err
	}
	if !demo {
		s.Config.AutoBlock = false
	}
	s.Config.Refresh = opt.Live && opt.Autopilot
	s.Config.Downloads = opt.Live && (opt.Autopilot || opt.WatchDir != "")
	if opt.Live {
		if opt.Autopilot {
			if err := readValue(db, "refresh", &s.Config.Refresh); err != nil {
				return nil, err
			}
			if err := readValue(db, "downloads", &s.Config.Downloads); err != nil {
				return nil, err
			}
		}
		if opt.WatchDir != "" {
			s.Config.Downloads = true
		}
	}
	if demo {
		s.Protection = "Simulation"
	}
	if opt.Live && opt.Firewall && !opt.Release {
		if err := a.prepareGuard(&s); err != nil {
			return nil, err
		}
		if s.GuardIssue != "" && opt.Autopilot {
			s.Firewall = false
			s.FirewallName = "Read only"
		}
	}
	if opt.Live {
		a.loadFeeds(&s)
	}
	if s.IDSInput != "" && !s.Config.IDS {
		s.IDS = Status{"paused", "IDS input is off."}
	}
	if !demo && s.IDSInput == "" {
		s.Config.IDS = false
	}
	if !s.Config.Capture {
		s.Capture = Status{"paused", "Capture is off."}
	}
	if err := readValue(db, "model", a.model); err != nil {
		return nil, err
	}
	a.sys = s
	rows, err := db.Query("SELECT ip,action,reason,created,source FROM rules")
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var r Rule
		if err = rows.Scan(&r.IP, &r.Action, &r.Reason, &r.Created, &r.Source); err != nil {
			rows.Close()
			return nil, err
		}
		a.rules[r.IP] = r
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	rows, err = db.Query("SELECT key,choice,ts FROM labels")
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var l Label
		if err = rows.Scan(&l.Key, &l.Choice, &l.TS); err != nil {
			rows.Close()
			return nil, err
		}
		a.labels[l.Key] = l
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	if err = a.initFamily(); err != nil {
		return nil, err
	}
	if err = a.initHome(); err != nil {
		return nil, err
	}
	if err = a.loadDecisions(); err != nil {
		return nil, err
	}
	initialized = true
	return a, nil
}
func (a *App) system() System {
	a.mu.RLock()
	defer a.mu.RUnlock()
	s := a.sys
	s.IPs = []string{}
	for ip := range a.locals {
		if !ip.IsLoopback() && !ip.IsLinkLocalUnicast() {
			s.IPs = append(s.IPs, ip.String())
		}
	}
	sort.Strings(s.IPs)
	s.Samples = a.model.Samples
	s.Peers = len(a.model.Peers)
	s.Services = len(a.model.Services)
	s.Reviews = a.model.Reviews
	for _, r := range a.rules {
		if r.Action == "block" {
			s.Blocked++
		} else {
			s.Trusted++
		}
	}
	for _, d := range a.decisions {
		if d.Choice == "threat" {
			s.Blacklist++
		} else {
			s.Whitelist++
		}
	}
	s.ActiveAuto = len(a.temporary)
	if s.Desktop != nil {
		s.ActiveAuto = len(s.Desktop.Active)
		s.Blocked = s.ActiveAuto
	}
	n := a.network.Load()
	s.FeedTime = n.Updated.UnixMilli()
	s.FeedFresh = a.currentList(n, time.Now())
	s.Checked = a.checked.Load()
	s.SkippedFiles = a.skippedFiles.Load()
	s.Dropped = a.dropped.Load()
	s.Invalid = a.invalid.Load()
	if e := a.errors.Load(); e != nil {
		s.StorageError = e.(string)
	}
	return s
}
func (a *App) settings() Settings {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.sys.Config
}
func (a *App) updateSettings(patch []byte) error {
	a.ops.Lock()
	defer a.ops.Unlock()
	s := a.settings()
	patch = bytes.TrimSpace(patch)
	if !json.Valid(patch) || len(patch) == 0 || patch[0] != '{' {
		return errors.New("invalid settings object")
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(patch, &raw); err != nil {
		return errors.New("invalid settings object")
	}
	for _, v := range raw {
		if string(v) == "null" {
			return errors.New("missing setting value")
		}
	}
	dec := json.NewDecoder(bytes.NewReader(patch))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return errors.New("invalid setting")
	}
	if s.Sensitivity != "low" && s.Sensitivity != "balanced" && s.Sensitivity != "high" {
		return errors.New("invalid sensitivity")
	}
	if s.Retention < 1 || s.Retention > 30 {
		return errors.New("retention must be 1–30 days")
	}
	sys := a.system()
	if sys.Replay && s.Capture != sys.Config.Capture {
		return errors.New("capture controls are unavailable during offline replay")
	}
	if sys.Replay && s.IDS != sys.Config.IDS {
		return errors.New("an offline Snort analysis can only be run once per replay")
	}
	if (s.Downloads || s.Refresh) && !a.opt.Live {
		return errors.New("local file and update services require a live session")
	}
	if a.desktop != nil {
		// The desktop accepts only the exact field names exposed in Settings.
		// JSON field matching by itself is case-insensitive.
		for k := range raw {
			switch k {
			case "appChecks", "intel", "refresh", "programs", "feedback", "capture", "ai", "ids", "learning", "sensitivity", "dns":
			default:
				return errors.New("setting is unavailable in this desktop session")
			}
		}
		if (!s.Capture || !s.Programs) && (a.desktop.session != nil || a.desktop.state.Starting) {
			return errors.New("turn off protection before pausing monitoring or application identification")
		}
	}
	if s.AppChecks && !sys.Config.AppChecks && (a.desktop == nil || !appCheckEnabled(s)) {
		return errors.New("enable monitoring, app identification, AI and database matching before automatic app checks")
	}
	if s.Refresh && !a.opt.Autopilot && a.desktop == nil {
		return errors.New("online list updates require Protection mode")
	}
	if s.AutoBlock && sys.Protection == "" {
		return errors.New("start NetScope Protection with the required OS permissions for automatic blocking")
	}
	if s.IDS && sys.IDSInput == "" {
		return errors.New("no IDS log or Snort configuration is connected")
	}
	if err := a.saveSettings(s, raw); err != nil {
		return err
	}
	a.mu.Lock()
	old := a.sys.Config
	a.sys.Config = s
	a.model.learnChoices(old, s, time.Now())
	if old.Capture != s.Capture || old.AI != s.AI || old.Programs != s.Programs || old.Learning != s.Learning {
		a.model.clearWindows()
	}
	if s.Capture != old.Capture {
		if !s.Capture {
			a.sys.Capture = Status{"paused", "Monitoring is paused."}
		} else if sys.Demo {
			a.sys.Capture = Status{"running", "Simulated inbound and outbound traffic."}
		} else if sys.Passive {
			a.sys.Capture = Status{"starting", "Opening Windows network statistics…"}
		} else {
			a.sys.Capture = Status{"starting", "Opening packet capture…"}
		}
	}
	if s.IDS != old.IDS {
		if !s.IDS {
			a.sys.IDS = Status{"paused", "IDS input is off."}
		} else if sys.Demo {
			a.sys.IDS = Status{"running", "Sample Snort 3 alerts."}
		} else {
			a.sys.IDS = Status{"starting", "Connecting to the IDS…"}
		}
	}
	a.invalidateCandidates()
	var release []string
	if old.AutoBlock && !s.AutoBlock {
		for ip := range a.temporary {
			release = append(release, ip)
		}
	}
	if !s.Downloads {
		a.sys.Watch = Status{"idle", "Download checks are off."}
	}
	a.mu.Unlock()
	if a.desktop != nil && (appCheckEnabled(old) != appCheckEnabled(s) || old.Sensitivity != s.Sensitivity) {
		a.desktop.clearAppJobs()
	}
	for _, ip := range release {
		a.releaseAuto(ip, "Automatic protection paused")
	}
	if !old.Refresh && s.Refresh {
		a.requestRefresh()
	}
	if err := a.persistModel(); err != nil {
		return err
	}
	if d := a.desktop; d != nil {
		if _, ok := raw["refresh"]; ok {
			d.feedChoice = true
		}
		if !s.Capture {
			d.context.Store(nil)
		} else if !s.DNS && old.DNS {
			if prior := d.context.Load(); prior != nil {
				redacted := *prior
				redacted.Names = nil
				d.context.Store(&redacted)
			}
		}
		clear(d.first)
		d.reconcile(time.Now().UnixMilli())
		d.dirty = true
		d.save()
		d.publish()
	}
	a.audit("Updated settings · " + string(patch))
	if s.Retention < old.Retention {
		return a.purge()
	}
	return nil
}
func (a *App) storageError(err error) {
	log.Printf("Storage error: %v", err)
	a.errors.Store("Data could not be saved. Check the local log and available disk space.")
}
func (a *App) persistModel() error {
	a.mu.RLock()
	defer a.mu.RUnlock()
	b, err := json.Marshal(a.model)
	if err == nil {
		_, err = a.db.Exec("INSERT OR REPLACE INTO prefs VALUES ('model',?)", b)
	}
	return err
}
func (a *App) purge() error {
	s := a.settings()
	before := time.Now().AddDate(0, 0, -s.Retention).UnixMilli()
	for _, query := range []string{"DELETE FROM events WHERE ts<?", "DELETE FROM audit WHERE ts<?", "DELETE FROM counters WHERE ts<?"} {
		if _, err := a.db.Exec(query, before); err != nil {
			return err
		}
	}
	a.mu.Lock()
	a.model.prune(before)
	a.mu.Unlock()
	return a.persistModel()
}

func (a *App) lookup(e *Event) {
	if a.geo == nil || e.Country != "" {
		return
	}
	ip, err := netip.ParseAddr(e.Remote)
	if err != nil {
		return
	}
	var place struct {
		City struct {
			Names map[string]string `maxminddb:"names"`
		} `maxminddb:"city"`
		Country struct {
			Code string `maxminddb:"iso_code"`
		} `maxminddb:"country"`
		Location struct {
			Lat float64 `maxminddb:"latitude"`
			Lon float64 `maxminddb:"longitude"`
		} `maxminddb:"location"`
	}
	if err = a.geo.Lookup(ip).Decode(&place); err == nil {
		e.Place = Place{place.Country.Code, place.City.Names["en"], place.Location.Lat, place.Location.Lon}
	}
}

// Live sources pass actionable=true. Imports and PCAP replay never invoke the firewall.
func (a *App) ingest(events []Event, actionable bool) error {
	if len(events) == 0 {
		return nil
	}
	if a.desktop != nil {
		a.desktop.describeConnections(events)
	}
	var blocks []blockRequest
	for i := range events {
		e := &events[i]
		e.derive()
		if e.Domain != "" {
			e.Domain = strings.TrimSuffix(strings.ToLower(e.Domain), ".")
		}
		a.lookup(e)
		a.mu.Lock()
		s := a.sys.Config
		rule := a.rules[e.Remote].Action
		_, leased := a.temporary[e.Remote]
		if leased {
			current, ok := serviceScope(*e)
			if !ok || a.temporary[e.Remote].scope != current {
				rule = ""
			}
		}
		if a.desktop != nil && e.Facts != nil && e.Facts.Area == "device" {
			a.mu.Unlock()
			continue
		}
		packet := e.Origin == "Capture" || e.Origin == "Socket"
		originalCritical := e.Severity == "critical" && (e.Origin == "Snort" || e.Origin == "Suricata")
		sig := a.inspect(e, packet)
		d := a.decisionFor(*e)
		e.List = d.Choice
		switch {
		case d.Choice == "safe" || rule == "trust":
			sig = blockSignal{}
			if d.Choice == "safe" && (e.Severity != "" || e.Verdict == "blocked") {
				e.Review = "safe"
			}
			if d.Choice == "safe" && e.Remote != "" && a.localEndpoint(*e) {
				a.exempt[e.Remote] = time.Now().Add(blockDuration).UnixMilli()
			}
		case d.Choice == "threat":
			if e.Severity == "" {
				e.Origin = "Indicators"
				mark(e, 99, "Blacklisted by you", "A saved blacklist decision matches this activity. "+d.Reason)
			}
			if e.Severity != "" {
				e.Review = "threat"
			}
			if !strings.HasPrefix(d.Key, "domain ") || e.Direction == "outbound" {
				sig = blockSignal{d.Key, "Blacklist · " + d.Key, true}
			}
		case packet && s.AI && rule != "block" && e.Severity == "":
			origin := e.Origin
			a.model.assess(e, s, "")
			if e.Origin == "Capture" {
				e.Origin = origin
			}
		}
		if rule == "block" && (a.sys.Demo || a.sys.Firewall || leased) {
			if a.sys.Demo {
				e.Verdict = "blocked"
			} else if packet {
				e.Verdict = "matched"
			}
			if e.Severity == "" {
				e.Origin = "Firewall"
				e.Title = "Block rule match"
				e.Detail = "A managed rule applies to this peer. The monitor can see packets before filtering."
			}
		}
		if a.desktop != nil && packet {
			a.desktop.groupAlert(e)
		}
		if s.AI {
			a.model.recommend(e)
		}
		if a.desktop == nil && actionable && s.AutoBlock && rule == "" && d.Choice != "safe" && e.Match != "test" && a.localEndpoint(*e) {
			if sig.key == "" && originalCritical {
				sig = blockSignal{"ids " + e.Origin + " " + e.Signature, "Repeated critical " + e.Origin + " alerts", false}
			}
			if req, ok := a.consider(*e, sig); ok {
				blocks = append(blocks, req)
			}
		}
		a.mu.Unlock()
	}
	if err := a.saveAssessed(events); err != nil {
		return err
	}
	for _, req := range blocks {
		a.enqueue(req)
	}
	return nil
}

// Called while holding a.mu. A private address in an IDS event may suggest
// direction for display, but can't establish that this computer is an endpoint.
func (a *App) localEndpoint(e Event) bool {
	local := e.Dst
	if e.Direction == "outbound" {
		local = e.Src
	}
	ip, err := netip.ParseAddr(local)
	return err == nil && a.locals[ip.Unmap()]
}

var excludedAutoRanges = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("100::/64"), netip.MustParsePrefix("fec0::/10"),
}

func publicCandidate(ip netip.Addr) bool {
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.Zone() != "" {
		return false
	}
	for _, p := range excludedAutoRanges {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}
func autoCandidate(e Event, listed bool) bool {
	ip, err := netip.ParseAddr(e.Remote)
	age := time.Now().UnixMilli() - e.TS
	dns := func(port int) bool { return port == 53 || port == 853 || port == 5353 }
	if err != nil || !publicCandidate(ip.Unmap()) || dns(e.Port) || dns(e.SPort) || dns(e.DPort) ||
		(e.Direction != "inbound" && e.Direction != "outbound") || age < -5000 || age > 120000 || e.TimeInferred {
		return false
	}
	if listed {
		return true
	}
	if e.Transport != "TCP" || e.Severity != "critical" {
		return false
	}
	return e.Origin == "Snort" || e.Origin == "Suricata" || (e.Origin == "AI" && e.Title == "Previously confirmed threat")
}

func (a *App) maintenance(ctx context.Context) {
	expire := time.NewTicker(time.Second)
	defer expire.Stop()
	save := time.NewTicker(time.Minute)
	defer save.Stop()
	purge := time.NewTicker(time.Hour)
	defer purge.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-save.C:
			if err := a.persistModel(); err != nil {
				a.storageError(err)
			}
			if a.opt.Live {
				local := localAddrs(a.opt.ExtraLocal)
				a.mu.Lock()
				a.locals = local
				a.mu.Unlock()
			}
		case <-purge.C:
			if err := a.purge(); err != nil {
				a.storageError(err)
			}
		case <-expire.C:
			a.expireAuto(time.Now().UnixMilli(), false)
		case ip := <-a.blocks:
			a.applyBlock(ip)
		}
	}
}

// Store per-mode choices only when explicitly changed. A read-only session
// must not disarm a later protection session or silently opt it into updates.
func (a *App) saveSettings(s Settings, patch map[string]json.RawMessage) error {
	tx, err := a.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	if _, err = tx.Exec("INSERT OR REPLACE INTO prefs VALUES ('settings',?)", b); err != nil {
		return err
	}
	if a.opt.Autopilot {
		for key, v := range map[string]bool{"autoBlock": s.AutoBlock, "refresh": s.Refresh, "downloads": s.Downloads} {
			if _, ok := patch[key]; !ok {
				continue
			}
			if key == "autoBlock" {
				key = "automaticProtection"
			}
			value, _ := json.Marshal(v)
			if _, err = tx.Exec("INSERT OR REPLACE INTO prefs VALUES (?,?)", key, value); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}
