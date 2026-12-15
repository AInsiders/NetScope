package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"
)

const maxProfileBytes = 32 << 20

type rememberedExample struct {
	Key     string
	Choice  string
	TS      int64
	Example json.RawMessage
}
type localProfile struct {
	Version    int
	Salt       []byte
	Settings   Settings
	Model      *Model
	Decisions  []Decision
	Examples   []rememberedExample
	Threats    []threatMemory
	Approvals  []approval
	AutoStart  bool
	FeedChoice bool
	ListTime   int64 `json:",omitempty"`
}

func (m *Model) bucket(key string) string {
	if len(m.privateSalt) == 0 {
		return key
	}
	mac := hmac.New(sha256.New, m.privateSalt)
	mac.Write([]byte(key))
	return hex.EncodeToString(mac.Sum(nil))
}

// Raw traffic, process IDs, IDS text, network counters, audit rows and
// Windows block history never enter the profile. Only aggregate baselines
// and narrowly scoped learning/approval state survive a normal restart.
func (d *desktopShield) encodeProfile() ([]byte, error) {
	return d.profileWithApprovals(d.approved)
}
func (d *desktopShield) profileWithApprovals(approved map[string]approval) ([]byte, error) {
	a := d.app
	p := localProfile{Version: 1, AutoStart: d.wantProtection, FeedChoice: d.feedChoice,
		ListTime: max(d.listFloor.Load(), a.network.Load().Updated.UnixMilli())}
	for _, m := range d.memory {
		p.Threats = append(p.Threats, m)
	}
	for _, v := range approved {
		p.Approvals = append(p.Approvals, v)
	}
	p.Decisions = a.listDecisions()
	for i := range p.Decisions {
		// IDs are session-local. Never let a restored decision edit an unrelated
		// new event with the same SQLite row number.
		p.Decisions[i].EventID = 0
	}
	rows, err := a.db.Query("SELECT key,choice,ts,example FROM examples ORDER BY ts,rowid")
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var e rememberedExample
		var b []byte
		if err = rows.Scan(&e.Key, &e.Choice, &e.TS, &b); err != nil {
			rows.Close()
			return nil, err
		}
		e.Example = b
		p.Examples = append(p.Examples, e)
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	a.mu.RLock()
	defer a.mu.RUnlock()
	p.Model = a.model
	p.Salt = a.model.privateSalt
	p.Settings = a.sys.Config
	p.Settings.AutoBlock = false
	p.Settings.Downloads = false
	p.Settings.IDS = false
	data, err := json.Marshal(p)
	if len(data) > maxProfileBytes {
		return nil, errors.New("learning profile too large")
	}
	return data, err
}
func (d *desktopShield) save() {
	if d.store == nil || d.broken {
		return
	}
	d.nextSave = time.Now().Add(time.Minute)
	d.dirty = false
	data, err := d.encodeProfile()
	if err == nil {
		err = d.store(data)
	}
	clear(data)
	if err != nil {
		d.state.SaveIssue = "Could not save local learning. Changes may be lost on exit."
		if d.session != nil {
			d.disconnect("Automatic protection paused because changes could not be saved.", false)
		}
	} else {
		d.state.SaveIssue = ""
	}
}

func (d *desktopShield) restoreProfile(data []byte) error {
	a := d.app
	if len(data) == 0 {
		salt := make([]byte, 32)
		if _, err := rand.Read(salt); err != nil {
			return err
		}
		a.model.privateSalt = salt
		return nil
	}
	var p localProfile
	bad := errors.New("cannot verify this user's protection and learning profile")
	if len(data) > maxProfileBytes || json.Unmarshal(data, &p) != nil || p.Version != 1 || len(p.Salt) != 32 || p.Model == nil || p.Model.Weights == nil || p.Model.Services == nil || p.Model.Peers == nil || p.Model.Preferences == nil ||
		len(p.Approvals) > maxApprovals || len(p.Decisions) > 20000 || len(p.Examples) > 20000 || len(p.Threats) > maxRemembered || len(p.Model.Peers) > peerWorkingSet || len(p.Model.Services) > serviceWorkingSet || len(p.Model.Weights) > featureWorkingSet || !p.Model.Coaching.valid() {
		return bad
	}
	switch p.Settings.Sensitivity {
	case "balanced", "low", "high":
	default:
		return bad
	}
	pending := make(map[string]Decision)
	labels := make(map[string]Label)
	tx, err := a.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, v := range p.Decisions {
		if v.Key == "" || (v.Choice != "safe" && v.Choice != "threat") || v.EventID != 0 {
			return bad
		}
		if _, err = tx.Exec("INSERT INTO decisions VALUES (?,?,?,?,?,?,?)", v.Key, v.Choice, v.TS, v.Reason, v.Peer, 0, v.Trained); err != nil {
			return err
		}
		pending[v.Key] = v
		if v.Trained {
			labels[v.Key] = Label{v.Key, v.Choice, v.TS}
			if _, err = tx.Exec("INSERT INTO labels VALUES (?,?,?)", v.Key, v.Choice, v.TS); err != nil {
				return err
			}
		}
	}
	if len(p.Examples) > 0 {
		if _, err = baseFor(tx, newModel()); err != nil {
			return err
		}
	}
	for _, v := range p.Examples {
		var e Event
		if v.Key == "" || (v.Choice != "safe" && v.Choice != "threat") || json.Unmarshal(v.Example, &e) != nil {
			return bad
		}
		if err = rememberExample(tx, v.Key, e, v.Choice, v.TS); err != nil {
			return err
		}
	}
	for _, v := range p.Approvals {
		if !v.valid() {
			return bad
		}
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	a.decisions = pending
	a.labels = labels
	p.Model.fan = make(map[string]*burst)
	p.Model.privateSalt = p.Salt
	p.Model.prune(time.Now().Add(-7 * 24 * time.Hour).UnixMilli())
	a.model = p.Model
	cfg := p.Settings
	cfg.Retention = 7
	cfg.IDS = false
	cfg.Downloads = false
	cfg.AutoBlock = false
	a.sys.Config = cfg
	if !cfg.Capture {
		a.sys.Capture = Status{"paused", "Monitoring is paused."}
	}
	d.wantProtection = p.AutoStart && cfg.Programs && cfg.Capture
	d.feedChoice = p.FeedChoice
	if p.ListTime > 0 {
		d.listFloor.Store(p.ListTime)
		if p.ListTime > a.network.Load().Updated.UnixMilli() {
			a.sys.FeedStatus = Status{"waiting", "A newer list was used last session. Enable updates for current matches."}
			if cfg.Refresh {
				a.requestRefresh()
			}
		}
	}
	for _, v := range p.Approvals {
		d.approved[v.id()] = v
	}
	now := time.Now().UnixMilli()
	for _, v := range p.Threats {
		v.pending = d.waitingForList(v, now)
		if v.pending || d.validMemory(v, now) {
			d.memory[v.Filter] = v
		}
	}
	d.publish()
	return nil
}
