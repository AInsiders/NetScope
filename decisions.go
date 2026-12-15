package main

import (
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"

	"netscope/threatdb"
)

// A decision is a durable user instruction, separate from observed alerts,
// exploratory model outputs and temporary firewall leases.
type Decision struct {
	Key     string `json:"key"`
	Choice  string `json:"choice"`
	TS      int64  `json:"ts"`
	Reason  string `json:"reason"`
	Peer    string `json:"peer"`
	EventID int64  `json:"eventId"`
	Trained bool   `json:"trained"`
}

func (a *App) loadDecisions() error {
	// Existing v1.0 exact labels carry forward. They already contributed to the
	// historic model. Never synthesize an extra reward for migrating the profile.
	if _, err := a.db.Exec("INSERT OR IGNORE INTO decisions SELECT key,choice,ts,'Migrated review','',0,0 FROM labels"); err != nil {
		return err
	}
	rows, err := a.db.Query("SELECT key,choice,ts,reason,peer,eventID,trained FROM decisions")
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var d Decision
		if err := rows.Scan(&d.Key, &d.Choice, &d.TS, &d.Reason, &d.Peer, &d.EventID, &d.Trained); err != nil {
			return err
		}
		a.decisions[d.Key] = d
	}
	return rows.Err()
}
func (a *App) listDecisions() []Decision {
	a.mu.RLock()
	list := make([]Decision, 0, len(a.decisions))
	for _, d := range a.decisions {
		list = append(list, d)
	}
	a.mu.RUnlock()
	sort.Slice(list, func(i, j int) bool {
		return list[i].TS > list[j].TS || list[i].TS == list[j].TS && list[i].Key < list[j].Key
	})
	return list
}
func canonicalTarget(raw string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	if ip, err := netip.ParseAddr(v); err == nil {
		ip = ip.Unmap()
		if ip.Zone() != "" || !ip.IsGlobalUnicast() {
			return "", errors.New("choose a unicast IP address")
		}
		return "ip " + ip.String(), nil
	}
	if len(v) == 64 {
		if _, err := hex.DecodeString(v); err == nil {
			return "sha256 " + v, nil
		}
	}
	v = strings.TrimSuffix(v, ".")
	if threatdb.ValidName(v) {
		return "domain " + v, nil
	}
	return "", errors.New("enter one IP address, ASCII hostname or 64-character SHA-256 digest")
}

func decisionKeys(e Event) []string {
	keys := []string{contextKey(e)}
	if e.FileHash != "" && e.Domain != "" {
		keys = append(keys, "domain "+e.Domain)
	}
	if e.Remote != "" {
		keys = append(keys, "ip "+e.Remote)
	}
	return keys
}

// Caller holds a.mu. A trusted key has priority across overlapping scopes.
// A whitelist is never a system-wide allow rule. Other sensors keep logging.
func (a *App) decisionFor(e Event) Decision {
	if len(a.decisions) == 0 {
		return Decision{}
	}
	var result Decision
	for _, key := range decisionKeys(e) {
		d, ok := a.decisions[key]
		if !ok {
			continue
		}
		if d.Choice == "safe" {
			return d
		}
		if result.Key == "" {
			result = d
		}
	}
	return result
}

type policyBase struct {
	Policy   Policy             `json:"policy"`
	Weights  map[string]float64 `json:"weights"`
	Reviews  int64              `json:"reviews"`
	Replaced int64              `json:"replaced"`
}

func baseFor(tx *sql.Tx, m *Model) (policyBase, error) {
	var base policyBase
	var b []byte
	err := tx.QueryRow("SELECT value FROM prefs WHERE key='preLists'").Scan(&b)
	if err == nil {
		err = json.Unmarshal(b, &base)
		return base, err
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return base, err
	}
	base = policyBase{Policy: m.Policy, Weights: maps.Clone(m.Weights), Reviews: m.Reviews, Replaced: m.Replaced}
	base.Policy.Recent = slices.Clone(m.Policy.Recent)
	b, err = json.Marshal(base)
	if err == nil {
		_, err = tx.Exec("INSERT INTO prefs VALUES ('preLists',?)", b)
	}
	return base, err
}

func rememberExample(tx *sql.Tx, key string, e Event, choice string, ts int64) error {
	// Keep only fields required to replay the decision. Do not retain raw IDS
	// messages, full paths, unrelated packet endpoints or geolocation history.
	v := Event{TS: e.TS, Score: e.Score, Direction: e.Direction, Origin: e.Origin, Domain: e.Domain, Transport: e.Transport, Port: e.Port, Verdict: e.Verdict, Bytes: e.Bytes, Packets: e.Packets, Severity: e.Severity, Remote: e.Remote, Program: e.Program, Protocol: e.Protocol, Advice: e.Advice, FileHash: e.FileHash, Match: e.Match}
	if patternIndex(e) >= 0 {
		v.Signature = e.Signature
	}
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = tx.Exec("INSERT OR REPLACE INTO examples VALUES(?,?,?,?)", key, choice, ts, b)
	return err
}

func replayFeedback(tx *sql.Tx, m *Model, base policyBase) error {
	m.Policy, m.Weights, m.Reviews, m.Replaced = base.Policy, base.Weights, base.Reviews, base.Replaced
	rows, err := tx.Query("SELECT choice,ts,example FROM examples ORDER BY ts,rowid")
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var e Event
		var choice string
		var ts int64
		var b []byte
		if err = rows.Scan(&choice, &ts, &b); err != nil {
			return err
		}
		if err = json.Unmarshal(b, &e); err != nil {
			return err
		}
		m.Policy.reinforce(e, choice, ts)
		m.train(e, choice)
	}
	return rows.Err()
}
func storeTrainedModel(tx *sql.Tx, m *Model) error {
	b, err := json.Marshal(m)
	if err == nil {
		_, err = tx.Exec("INSERT OR REPLACE INTO prefs VALUES('model',?)", b)
	}
	return err
}

func (a *App) reviewInto(id int64, choice string, out *ReviewResult) error {
	if id < 1 || choice != "safe" && choice != "threat" && choice != "reviewed" {
		return errors.New("invalid review")
	}
	a.ops.Lock()
	defer a.ops.Unlock()
	e, err := scanEvent(a.db.QueryRow("SELECT id,"+cols+" FROM events WHERE id=?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return errors.New("record no longer available")
	}
	if err != nil {
		return err
	}
	if e.Review == "safe" || e.Review == "threat" && choice != "safe" {
		return errors.New("already labeled. Use the decision lists to change it")
	}
	if (e.Review == "reviewed" || e.Review == "resolved") && choice == "reviewed" {
		return errors.New("already reviewed")
	}
	d := Decision{Key: contextKey(e), Choice: choice, Peer: e.Remote, EventID: e.ID, Reason: e.Title}
	if d.Reason == "" {
		d.Reason = "Traffic review · " + e.Protocol
	}
	if len([]rune(d.Reason)) > 240 {
		d.Reason = string([]rune(d.Reason)[:240])
	}
	return a.commitDecision(d, &e, out, false)
}

func (a *App) editDecision(key, target, choice, reason string, version int64) error {
	a.ops.Lock()
	defer a.ops.Unlock()
	if choice != "threat" && choice != "safe" && choice != "remove" {
		return errors.New("invalid list action")
	}
	a.mu.RLock()
	old, exists := a.decisions[key]
	a.mu.RUnlock()
	if key != "" {
		if !exists || old.TS != version {
			return errors.New("list entry changed. Refresh and try again")
		}
		if old.Choice == choice {
			return errors.New("entry is already on this list")
		}
		old.Choice = choice
		return a.commitDecision(old, nil, nil, false)
	}
	if choice == "remove" {
		return errors.New("select an existing entry")
	}
	k, err := canonicalTarget(target)
	if err != nil {
		return err
	}
	if len(reason) > 240 || strings.IndexFunc(reason, unicode.IsControl) >= 0 {
		return errors.New("use a single line of up to 240 bytes for the reason")
	}
	a.mu.RLock()
	_, exists = a.decisions[k]
	local := false
	if ip, err := netip.ParseAddr(strings.TrimPrefix(k, "ip ")); err == nil {
		local = a.locals[ip.Unmap()]
	}
	a.mu.RUnlock()
	if exists {
		return errors.New("this target is already on a list. Move the existing entry instead")
	}
	if local && choice == "threat" {
		return errors.New("this device cannot be blacklisted")
	}
	d := Decision{Key: k, Choice: choice, Reason: strings.TrimSpace(reason)}
	if d.Reason == "" {
		d.Reason = "Added manually"
	}
	if strings.HasPrefix(k, "ip ") {
		d.Peer = strings.TrimPrefix(k, "ip ")
	}
	return a.commitDecision(d, nil, nil, false)
}

// commitDecision is called under a.ops. A review, its decision, the original
// recommendation, and the learned state all commit or roll back together.
// Only a reviewed example supplies evidence. A manual entry is policy only.
func (a *App) commitDecision(d Decision, e *Event, out *ReviewResult, forgetOnly bool) error {
	a.mu.Lock()
	old, exists := a.decisions[d.Key]
	now := max(time.Now().UnixMilli(), old.TS+1)
	d.TS = now
	if !exists && len(a.decisions) >= 20000 && d.Choice != "reviewed" {
		a.mu.Unlock()
		return errors.New("decision limit reached. Remove an unused entry first")
	}
	tx, err := a.db.Begin()
	if err != nil {
		a.mu.Unlock()
		return err
	}
	defer tx.Rollback()
	var updated *Model
	var reward int
	var train, withdraw bool
	work := func() error {
		if err = a.applyDisposition(tx, d, old); err != nil {
			return err
		}
		if d.Choice == "reviewed" {
			if _, err = tx.Exec("INSERT INTO audit VALUES (?,?)", now, "Reviewed without training · "+d.Key); err != nil {
				return err
			}
			return tx.Commit()
		}
		var prior []byte
		err = tx.QueryRow("SELECT example FROM examples WHERE key=?", d.Key).Scan(&prior)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		hadExample := len(prior) > 0
		train = a.sys.Config.Feedback && d.Choice != "remove" && (e != nil || hadExample) && !(exists && old.Choice == d.Choice && old.Trained)
		// Pausing new feedback must not keep training on a label that was reversed.
		withdraw = hadExample && !forgetOnly && (d.Choice == "remove" || !train && old.Choice != d.Choice)
		d.Trained = train || (old.Trained && old.Choice == d.Choice)
		if train || withdraw {
			m := *a.model
			m.Weights = maps.Clone(m.Weights)
			m.Policy.Recent = slices.Clone(m.Policy.Recent)
			updated = &m
			base, err := baseFor(tx, a.model)
			if err != nil {
				return err
			}
			if withdraw {
				if _, err = tx.Exec("DELETE FROM examples WHERE key=?", d.Key); err != nil {
					return err
				}
			} else {
				example := e
				if example == nil {
					example = &Event{}
					if err = json.Unmarshal(prior, example); err != nil {
						return err
					}
				}
				if err = rememberExample(tx, d.Key, *example, d.Choice, now); err != nil {
					return err
				}
				if !hadExample {
					m.Policy.reinforce(*example, d.Choice, now)
					m.train(*example, d.Choice)
				}
				if example.Advice != "" {
					reward = -1
					if (example.Advice == "prioritize") == (d.Choice == "threat") {
						reward = 1
					}
				}
			}
			if hadExample {
				if err = replayFeedback(tx, &m, base); err != nil {
					return err
				}
			}
			if err = storeTrainedModel(tx, &m); err != nil {
				return err
			}
		}
		if d.Choice == "remove" {
			if _, err = tx.Exec("DELETE FROM decisions WHERE key=?", d.Key); err != nil {
				return err
			}
			if _, err = tx.Exec("DELETE FROM labels WHERE key=?", d.Key); err != nil {
				return err
			}
		} else {
			if _, err = tx.Exec("INSERT OR REPLACE INTO decisions VALUES (?,?,?,?,?,?,?)", d.Key, d.Choice, d.TS, d.Reason, d.Peer, d.EventID, d.Trained); err != nil {
				return err
			}
			if withdraw {
				if _, err = tx.Exec("DELETE FROM labels WHERE key=?", d.Key); err != nil {
					return err
				}
			}
			if train {
				if _, err = tx.Exec("INSERT OR REPLACE INTO labels VALUES(?,?,?)", d.Key, d.Choice, d.TS); err != nil {
					return err
				}
			}
		}
		op := map[string]string{"remove": "Removed decision", "safe": "Whitelist", "threat": "Blacklist"}[d.Choice]
		message := op + " · " + d.Key
		if train && reward != 0 {
			message += fmt.Sprintf(" · reward %+d", reward)
		}
		if _, err = tx.Exec("INSERT INTO audit VALUES(?,?)", now, message); err != nil {
			return err
		}
		return tx.Commit()
	}
	if err = work(); err != nil {
		a.mu.Unlock()
		return err
	}
	if d.Choice == "reviewed" {
		a.mu.Unlock()
		if a.desktop != nil {
			a.desktop.clearReviewNotice(d.Key)
			a.desktop.publish()
		}
		return nil
	}
	if updated != nil {
		a.model = updated
	}
	if d.Choice == "remove" {
		delete(a.decisions, d.Key)
		delete(a.labels, d.Key)
	} else {
		a.decisions[d.Key] = d
		if withdraw {
			delete(a.labels, d.Key)
		}
		if train {
			a.labels[d.Key] = Label{d.Key, d.Choice, d.TS}
		}
	}
	if out != nil {
		out.Key = d.Key
		out.Trained = train
		out.Reward = reward
		if train && e != nil && e.Advice != "" {
			preview := *e
			a.model.recommend(&preview)
			out.Advice, out.Priority = preview.Advice, preview.Priority
		}
	}
	a.invalidateCandidates()
	var undo []string
	for ip, active := range a.temporary {
		if (d.Choice == "safe" && (ip == d.Peer || slices.Contains(active.Keys, d.Key))) || (d.Choice == "remove" && active.Trigger == d.Key) {
			undo = append(undo, ip)
		}
	}
	a.mu.Unlock()
	// Serialize against enforcement. Persist the veto even if the OS is unable
	// to release an earlier block, report that error and retry the release.
	for _, ip := range undo {
		a.releaseAuto(ip, "Decision changed")
	}
	if a.desktop != nil {
		a.desktop.decisionChanged(d, e)
	}
	return nil
}
