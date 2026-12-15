package main

import (
	"encoding/json"
	"errors"
	"math"
	"sort"
	"time"
)

// A disjoint LinUCB contextual bandit. Only the action the user actually saw
// receives a reward. Exploration changes review order, never enforcement.
// The inverse regularized Gram matrix is updated with Sherman–Morrison.
const dim = 27

type vector [dim]float64
type arm struct {
	Inv [dim]vector `json:"inverse"`
	B   vector      `json:"rewards"`
	N   int         `json:"n"`
}

// Version 1.0 stored 18-feature inverse matrices. The JSON decoder fills
// newly added rows with zeros. Initialize just those dimensions with the
// regularized prior or a migrated policy could never learn a new feature.
func (a *arm) UnmarshalJSON(data []byte) error {
	type savedArm arm
	var fields savedArm
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	*a = arm(fields)
	if a.N > 0 {
		for i, row := range a.Inv {
			if row == (vector{}) {
				a.Inv[i][i] = 1.0 / 3
			}
		}
	}
	return nil
}

func dot(x, y vector) float64 {
	n := 0.0
	for i, v := range x {
		n += v * y[i]
	}
	return n
}
func (a *arm) project(x vector) (v vector) {
	if a.N == 0 {
		for i := range x {
			v[i] = x[i] / 3
		}
	} else {
		for i := range x {
			v[i] = dot(x, a.Inv[i])
		}
	}
	return
}
func (a *arm) value(x vector) float64 {
	v := a.project(x)
	return dot(v, a.B) + .22*math.Sqrt(math.Max(0, dot(v, x)))
}

// Gradual forgetting keeps new observations influential after years of
// reviews. Discount past statistics while restoring the regularization
// term. A simple inverse scale alone would destabilize unused dimensions.
func (a *arm) fade() {
	const keep = .94
	for i := range a.Inv {
		a.B[i] *= keep
		for j := range a.Inv[i] {
			a.Inv[i][j] /= keep
		}
	}
	for k := range a.Inv {
		v := a.Inv[k]
		factor := 3 * (1 - keep) / (1 + 3*(1-keep)*v[k])
		for i := range a.Inv {
			for j := range a.Inv[i] {
				a.Inv[i][j] -= factor * v[i] * v[j]
			}
		}
	}
}
func (a *arm) update(x vector, reward float64) {
	if a.N > 0 && a.N%128 == 0 {
		a.fade()
	}
	if a.N == 0 {
		for i := 0; i < dim; i++ {
			a.Inv[i][i] = 1.0 / 3
		}
	}
	v := a.project(x)
	d := 1 + dot(x, v)
	for i := range x {
		a.B[i] += x[i] * reward
		for j := range x {
			a.Inv[i][j] -= v[i] * v[j] / d
		}
	}
	a.N++
}
func bit(b bool) float64 {
	if b {
		return 1
	}
	return 0
}
func eventContext(e Event) vector {
	phase := float64(time.UnixMilli(e.TS).Hour()) / 24 * 2 * math.Pi
	x := vector{
		1, float64(e.Score)/50 - 1, bit(e.Direction == "outbound"), bit(e.Origin == "AI"),
		bit(e.Origin == "Snort" || e.Origin == "Suricata"), bit(e.Origin == "Indicators"),
		bit(e.Domain != ""), bit(e.Transport == "UDP"), bit(e.Port == 443 || e.Port == 80),
		bit(e.Port == 53), bit(e.Port > 1024), bit(e.Verdict == "blocked" || e.Verdict == "matched"),
		math.Min(1, math.Log1p(float64(e.Bytes))/18), math.Min(1, math.Log1p(float64(e.Packets))/12),
		bit(e.Severity == "critical"), bit(e.Severity == ""), .25 * math.Sin(phase), .25 * math.Cos(phase),
		bit(e.FileHash != ""), bit(e.Match == "domain"), bit(e.Match == "ip"), bit(e.Direction == "local"),
	}
	if k := patternIndex(e); k >= 0 {
		x[22+k] = 1
	}
	return x
}

type Reward struct {
	TS        int64  `json:"ts"`
	Predicted string `json:"predicted"`
	Choice    string `json:"choice"`
	Reward    int    `json:"reward"`
}
type Policy struct {
	Urgent  arm      `json:"urgent"`
	Routine arm      `json:"routine"`
	Correct int      `json:"correct"`
	Recent  []Reward `json:"recent"`
}

func (p *Policy) recommend(e *Event) {
	x := eventContext(*e)
	// Use the original sensor score as a cold-start prior. Keep it intact as
	// evidence, even when feedback moves a recommendation in the other direction.
	v := p.Urgent.value(x) - p.Routine.value(x)
	prior := (float64(e.Score) - 65) / 50
	e.Priority = int(math.Round(math.Max(0, math.Min(100, float64(e.Score)+v*40))))
	e.Advice = "routine"
	if prior+v >= 0 {
		e.Advice = "prioritize"
	}
}
func (p *Policy) reinforce(e Event, choice string, now int64) {
	if e.Advice == "" {
		return
	}
	r := Reward{now, e.Advice, choice, -1}
	if (e.Advice == "prioritize") == (choice == "threat") {
		r.Reward = 1
		p.Correct++
	}
	a := &p.Routine
	if e.Advice == "prioritize" {
		a = &p.Urgent
	}
	a.update(eventContext(e), float64(r.Reward))
	p.Recent = append(p.Recent, r)
	if len(p.Recent) > 100 {
		p.Recent = p.Recent[len(p.Recent)-100:]
	}
}

// Controller preferences have a separate reward history. A manual selection
// reinforces that value locally, with temporal context. Never apply a suggested
// setting without the user. These examples never count toward alert accuracy.
type Preference struct {
	Arms  map[string]*arm `json:"arms"`
	Count int             `json:"count"`
	Last  int64           `json:"last"`
}

func preferenceContext(t time.Time, s Settings) vector {
	hour := float64(t.Hour()) * math.Pi / 12
	return vector{1, math.Sin(hour), math.Cos(hour), bit(t.Weekday() == 0 || t.Weekday() == 6), bit(s.Capture), bit(s.AI), bit(s.IDS)}
}
func optionValues(s Settings) map[string]string {
	state := func(b bool) string {
		if b {
			return "on"
		}
		return "off"
	}
	return map[string]string{
		"programs": state(s.Programs), "sensitivity": s.Sensitivity, "dns": state(s.DNS), "phishing": state(s.Phishing),
		"learning": state(s.Learning), "ids": state(s.IDS), "ai": state(s.AI),
		"capture": state(s.Capture), "autoBlock": state(s.AutoBlock), "intel": state(s.Intel), "refresh": state(s.Refresh), "downloads": state(s.Downloads),
	}
}
func (m *Model) learnChoices(old, next Settings, t time.Time) {
	if !old.Feedback || !next.Feedback {
		return
	}
	prev := optionValues(old)
	for key, choice := range optionValues(next) {
		if prev[key] == choice {
			continue
		}
		p := m.Preferences[key]
		if p == nil {
			p = &Preference{Arms: map[string]*arm{}}
			m.Preferences[key] = p
		}
		x := preferenceContext(t, next)
		for v, r := range map[string]float64{prev[key]: -1, choice: 1} {
			if p.Arms[v] == nil {
				p.Arms[v] = &arm{}
			}
			p.Arms[v].update(x, r)
		}
		p.Count++
		p.Last = t.UnixMilli()
	}
}

type Suggestion struct {
	Option string `json:"option"`
	Value  string `json:"value"`
	Count  int    `json:"count"`
	Last   int64  `json:"last"`
}
type Report struct {
	Decisions   int           `json:"decisions"`
	Correct     int           `json:"correct"`
	Recent      []Reward      `json:"recent"`
	Preferences []Suggestion  `json:"preferences"`
	Labels      []Label       `json:"labels"`
	Adaptive    learningStats `json:"adaptive"`
}

func (a *App) report() Report {
	a.mu.RLock()
	defer a.mu.RUnlock()
	m := a.model
	p := m.Policy
	r := Report{Decisions: p.Urgent.N + p.Routine.N, Correct: p.Correct, Recent: append([]Reward{}, p.Recent...), Preferences: []Suggestion{}, Labels: []Label{}}
	r.Adaptive = m.learningStats()
	x := preferenceContext(time.Now(), a.sys.Config)
	for k, v := range m.Preferences {
		best := -math.MaxFloat64
		choice := ""
		for value, arm := range v.Arms {
			score := arm.value(x)
			if score > best || score == best && value < choice {
				best = score
				choice = value
			}
		}
		r.Preferences = append(r.Preferences, Suggestion{k, choice, v.Count, v.Last})
	}
	sort.Slice(r.Preferences, func(i, j int) bool { return r.Preferences[i].Last > r.Preferences[j].Last })
	for _, l := range a.labels {
		r.Labels = append(r.Labels, l)
	}
	sort.Slice(r.Labels, func(i, j int) bool { return r.Labels[i].TS > r.Labels[j].TS })
	return r
}

// Only the original recommendation is rewarded. The preview is computed
// after training with the same sensor evidence, for the reviewer to inspect.
type ReviewResult struct {
	Key      string `json:"key"`
	Trained  bool   `json:"trained"`
	Reward   int    `json:"reward"`
	Priority int    `json:"priority"`
	Advice   string `json:"advice"`
}

func (a *App) review(id int64, choice string) error {
	return a.reviewInto(id, choice, nil)
}
func (a *App) forget(key string) error {
	a.ops.Lock()
	defer a.ops.Unlock()
	a.mu.RLock()
	d, ok := a.decisions[key]
	a.mu.RUnlock()
	if !ok {
		return errors.New("no learned exception for this context")
	}
	d.Choice = "remove"
	return a.commitDecision(d, nil, nil, true)
}
func (a *App) resetLearning() error {
	a.ops.Lock()
	defer a.ops.Unlock()
	if a.desktop != nil {
		defer func() { a.desktop.dirty = true; a.desktop.save(); a.desktop.publish() }()
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	tx, err := a.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec("DELETE FROM labels; DELETE FROM examples; DELETE FROM taught; UPDATE decisions SET trained=0"); err != nil {
		return err
	}
	if _, err := tx.Exec("DELETE FROM prefs WHERE key IN ('model','preLists')"); err != nil {
		return err
	}
	if _, err := tx.Exec("INSERT INTO audit VALUES (?,?)", time.Now().UnixMilli(), "Reset learning history and labels"); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	a.invalidateCandidates()
	for k, d := range a.decisions {
		d.Trained = false
		a.decisions[k] = d
	}
	salt := a.model.privateSalt
	a.model = newModel()
	a.model.privateSalt = salt
	a.labels = map[string]Label{}
	return nil
}
