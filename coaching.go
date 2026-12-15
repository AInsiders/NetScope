package main

import (
	"errors"
	"fmt"
	"math"
	"slices"
	"time"
)

// Explicit feedback without granting access. This compact contextual bandit
// has two actions (prioritize, routine). Only the action shown gets +1/-1.
// No observations, list hits, automated actions or model guesses self-label.
const (
	recentLessons = 100
	patternGroups = 5
	coachGroups   = roleCount + patternGroups
)

var specialNames = [patternGroups]string{"File sharing across devices", "Administration across devices", "Regular reconnects", "Connection surge", "Unusual port activity"}

func lessonGroup(e Event) int {
	if i := patternIndex(e); i >= 0 {
		return i
	}
	return patternGroups + serviceRole(e)
}

func groupName(group int) string {
	if group < patternGroups {
		return specialNames[group]
	}
	return roleNames[group-patternGroups]
}

type lesson struct {
	ID     int64  `json:"id"`
	TS     int64  `json:"ts"`
	Group  int    `json:"group"`
	Advice string `json:"advice"`
	Choice string `json:"choice"`
}

func (l lesson) reward() int {
	if (l.Advice == "prioritize") == (l.Choice == "threat") {
		return 1
	}
	return -1
}

type coachingArm struct {
	Sum    float64 `json:"sum"`
	Weight float64 `json:"weight"`
}
type bandit [coachGroups][2]coachingArm

func (b *bandit) apply(l lesson) {
	pair := &b[l.Group]
	// Half-life of about 34 further reviews of the same behavior. Idle groups
	// retain their prior knowledge until corrected or explicitly reset.
	for i := range pair {
		pair[i].Weight *= .98
		pair[i].Sum *= .98
	}
	i := 0
	if l.Advice == "routine" {
		i = 1
	}
	pair[i].Weight++
	pair[i].Sum += float64(l.reward())
}
func (b *bandit) lean(group int) int {
	a := b[group]
	value := func(x coachingArm) float64 { return x.Sum / (x.Weight + 4) }
	// At most 15 priority points. Raw severity and the original score stay
	// untouched, including for an as-yet-unidentified threat.
	return int(math.Round(15 * math.Tanh(value(a[0])-value(a[1]))))
}

type coaching struct {
	Serial  int64    `json:"serial"`
	Folded  int64    `json:"folded"`
	Base    bandit   `json:"base"`
	Recent  []lesson `json:"recent"`
	current bandit
	ready   bool
}

func (c *coaching) valid() bool {
	if c.Serial < 0 || c.Folded < 0 || len(c.Recent) > recentLessons || c.Serial-int64(len(c.Recent)) < c.Folded {
		return false
	}
	for _, pair := range c.Base {
		for _, a := range pair {
			if a.Weight < 0 || a.Weight > 51 || math.Abs(a.Sum) > a.Weight+.00001 {
				return false
			}
		}
	}
	var previous int64
	for _, l := range c.Recent {
		if l.ID <= previous || l.ID > c.Serial || l.TS <= 0 || l.Group < 0 || l.Group >= coachGroups || (l.Choice != "safe" && l.Choice != "threat") || (l.Advice != "routine" && l.Advice != "prioritize") {
			return false
		}
		previous = l.ID
	}
	return true
}
func (c *coaching) rebuild() {
	c.current = c.Base
	for _, l := range c.Recent {
		c.current.apply(l)
	}
	c.ready = true
}
func (c *coaching) add(e Event, choice string, now int64) lesson {
	c.Serial++
	l := lesson{c.Serial, now, lessonGroup(e), e.Advice, choice}
	if len(c.Recent) >= recentLessons {
		c.Base.apply(c.Recent[0])
		c.Folded++
		c.Recent = c.Recent[1:]
	}
	c.Recent = append(c.Recent, l)
	c.rebuild()
	return l
}
func (c *coaching) remove(id int64) bool {
	for i, l := range c.Recent {
		if l.ID == id {
			c.Recent = slices.Delete(c.Recent, i, i+1)
			c.rebuild()
			return true
		}
	}
	return false
}

func teachable(e Event) bool {
	return e.ID > 0 && (e.Origin == "Socket" || e.Origin == "Capture" || e.Origin == "AI") &&
		(e.Direction == "inbound" || e.Direction == "outbound") && e.FileHash == "" && e.Match == "" &&
		e.List == "" && e.Verdict != "blocked" && e.Verdict != "matched" &&
		(e.Advice == "prioritize" || e.Advice == "routine") && (e.Review == "" || e.Review == "pending")
}

func (m *Model) recommend(e *Event) {
	m.Policy.recommend(e)
	if e.Match != "" || e.List != "" || e.FileHash != "" || e.Verdict == "blocked" || e.Verdict == "matched" ||
		(e.Origin != "AI" && e.Origin != "Capture" && e.Origin != "Socket") {
		return
	}
	c := &m.Coaching
	if c.Serial == 0 {
		return
	}
	if !c.ready {
		c.rebuild()
	}
	delta := c.current.lean(lessonGroup(*e))
	if delta == 0 {
		return
	}
	e.Priority = max(0, min(100, e.Priority+delta))
	// Shift a recommendation only near its original decision boundary.
	x := eventContext(*e)
	v := m.Policy.Urgent.value(x) - m.Policy.Routine.value(x)
	e.Advice = "routine"
	if (float64(e.Score)-65)/50+v+float64(delta)/40 >= 0 {
		e.Advice = "prioritize"
	}
}

type lessonRow struct {
	lesson
	Name   string `json:"name"`
	Reward int    `json:"reward"`
}
type learningStats struct {
	Retired      int64       `json:"retired"`
	Replaced     int64       `json:"replaced"`
	Learned      int64       `json:"learned"`
	TrainedRates int         `json:"trainedRates"`
	Lessons      int64       `json:"lessons"`
	Recent       []lessonRow `json:"recent"`
}

func (m *Model) learningStats() learningStats {
	c := m.Coaching
	r := learningStats{Retired: m.History.Retired, Replaced: m.Replaced, Lessons: c.Folded + int64(len(c.Recent)), Recent: []lessonRow{}}
	for i, v := range m.History.Counts {
		r.Learned += v
		if m.History.Rates[i].VolumeN >= 25 {
			r.TrainedRates++
		}
	}
	for i := len(c.Recent) - 1; i >= 0; i-- {
		l := c.Recent[i]
		r.Recent = append(r.Recent, lessonRow{l, groupName(l.Group), l.reward()})
	}
	return r
}

// Teach only the pattern or undo a recent lesson. The reward and the
// model change together. Training never generates a firewall instruction.
func (a *App) coach(action string, id int64, choice string) (lessonRow, error) {
	if id < 1 || (action != "teach" && action != "undo") || action == "teach" && choice != "safe" && choice != "threat" {
		return lessonRow{}, errors.New("choose a valid learning action")
	}
	a.ops.Lock()
	defer a.ops.Unlock()
	if a.desktop != nil && (a.desktop.broken || a.desktop.state.SaveIssue != "") {
		return lessonRow{}, errors.New("local learning storage is unavailable")
	}
	var result lessonRow
	err := func() error {
		a.mu.Lock()
		defer a.mu.Unlock()
		if action == "teach" && (!a.sys.Config.Feedback || !a.sys.Config.AI) {
			return errors.New("enable AI and review feedback first")
		}
		tx, err := a.db.Begin()
		if err != nil {
			return err
		}
		defer tx.Rollback()
		m := *a.model
		c := &m.Coaching
		c.Recent = slices.Clone(c.Recent)
		now := time.Now().UnixMilli()
		msg := "Withdrew pattern lesson"
		if action == "undo" {
			if !c.remove(id) {
				return errors.New("this lesson is no longer available to undo")
			}
			if _, err = tx.Exec("DELETE FROM taught WHERE lessonID=?", id); err != nil {
				return err
			}
		} else {
			e, err := scanEvent(tx.QueryRow("SELECT id,"+cols+" FROM events WHERE id=?", id))
			if err != nil || !teachable(e) || a.decisionFor(e).Choice != "" {
				return errors.New("this record is unavailable or has independent evidence or a decision")
			}
			l := c.add(e, choice, now)
			result = lessonRow{l, groupName(l.Group), l.reward()}
			msg = fmt.Sprintf("Pattern feedback · %s · %s · reward %+d", result.Name, choice, l.reward())
			// One reward for the recommendation shown. This has no effect
			// on an open alert, its disposition or its original evidence.
			if _, err = tx.Exec("INSERT INTO taught VALUES(?,?)", id, l.ID); err != nil {
				return errors.New("this connection already taught the AI. Undo it in AI learning to change it")
			}
		}
		if err = storeTrainedModel(tx, &m); err != nil {
			return err
		}
		if _, err = tx.Exec("INSERT INTO audit VALUES(?,?)", now, msg); err != nil {
			return err
		}
		if err = tx.Commit(); err != nil {
			return err
		}
		a.model = &m
		return nil
	}()
	if err == nil && a.desktop != nil {
		a.desktop.dirty = true
		a.desktop.save()
		a.desktop.publish()
	}
	return result, err
}
