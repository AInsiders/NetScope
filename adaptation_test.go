package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"reflect"
	"strings"
	"testing"
	"time"
)

func testConnection(peer string, port, source int, at int64) Event {
	e := socketSample(peer, source, at)
	e.Port, e.DPort = port, port
	e.Protocol = application(port, "TCP")
	return e
}

func TestWorkingSetsKeepLearning(t *testing.T) {
	m := newModel()
	for i := 0; i < peerWorkingSet+3000; i++ {
		e := testConnection(fmt.Sprintf("198.51.%d.%d", i/255, i%255), 1024+i, 12345, int64(i+1))
		m.observe(e)
		if m.Services[serviceKey(e)].N == 0 || m.Peers[contextKey(e)].N == 0 {
			t.Fatal("did not retain newest sample", i)
		}
	}
	if len(m.Services) > serviceWorkingSet || len(m.Peers) > peerWorkingSet || m.History.Retired == 0 || m.learningStats().Learned != m.Samples {
		t.Fatal("failed continuous admission")
	}
	m.prune(100000)
	if len(m.Peers) != 0 || len(m.Services) != 0 || m.learningStats().Learned != m.Samples {
		t.Fatal("working-set cleanup lost longer-term learning")
	}
	for i := 0; i < featureWorkingSet+800; i++ {
		e := normalFlow()
		e.Domain = fmt.Sprintf("name%d.example.invalid", i)
		m.train(e, "threat")
		if _, ok := m.Weights["host:"+e.Domain]; !ok {
			t.Fatal("new feature rejected", i)
		}
	}
	if m.Replaced == 0 || m.Reviews != featureWorkingSet+800 || len(m.Weights) > featureWorkingSet {
		t.Fatal("feedback storage saturated")
	}
}

func TestUnknownActivityOnlyAlerts(t *testing.T) {
	for _, port := range []int{445, 3389, 139, 22} {
		t.Run(fmt.Sprint(port), func(t *testing.T) {
			d, g := testDesktop(t)
			if err := d.start(context.Background()); err != nil {
				t.Fatal(err)
			}
			now := time.Now().Add(-time.Minute).UnixMilli()
			alerts := 0
			for i := 1; i <= 22; i++ {
				e := observeForTest(t, d, testConnection(fmt.Sprintf("10.55.0.%d", i), port, 50000+i, now+int64(i*700)))
				if e.Severity != "" {
					if i != 6 || e.Origin != "AI" || e.Match != "" || e.Review != "pending" || !strings.Contains(e.Detail, "sample.exe") || patternIndex(e) < 0 || e.Severity != "high" {
						t.Fatalf("unexpected alert %+v", e)
					}
					alerts++
				}
			}
			if len(g.adds) != 0 || len(d.memory) != 0 || len(d.app.decisions) > 0 || alerts != 1 || d.app.model.Samples != 5 {
				t.Fatal("spread alert became trust, a rule or many alerts", alerts, d.app.model.Samples)
			}
		})
	}
}

func TestReactiveEvidenceNeedsMultipleConnections(t *testing.T) {
	settings := Settings{Learning: true, AI: true, Sensitivity: "balanced"}
	for _, tc := range []struct {
		name string
		port int
		gap  int64
		want int
	}{
		{"periodic", 8765, 30000, 1}, {"web polling", 443, 30000, 0}, {"too fast", 8765, 3000, 0}, {"too slow", 8765, 1_000_000, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newModel()
			hits := 0
			for i := 1; i <= 18; i++ {
				e := testConnection("203.0.113.12", tc.port, 50000+i, tc.gap*int64(i))
				m.assess(&e, settings, "")
				if e.Signature == reconnect {
					hits++
					if e.Match != "" || e.Score >= 90 || e.Review != "pending" {
						t.Fatal("evidence upgraded without proof")
					}
				}
			}
			if hits != tc.want {
				t.Fatal("unexpected callback alerts", hits)
			}
		})
	}
	m := newModel()
	for i := 1; i < 30; i++ {
		e := testConnection("10.10.1.1", 445, 50000+i, int64(i*1000))
		m.assess(&e, settings, "")
		if e.Severity != "" {
			t.Fatal("duplicate peer counted as spread")
		}
		f := testConnection(fmt.Sprintf("10.3.1.%d", i), 445, 51000+i, int64(i*1000))
		f.TimeInferred = true
		m.assess(&f, settings, "")
		if f.Severity != "" {
			t.Fatal("snapshot caused spread alert")
		}
	}
	if m.Samples != 29 {
		t.Fatal("inferred times entered baseline")
	}
}

func TestContinuousRateSignal(t *testing.T) {
	m := newModel()
	s := Settings{Learning: true, AI: true, Sensitivity: "balanced"}
	for minute := 0; minute < 27; minute++ {
		for i := 0; i < 6; i++ {
			e := testConnection("198.51.100.8", 443, 52000+i, int64(1000+60000*minute+500*i))
			m.assess(&e, s, "")
			if e.Severity != "" {
				t.Fatal("normal rate alerted", e.Title)
			}
		}
	}
	alerts := 0
	for i := 0; i < 500; i++ {
		e := testConnection("198.51.100.8", 443, 53000+i, int64(1000+27*60000+i))
		m.assess(&e, s, "")
		if e.Signature == volumeRate {
			alerts++
		}
	}
	if alerts != 1 || m.learningStats().TrainedRates != 1 {
		t.Fatal("surge evidence not grouped", alerts)
	}
	p := m.History.Rates[1]
	e := testConnection("198.51.100.8", 443, 50433, 1000+28*60000)
	m.assess(&e, s, "")
	if p != m.History.Rates[1] {
		t.Fatal("a flagged burst was learned as normal")
	}
	m.clearWindows()
	if m.minutes[1].count != 0 || m.History.Rates[1] != p {
		t.Fatal("reset left partial windows or lost completed summary")
	}
}

func TestContinuousRewardsAndUndo(t *testing.T) {
	d, g := testDesktop(t)
	a := d.app
	e := testConnection("198.51.100.21", 443, 55222, time.Now().UnixMilli())
	e = observeForTest(t, d, e)
	if !teachable(e) {
		t.Fatal("expected reviewable traffic", e)
	}
	original := e
	row, err := a.coach("teach", e.ID, "threat")
	if err != nil || row.Reward != -1 {
		t.Fatal(err, row)
	}
	if _, err = a.coach("teach", e.ID, "safe"); err == nil {
		t.Fatal("duplicate reward accepted")
	}
	future := e
	future.Remote = "203.0.113.55"
	a.model.recommend(&future)
	if future.Priority <= e.Priority || future.Score != original.Score || future.Review != original.Review || len(a.decisions) != 0 || len(g.adds) != 0 {
		t.Fatal("training did not transfer or changed evidence", future)
	}
	if _, err = a.coach("undo", row.ID, ""); err != nil {
		t.Fatal(err)
	}
	a.model.recommend(&future)
	if future.Priority != e.Priority || a.report().Adaptive.Lessons != 0 {
		t.Fatal("undo left stale evidence")
	}
	if _, err = a.coach("teach", e.ID, "safe"); err != nil {
		t.Fatal(err)
	}
	if err = a.updateSettings([]byte(`{"feedback":false}`)); err != nil {
		t.Fatal(err)
	}
	if _, err = a.coach("teach", e.ID, "threat"); err == nil {
		t.Fatal("paused training accepted feedback")
	}
	if _, err = a.coach("undo", 2, ""); err != nil {
		t.Fatal("withdrawal while paused failed", err)
	}
	if err = a.resetLearning(); err != nil || a.model.Coaching.Serial != 0 {
		t.Fatal("reset did not clear accumulated coaching", err)
	}
}

func TestLessonsRemainAdaptiveAndPrivate(t *testing.T) {
	d, _ := testDesktop(t)
	m := d.app.model
	e := testConnection("203.0.113.23", 4567, 55100, 1500)
	e.Origin = "AI"
	e.Signature = reconnect
	e.Advice = "prioritize"
	e.Score = 70
	for i := 0; i < 25000; i++ {
		m.Coaching.add(e, "threat", int64(i+1))
	}
	if m.learningStats().Lessons != 25000 || len(m.Coaching.Recent) != recentLessons || m.Coaching.current.lean(2) < 9 {
		t.Fatal("feedback stream stalled")
	}
	for i := 0; i < 220; i++ {
		m.Coaching.add(e, "safe", int64(26000+i))
	}
	if m.Coaching.current.lean(2) > -9 || !m.Coaching.valid() {
		t.Fatal("updated feedback cannot reverse old rewards")
	}
	e2 := e
	m.recommend(&e2)
	if e2.Severity != e.Severity || e2.Score != e.Score || e2.Priority >= e.Score {
		t.Fatal("bad rank adjustment", e2.Priority)
	}
	raw, err := d.encodeProfile()
	if err != nil || bytes.Contains(raw, []byte(e.Program)) || bytes.Contains(raw, []byte(e.Remote)) {
		t.Fatal("pattern feedback retained identity", err)
	}
	d2, _ := testDesktop(t)
	if err = d2.restoreProfile(raw); err != nil {
		t.Fatal(err)
	}
	d2.app.model.recommend(&e)
	if e.Priority != e2.Priority || !reflect.DeepEqual(m.learningStats(), d2.app.model.learningStats()) {
		t.Fatal("restart lost pattern rewards")
	}
	e.Match = "ip"
	e.Origin = "Indicators"
	e.Score = 99
	d2.app.model.recommend(&e)
	if e.Priority != 99 || teachable(e) {
		t.Fatal("pattern feedback diluted a direct match")
	}
}

func TestRetractWhilePaused(t *testing.T) {
	d, _ := testDesktop(t)
	a := d.app
	rows := []Event{normalFlow(), normalFlow()}
	if err := a.ingest(rows, false); err != nil {
		t.Fatal(err)
	}
	if err := a.review(rows[0].ID, "safe"); err != nil {
		t.Fatal(err)
	}
	if err := a.updateSettings([]byte(`{"feedback":false}`)); err != nil {
		t.Fatal(err)
	}
	if err := a.review(rows[1].ID, "threat"); err != nil {
		t.Fatal(err)
	}
	if r := a.report(); r.Decisions != 0 || len(r.Labels) > 0 || len(a.model.Weights) != 0 || a.model.Reviews != 0 || len(a.listDecisions()) != 1 || a.listDecisions()[0].Trained {
		t.Fatal("paused correction retained old training", r)
	}
	raw, err := d.encodeProfile()
	if err != nil {
		t.Fatal(err)
	}
	other, _ := testDesktop(t)
	if err = other.restoreProfile(raw); err != nil || other.app.model.Reviews != 0 || len(other.app.listDecisions()) != 1 {
		t.Fatal(err)
	}
}

func TestLongPolicyStability(t *testing.T) {
	m := newModel()
	e := normalFlow()
	e.Origin = "AI"
	e.Signature = spreadShare
	e.Score = 77
	for i := 0; i < 26000; i++ {
		m.Policy.recommend(&e)
		choice := "threat"
		if i%3 == 0 {
			choice = "safe"
		}
		m.Policy.reinforce(e, choice, int64(i+1))
	}
	if _, err := json.Marshal(m); err != nil || math.IsNaN(m.Policy.Urgent.value(eventContext(e))) || math.IsInf(m.Policy.Urgent.value(eventContext(e)), 0) {
		t.Fatal("unstable streaming policy", err)
	}
	if _, err := json.Marshal(m.Policy); err != nil {
		t.Fatal(err)
	}
}
