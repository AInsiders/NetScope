package main

import (
	"database/sql"
	"encoding/json"
	"net/netip"
	"sync"
)

// These totals are Windows event sizes, not packet captures or billing data.
// A missing measurement stays unknown. TCP retries do not add transferred bytes.
type flowMeter struct {
	First      int64  `json:"first,omitempty"`
	Last       int64  `json:"last,omitempty"`
	Sent       uint64 `json:"sent,omitempty"`
	Received   uint64 `json:"received,omitempty"`
	Sends      uint64 `json:"sends,omitempty"`
	Receives   uint64 `json:"receives,omitempty"`
	Retries    uint64 `json:"retries,omitempty"`
	Reconnects uint64 `json:"reconnects,omitempty"`
	Closed     int64  `json:"closed,omitempty"`
}

func (m *flowMeter) merge(v flowMeter) {
	if m.First == 0 || v.First > 0 && v.First < m.First {
		m.First = v.First
	}
	m.Last = max(m.Last, v.Last)
	m.Sent += v.Sent
	m.Received += v.Received
	m.Sends += v.Sends
	m.Receives += v.Receives
	m.Retries += v.Retries
	m.Reconnects += v.Reconnects
	m.Closed = max(m.Closed, v.Closed)
}

type meterKey struct {
	Src, Dst netip.AddrPort
	PID      uint32
	UDP      bool
}
type meterTarget struct{ ID, TS int64 }
type trafficMeters struct {
	mu      sync.Mutex
	targets map[meterKey]meterTarget
}

func (m *trafficMeters) clear() { m.mu.Lock(); clear(m.targets); m.mu.Unlock() }
func (m *trafficMeters) record(events []Event) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.targets == nil {
		m.targets = map[meterKey]meterTarget{}
	}
	for _, e := range events {
		if e.ID <= 0 || e.PID == 0 || e.Facts == nil || (e.Interface != "TCP table" && e.Interface != "Windows events") {
			continue
		}
		s, es := netip.ParseAddr(e.Src)
		t, et := netip.ParseAddr(e.Dst)
		if es != nil || et != nil {
			continue
		}
		k := meterKey{netip.AddrPortFrom(s.Unmap(), uint16(e.SPort)), netip.AddrPortFrom(t.Unmap(), uint16(e.DPort)), e.PID, e.Transport == "UDP"}
		if len(m.targets) > 131072 {
			for key, row := range m.targets {
				if row.ID < e.ID-98000 {
					delete(m.targets, key)
				}
			}
			if len(m.targets) > 131072 {
				clear(m.targets)
			}
		}
		if old := m.targets[k]; old.TS > e.TS {
			continue
		}
		m.targets[k] = meterTarget{e.ID, e.TS}
		if !k.UDP {
			k.Src, k.Dst = k.Dst, k.Src
			m.targets[k] = meterTarget{e.ID, e.TS}
		}
	}
}
func (m *trafficMeters) resolve(signals []networkSignal) map[int64]flowMeter {
	m.mu.Lock()
	defer m.mu.Unlock()
	updates := map[int64]flowMeter{}
	for _, s := range signals {
		if s.Meter == nil || s.PID == 0 {
			continue
		}
		k := meterKey{s.Src, s.Dst, s.PID, s.UDP}
		row, ok := m.targets[k]
		if !ok || s.Meter.First < row.TS || s.Meter.Last < s.Meter.First {
			continue
		}
		v := updates[row.ID]
		v.merge(*s.Meter)
		updates[row.ID] = v
	}
	return updates
}
func (m *trafficMeters) update(db *sql.DB, signals []networkSignal) error {
	updates := m.resolve(signals)
	if len(updates) == 0 {
		return nil
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	get, err := tx.Prepare("SELECT data FROM desktop_facts WHERE event_id=?")
	if err != nil {
		return err
	}
	defer get.Close()
	set, err := tx.Prepare("UPDATE desktop_facts SET data=? WHERE event_id=?")
	if err != nil {
		return err
	}
	defer set.Close()
	for id, change := range updates {
		var raw []byte
		err = get.QueryRow(id).Scan(&raw)
		if err == sql.ErrNoRows {
			continue
		}
		if err != nil {
			return err
		}
		var fact connectionFacts
		if err = json.Unmarshal(raw, &fact); err != nil {
			return err
		}
		if fact.Traffic.Closed > 0 && change.First > fact.Traffic.Closed {
			continue
		}
		fact.Traffic.merge(change)
		data, err := json.Marshal(fact)
		if err != nil {
			return err
		}
		if _, err = set.Exec(data, id); err != nil {
			return err
		}
	}
	return tx.Commit()
}
