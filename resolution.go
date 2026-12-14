package main

import (
	"database/sql"
	"net/netip"
	"slices"
	"strings"
	"time"

	"netscope/threatdb"
)

// A verdict is what a sensor observed. Review is the disposition now.
// A grouped copy is evidence for the original alert, not a second case.
// Queries using these expressions only join tables without these columns.
const openRecordSQL = "(review IN ('','pending','threat') AND (decision<>'safe' OR review='threat'))"
const openAlertSQL = "(severity<>'' AND " + openRecordSQL + ")"
const openDenialSQL = "(verdict='blocked' AND " + openRecordSQL + ")"
const openWindowsDenialSQL = "iface='Windows firewall' AND " + openDenialSQL

// Apply all changes inside the transaction containing the decision. Keep
// the original verdict, severity, list at detection, and operating-system
// evidence unchanged. Bounded batches also work on older SQLite builds.
type dispositionChanges map[string][]int64

func (c dispositionChanges) apply(tx *sql.Tx) error {
	for status, ids := range c {
		for len(ids) > 0 {
			n := min(len(ids), 400)
			args := make([]any, 1, n+1)
			args[0] = status
			for _, id := range ids[:n] {
				args = append(args, id)
			}
			placeholders := strings.Repeat("?,", n-1) + "?"
			if _, err := tx.Exec("UPDATE events SET review=? WHERE id IN ("+placeholders+")", args...); err != nil {
				return err
			}
			ids = ids[n:]
		}
	}
	return nil
}

// Match exactly the same keys as enforcement. In particular, a review
// of one executable, direction and service is never an IP-wide decision.
// Caller holds App.mu. No policy is mutated before the SQL commit.
func (a *App) applyDisposition(tx *sql.Tx, d Decision, prior Decision) error {
	if d.Choice == "reviewed" {
		_, err := tx.Exec("UPDATE events SET review='reviewed' WHERE id=?", d.EventID)
		return err
	}
	where := "remote=?"
	value, _, _ := strings.Cut(d.Key, " · ")
	switch {
	case strings.HasPrefix(d.Key, "ip "):
		value = strings.TrimPrefix(d.Key, "ip ")
	case strings.HasPrefix(d.Key, "domain "):
		where = "domain=? COLLATE NOCASE"
		value = strings.TrimPrefix(d.Key, "domain ")
	case strings.HasPrefix(d.Key, "sha256 "):
		where = "sha256=? COLLATE NOCASE"
		value = strings.TrimPrefix(d.Key, "sha256 ")
	}
	rows, err := tx.Query("SELECT id,remote,direction,transport,port,program,domain,sha256,review FROM events WHERE "+where+" AND (severity<>'' OR verdict='blocked' OR review<>'' OR id=?)", value, d.EventID)
	if err != nil {
		return err
	}
	changes := dispositionChanges{}
	for rows.Next() {
		var e Event
		if err = rows.Scan(&e.ID, &e.Remote, &e.Direction, &e.Transport, &e.Port, &e.Program, &e.Domain, &e.FileHash, &e.Review); err != nil {
			rows.Close()
			return err
		}
		keys := decisionKeys(e)
		if !slices.Contains(keys, d.Key) {
			continue
		}
		// An independent whitelist always wins. Removing one blacklist
		// entry cannot close an alert supported by another confirmation.
		next := d.Choice
		for _, key := range keys {
			if key == d.Key {
				continue
			}
			other := a.decisions[key].Choice
			if other == "safe" {
				next = "safe"
				break
			}
			if other == "threat" && next == "remove" {
				next = "threat"
			}
		}
		switch d.Choice {
		case "remove":
			if e.Review != prior.Choice {
				continue
			}
			if next == "remove" || next == "threat" && prior.Choice == "safe" {
				next = "resolved"
			}
		case "threat":
			// Never turn an old dismissal or a duplicate into a new alert.
			if e.ID != d.EventID && e.Review != "pending" && e.Review != "threat" {
				if e.Review != "safe" || next == "safe" {
					continue
				}
				next = "resolved"
			}
		}
		if next != e.Review {
			changes[next] = append(changes[next], e.ID)
		}
	}
	if err = rows.Err(); err != nil {
		return err
	}
	if err = rows.Close(); err != nil {
		return err
	}
	return changes.apply(tx)
}

// A decision can commit between classification and a batch write. Serialize
// just the final policy check and store, without taking the firewall lock.
func (a *App) saveAssessed(events []Event) error {
	a.mu.RLock()
	defer a.mu.RUnlock()
	current, now := a.network.Load(), time.Now()
	for i := range events {
		e := &events[i]
		if e.Severity == "" && e.Verdict != "blocked" {
			continue
		}
		choice := a.decisionFor(*e).Choice
		switch {
		case choice == "safe":
			e.Review = "safe"
		case choice == "" && (e.List == "threat" || e.Review == "safe"):
			e.Review = "resolved"
		case choice == "" && (e.Review == "pending" || e.Review == "grouped") && (e.Origin == "Indicators" || e.Origin == "Firewall") && (e.Match == "ip" || e.Match == "domain") && a.currentList(current, now) && a.delisted(current, e.Remote, e.Domain):
			e.Review = "resolved"
		case choice == "threat" && e.Review == "pending":
			e.Review = "threat"
		}
	}
	return saveEvents(a.db, events)
}

// Caller holds a.mu. A surviving IP, domain or local indicator keeps the
// evidence open, even if the original match was on another field.
func (a *App) delisted(n *threatdb.Network, peer, domain string) bool {
	ip, _ := netip.ParseAddr(peer)
	_, host := n.FindDomain(domain)
	return !host && !n.HasIP(ip) && !a.feed[peer] && !a.feed[domain]
}

// Only a verified replacement can retire list-only alerts. A failed refresh
// or an old list is not evidence of safety. Preserve independent IDS signals,
// user confirmations, local indicators and observations from earlier sessions.
func (a *App) resolveDelisted(n *threatdb.Network, now time.Time) error {
	if !a.currentList(n, now) {
		return nil
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	tx, err := a.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	rows, err := tx.Query("SELECT id,remote,domain FROM events WHERE origin IN ('Indicators','Firewall') AND matched IN ('ip','domain') AND review IN ('pending','grouped') AND severity<>''")
	if err != nil {
		return err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		var peer, domain string
		if err = rows.Scan(&id, &peer, &domain); err != nil {
			rows.Close()
			return err
		}
		if a.delisted(n, peer, domain) {
			ids = append(ids, id)
		}
	}
	if err = rows.Err(); err != nil {
		return err
	}
	if err = rows.Close(); err != nil {
		return err
	}
	if err = (dispositionChanges{"resolved": ids}).apply(tx); err != nil {
		return err
	}
	return tx.Commit()
}
