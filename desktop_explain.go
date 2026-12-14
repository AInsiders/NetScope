package main

import (
	"context"
	"errors"
	"net/netip"
	"strconv"
	"time"
)

// Explain current automatic policy separately from a record's historical
// verdict. Load the immutable event from the local log. Matching by display
// name alone could attribute a rule to a different executable.
type flowExplanation struct {
	Title  string `json:"title"`
	Detail string `json:"detail"`
	Until  int64  `json:"until,omitempty"`
}

func explanation(title, detail string) flowExplanation {
	return flowExplanation{Title: title, Detail: detail}
}
func (d *desktopShield) explain(ctx context.Context, raw string) (flowExplanation, error) {
	id, err := strconv.ParseInt(raw, 10, 64)
	if d == nil || err != nil || id <= 0 {
		return flowExplanation{}, errors.New("choose an event in this session")
	}
	a := d.app
	e, err := scanEvent(a.db.QueryRowContext(ctx, "SELECT id,"+cols+" FROM events WHERE id=?", id))
	if err != nil {
		return flowExplanation{}, errors.New("this record is no longer in the current log")
	}
	if e.Interface == "Windows firewall" {
		if e.Review == "safe" || e.Review == "reviewed" || e.Review == "resolved" {
			return explanation("Past Windows denial", "Windows reported this attempt at the time. It is excluded from open counts. Check Protection to see current rules."), nil
		}
		return explanation("Denied by Windows", "Windows reported denying this attempt. This report alone does not indicate an active NetScope block."), nil
	}
	if e.Interface != "TCP table" && e.Interface != "Windows events" || e.Match == "test" {
		return explanation("Evidence for review", "Imported records, log alerts and test matches cannot start automatic rules."), nil
	}
	if e.Transport != "TCP" {
		return explanation("Review only", "Automatic rules apply to TCP. Approved-only restrictions and Windows policies can also affect UDP."), nil
	}
	a.ops.Lock()
	defer a.ops.Unlock()
	now := time.Now().UnixMilli()
	f, known := d.observed[e.ID]
	exact := known && f.valid() && contextKey(f.event()) == contextKey(e)
	if exact && d.session != nil {
		if active, ok := d.active[f]; ok && active.until > now {
			return flowExplanation{"Temporary rule active", active.reason + ". New matching TCP connections are blocked. Existing connections may continue.", active.until}, nil
		}
		if d.snoozed[f] {
			return explanation("Rule undone", "You stopped automatic blocks for this application and connection for this session."), nil
		}
	}
	a.mu.RLock()
	decision := a.decisionFor(e)
	cfg := a.sys.Config
	ip, ipErr := netip.ParseAddr(e.Remote)
	excluded := ipErr != nil || !a.localEndpoint(e) || a.protectedPeer(ip) || !publicCandidate(ip)
	pinned := a.pinned[ip] && d.session != nil
	a.mu.RUnlock()
	if decision.Choice == "safe" {
		return explanation("Marked safe", "Your current decision prevents automatic blocks for this match. Approved-only restrictions still apply."), nil
	}
	if d.session == nil {
		return explanation("Automatic protection is off", "Windows approval is required for temporary blocks. Monitoring and review work independently."), nil
	}
	if pinned {
		return explanation("Existing connection protected", "This peer was already connected when protection started. It is excluded for this protection session."), nil
	}
	if excluded {
		return explanation("Protected address", "Local, reserved, unverified and temporarily exempt addresses are excluded from automatic rules."), nil
	}
	if target, ok := serviceScope(e); !ok || target.Direction != e.Direction || e.Port != e.DPort {
		return explanation("Protected service", "Automatic protection excludes common management, DNS and tunnel services or uncertain service directions."), nil
	}
	if !cfg.Programs || e.PID <= 4 || e.Program == "" {
		return explanation("Application unavailable", "An automatic block needs a verified Windows application identity. NetScope never broadens the rule to every app."), nil
	}
	if decision.Choice == "threat" {
		return explanation("Confirmed threat", "The next eligible matching TCP connection can trigger a temporary rule. This record alone does not verify a block."), nil
	}
	if !cfg.Intel {
		return explanation("List matching is off", "Only eligible threats you confirmed can trigger an automatic rule. An AI score alone cannot."), nil
	}
	n := a.network.Load()
	if !a.currentList(n, time.UnixMilli(now)) {
		return explanation("Waiting for a current list", "List-based blocking is paused until a current threat list is available. Review continues."), nil
	}
	if e.Match == "ip" && n.HasIP(ip) {
		if exact {
			if first, ok := d.first[f]; ok && now-first.time < repeatWindow.Milliseconds() {
				return explanation("Waiting for another match", "A second distinct TCP connection for this app, peer and service within two minutes can trigger a ten-minute rule."), nil
			}
		}
		return explanation("Current address match", "No active rule could be verified for this record. Check Protection for active rules, exclusions and Windows errors."), nil
	}
	return explanation("No automatic trigger", "An unusual pattern alone stays in review. A confirmed threat or corroboration from a current list is required."), nil
}
