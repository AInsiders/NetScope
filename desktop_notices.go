package main

import "time"

// Caller holds App.mu. Retain each event in Traffic. Only a duplicate of
// the same cause and severity is grouped out of the pending review queue.
// It is still checked independently by the automatic policy.
func (d *desktopShield) groupAlert(e *Event) {
	if e.Severity == "" || e.Review != "pending" || e.List != "" || e.TimeInferred {
		return
	}
	if d.alertGroups == nil || len(d.alertGroups) > 8192 {
		d.alertGroups = make(map[string]int64)
	}
	key := contextKey(*e) + "|" + e.Origin + "|" + e.Title + "|" + e.Severity
	if previous, ok := d.alertGroups[key]; ok && e.TS >= previous && e.TS-previous < (5*time.Minute).Milliseconds() {
		e.Review = "grouped"
		e.Detail += " A similar alert was already raised in the previous five minutes."
		return
	}
	d.alertGroups[key] = e.TS
}
