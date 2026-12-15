package main

import (
	"context"
	"net/url"
	"time"
)

type programSummary struct {
	Program    string `json:"program"`
	Inbound    int64  `json:"inbound"`
	Outbound   int64  `json:"outbound"`
	Peers      int64  `json:"peers"`
	Alerts     int64  `json:"alerts"`
	Denied     int64  `json:"denied"`
	Last       int64  `json:"last"`
	Image      string `json:"image,omitempty"`
	Folder     string `json:"folder,omitempty"`
	EventID    int64  `json:"eventId,omitempty"`
	ApprovalID int64  `json:"approvalId,omitempty"`
}

func (a *App) programs(ctx context.Context, q url.Values) ([]programSummary, error) {
	span, err := parseWindow(q)
	if err != nil {
		return nil, err
	}
	since := int64(0)
	if span > 0 {
		since = time.Now().UnixMilli() - span*1000
	}
	query := `SELECT e.program,SUM(e.direction='inbound'),SUM(e.direction='outbound'),COUNT(DISTINCT e.remote),SUM(` + openAlertSQL + `),SUM(` + openDenialSQL + `),MAX(e.ts), `
	const where = ` WHERE e.ts>=?1 AND e.iface IN ('Windows events','Windows firewall','TCP table') GROUP BY e.program COLLATE NOCASE`
	if a.desktop != nil && a.desktop.files != nil && a.settings().Programs {
		// SQLite selects e.id from the row with MAX(e.ts). There is only one
		// min/max aggregate. Split same-named apps by the recorded path.
		// A newer denial may have no PID. Keep it in details and look for a
		// verifiable observation at this exact executable path for approval.
		query += `COALESCE(s.image_key,''),COALESCE(s.location,''),e.id,
          CASE WHEN COALESCE(s.image_key,'')='' THEN 0 ELSE COALESCE((
            SELECT q.id FROM desktop_sources r JOIN events q ON q.id=r.event_id
            WHERE r.image_key=s.image_key AND r.stamp<>'' AND r.started>0
            AND q.iface IN ('Windows events','TCP table') AND q.pid>4
            AND q.program=e.program COLLATE NOCASE AND q.ts>=?1
            ORDER BY r.event_id DESC LIMIT 1),0) END
          FROM events e LEFT JOIN desktop_sources s ON s.event_id=e.id` + where + `,COALESCE(s.image_key,'')`
	} else {
		query += `'','',0,0 FROM events e` + where
	}
	rows, err := a.db.QueryContext(ctx, query+" ORDER BY COUNT(*) DESC,e.program,8", since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []programSummary{}
	for rows.Next() {
		var row programSummary
		if err := rows.Scan(&row.Program, &row.Inbound, &row.Outbound, &row.Peers, &row.Alerts, &row.Denied, &row.Last, &row.Image, &row.Folder, &row.EventID, &row.ApprovalID); err != nil {
			return nil, err
		}
		row.Folder = imageFolder(row.Folder)
		if row.Image == "" && row.EventID > 0 {
			row.Image = "unknown"
		}
		out = append(out, row)
	}
	return out, rows.Err()
}
