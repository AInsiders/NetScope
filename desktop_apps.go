package main

import (
	"context"
	"net/url"
	"time"
)

type programSummary struct {
	Program  string `json:"program"`
	Inbound  int64  `json:"inbound"`
	Outbound int64  `json:"outbound"`
	Peers    int64  `json:"peers"`
	Alerts   int64  `json:"alerts"`
	Denied   int64  `json:"denied"`
	Last     int64  `json:"last"`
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
	rows, err := a.db.QueryContext(ctx, `SELECT program, SUM(direction='inbound'),SUM(direction='outbound'),COUNT(DISTINCT remote),SUM(severity!=''),SUM(verdict='blocked'),MAX(ts) FROM events WHERE ts>=? AND iface IN ('Windows events','Windows firewall','TCP table') GROUP BY program COLLATE NOCASE ORDER BY COUNT(*) DESC,program`, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []programSummary{}
	for rows.Next() {
		var row programSummary
		if err := rows.Scan(&row.Program, &row.Inbound, &row.Outbound, &row.Peers, &row.Alerts, &row.Denied, &row.Last); err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, rows.Err()
}
