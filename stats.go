package main

import (
	"context"
	"errors"
	"net/url"
	"time"
)

type Bucket struct {
	TS      int64 `json:"ts"`
	In      int64 `json:"in"`
	Out     int64 `json:"out"`
	Blocked int64 `json:"blocked"`
	Threats int64 `json:"threats"`
}
type Destination struct {
	Place
	Total   int64 `json:"total"`
	Bytes   int64 `json:"bytes"`
	Blocked int64 `json:"blocked"`
	Alerts  int64 `json:"alerts"`
	Last    int64 `json:"last"`
}
type PeerTotal struct {
	IP    string `json:"ip"`
	Total int64  `json:"total"`
	Bytes int64  `json:"bytes"`
}
type Overview struct {
	Peers     []PeerTotal   `json:"peers"`
	Now       int64         `json:"now"`
	Span      int64         `json:"span"`
	Buckets   []Bucket      `json:"buckets"`
	Total     Bucket        `json:"total"`
	Previous  Bucket        `json:"previous"`
	Locations []Destination `json:"locations"`
	Unmapped  int64         `json:"unmapped"`
	Pending   int           `json:"pending"`
	Latest    []Event       `json:"latest"`
	System    System        `json:"system"`
}

func (a *App) overview(ctx context.Context, q url.Values) (o Overview, err error) {
	span, err := parseWindow(q)
	if err != nil || span < 300 || span > 86400 {
		return o, errors.New("choose a window between 5 minutes and one day")
	}
	o.System = a.system()
	o.Now = time.Now().UnixMilli()
	o.Span = span
	if o.System.Replay {
		var last int64
		if err := a.db.QueryRowContext(ctx, "SELECT coalesce(max(ts),0) FROM events WHERE iface='PCAP'").Scan(&last); err != nil {
			return o, err
		}
		if last > 0 {
			o.Now = last + 1
		}
	}
	// Use completed buckets so the last point doesn't collapse just after each boundary.
	const size int64 = 120
	width := span * 1000 / size
	end := o.Now / width * width
	if o.System.Replay {
		end = o.Now
	}
	o.Buckets = make([]Bucket, size)
	for i := range o.Buckets {
		o.Buckets[i].TS = end - (size-1-int64(i))*width
	}
	start := o.Now - span*1000
	// Totals and the map include the open bucket at the right edge.
	rows, err := a.db.QueryContext(ctx, `SELECT (ts-?)/?,sum(iif(direction='inbound',bytes,0)),
		sum(iif(direction='outbound',bytes,0)),sum(`+openDenialSQL+`),sum(`+openAlertSQL+`)
		FROM events WHERE ts>=? AND ts<? GROUP BY 1`, end-span*1000, width, end-span*1000, end)
	if err != nil {
		return o, err
	}
	for rows.Next() {
		var i int64
		var b Bucket
		if err = rows.Scan(&i, &b.In, &b.Out, &b.Blocked, &b.Threats); err != nil {
			rows.Close()
			return o, err
		}
		if i >= 0 && i < size {
			b.TS = o.Buckets[i].TS
			o.Buckets[i] = b
		}
	}
	if err = rows.Err(); err != nil {
		return o, err
	}
	// Socket observations carry zero bytes. OS counter deltas supply the
	// throughput for those intervals, including traffic outside the TCP table.
	rows, err = a.db.QueryContext(ctx, `SELECT (ts-?)/?,sum(received),sum(sent) FROM counters WHERE ts>=? AND ts<? GROUP BY 1`, end-span*1000, width, end-span*1000, end)
	if err != nil {
		return o, err
	}
	for rows.Next() {
		var i, in, out int64
		if err = rows.Scan(&i, &in, &out); err != nil {
			rows.Close()
			return o, err
		}
		if i >= 0 && i < size {
			o.Buckets[i].In += in
			o.Buckets[i].Out += out
		}
	}
	if err = rows.Err(); err != nil {
		return o, err
	}
	for i, b := range []*Bucket{&o.Total, &o.Previous} {
		t := start - int64(i)*span*1000
		var records int64
		err = a.db.QueryRowContext(ctx, `SELECT coalesce(sum(iif(direction='inbound',bytes,0)),0),
			coalesce(sum(iif(direction='outbound',bytes,0)),0),coalesce(sum(`+openDenialSQL+`),0),
			coalesce(sum(`+openAlertSQL+`),0),count(*) FROM events WHERE ts>? AND ts<=?`, t, t+span*1000).
			Scan(&b.In, &b.Out, &b.Blocked, &b.Threats, &records)
		if i == 0 && !o.System.Geo {
			o.Unmapped = records
		}
		if err != nil {
			return o, err
		}
		var in, out int64
		err = a.db.QueryRowContext(ctx, "SELECT coalesce(sum(received),0),coalesce(sum(sent),0) FROM counters WHERE ts>? AND ts<=?", t, t+span*1000).Scan(&in, &out)
		if err != nil {
			return o, err
		}
		b.In += in
		b.Out += out
	}
	o.Locations = []Destination{}
	if o.System.Geo {
		rows, err = a.db.QueryContext(ctx, `SELECT country,city,lat,lon,count(*),sum(bytes),sum(`+openDenialSQL+`),sum(`+openAlertSQL+`),max(ts)
		FROM events WHERE ts>? AND ts<=? GROUP BY country,city,lat,lon ORDER BY count(*) DESC`, start, o.Now)
		if err != nil {
			return o, err
		}
		for rows.Next() {
			var d Destination
			if err = rows.Scan(&d.Country, &d.City, &d.Lat, &d.Lon, &d.Total, &d.Bytes, &d.Blocked, &d.Alerts, &d.Last); err != nil {
				rows.Close()
				return o, err
			}
			if d.Country == "" || (d.Lat == 0 && d.Lon == 0) || len(o.Locations) >= 300 {
				o.Unmapped += d.Total
				continue
			}
			o.Locations = append(o.Locations, d)
		}
		if err = rows.Err(); err != nil {
			return o, err
		}
	}
	o.Peers = []PeerTotal{}
	if !o.System.Geo {
		rows, err = a.db.QueryContext(ctx, `SELECT remote,count(*),sum(bytes) FROM events WHERE ts>? AND ts<=? AND remote<>'' GROUP BY remote ORDER BY 2 DESC,3 DESC,1 LIMIT 5`, start, o.Now)
		if err != nil {
			return o, err
		}
		for rows.Next() {
			var p PeerTotal
			if err = rows.Scan(&p.IP, &p.Total, &p.Bytes); err != nil {
				rows.Close()
				return o, err
			}
			o.Peers = append(o.Peers, p)
		}
		if err = rows.Err(); err != nil {
			return o, err
		}
	}
	f := filter{where: " WHERE " + openAlertSQL + " AND review='pending'", order: "ts DESC,id DESC", desktop: a.desktop != nil}
	p, err := queryPage(ctx, a.db, f, 6, 0, o.Now)
	if err != nil {
		return o, err
	}
	o.Latest = p.Events
	o.Pending = p.Total
	return o, nil
}
