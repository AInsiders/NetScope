package main

import (
	"context"
	"errors"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

func (a *App) extendFilter(f *filter, q url.Values) error {
	if a.desktop == nil {
		for _, k := range []string{"area", "image", "mac", "history", "lookup", "pid"} {
			if q.Get(k) != "" {
				return errors.New("this filter needs the desktop monitor")
			}
		}
		return nil
	}
	f.desktop = true
	switch q.Get("history") {
	case "1":
		if q.Get("scope") != "" && q.Get("scope") != "traffic" {
			return errors.New("saved records are available in Traffic")
		}
		f.history = true
	case "", "0":
	default:
		return errors.New("invalid history filter")
	}
	if mac := q.Get("mac"); mac != "" {
		mac = normalizeMAC(mac)
		if mac == "" {
			return errors.New("enter a complete hardware address")
		}
		f.add("id IN (SELECT event_id FROM desktop_facts WHERE json_extract(CAST(data AS TEXT),'$.mac')=?)", mac)
	}
	if p := q.Get("pid"); p != "" {
		pid, err := strconv.ParseUint(p, 10, 32)
		if err != nil || pid == 0 {
			return errors.New("enter a positive process ID")
		}
		f.add("pid=?", pid)
	}
	if scope := q.Get("area"); scope != "" {
		switch scope {
		case "lan", "private", "internet", "device", "group", "special":
			f.add("id IN (SELECT event_id FROM desktop_facts WHERE area=?)", scope)
		case "nearby":
			f.add("id IN (SELECT event_id FROM desktop_facts WHERE area IN ('lan','private'))")
		default:
			return errors.New("unknown network area")
		}
	}
	if search := strings.TrimSpace(q.Get("lookup")); search != "" {
		if len(search) > 160 {
			return errors.New("network search is too long")
		}
		escaped := "%" + strings.NewReplacer("!", "!!", "%", "!%", "_", "!_").Replace(search) + "%"
		f.add(`id IN (SELECT event_id FROM desktop_facts WHERE names LIKE ? ESCAPE '!' OR
          json_extract(CAST(data AS TEXT),'$.operator') LIKE ? ESCAPE '!' OR
          json_extract(CAST(data AS TEXT),'$.vendor') LIKE ? ESCAPE '!' OR
          json_extract(CAST(data AS TEXT),'$.adapter') LIKE ? ESCAPE '!' OR
          ('AS'||json_extract(CAST(data AS TEXT),'$.asn')) LIKE ? ESCAPE '!')`, escaped, escaped, escaped, escaped, escaped)
	}
	return nil
}

type relatedAlert struct {
	When      int64  `json:"when"`
	Origin    string `json:"origin"`
	Title     string `json:"title"`
	Severity  string `json:"severity"`
	Signature string `json:"signature"`
}
type connectionContext struct {
	Previous int              `json:"previous"`
	SameApp  int              `json:"sameApp"`
	First    int64            `json:"first"`
	Last     int64            `json:"last"`
	Reports  []relatedAlert   `json:"reports"`
	Facts    *connectionFacts `json:"facts,omitempty"`
}

// Match an IDS alert only by transport and the full endpoint pair within
// 30 seconds. A match is supporting evidence, never a protection decision.
func (d *desktopShield) connectionContext(ctx context.Context, raw string) (connectionContext, error) {
	var v connectionContext
	id, err := strconv.ParseInt(raw, 10, 64)
	if d == nil || id == 0 || err != nil {
		return v, errors.New("select a connection")
	}
	a := d.app
	f := filter{desktop: true}
	e, err := f.scan(a.db.QueryRowContext(ctx, "SELECT "+f.projection()+" FROM desktop_log WHERE id=?", id))
	if err != nil {
		return v, errors.New("this record has expired")
	}
	v.Facts = e.Facts
	if e.Remote == "" {
		return v, nil
	}
	var key string
	if err = a.db.QueryRowContext(ctx, "SELECT COALESCE((SELECT image_key FROM desktop_sources WHERE event_id=?),'')", id).Scan(&key); err != nil {
		return v, err
	}
	err = a.db.QueryRowContext(ctx, `SELECT COUNT(*),COALESCE(MIN(ts),0),COALESCE(MAX(ts),0),
        COALESCE(SUM(s.image_key=? AND s.image_key<>'' AND e.transport=? AND e.port=? AND e.direction=?),0)
        FROM desktop_log e LEFT JOIN desktop_sources s ON s.event_id=e.id
        WHERE remote=? AND (ts<? OR (ts=? AND e.id<?)) AND e.iface IN ('TCP table','Windows events','Windows firewall')`,
		key, e.Transport, e.Port, e.Direction, e.Remote, e.TS, e.TS, id).Scan(&v.Previous, &v.First, &v.Last, &v.SameApp)
	if err != nil {
		return v, err
	}
	if e.SPort <= 0 || e.DPort <= 0 || !localObservation(e.Interface) {
		return v, nil
	}
	rows, err := a.db.QueryContext(ctx, `SELECT ts,origin,title,severity,signature FROM desktop_log
        WHERE ts BETWEEN ? AND ? AND origin IN ('Snort','Suricata') AND transport=? COLLATE NOCASE AND
        ((src=? AND dst=? AND sport=? AND dport=?) OR (src=? AND dst=? AND sport=? AND dport=?))
        ORDER BY abs(ts-?) LIMIT 4`, e.TS-30000, e.TS+30000, e.Transport, e.Src, e.Dst, e.SPort, e.DPort, e.Dst, e.Src, e.DPort, e.SPort, e.TS)
	if err != nil {
		return v, err
	}
	defer rows.Close()
	for rows.Next() {
		var item relatedAlert
		if err = rows.Scan(&item.When, &item.Origin, &item.Title, &item.Severity, &item.Signature); err != nil {
			return v, err
		}
		v.Reports = append(v.Reports, item)
	}
	return v, rows.Err()
}

type socketPort struct {
	Local    string `json:"local"`
	Port     int    `json:"port"`
	Protocol string `json:"protocol"`
	PID      uint32 `json:"pid"`
	Program  string `json:"program"`
	Path     string `json:"path,omitempty"`
	Reach    string `json:"reach"`
}
type portList struct {
	Rows      []socketPort `json:"rows"`
	At        int64        `json:"at"`
	Issue     string       `json:"issue,omitempty"`
	Truncated bool         `json:"truncated"`
}

func (d *desktopShield) localEndpoints() (portList, error) {
	v := portList{At: time.Now().UnixMilli(), Rows: []socketPort{}}
	if d == nil || d.snapshot == nil || !d.app.settings().Capture {
		return v, errors.New("resume monitoring to show local ports")
	}
	s, err := d.snapshot()
	if err != nil {
		return v, errors.New("the TCP table is unavailable")
	}
	programs := d.app.settings().Programs && d.files != nil
	owners := map[uint32]processSource{}
	add := func(ep netip.AddrPort, pid uint32, proto string) {
		if !ep.IsValid() || ep.Port() == 0 {
			return
		}
		if len(v.Rows) >= 4096 {
			v.Truncated = true
			return
		}
		row := socketPort{Local: ep.Addr().String(), Protocol: proto, Port: int(ep.Port()), Reach: "One interface"}
		if ep.Addr().IsUnspecified() {
			row.Reach = "All interfaces"
		}
		if ep.Addr().IsLoopback() {
			row.Reach = "This PC only"
		}
		if programs && pid != 0 {
			owner, found := owners[pid]
			if !found {
				owner = d.files.process(pid)
				owners[pid] = owner
			}
			row.PID = pid
			if owner.Started/1000000 <= v.At {
				row.Program, row.Path = owner.Program, owner.Path
			}
		}
		v.Rows = append(v.Rows, row)
	}
	for _, entry := range s.sockets {
		if entry.state == "listen" {
			add(entry.Local, entry.pid, "TCP")
		}
	}
	if d.udpPorts != nil {
		entries, err := d.udpPorts()
		if err != nil {
			v.Issue = "Windows could not report all UDP ports."
		}
		for _, entry := range entries {
			add(entry.Local, entry.pid, "UDP")
		}
	}
	sort.Slice(v.Rows, func(i, j int) bool {
		a, b := v.Rows[i], v.Rows[j]
		if a.Program != b.Program {
			return a.Program < b.Program
		}
		if a.Port != b.Port {
			return a.Port < b.Port
		}
		return a.Local+a.Protocol < b.Local+b.Protocol
	})
	if cfg := d.app.settings(); !cfg.Capture || !cfg.Programs && programs {
		return portList{}, errors.New("settings changed. Refresh the port list")
	}
	return v, nil
}
