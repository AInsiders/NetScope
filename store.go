package main

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

type Event struct {
	FileHash string `json:"sha256"`
	Match    string `json:"match"`
	List     string `json:"list"`
	Evidence string `json:"evidence"`

	Program      string           `json:"program"`
	PID          uint32           `json:"pid"`
	TimeInferred bool             `json:"-"` // only used to gate live decisions at ingestion
	Facts        *connectionFacts `json:"network,omitempty"`
	socketState  string
	owner        *processSource // desktop only, never part of the exported event
	udpReply     bool           // same process and endpoints recently observed in the opposite direction
	ID           int64          `json:"id"`
	Advice       string         `json:"advice"`
	Priority     int            `json:"priority"`
	TS           int64          `json:"ts"`
	Direction    string         `json:"direction"`
	Src          string         `json:"src"`
	Dst          string         `json:"dst"`
	SPort        int            `json:"sport"`
	DPort        int            `json:"dport"`
	Remote       string         `json:"remote"`
	Port         int            `json:"port"`
	Protocol     string         `json:"protocol"`
	Transport    string         `json:"transport"`
	Bytes        int64          `json:"bytes"`
	Packets      int64          `json:"packets"`
	Verdict      string         `json:"verdict"`
	Origin       string         `json:"origin"`
	Domain       string         `json:"domain"`
	Severity     string         `json:"severity"`
	Score        int            `json:"score"`
	Title        string         `json:"title"`
	Detail       string         `json:"detail"`
	Signature    string         `json:"signature"`
	Review       string         `json:"review"`
	Interface    string         `json:"iface"`
	Place
}

type Place struct {
	Country string  `json:"country"`
	City    string  `json:"city"`
	Lat     float64 `json:"lat"`
	Lon     float64 `json:"lon"`
}

func (e *Event) derive() {
	e.Remote = e.Src
	if e.Direction == "outbound" {
		e.Remote = e.Dst
	}
	if e.Port == 0 {
		e.Port = e.DPort
		if e.SPort > 0 && (e.DPort == 0 || (e.SPort < e.DPort && e.DPort >= 1024)) {
			e.Port = e.SPort
		}
	}
	if e.Protocol == "" {
		e.Protocol = e.Transport
	}
	if e.Severity != "" && e.Review == "" {
		e.Review = "pending"
	}
	if e.Verdict == "" {
		e.Verdict = "observed"
	}
}

type Rule struct {
	IP      string `json:"ip"`
	Action  string `json:"action"`
	Reason  string `json:"reason"`
	Created int64  `json:"created"`
	Source  string `json:"source"`
}
type Label struct {
	Key    string `json:"key"`
	Choice string `json:"choice"`
	TS     int64  `json:"ts"`
}
type Audit struct {
	TS      int64  `json:"ts"`
	Message string `json:"message"`
}

const cols = "ts,direction,src,dst,sport,dport,remote,port,protocol,transport,bytes,packets,verdict,origin,domain,severity,score,title,detail,signature,review,iface,country,city,lat,lon,advice,priority,program,pid,sha256,matched,decision,evidence"
const insertEvent = "INSERT INTO events(" + cols + ") VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)"

func scanEvent(row interface{ Scan(...any) error }) (e Event, err error) {
	return scanExtended(row)
}
func scanExtended(row interface{ Scan(...any) error }, extra ...any) (e Event, err error) {
	targets := []any{&e.ID, &e.TS, &e.Direction, &e.Src, &e.Dst, &e.SPort, &e.DPort, &e.Remote, &e.Port,
		&e.Protocol, &e.Transport, &e.Bytes, &e.Packets, &e.Verdict, &e.Origin, &e.Domain, &e.Severity,
		&e.Score, &e.Title, &e.Detail, &e.Signature, &e.Review, &e.Interface, &e.Country, &e.City, &e.Lat, &e.Lon, &e.Advice, &e.Priority, &e.Program, &e.PID, &e.FileHash, &e.Match, &e.List, &e.Evidence}
	err = row.Scan(append(targets, extra...)...)
	return
}

func saveEvents(db *sql.DB, events []Event) error {
	return storeRecords(db, events, false)
}
func storeRecords(db *sql.DB, events []Event, previous bool) error {
	if len(events) == 0 {
		return nil
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	statement := insertEvent
	if previous {
		statement = strings.Replace(statement, "INSERT INTO events(", "INSERT INTO desktop_previous(id,", 1)
		statement = strings.Replace(statement, "VALUES (", "VALUES (?,", 1)
	}
	st, err := tx.Prepare(statement)
	if err != nil {
		return err
	}
	defer st.Close()
	var source, details *sql.Stmt
	for i := range events {
		e := &events[i]
		e.derive()
		args := []any{e.TS, e.Direction, e.Src, e.Dst, e.SPort, e.DPort, e.Remote, e.Port, e.Protocol, e.Transport,
			e.Bytes, e.Packets, e.Verdict, e.Origin, e.Domain, e.Severity, e.Score, e.Title, e.Detail, e.Signature,
			e.Review, e.Interface, e.Country, e.City, e.Lat, e.Lon, e.Advice, e.Priority, e.Program, e.PID, e.FileHash, e.Match, e.List, e.Evidence}
		if previous {
			if e.ID >= 0 {
				return errors.New("invalid historical record")
			}
			args = append([]any{e.ID}, args...)
		}
		r, err := st.Exec(args...)
		if err != nil {
			return err
		}
		if !previous {
			e.ID, err = r.LastInsertId()
			if err != nil {
				return err
			}
		}
		if e.Facts != nil {
			if details == nil {
				details, err = tx.Prepare("INSERT INTO desktop_facts(event_id,data,area,names) VALUES(?,?,?,?)")
				if err != nil {
					return err
				}
				defer details.Close()
			}
			data, err := json.Marshal(e.Facts)
			if err != nil {
				return err
			}
			if _, err = details.Exec(e.ID, data, e.Facts.Area, strings.Join(e.Facts.Names, " ")); err != nil {
				return err
			}
		}
		if s := e.owner; s != nil && localObservation(e.Interface) {
			if source == nil {
				source, err = tx.Prepare("INSERT INTO desktop_sources(event_id,image_key,location,started,reason,stamp) VALUES (?,?,?,?,?,?)")
				if err != nil {
					return err
				}
				defer source.Close()
			}
			if _, err = source.Exec(e.ID, imageKey(s.Path), s.Path, s.Started, s.Reason, s.Stamp); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

func openStore(path string) (*sql.DB, error) {
	if strings.Contains(path, "?") {
		return nil, errors.New("database paths cannot contain a question mark")
	}
	// Apply these per-connection settings before the first statement.
	// A WAL reader (such as a CSV export) can coexist with a capture writer.
	db, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)")
	if err != nil {
		return nil, err
	}
	if path == ":memory:" {
		db.SetMaxOpenConns(1)
	} else {
		db.SetMaxOpenConns(4)
		db.SetMaxIdleConns(4)
	}
	_, err = db.Exec(`
	PRAGMA busy_timeout=5000;
	PRAGMA journal_mode=WAL;
	PRAGMA synchronous=NORMAL;
	CREATE TABLE IF NOT EXISTS events(
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		ts INTEGER NOT NULL,direction TEXT,src TEXT,dst TEXT,sport INTEGER,dport INTEGER,
		remote TEXT,port INTEGER,protocol TEXT,transport TEXT,bytes INTEGER,packets INTEGER,
		verdict TEXT,origin TEXT,domain TEXT,severity TEXT,score INTEGER,title TEXT,detail TEXT,
		signature TEXT,review TEXT,iface TEXT,country TEXT,city TEXT,lat REAL,lon REAL,advice TEXT,priority INTEGER,program TEXT NOT NULL DEFAULT '',pid INTEGER NOT NULL DEFAULT 0,sha256 TEXT NOT NULL DEFAULT '',matched TEXT NOT NULL DEFAULT '',decision TEXT NOT NULL DEFAULT '',evidence TEXT NOT NULL DEFAULT ''
	);
	CREATE INDEX IF NOT EXISTS time_idx ON events(ts DESC,id DESC);
	CREATE INDEX IF NOT EXISTS alert_idx ON events(review,ts DESC) WHERE severity<>'';
	CREATE INDEX IF NOT EXISTS peer_idx ON events(remote,ts DESC);
	CREATE TABLE IF NOT EXISTS taught(eventID INTEGER PRIMARY KEY,lessonID INTEGER NOT NULL UNIQUE);
    CREATE TRIGGER IF NOT EXISTS forget_taught AFTER DELETE ON events BEGIN DELETE FROM taught WHERE eventID=OLD.id; END;
	CREATE TABLE IF NOT EXISTS filters(name TEXT COLLATE NOCASE PRIMARY KEY,params BLOB);
	CREATE TABLE IF NOT EXISTS prefs(key TEXT PRIMARY KEY,value BLOB);
	CREATE TABLE IF NOT EXISTS rules(ip TEXT PRIMARY KEY,action TEXT,reason TEXT,created INTEGER,source TEXT);
	CREATE TABLE IF NOT EXISTS network_cache(id INTEGER PRIMARY KEY CHECK(id=1),domains BLOB NOT NULL,addresses BLOB NOT NULL);
    CREATE TABLE IF NOT EXISTS decisions(key TEXT PRIMARY KEY,choice TEXT NOT NULL,ts INTEGER NOT NULL,reason TEXT NOT NULL,peer TEXT NOT NULL,eventID INTEGER NOT NULL,trained INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS examples(key TEXT PRIMARY KEY,choice TEXT NOT NULL,ts INTEGER NOT NULL,example BLOB NOT NULL);
    CREATE TABLE IF NOT EXISTS labels(key TEXT PRIMARY KEY,choice TEXT,ts INTEGER);
	CREATE TABLE IF NOT EXISTS audit(ts INTEGER,message TEXT);
	CREATE TABLE IF NOT EXISTS counters(ts INTEGER PRIMARY KEY,received INTEGER,sent INTEGER);`)
	if err != nil {
		db.Close()
		return nil, err
	}
	// Preserve logs created by an earlier build without process attribution.
	var fields int
	if err = db.QueryRow("SELECT COUNT(*) FROM pragma_table_info('events') WHERE name='program'").Scan(&fields); err == nil && fields == 0 {
		_, err = db.Exec("BEGIN; ALTER TABLE events ADD COLUMN program TEXT NOT NULL DEFAULT ''; ALTER TABLE events ADD COLUMN pid INTEGER NOT NULL DEFAULT 0; COMMIT")
	}
	if err != nil {
		db.Close()
		return nil, err
	}
	// Migrate v1.0 profiles in place without touching traffic, labels or rules.
	for _, column := range []string{"sha256", "matched", "decision", "evidence"} {
		if err = db.QueryRow("SELECT COUNT(*) FROM pragma_table_info('events') WHERE name=?", column).Scan(&fields); err == nil && fields == 0 {
			_, err = db.Exec("ALTER TABLE events ADD COLUMN " + column + " TEXT NOT NULL DEFAULT ''")
		}
		if err != nil {
			db.Close()
			return nil, err
		}
	}
	if path == ":memory:" {
		if _, err = db.Exec(sessionSources + "CREATE INDEX session_open_denials ON events(direction) WHERE " + openWindowsDenialSQL); err != nil {
			db.Close()
			return nil, err
		}
	}
	return db, nil
}

func saveValue(db *sql.DB, key string, value any) error {
	b, err := json.Marshal(value)
	if err != nil {
		return err
	}
	_, err = db.Exec("INSERT OR REPLACE INTO prefs VALUES (?,?)", key, b)
	return err
}
func readValue(db *sql.DB, key string, value any) error {
	var b []byte
	err := db.QueryRow("SELECT value FROM prefs WHERE key=?", key).Scan(&b)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return json.Unmarshal(b, value)
}

type filter struct {
	where   string
	args    []any
	order   string
	desktop bool
	history bool
}

func (f filter) table() string {
	if f.history && f.desktop {
		return "desktop_log"
	}
	return "events"
}
func (f filter) projection() string {
	if f.desktop {
		return "id," + cols + ",(SELECT data FROM desktop_facts WHERE event_id=id)"
	}
	return "id," + cols
}
func (f filter) scan(row interface{ Scan(...any) error }) (Event, error) {
	if !f.desktop {
		return scanEvent(row)
	}
	var raw []byte
	e, err := scanExtended(row, &raw)
	if err == nil && len(raw) > 0 {
		err = json.Unmarshal(raw, &e.Facts)
	}
	return e, err
}

func (f *filter) add(clause string, args ...any) {
	f.where += " AND (" + clause + ")"
	f.args = append(f.args, args...)
}
func parseWindow(q url.Values) (int64, error) {
	switch q.Get("window") {
	case "":
		return 3600, nil
	case "300", "900", "3600", "21600", "86400", "604800", "2592000", "0":
		return strconv.ParseInt(q.Get("window"), 10, 64)
	}
	return 0, errors.New("invalid time window")
}

func makeFilter(q url.Values, now int64) (f filter, err error) {
	f = filter{where: " WHERE 1=1", order: "ts DESC,id DESC"}
	window, err := parseWindow(q)
	if err != nil {
		return f, err
	}
	if q.Get("min") != "" && q.Get("max") != "" {
		floor, err1 := strconv.ParseInt(q.Get("min"), 10, 64)
		ceil, err2 := strconv.ParseInt(q.Get("max"), 10, 64)
		if err1 != nil || err2 != nil || floor > ceil {
			return f, errors.New("minimum bytes must not exceed maximum bytes")
		}
	}
	if v := q.Get("until"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 {
			return f, errors.New("invalid end time")
		}
		now = n
	}
	if q.Get("until") != "" || window != 0 {
		f.add("ts<=?", now)
	}
	if v := q.Get("since"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 || n > now {
			return f, errors.New("invalid start time")
		}
		f.add("ts>=?", n)
	} else if window > 0 {
		f.add("ts>?", now-window*1000)
	}
	switch q.Get("scope") {
	case "", "traffic":
	case "alerts":
		f.add("severity<>''")
	case "ids":
		f.add("origin IN ('Snort','Suricata')")
	case "intel":
		f.add("matched<>''")
	case "ai":
		f.add("origin='AI'")
	default:
		return f, errors.New("unknown log")
	}
	for _, s := range []string{"direction", "origin", "verdict", "severity", "review", "country", "iface", "signature", "decision", "matched", "sha256"} {
		if v := q.Get(s); v != "" {
			if s == "review" && v == "open" {
				f.add("id>0 AND (" + openAlertSQL + " OR " + openDenialSQL + ")")
				continue
			}
			if s == "review" && v == "closed" {
				f.add("review IN ('safe','reviewed','resolved')")
				continue
			}
			if s == "matched" && v == "any" {
				f.add("matched<>''")
				continue
			}
			if s == "sha256" {
				v = strings.ToLower(v)
			}
			f.add(s+"=?", v)
		}
	}
	if v := q.Get("protocol"); v != "" {
		f.add("protocol=? OR transport=?", v, v)
	}
	if v := strings.TrimSpace(q.Get("q")); v != "" {
		if len(v) > 180 {
			return f, errors.New("search is too long")
		}
		lit := "%" + strings.NewReplacer("!", "!!", "%", "!%", "_", "!_").Replace(v) + "%"
		f.add(`src LIKE ? ESCAPE '!' OR dst LIKE ? ESCAPE '!' OR domain LIKE ? ESCAPE '!' OR
		 title LIKE ? ESCAPE '!' OR signature LIKE ? ESCAPE '!' OR protocol LIKE ? ESCAPE '!' OR
		 transport LIKE ? ESCAPE '!' OR city LIKE ? ESCAPE '!' OR origin LIKE ? ESCAPE '!' OR
		 program LIKE ? ESCAPE '!' OR sha256 LIKE ? ESCAPE '!' OR matched LIKE ? ESCAPE '!' OR evidence LIKE ? ESCAPE '!' OR sport=? OR dport=? OR pid=?`, lit, lit, lit, lit, lit, lit, lit, lit, lit, lit, lit, lit, lit, v, v, v)
	}
	if q.Get("unidentified") == "1" {
		f.add("program='' AND iface IN ('TCP table','Windows events','Windows firewall')")
	}
	if key := q.Get("image"); key != "" {
		if key == "unknown" {
			f.add("iface IN ('TCP table','Windows events','Windows firewall') AND id NOT IN (SELECT event_id FROM desktop_sources WHERE image_key<>'')")
		} else {
			if _, err := hex.DecodeString(key); len(key) != 32 || err != nil {
				return f, errors.New("invalid application location filter")
			}
			f.add("id IN (SELECT event_id FROM desktop_sources WHERE image_key=?)", strings.ToLower(key))
		}
	}
	if app := strings.TrimSpace(q.Get("program")); app != "" {
		f.add("program=? COLLATE NOCASE", app)
	}
	for _, s := range []string{"src", "dst", "remote"} {
		v := strings.TrimSpace(q.Get(s))
		if v == "" {
			continue
		}
		if ip, e := netip.ParseAddr(v); e == nil {
			f.add(s+"=?", ip.Unmap().String())
			continue
		}
		prefix, e := netip.ParsePrefix(v)
		if e != nil {
			return f, fmt.Errorf("enter a valid IP address or CIDR for %s", s)
		}
		f.add("in_network("+s+",?)=1", prefix.Masked().String())
	}
	if v := q.Get("ports"); v != "" {
		pieces := strings.Split(v, ",")
		if len(pieces) > 20 {
			return f, errors.New("use at most 20 port ranges")
		}
		expr := []string{}
		vals := []any{}
		for _, piece := range pieces {
			a, b, has := strings.Cut(strings.TrimSpace(piece), "-")
			if !has {
				b = a
			}
			x, e1 := strconv.Atoi(strings.TrimSpace(a))
			y, e2 := strconv.Atoi(strings.TrimSpace(b))
			if e1 != nil || e2 != nil || x < 0 || y > 65535 || y < x {
				return f, errors.New("ports must be 0–65535, separated by commas or ranges")
			}
			expr = append(expr, "sport BETWEEN ? AND ? OR dport BETWEEN ? AND ?")
			vals = append(vals, x, y, x, y)
		}
		f.add(strings.Join(expr, " OR "), vals...)
	}
	for _, s := range []string{"min", "max", "maxId"} {
		if v := q.Get(s); v != "" {
			n, e := strconv.ParseInt(v, 10, 64)
			if e != nil || n < 0 {
				return f, errors.New("invalid numeric limit")
			}
			op := map[string]string{"min": "bytes>=?", "max": "bytes<=?", "maxId": "id<=?"}
			f.add(op[s], n)
		}
	}
	switch q.Get("sort") {
	case "oldest":
		f.order = "ts ASC,id ASC"
	case "largest":
		f.order = "bytes DESC,id DESC"
	case "priority":
		f.order = "priority DESC,ts DESC,id DESC"
	case "risk":
		f.order = "score DESC,ts DESC,id DESC"
	}
	return f, nil
}

type Page struct {
	Events []Event `json:"events"`
	Total  int     `json:"total"`
	MaxID  int64   `json:"maxId"`
	At     int64   `json:"at"`
}

func queryPage(ctx context.Context, db *sql.DB, f filter, limit, offset int, at int64) (p Page, err error) {
	p.Events = []Event{}
	p.At = at
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return p, err
	}
	defer tx.Rollback()
	if err = tx.QueryRowContext(ctx, "SELECT COUNT(*),max(0,coalesce(max(id),0)) FROM "+f.table()+f.where, f.args...).Scan(&p.Total, &p.MaxID); err != nil {
		return p, err
	}
	rows, err := tx.QueryContext(ctx, "SELECT "+f.projection()+" FROM "+f.table()+f.where+" ORDER BY "+f.order+" LIMIT ? OFFSET ?", append(f.args, limit, offset)...)
	if err != nil {
		return p, err
	}
	defer rows.Close()
	for rows.Next() {
		ev, e := f.scan(rows)
		if e != nil {
			return p, e
		}
		p.Events = append(p.Events, ev)
	}
	return p, rows.Err()
}
func (a *App) audit(message string) {
	_, err := a.db.Exec("INSERT INTO audit VALUES (?,?)", time.Now().UnixMilli(), message)
	if err != nil {
		a.storageError(err)
	}
}
