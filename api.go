package main

import (
	"context"
	"crypto/subtle"
	"embed"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

//go:embed web/dist
var ui embed.FS

type Response struct {
	Temporary []lease `json:"temporary"`
	Rules     []Rule  `json:"rules"`
	Activity  []Audit `json:"activity"`
}

func (a *App) actions() (log Response, err error) {
	log.Rules = []Rule{}
	log.Temporary = []lease{}
	log.Activity = []Audit{}
	a.mu.RLock()
	for _, v := range a.temporary {
		log.Temporary = append(log.Temporary, v)
	}
	for _, r := range a.rules {
		log.Rules = append(log.Rules, r)
	}
	a.mu.RUnlock()
	sort.Slice(log.Rules, func(i, j int) bool { return log.Rules[i].Created > log.Rules[j].Created })
	rows, err := a.db.Query("SELECT ts,message FROM audit ORDER BY ts DESC,rowid DESC LIMIT 100")
	if err != nil {
		return log, err
	}
	defer rows.Close()
	for rows.Next() {
		var item Audit
		if err = rows.Scan(&item.TS, &item.Message); err != nil {
			return log, err
		}
		log.Activity = append(log.Activity, item)
	}
	return log, rows.Err()
}
func send(w http.ResponseWriter, code int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(value)
}
func reject(w http.ResponseWriter, code int, err error) {
	send(w, code, map[string]string{"error": err.Error()})
}
func numeric(s string, fallback, minVal, maxVal int) int {
	n, err := strconv.Atoi(s)
	if err != nil {
		return fallback
	}
	return max(minVal, min(n, maxVal))
}
func (a *App) handler(key string) http.Handler {
	root, _ := fs.Sub(ui, "web/dist")
	static := http.FileServerFS(root)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		companionSync := key != "" && a.opt.Live && r.URL.Path == "/api/family/sync" && r.Method == "POST"
		frame := "'self' https://*.chatgpt.com https://chatgpt.com https://*.chatgpt.site"
		if a.desktop != nil {
			frame = "'none'"
			w.Header().Set("X-Frame-Options", "DENY")
		}
		if key != "" {
			frame = "'none'"
			w.Header().Set("X-Frame-Options", "DENY")
			// Live and replay sessions accept only local authority and peer addresses.
			host, _, e := net.SplitHostPort(r.Host)
			peer, _, pe := net.SplitHostPort(r.RemoteAddr)
			if e != nil || pe != nil || (!net.ParseIP(host).IsLoopback() && host != "localhost") || !net.ParseIP(peer).IsLoopback() {
				reject(w, 403, errors.New("this monitor is local only"))
				return
			}
			if raw := r.Header.Get("Origin"); raw != "" {
				u, err := url.Parse(raw)
				if (err != nil || u.Host != r.Host || u.Scheme != "http") && !(companionSync && browserOrigin(raw)) {
					reject(w, 403, errors.New("origin not allowed"))
					return
				}
			}
		}
		w.Header().Set("Content-Security-Policy", "default-src 'self'; base-uri 'none'; form-action 'none'; object-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self'; frame-ancestors "+frame)
		if !strings.HasPrefix(r.URL.Path, "/api/") {
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				http.Error(w, "GET only", 405)
				return
			}
			static.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		if companionSync {
			a.syncFamily(w, r)
			return
		}
		if key != "" && subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+key)) != 1 {
			reject(w, 401, errors.New("open the private link printed by the NetScope process"))
			return
		}
		if r.Method == "POST" {
			if r.Header.Get("X-NetScope") != "1" {
				reject(w, 403, errors.New("missing request header"))
				return
			}
			a.post(w, r)
			return
		}
		if r.Method != "GET" {
			reject(w, 405, errors.New("unsupported request method"))
			return
		}
		q := r.URL.Query()
		ctx, cancel := context.WithTimeout(r.Context(), 40*time.Second)
		defer cancel()
		var result any
		var err error
		switch r.URL.Path {
		case "/api/family":
			result = a.familyStatus()
		case "/api/library":
			result = a.libraryInfo()
		case "/api/catalog":
			result, err = a.library.Search(q.Get("section"), q.Get("filter"), q.Get("q"), numeric(q.Get("offset"), 0, 0, 1000000), numeric(q.Get("limit"), 12, 1, 100))
		case "/api/lists":
			result = a.listDecisions()
		case "/api/overview":
			result, err = a.overview(ctx, q)
		case "/api/research":
			result, err = a.desktop.research(ctx, q.Get("q"))
		case "/api/neighbors":
			result, err = a.desktop.localDevices(ctx, q.Get("history") == "1")
		case "/api/context":
			result, err = a.desktop.connectionContext(ctx, q.Get("id"))
		case "/api/endpoints":
			result, err = a.desktop.localEndpoints()
		case "/api/devices":
			result, err = a.desktop.devicePage()
		case "/api/app-source":
			result, err = a.desktop.sourceInfo(ctx, q.Get("id"))
		case "/api/flow-explanation":
			result, err = a.desktop.explain(ctx, q.Get("id"))
		case "/api/access-preview":
			result, err = a.desktop.preview(ctx, q.Get("mode"))
		case "/api/programs":
			result, err = a.programs(ctx, q)
		case "/api/events", "/api/export":
			if q.Get("image") != "" && (a.desktop == nil || !a.settings().Programs) {
				reject(w, 400, errors.New("application locations are unavailable"))
				return
			}
			at := time.Now().UnixMilli()
			f, e := makeFilter(q, at)
			if e == nil {
				e = a.extendFilter(&f, q)
			}
			if e != nil {
				reject(w, 400, e)
				return
			}
			if r.URL.Path == "/api/export" {
				a.export(ctx, w, f)
				return
			}
			result, err = queryPage(ctx, a.db, f, numeric(q.Get("limit"), 25, 1, 200), numeric(q.Get("offset"), 0, 0, 1_000_000_000), at)
		case "/api/actions":
			result, err = a.actions()
		case "/api/filters":
			result, err = a.savedFilters()
		case "/api/learning":
			result = a.report()
		case "/api/home":
			result = a.homeData(ctx)
		case "/api/dependencies":
			result = dependencies(a.opt, key != "" && a.opt.Live)
		case "/api/system":
			result = a.system()
		default:
			reject(w, 404, errors.New("no such resource"))
			return
		}
		if err != nil {
			reject(w, 400, err)
			return
		}
		send(w, 200, result)
	})
}
func (a *App) post(w http.ResponseWriter, r *http.Request) {
	maxSize := int64(8192)
	if r.URL.Path == "/api/family" || r.URL.Path == "/api/home" || r.URL.Path == "/api/approvals" {
		maxSize = 64 << 10
	}
	if r.URL.Path == "/api/ids/import" {
		maxSize = 8 << 20
	}
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxSize))
	if err != nil {
		reject(w, 413, errors.New("request exceeds the size limit"))
		return
	}
	var p struct {
		SavedFilter
		ID      int64     `json:"id"`
		Choice  string    `json:"choice"`
		IP      string    `json:"ip"`
		Action  string    `json:"action"`
		Reason  string    `json:"reason"`
		Key     string    `json:"key"`
		Confirm bool      `json:"confirm"`
		Target  string    `json:"target"`
		Shape   []float64 `json:"shape"`
		TS      int64     `json:"ts"`
	}
	if r.URL.Path != "/api/ids/import" && r.URL.Path != "/api/settings" && r.URL.Path != "/api/home" {
		if err = json.Unmarshal(b, &p); err != nil {
			reject(w, 400, errors.New("invalid request data"))
			return
		}
	}
	var result any = map[string]bool{"ok": true}
	switch r.URL.Path {
	case "/api/home":
		var input homeInput
		if err = json.Unmarshal(b, &input); err != nil {
			err = errors.New("invalid home network request")
		} else {
			ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
			defer cancel()
			result, err = a.homeAction(ctx, input)
		}
		clear(b)
	case "/api/family/bundle":
		var input familyInput
		var data []byte
		if json.Unmarshal(b, &input) != nil {
			err = errors.New("invalid browser companion request")
		} else if data, err = a.familyBundle(r.Host, input.Session); err == nil {
			w.Header().Set("Content-Type", "application/zip")
			w.Header().Set("Content-Disposition", "attachment; filename=NetScope-Family.zip")
			_, _ = w.Write(data)
			return
		}
	case "/api/family":
		var input familyInput
		if json.Unmarshal(b, &input) != nil {
			err = errors.New("invalid family request")
		} else {
			result, err = a.familyAction(input)
		}
	case "/api/registry":
		if a.desktop == nil || !p.Confirm {
			err = errors.New("confirm this public registry lookup")
		} else {
			result, err = a.desktop.queryRegistry(r.Context(), p.IP)
		}
	case "/api/clear-history":
		if a.desktop == nil || !p.Confirm || p.Action != "clear-connection-history" || a.desktop.history == nil {
			err = errors.New("confirm clearing connection history")
		} else {
			err = a.desktop.clearConnections()
		}
	case "/api/devices":
		result, err = a.desktop.deviceAction(b)
	case "/api/app-check":
		var fields map[string]json.RawMessage
		if a.desktop == nil || !p.Confirm || p.ID <= 0 || json.Unmarshal(b, &fields) != nil || len(fields) != 2 || fields["id"] == nil || fields["confirm"] == nil {
			err = errors.New("select a current local app to check")
		} else {
			result, err = a.desktop.checkObservedApp(r.Context(), p.ID, "")
		}
	case "/api/app-folder":
		var fields map[string]json.RawMessage
		if a.desktop == nil || !p.Confirm || p.ID == 0 || json.Unmarshal(b, &fields) != nil || len(fields) != 2 || fields["id"] == nil || fields["confirm"] == nil {
			err = errors.New("select a connection to show its location")
		} else {
			err = a.desktop.showSource(r.Context(), p.ID)
		}
	case "/api/approvals":
		result, err = a.desktop.approvalBatch(r.Context(), b)
	case "/api/desktop":
		if a.desktop == nil || !p.Confirm {
			err = errors.New("confirm this action in the Windows app")
		} else if p.Action == "choose-app" {
			result, err = a.desktop.selectProgram()
		} else {
			err = a.desktop.action(r.Context(), p.Action, p.Key)
		}
	case "/api/lookup":
		result, err = a.checkSummary(p.Target, p.Shape)
	case "/api/list":
		err = a.editDecision(p.Key, p.Target, p.Choice, p.Reason, p.TS)
	case "/api/drill":
		result, err = a.simulationDrill()
	case "/api/settings":
		err = a.updateSettings(b)
	case "/api/rule":
		err = a.changeRule(p.IP, p.Action, p.Reason, "Manual")
	case "/api/coach":
		result, err = a.coach(p.Action, p.ID, p.Choice)
	case "/api/review":
		var feedback ReviewResult
		err = a.reviewInto(p.ID, p.Choice, &feedback)
		result = feedback
	case "/api/filter":
		err = a.editFilter(p.Action, p.SavedFilter)
	case "/api/forget":
		err = a.forget(p.Key)
	case "/api/self-test":
		result = selfTest()
	case "/api/reset-learning":
		if p.Confirm {
			err = a.resetLearning()
		} else {
			err = errors.New("confirm reset to continue")
		}
	case "/api/ids/choose":
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(5 * time.Minute))
		var connected bool
		connected, err = a.chooseLog(nativeLogPicker)
		result = map[string]bool{"connected": connected}
	case "/api/ids/import":
		var info ImportResult
		info, err = a.readAlerts(b, false)
		result = info
		if err == nil {
			a.audit(fmt.Sprintf("Imported IDS log · %d alerts · %d invalid", info.Added, info.Invalid))
		}
	default:
		reject(w, 404, errors.New("no such action"))
		return
	}
	if err != nil {
		reject(w, 400, err)
		return
	}
	send(w, 200, result)
}
func spreadsheet(s string) string {
	clean := strings.TrimSpace(s)
	if clean != "" && strings.ContainsAny(clean[:1], "=+-@") {
		return "'" + s
	}
	return s
}
func (a *App) export(ctx context.Context, w http.ResponseWriter, f filter) {
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", "attachment; filename=netscope-traffic.csv")
	c := csv.NewWriter(w)
	defer c.Flush()
	_ = c.Write([]string{"Time UTC", "Direction", "Source", "Source port", "Destination", "Destination port", "Protocol", "Transport", "Bytes", "Packets", "Status", "Origin", "Domain", "Country", "City", "Interface", "Severity", "Risk", "Alert", "Detail", "Signature", "Review", "AI recommendation", "Priority", "Application", "Process ID", "SHA-256", "Database match", "List decision", "Evidence"})
	// Copy a bounded page at a time before writing to the browser so a slow
	// reader cannot hold the database connection or starve packet ingestion.
	var maxID int64
	if err := a.db.QueryRowContext(ctx, "SELECT coalesce(max(id),0) FROM events").Scan(&maxID); err != nil {
		return
	}
	f.add("id<=?", maxID)
	for offset := 0; ; offset += 1000 {
		rows, err := a.db.QueryContext(ctx, "SELECT "+f.projection()+" FROM "+f.table()+f.where+" ORDER BY "+f.order+" LIMIT 1000 OFFSET ?", append(f.args, offset)...)
		if err != nil {
			return
		}
		batch := []Event{}
		for rows.Next() {
			e, err := f.scan(rows)
			if err != nil {
				rows.Close()
				return
			}
			batch = append(batch, e)
		}
		rows.Close()
		for _, e := range batch {
			pid := ""
			if e.PID > 0 {
				pid = strconv.FormatUint(uint64(e.PID), 10)
			}
			row := []string{time.UnixMilli(e.TS).UTC().Format(time.RFC3339Nano), e.Direction, e.Src, strconv.Itoa(e.SPort), e.Dst, strconv.Itoa(e.DPort), e.Protocol, e.Transport,
				strconv.FormatInt(e.Bytes, 10), strconv.FormatInt(e.Packets, 10), e.Verdict, e.Origin, e.Domain, e.Country, e.City, e.Interface, e.Severity,
				strconv.Itoa(e.Score), e.Title, e.Detail, e.Signature, e.Review, e.Advice, strconv.Itoa(e.Priority), e.Program, pid, e.FileHash, e.Match, e.List, e.Evidence}
			for i := range row {
				row[i] = spreadsheet(row[i])
			}
			if c.Write(row) != nil {
				return
			}
		}
		if len(batch) < 1000 {
			return
		}
	}
}
