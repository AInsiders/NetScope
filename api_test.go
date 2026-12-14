package main

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

const localURL = "http://127.0.0.1:7331"

func call(h http.Handler, method, path, body string, adjust func(*http.Request)) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, localURL+path, strings.NewReader(body))
	r.RemoteAddr = "127.0.0.1:55251"
	r.Header.Set("Origin", localURL)
	r.Header.Set("Authorization", "Bearer session")
	r.Header.Set("X-NetScope", "1")
	if adjust != nil {
		adjust(r)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestPrivateAPIBoundaries(t *testing.T) {
	a := testMonitor(t, Options{Pcap: "offline", ExtraLocal: []netip.Addr{netip.MustParseAddr(demoIP)}})
	h := a.handler("session")
	for _, tc := range []struct {
		name   string
		adjust func(*http.Request)
		code   int
	}{
		{"local", nil, 200},
		{"missing key", func(r *http.Request) { r.Header.Del("Authorization") }, 401},
		{"wrong key", func(r *http.Request) { r.Header.Set("Authorization", "Bearer other") }, 401},
		{"nonlocal host", func(r *http.Request) { r.Host = "example.net:7331" }, 403},
		{"malformed peer", func(r *http.Request) { r.RemoteAddr = "127.0.0.1" }, 403},
		{"other peer", func(r *http.Request) { r.RemoteAddr = "192.0.2.4:41000" }, 403},
		{"bad origin", func(r *http.Request) { r.Header.Set("Origin", "https://example.org") }, 403},
		{"other local site", func(r *http.Request) { r.Header.Set("Origin", "http://127.0.0.1:9999") }, 403},
		{"null origin", func(r *http.Request) { r.Header.Set("Origin", "null") }, 403},
		{"local ipv6", func(r *http.Request) {
			r.Host = "[::1]:7331"
			r.RemoteAddr = "[::1]:12345"
			r.Header.Set("Origin", "http://[::1]:7331")
		}, 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := call(h, "GET", "/api/system", "", tc.adjust)
			if w.Code != tc.code {
				t.Fatalf("got %d want %d", w.Code, tc.code)
			}
			if w.Code == 200 {
				if w.Header().Get("X-Frame-Options") != "DENY" || w.Header().Get("Cache-Control") != "no-store" || !strings.Contains(w.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'") {
					t.Error("missing session isolation")
				}
				var sys System
				if err := json.Unmarshal(w.Body.Bytes(), &sys); err != nil || len(sys.IPs) != 1 || sys.IPs[0] != demoIP || sys.Firewall || sys.Demo {
					t.Error("replay is not isolated", err)
				}
			}
		})
	}
	if w := call(h, "POST", "/api/settings", `{"ai":false}`, func(r *http.Request) { r.Header.Del("X-NetScope") }); w.Code != 403 || !a.settings().AI {
		t.Fatal("unverified update accepted")
	}
	if w := call(h, "GET", "/", "", nil); w.Code != 200 || strings.Contains(w.Body.String(), "Bearer session") {
		t.Fatal("public HTML contains private data")
	}
}

func TestAPIValidation(t *testing.T) {
	a := testMonitor(t, Options{Pcap: "offline"})
	h := a.handler("session")
	for _, tc := range []struct {
		method, path, body string
		want               int
	}{
		{"GET", "/api/notfound", "", 404}, {"DELETE", "/api/review", "", 405},
		{"POST", "/", "", 405}, {"GET", "/api/overview?window=0", "", 400},
		{"GET", "/api/events?window=604800&src=bad", "", 400}, {"GET", "/api/events?ports=8-2", "", 400},
		{"GET", "/api/export?min=-2", "", 400}, {"GET", "/api/events?since=5&until=1", "", 400},
		{"GET", "/api/events?scope=bad", "", 400}, {"GET", "/api/events?window=42", "", 400},
		{"GET", "/api/actions", "", 200}, {"POST", "/api/new", "{}", 404},
		{"POST", "/api/review", "{", 400}, {"POST", "/api/review", `{"id":1,"choice":"threat"}`, 400},
		{"POST", "/api/review", `{"id":1,"choice":"other"}`, 400},
		{"POST", "/api/rule", `{"ip":"192.0.2.50","action":"block"}`, 400},
		{"POST", "/api/reset-learning", "{}", 400}, {"POST", "/api/forget", "{}", 400},
		{"POST", "/api/settings", strings.Repeat("x", 8193), 413},
		{"POST", "/api/settings", `{"firewall":true}`, 400}, {"POST", "/api/settings", `{"ids":true}`, 400},
		{"POST", "/api/settings", `{"ai":false} {}`, 400}, {"POST", "/api/settings", `{"ai":null}`, 400},
		{"POST", "/api/settings", `{"autoBlock":true}`, 400}, {"POST", "/api/settings", `{"retention":0}`, 400},
		{"POST", "/api/settings", `{"sensitivity":"off"}`, 400}, {"POST", "/api/settings", `{"capture":false}`, 400},
		{"POST", "/api/settings", `{"retention":14,"sensitivity":"low"}`, 200},
		{"POST", "/api/self-test", "{}", 200},
	} {
		w := call(h, tc.method, tc.path, tc.body, nil)
		if w.Code != tc.want {
			t.Errorf("%s %s got %d want %d", tc.method, tc.path, w.Code, tc.want)
		}
	}
	s := a.settings()
	if !s.AI || s.AutoBlock || s.IDS || !s.Capture || s.Sensitivity != "low" || s.Retention != 14 {
		t.Fatalf("unexpected settings %+v", s)
	}
}

func TestFiltersCSVSnapshot(t *testing.T) {
	a := testMonitor(t, Options{})
	h := a.handler("session")
	batch := make([]Event, 1010)
	for i := range batch {
		e := normalFlow()
		e.TS -= int64(i)
		e.Bytes = int64(i)
		e.Title = "  =invalid"
		e.Detail = "\t@sample,\nexample"
		e.Place = Place{Country: "GB", City: "London"}
		if i%2 == 0 {
			e.Dst = "2001:db8::2"
			e.DPort = 8443
			e.Port = 8443
			e.Protocol = "TLS"
		}
		batch[i] = e
	}
	if err := saveEvents(a.db, batch); err != nil {
		t.Fatal(err)
	}
	q := url.Values{"dst": {"2001:db8::/64"}, "ports": {"443,8400-8450"}, "country": {"GB"}, "direction": {"outbound"}, "min": {"100"}, "max": {"200"}, "iface": {"fixture"}, "protocol": {"TCP"}, "q": {"London"}, "sort": {"largest"}}
	w := call(h, "GET", "/api/events?limit=3&offset=1&"+q.Encode(), "", nil)
	var p Page
	if err := json.Unmarshal(w.Body.Bytes(), &p); w.Code != 200 || err != nil || p.Total != 51 || len(p.Events) != 3 || p.Events[0].Bytes != 198 {
		t.Fatal("filter mismatch", p.Total, err)
	}
	q.Set("maxId", fmt.Sprint(p.MaxID))
	another := batch[100]
	another.Bytes = 199
	if err := saveEvents(a.db, []Event{another}); err != nil {
		t.Fatal(err)
	}
	for query, total := range map[string]int{q.Encode(): 51, "": 1011, "q=%25": 0, "q=%27%20or%201%3D1": 0} {
		w = call(h, "GET", "/api/export?"+query, "", nil)
		data, err := csv.NewReader(w.Body).ReadAll()
		if w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/csv") || err != nil || len(data) != total+1 {
			t.Fatal("csv mismatch", len(data), err)
		}
		for _, row := range data[1:] {
			if row[18] != "'  =invalid" || row[19] != "'\t@sample,\nexample" {
				t.Fatal("unsafe formula in CSV", row)
			}
		}
	}
}

func TestConcurrentFeedbackIsAtomic(t *testing.T) {
	a := testMonitor(t, Options{})
	h := a.handler("session")
	e := normalFlow()
	e.Origin = "Snort"
	mark(&e, 80, "Fixture", "")
	if err := a.ingest([]Event{e}, false); err != nil {
		t.Fatal(err)
	}
	const n = 12
	results := make(chan *httptest.ResponseRecorder, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(2)
		go func() { defer wg.Done(); results <- call(h, "POST", "/api/review", `{"id":1,"choice":"safe"}`, nil) }()
		go func() {
			defer wg.Done()
			if _, err := a.overview(context.Background(), url.Values{}); err != nil {
				t.Error(err)
			}
			if err := a.persistModel(); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	close(results)
	accepted := 0
	for w := range results {
		if w.Code == 400 {
			continue
		}
		accepted++
		var got ReviewResult
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != 200 || !got.Trained || got.Reward != -1 || got.Priority >= 80 {
			t.Fatal("invalid outcome", got, w.Code, err)
		}
	}
	if accepted != 1 || a.report().Decisions != 1 || a.report().Correct != 0 {
		t.Fatal("multiple training updates", accepted)
	}
	b, err := newApp(a.db, Options{})
	if err != nil || b.report().Decisions != 1 || len(b.report().Labels) != 1 {
		t.Fatal("persisted state inconsistent", err)
	}
}
func TestRetentionAndAdapterVolumes(t *testing.T) {
	a := testMonitor(t, Options{})
	recent := normalFlow()
	old := recent
	old.TS -= 48 * time.Hour.Milliseconds()
	old.Dst = "198.51.100.222"
	old.derive()
	if err := a.ingest([]Event{old, recent}, false); err != nil {
		t.Fatal(err)
	}
	if _, err := a.db.Exec("INSERT INTO counters VALUES (?,100,50),(?,20,10)", old.TS, recent.TS); err != nil {
		t.Fatal(err)
	}
	if err := a.updateSettings([]byte(`{"retention":1}`)); err != nil {
		t.Fatal(err)
	}
	o, err := a.overview(context.Background(), url.Values{})
	if err != nil || o.Total.In != 20 || o.Total.Out != recent.Bytes+10 || o.System.Peers != 1 {
		t.Fatal("incorrect volume or retained baseline", o.Total, err)
	}
	var count int
	for _, table := range []string{"counters", "events"} {
		if err := a.db.QueryRow("SELECT COUNT(*) FROM " + table).Scan(&count); err != nil || count != 1 {
			t.Fatal("expired data not purged", table, err)
		}
	}
}

func TestExclusiveProfile(t *testing.T) {
	path := t.TempDir() + "/traffic.sqlite"
	f, err := lockStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if second, err := lockStore(path); err == nil {
		second.Close()
		t.Fatal("second process could overwrite the monitor database")
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	f, err = lockStore(path)
	if err != nil {
		t.Fatal("lock remained after closing", err)
	}
	f.Close()
}

func TestSavedFilterAPI(t *testing.T) {
	a := testMonitor(t, Options{})
	h := a.handler("session")
	save := `{"action":"save","name":"High priority","params":{"direction":"inbound","ports":"22,443","severity":"high","signature":"1:22:1","q":"test"}}`
	for i, x := range []struct {
		body string
		code int
	}{
		{save, 200}, {save, 400},
		{`{"action":"save","name":"x","params":{"ports":"90000"}}`, 400},
		{`{"action":"save","name":"x","params":{"min":"8","max":"4"}}`, 400},
		{`{"action":"save","name":"x","params":{"scope":"ids"}}`, 400},
		{`{"action":"save","name":"x","params":{"offset":"5"}}`, 400},
		{`{"action":"save","name":" "}`, 400},
	} {
		w := call(h, "POST", "/api/filter", x.body, nil)
		if w.Code != x.code {
			t.Fatal("save", i, w.Body.String())
		}
	}
	reopened, err := newApp(a.db, Options{})
	if err != nil {
		t.Fatal(err)
	}
	w := call(reopened.handler("session"), "GET", "/api/filters", "", nil)
	var got []SavedFilter
	if err = json.Unmarshal(w.Body.Bytes(), &got); err != nil || len(got) != 1 || got[0].Params["direction"] != "inbound" || got[0].Params["signature"] != "1:22:1" {
		t.Fatal("saved values", err, got)
	}
	w = call(h, "POST", "/api/filter", `{"action":"remove","name":"High priority"}`, nil)
	if w.Code != 200 {
		t.Fatal("could not delete saved filter")
	}
	if items, err := a.savedFilters(); err != nil || len(items) != 0 {
		t.Fatal("filter still present", err)
	}
}

func TestFileStoreConcurrentCaptureAndQueries(t *testing.T) {
	path := t.TempDir() + "/monitor test.sqlite"
	db, err := openStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err = saveEvents(db, []Event{normalFlow(), normalFlow()}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rows, err := db.QueryContext(ctx, "SELECT ts FROM events")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	if !rows.Next() {
		t.Fatal("no rows")
	}
	// Hold a live WAL reader, like a paused API query.
	if _, err = db.ExecContext(ctx, "INSERT INTO counters VALUES(1,2,3)"); err != nil {
		t.Fatal("writer blocked by open reader", err)
	}
	if err = saveEvents(db, []Event{normalFlow()}); err != nil {
		t.Fatal(err)
	}
	if !rows.Next() || rows.Next() {
		t.Fatal("unexpected reader snapshot")
	}
	var total int
	if err = db.QueryRow("SELECT count(*) FROM events").Scan(&total); err != nil || total != 3 {
		t.Fatal("incomplete capture", total, err)
	}
}
