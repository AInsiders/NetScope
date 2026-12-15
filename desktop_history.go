package main

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// A separate encrypted journal holds evidence only. Its previous-session
// rows have negative IDs, are never fed to the detector and are never used
// by an approval or protection decision. No plaintext disk database is used.
const historyLimit = 100000
const historyAge = 30 * 24 * time.Hour
const historySize = 64 << 20
const historyBatch = 256
const historyDisk = `
PRAGMA page_size=1024;
PRAGMA auto_vacuum=FULL;
PRAGMA max_page_count=65536;
PRAGMA journal_mode=DELETE;
PRAGMA secure_delete=ON;
PRAGMA trusted_schema=OFF;
PRAGMA temp_store=MEMORY;
PRAGMA synchronous=FULL;
CREATE TABLE IF NOT EXISTS vault(one INTEGER PRIMARY KEY CHECK(one=1),wrapped BLOB NOT NULL,writes INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS records(seq INTEGER PRIMARY KEY,body BLOB NOT NULL);`
const historyTriggers = `
CREATE TRIGGER IF NOT EXISTS watch_new AFTER INSERT ON events BEGIN
 INSERT INTO pending_history(event_id,revision) VALUES(NEW.id,1) ON CONFLICT(event_id) DO UPDATE SET revision=revision+1;
END;
CREATE TRIGGER IF NOT EXISTS watch_review AFTER UPDATE ON events BEGIN
 INSERT INTO pending_history(event_id,revision) VALUES(NEW.id,1) ON CONFLICT(event_id) DO UPDATE SET revision=revision+1;
END;
CREATE TRIGGER IF NOT EXISTS watch_measures AFTER UPDATE ON desktop_facts WHEN NEW.event_id>0 BEGIN
 INSERT INTO pending_history(event_id,revision) VALUES(NEW.event_id,1) ON CONFLICT(event_id) DO UPDATE SET revision=revision+1;
END;
INSERT OR IGNORE INTO pending_history SELECT id,1 FROM events;`

type historyStatus struct {
	Records  int    `json:"records"`
	Previous int    `json:"previous"`
	Bytes    int64  `json:"bytes"`
	Saved    int64  `json:"saved"`
	Issue    string `json:"issue,omitempty"`
	Loading  bool   `json:"loading"`
}
type trafficHistory struct {
	mu                     sync.Mutex
	snapshot               atomic.Pointer[historyStatus]
	db, disk               *sql.DB
	protect                func([]byte, bool) ([]byte, error)
	cipher                 cipher.AEAD
	base                   int64
	loaded, closed, broken bool
	nextPrune              time.Time
	statusValue            historyStatus
	oldest                 map[int64]int64 // disk sequence -> event time
	limit                  int
	maxBytes               int64
}
type savedRecord struct {
	Event    Event          `json:"event"`
	Source   *processSource `json:"source,omitempty"`
	revision int64
}

func (h *trafficHistory) publish() {
	v := h.statusValue
	h.snapshot.Store(&v)
}
func (h *trafficHistory) status() historyStatus {
	if v := h.snapshot.Load(); v != nil {
		return *v
	}
	return historyStatus{}
}
func (h *trafficHistory) fail(msg string) {
	h.statusValue.Loading = false
	h.statusValue.Issue = msg
	h.publish()
}
func newTrafficHistory(db *sql.DB, path string, protect func([]byte, bool) ([]byte, error)) *trafficHistory {
	h := &trafficHistory{db: db, protect: protect, limit: historyLimit, maxBytes: historySize, oldest: map[int64]int64{}}
	if err := h.init(path); err != nil {
		h.broken = true
		h.fail("Could not open encrypted history. Live monitoring continues in memory. Existing history has not been replaced.")
	} else {
		h.statusValue.Loading = true
		h.publish()
	}
	return h
}

type historyVault interface {
	Exec(string, ...any) (sql.Result, error)
	QueryRow(string, ...any) *sql.Row
}

func (h *trafficHistory) key(db historyVault, create bool) (cipher.AEAD, error) {
	var raw, wrapped []byte
	var err error
	if create {
		raw = make([]byte, 32)
		if _, err = rand.Read(raw); err != nil {
			return nil, err
		}
		defer clear(raw)
		wrapped, err = h.protect(raw, true)
		if err != nil {
			return nil, err
		}
		if _, err = db.Exec("INSERT INTO vault(one,wrapped,writes) VALUES(1,?,0)", wrapped); err != nil {
			return nil, err
		}
	} else {
		if err = db.QueryRow("SELECT wrapped FROM vault WHERE one=1 AND length(wrapped)<65536").Scan(&wrapped); err != nil {
			return nil, err
		}
		raw, err = h.protect(wrapped, false)
		if err != nil {
			return nil, err
		}
		defer clear(raw)
	}
	if len(raw) != 32 {
		return nil, errors.New("invalid vault key")
	}
	block, err := aes.NewCipher(raw)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}
func (h *trafficHistory) init(path string) error {
	if h.protect == nil || !filepath.IsAbs(path) || strings.ContainsAny(path, "?#") {
		return errors.New("invalid history path")
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	if actual, err := filepath.EvalSymlinks(dir); err != nil || !strings.EqualFold(filepath.Clean(actual), dir) {
		return errors.New("redirected history directory")
	}
	info, statErr := os.Lstat(path)
	create := os.IsNotExist(statErr)
	if !create && (statErr != nil || !info.Mode().IsRegular() || info.Size() > historySize) {
		return errors.New("unexpected history file")
	}
	disk, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(3000)")
	if err != nil {
		return err
	}
	h.disk = disk
	disk.SetMaxOpenConns(1)
	if _, err = disk.Exec(historyDisk); err != nil {
		return err
	}
	if err = disk.QueryRow("SELECT COALESCE(MAX(seq),0) FROM records").Scan(&h.base); err != nil {
		return err
	}
	if h.base < 0 || h.base > 1<<52 {
		return errors.New("invalid journal sequence")
	}
	if h.cipher, err = h.key(h.disk, create); err != nil {
		return err
	}
	_, err = h.db.Exec(historyTriggers)
	return err
}
func historyAAD(seq int64) []byte {
	return binary.BigEndian.AppendUint64([]byte("NetScope/history/v1/"), uint64(seq))
}
func (h *trafficHistory) load(ctx context.Context, now time.Time) error {
	if h.loaded {
		return nil
	}
	before := h.base + 1
	cutoff := now.Add(-historyAge).UnixMilli()
	for before > 1 {
		if err := ctx.Err(); err != nil {
			return err
		}
		rows, err := h.disk.QueryContext(ctx, "SELECT seq,body FROM records WHERE seq<? ORDER BY seq DESC LIMIT ?", before, historyBatch)
		if err != nil {
			return err
		}
		events := make([]Event, 0, historyBatch)
		found := 0
		for rows.Next() {
			var seq int64
			var blob []byte
			if err = rows.Scan(&seq, &blob); err != nil {
				break
			}
			before = seq
			found++
			if len(blob) > 1<<20 || seq <= 0 {
				err = errors.New("invalid encrypted record")
				break
			}
			raw, openErr := h.cipher.Open(nil, nil, blob, historyAAD(seq))
			if openErr != nil {
				err = openErr
				break
			}
			var record savedRecord
			err = json.Unmarshal(raw, &record)
			clear(raw)
			if err != nil {
				break
			}
			e := record.Event
			h.oldest[seq] = e.TS
			if e.TS < cutoff || len(h.oldest) > h.limit {
				continue
			}
			e.ID = seq - h.base - 1
			e.owner = record.Source
			events = append(events, e)
		}
		if er := rows.Err(); err == nil {
			err = er
		}
		rows.Close()
		if err != nil {
			return err
		}
		if found == 0 {
			break
		}
		if err = storeRecords(h.db, events, true); err != nil {
			return err
		}
	}
	h.loaded = true
	if err := h.prune(now); err != nil {
		return err
	}
	h.statusValue.Loading = false
	return h.updateStatus(false)
}
func (h *trafficHistory) updateStatus(saved bool) error {
	var count, previous int
	var size int64
	if err := h.disk.QueryRow("SELECT COUNT(*), (SELECT page_count FROM pragma_page_count)*(SELECT page_size FROM pragma_page_size) FROM records").Scan(&count, &size); err != nil {
		return err
	}
	if err := h.db.QueryRow("SELECT COUNT(*) FROM desktop_previous").Scan(&previous); err != nil {
		return err
	}
	h.statusValue.Records = count
	h.statusValue.Bytes = size
	h.statusValue.Previous = previous
	h.statusValue.Issue = ""
	if saved {
		h.statusValue.Saved = time.Now().UnixMilli()
	}
	h.publish()
	return nil
}
func (h *trafficHistory) prune(now time.Time) error {
	// The size limit includes database pages, indexes and unused space.
	// Reserve headroom for the next batch. Evict oldest sequence numbers.
	var bytes int64
	if err := h.disk.QueryRow("SELECT (SELECT page_count FROM pragma_page_count)*(SELECT page_size FROM pragma_page_size)").Scan(&bytes); err != nil {
		return err
	}
	timed := !now.Before(h.nextPrune)
	if !timed && bytes < h.maxBytes-(4<<20) && len(h.oldest) <= h.limit {
		return nil
	}
	var expired []int64
	if timed {
		threshold := now.Add(-historyAge).UnixMilli()
		for seq, ts := range h.oldest {
			if ts < threshold {
				expired = append(expired, seq)
			}
		}
		h.nextPrune = now.Add(time.Minute)
	}
	if len(expired) > 0 {
		if err := h.evict(expired); err != nil {
			return err
		}
	}
	for len(h.oldest) > h.limit || (len(h.oldest) > 0 && bytes > h.maxBytes-(4<<20)) {
		count := max(len(h.oldest)-h.limit, min(len(h.oldest), max(1, h.limit/50)))
		rows, err := h.disk.Query("SELECT seq FROM records ORDER BY seq LIMIT ?", count)
		if err != nil {
			return err
		}
		var ids []int64
		for rows.Next() {
			var id int64
			if err = rows.Scan(&id); err != nil {
				break
			}
			ids = append(ids, id)
		}
		if er := rows.Err(); err == nil {
			err = er
		}
		rows.Close()
		if err != nil {
			return err
		}
		if len(ids) == 0 {
			break
		}
		if err = h.evict(ids); err != nil {
			return err
		}
		if err = h.disk.QueryRow("SELECT (SELECT page_count FROM pragma_page_count)*(SELECT page_size FROM pragma_page_size)").Scan(&bytes); err != nil {
			return err
		}
	}
	return nil
}
func (h *trafficHistory) evict(keys []int64) error {
	disk, err := h.disk.Begin()
	if err != nil {
		return err
	}
	defer disk.Rollback()
	mem, err := h.db.Begin()
	if err != nil {
		return err
	}
	defer mem.Rollback()
	for _, seq := range keys {
		if _, err = disk.Exec("DELETE FROM records WHERE seq=?", seq); err != nil {
			return err
		}
		if seq <= h.base {
			_, err = mem.Exec("DELETE FROM desktop_previous WHERE id=?", seq-h.base-1)
		} else {
			_, err = mem.Exec("DELETE FROM events WHERE id=?", seq-h.base)
		}
		if err != nil {
			return err
		}
	}
	if err = disk.Commit(); err != nil {
		return err
	}
	if err = mem.Commit(); err != nil {
		return err
	}
	for _, seq := range keys {
		delete(h.oldest, seq)
	}
	return nil
}
func (h *trafficHistory) pending() ([]savedRecord, error) {
	rows, err := h.db.Query("SELECT e.id,e."+strings.ReplaceAll(cols, ",", ",e.")+`,p.revision,
      COALESCE(s.location,''),COALESCE(s.started,0),COALESCE(s.reason,''),COALESCE(s.stamp,''),f.data
      FROM pending_history p JOIN events e ON p.event_id=e.id
      LEFT JOIN desktop_sources s ON s.event_id=e.id LEFT JOIN desktop_facts f ON f.event_id=e.id
      ORDER BY p.event_id LIMIT ?`, historyBatch)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var records []savedRecord
	for rows.Next() {
		var rec savedRecord
		var src processSource
		var facts []byte
		rec.Event, err = scanExtended(rows, &rec.revision, &src.Path, &src.Started, &src.Reason, &src.Stamp, &facts)
		if err != nil {
			return nil, err
		}
		if src.Path != "" || src.Started > 0 || src.Reason != "" {
			src.Program = rec.Event.Program
			rec.Source = &src
		}
		if len(facts) > 0 {
			if err = json.Unmarshal(facts, &rec.Event.Facts); err != nil {
				return nil, err
			}
		}
		records = append(records, rec)
	}
	return records, rows.Err()
}
func (h *trafficHistory) writeBatch(records []savedRecord) error {
	tx, err := h.disk.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.Exec("UPDATE vault SET writes=writes+? WHERE one=1 AND writes+? < 4294967296", len(records), len(records))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return errors.New("history key requires rotation")
	}
	put, err := tx.Prepare("INSERT OR REPLACE INTO records(seq,body) VALUES(?,?)")
	if err != nil {
		return err
	}
	defer put.Close()
	for _, record := range records {
		seq := h.base + record.Event.ID
		plain, err := json.Marshal(record)
		if err != nil || len(plain) > 1<<20-64 {
			return errors.New("history record too large")
		}
		sealed := h.cipher.Seal(nil, nil, plain, historyAAD(seq))
		clear(plain)
		if _, err = put.Exec(seq, sealed); err != nil {
			return err
		}
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	ack, err := h.db.Begin()
	if err != nil {
		return err
	}
	defer ack.Rollback()
	del, err := ack.Prepare("DELETE FROM pending_history WHERE event_id=? AND revision=?")
	if err != nil {
		return err
	}
	defer del.Close()
	for _, record := range records {
		h.oldest[h.base+record.Event.ID] = record.Event.TS
		if _, err = del.Exec(record.Event.ID, record.revision); err != nil {
			return err
		}
	}
	return ack.Commit()
}
func (h *trafficHistory) flush(now time.Time, final bool) error {
	wrote := false
	for i := 0; final || i < 16; i++ {
		items, err := h.pending()
		if err != nil {
			return err
		}
		if len(items) > 0 {
			if err = h.writeBatch(items); err != nil {
				return err
			}
			wrote = true
		}
		if err = h.prune(now); err != nil {
			return err
		}
		if len(items) < historyBatch {
			break
		}
	}
	return h.updateStatus(wrote)
}
func (h *trafficHistory) run(ctx context.Context) {
	h.mu.Lock()
	if h.closed || h.disk == nil {
		h.mu.Unlock()
		return
	}
	if !h.broken {
		// Always finish verifying the bounded journal, even if the window is
		// closed while it loads. close() then commits pending live records.
		if err := h.load(context.WithoutCancel(ctx), time.Now()); err != nil {
			h.broken = true
			_, _ = h.db.Exec("DELETE FROM desktop_previous")
			h.fail("History could not be verified. The encrypted file is preserved. Clear history to start a new log.")
		}
	}
	// Keep the writer available after an explicit clear of damaged history.
	h.mu.Unlock()
	tick := time.NewTicker(10 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-tick.C:
			h.mu.Lock()
			if !h.closed && !h.broken {
				if err := h.flush(now, false); err != nil {
					h.fail("History could not be saved. Monitoring continues in memory. Check local storage.")
				}
			}
			h.mu.Unlock()
		}
	}
}
func (h *trafficHistory) close() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return
	}
	h.closed = true
	if h.disk != nil {
		if h.loaded && !h.broken {
			_ = h.flush(time.Now(), true)
		}
		h.disk.Close()
	}
}
func (d *desktopShield) clearConnections() error {
	d.app.ops.Lock()
	defer d.app.ops.Unlock()
	h := d.history
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed || h.disk == nil {
		return errors.New("encrypted history is unavailable")
	}
	tx, err := h.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.Exec("DELETE FROM events; DELETE FROM desktop_previous; DELETE FROM pending_history; DELETE FROM desktop_facts; DELETE FROM desktop_sources; DELETE FROM counters"); err != nil {
		return err
	}
	if _, err = tx.Exec(historyTriggers); err != nil {
		return err
	}
	disk, err := h.disk.Begin()
	if err != nil {
		return err
	}
	defer disk.Rollback()
	if _, err = disk.Exec("DELETE FROM records; DELETE FROM vault"); err != nil {
		return errors.New("Windows could not clear the history file")
	}
	next, err := h.key(disk, true)
	if err != nil {
		return errors.New("Windows could not protect a new history key. The existing log is unchanged")
	}
	if err = disk.Commit(); err != nil {
		return err
	}
	h.cipher = next
	if err = tx.Commit(); err != nil {
		h.broken = true
		h.fail("The saved log was cleared but live records could not be cleared. Restart NetScope.")
		return err
	}
	h.nextPrune = time.Time{}
	h.loaded, h.broken = true, false
	h.base = 0
	clear(h.oldest)
	h.statusValue = historyStatus{}
	d.metrics.clear()
	d.clearAppJobs()
	d.state.FilesChecked, d.state.FileWarnings, d.state.FilesSkipped = 0, 0, 0
	d.registry.mu.Lock()
	clear(d.registry.results)
	d.registry.mu.Unlock()
	d.context.Store(nil)
	d.app.mu.Lock()
	clear(d.alertGroups)
	d.app.mu.Unlock()
	clear(d.observed)
	d.refreshDenials()
	if d.state.MessageType == "alert" {
		d.state.MessageType = ""
		d.state.Message = ""
	}
	err = h.updateStatus(false)
	d.publish()
	return err
}
