package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"time"
)

// Only the native desktop has a source resolver. Process and file metadata
// are local observations, never supplied by a renderer, imported log or feed.
// Keep the private path out of Event JSON, CSV, saved learning and audit.
type processSource struct {
	Program, Path, Stamp, Reason string
	Started                      int64 // process creation time in Unix nanoseconds, checked before rounding for display
}

type sourceOps struct {
	summarize func(context.Context, string, string) (fileSummary, error)
	process   func(uint32) processSource
	firewall  func(string) string
	stamp     func(string) string
	describe  func(string, string) (fileInfo, bool)
	reveal    func(string, string) error
	identity  func(string) (string, error)
	services  func(uint32, int64) []string
}

type fileInfo struct {
	Product     string `json:"product,omitempty"`
	Description string `json:"description,omitempty"`
	Company     string `json:"company,omitempty"`
	Version     string `json:"version,omitempty"`
	Size        int64  `json:"size"`
	Modified    int64  `json:"modified"`
}

type sourceDetails struct {
	Program   string    `json:"program"`
	PID       uint32    `json:"pid"`
	Started   int64     `json:"started,omitempty"`
	Path      string    `json:"path,omitempty"`
	Folder    string    `json:"folder,omitempty"`
	State     string    `json:"state"`
	Reason    string    `json:"reason,omitempty"`
	Direction string    `json:"direction"`
	Interface string    `json:"iface"`
	Observed  int64     `json:"observed"`
	File      *fileInfo `json:"file,omitempty"`
	Services  []string  `json:"services,omitempty"`
}

const sessionSources = `
CREATE TABLE desktop_previous AS SELECT * FROM events WHERE 0;
CREATE UNIQUE INDEX previous_event ON desktop_previous(id);
CREATE INDEX previous_ts ON desktop_previous(ts DESC,id DESC);
CREATE INDEX previous_peer ON desktop_previous(remote,ts DESC);
CREATE VIEW desktop_log AS SELECT * FROM events UNION ALL SELECT * FROM desktop_previous;
CREATE TABLE desktop_facts(event_id INTEGER PRIMARY KEY,data BLOB NOT NULL,area TEXT NOT NULL,names TEXT NOT NULL);
CREATE INDEX area_index ON desktop_facts(area);
CREATE TABLE pending_history(event_id INTEGER PRIMARY KEY,revision INTEGER NOT NULL);
CREATE TRIGGER clear_previous AFTER DELETE ON desktop_previous BEGIN
    DELETE FROM desktop_sources WHERE event_id=OLD.id;
    DELETE FROM desktop_facts WHERE event_id=OLD.id;
END;
CREATE TABLE desktop_sources(
    event_id INTEGER PRIMARY KEY, image_key TEXT NOT NULL, location TEXT NOT NULL,
    started INTEGER NOT NULL, reason TEXT NOT NULL, stamp TEXT NOT NULL
);
CREATE INDEX source_idx ON desktop_sources(image_key);
CREATE TRIGGER expire_source AFTER DELETE ON events BEGIN
    DELETE FROM desktop_sources WHERE event_id=OLD.id;
    DELETE FROM desktop_facts WHERE event_id=OLD.id;
    DELETE FROM pending_history WHERE event_id=OLD.id;
END;`

func localObservation(iface string) bool {
	return iface == "Windows events" || iface == "TCP table" || iface == "Windows firewall"
}

func imageKey(path string) string {
	if path == "" {
		return ""
	}
	digest := sha256.Sum256([]byte(strings.ToLower(path)))
	return hex.EncodeToString(digest[:16])
}

func imageName(path string) string {
	return path[strings.LastIndexByte(path, '\\')+1:]
}

func imageFolder(path string) string {
	i := strings.LastIndexByte(path, '\\')
	if i == 2 {
		return path[:3]
	}
	if i < 0 {
		return ""
	}
	return path[:i]
}

// Resolve once per PID and once per distinct executable within a batch.
// Avoid a long-lived PID cache. A later process can reuse the same number.
func (a *App) attributeDesktop(events []Event, enabled bool, before int64) {
	if a.desktop == nil || a.desktop.files == nil {
		attributeSockets(events, enabled, processBaseName)
		return
	}
	ops := a.desktop.files
	processes := map[uint32]processSource{}
	stamps := map[string]string{}
	for i := range events {
		e := &events[i]
		e.Program, e.owner = "", nil
		if !enabled {
			e.PID = 0
			continue
		}
		if !localObservation(e.Interface) || e.PID == 0 || e.Interface == "Windows firewall" {
			continue
		}
		src, ok := processes[e.PID]
		if !ok {
			src = ops.process(e.PID)
			processes[e.PID] = src
		}
		limit := e.TS
		if before > 0 && before < limit {
			limit = before
		}
		if src.Started > 0 && (limit <= 0 || src.Started/int64(time.Millisecond) > limit) {
			src = processSource{Reason: "Windows has reused this process ID. The current app started after this connection."}
		}
		if src.Path != "" {
			if src.Started <= 0 || !strings.EqualFold(imageName(src.Path), src.Program) {
				src = processSource{Reason: "Windows could not confirm which process owned this connection."}
			} else {
				stamp, seen := stamps[src.Path]
				if !seen {
					stamp = ops.stamp(src.Path)
					stamps[src.Path] = stamp
				}
				src.Stamp = stamp
			}
		}
		e.Program, e.owner = src.Program, &src
	}
}

// Denials sometimes carry a native application ID, with no PID. Resolve
// only a local fixed volume. Never infer the owner from another connection.
func (d *desktopShield) attributeDenial(e *Event, recorded string, cache map[string]processSource) {
	e.PID = 0
	if recorded == "" {
		return
	}
	src, ok := cache[recorded]
	if !ok {
		src.Program = imageName(recorded)
		if len(src.Program) > 255 || strings.ContainsAny(src.Program, "/:\x00\r\n") {
			src.Program = ""
		}
		if d.files != nil && d.files.firewall != nil && src.Program != "" {
			path := d.files.firewall(recorded)
			if path != "" && strings.EqualFold(imageName(path), src.Program) {
				src.Path = path
				src.Stamp = d.files.stamp(path)
			}
		}
		if src.Path == "" {
			src.Reason = "Windows reported a denial without a usable local file location."
		}
		cache[recorded] = src
	}
	e.Program, e.owner = src.Program, &src
}

func (d *desktopShield) recordedSource(ctx context.Context, id int64) (sourceDetails, processSource, error) {
	var info sourceDetails
	var src processSource
	if d == nil || d.files == nil || id == 0 {
		return info, src, errors.New("select a local connection in this desktop session")
	}
	var path string
	err := d.app.db.QueryRowContext(ctx, `SELECT e.program,e.pid,e.direction,e.iface,e.ts,
        COALESCE(s.location,''),COALESCE(s.started,0),COALESCE(s.reason,''),COALESCE(s.stamp,'')
        FROM desktop_log e LEFT JOIN desktop_sources s ON s.event_id=e.id WHERE e.id=?`, id).Scan(
		&info.Program, &info.PID, &info.Direction, &info.Interface, &info.Observed, &path, &src.Started, &src.Reason, &src.Stamp)
	if err != nil {
		return sourceDetails{}, processSource{}, errors.New("this connection is no longer in the session log")
	}
	info.State = "Unavailable"
	if !localObservation(info.Interface) {
		info.Program, info.PID, info.Reason = "", 0, "This record does not include a local Windows process."
		return info, processSource{}, nil
	}
	if !d.app.settings().Programs {
		info.Program, info.PID, info.Reason = "", 0, "Application identification is off in Settings."
		return info, processSource{}, nil
	}
	src.Path, src.Program = path, info.Program
	info.Path, info.Folder, info.Started, info.Reason = path, imageFolder(path), src.Started/int64(time.Millisecond), src.Reason
	if path == "" && info.Reason == "" {
		info.Reason = "Windows did not supply a usable app location for this connection."
	}
	return info, src, nil
}

func (d *desktopShield) sourceInfo(ctx context.Context, raw string) (sourceDetails, error) {
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id == 0 {
		return sourceDetails{}, errors.New("choose a connection in the session log")
	}
	info, src, err := d.recordedSource(ctx, id)
	if err != nil || info.Path == "" {
		return info, err
	}
	if id < 0 {
		info.State = "Saved record"
	} else if info.Interface == "Windows firewall" {
		info.State = "Firewall report"
	} else {
		live := d.files.process(info.PID)
		switch {
		case live.Started == src.Started && src.Started > 0 && strings.EqualFold(live.Path, src.Path):
			info.State = "Running"
			if strings.EqualFold(info.Program, "svchost.exe") && d.files.services != nil {
				info.Services = d.files.services(info.PID, src.Started)
			}
		case live.Started > 0 && live.Started != src.Started:
			info.State = "PID reused"
			info.Reason = "Another process now has this ID. The path below was recorded with the original connection."
		default:
			info.State = "No longer visible"
			info.Reason = "The original process exited or Windows restricted access. This is its recorded location."
		}
	}
	if src.Stamp == "" {
		info.Reason = "Windows supplied this path, but NetScope could not verify a regular local file there."
	} else if file, ok := d.files.describe(src.Path, src.Stamp); ok {
		info.File = &file
	} else {
		info.Reason = "The file changed, moved or is no longer accessible. Only the recorded path is available."
	}
	return info, nil
}

// Never accept a file path from the view. Re-check the actual file when the
// user clicks, even if it matched a moment earlier in the details panel.
func (d *desktopShield) showSource(ctx context.Context, id int64) error {
	_, src, err := d.recordedSource(ctx, id)
	if err != nil {
		return err
	}
	if src.Path == "" || src.Stamp == "" || d.files.reveal == nil {
		return errors.New("there is no verified local file for this connection")
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	return d.files.reveal(src.Path, src.Stamp)
}

// Bind an app approval or an automatic decision to the original lifetime.
// A newer process with the same PID and filename must never be substituted.
func (d *desktopShield) observedIdentity(e Event) string {
	if d.files == nil {
		if d.identify != nil {
			return d.identify(e.PID, e.Program)
		}
		return ""
	}
	if e.Interface != "TCP table" && e.Interface != "Windows events" || e.PID <= 4 || e.Program == "" {
		return ""
	}
	src := e.owner
	if src == nil {
		_, saved, err := d.recordedSource(context.Background(), e.ID)
		if err != nil {
			return ""
		}
		src = &saved
	}
	if src.Started <= 0 || src.Path == "" || d.files.identity == nil || !strings.EqualFold(src.Program, e.Program) {
		return ""
	}
	live := d.files.process(e.PID)
	if live.Started != src.Started || !strings.EqualFold(live.Path, src.Path) {
		return ""
	}
	if src.Stamp != "" && d.files.stamp(src.Path) != src.Stamp {
		return ""
	}
	app, err := d.files.identity(src.Path)
	if err != nil {
		return ""
	}
	return app
}
