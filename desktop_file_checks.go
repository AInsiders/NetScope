package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

type programJob struct {
	id    int64
	stamp string
	epoch uint64
}
type programJobs struct {
	requests chan programJob
	seen     map[string]int64
	epoch    uint64
	cancel   context.CancelFunc
	reading  sync.Mutex
}

func (q *programJobs) init() {
	q.requests = make(chan programJob, 48)
	q.seen = make(map[string]int64)
}
func appCheckEnabled(s Settings) bool {
	return s.AppChecks && s.Programs && s.Capture && s.AI && s.Intel
}

// The policy lock serializes job admission, cancellation and publication.
// No process path in a submitted request or imported log is ever accepted.
func (d *desktopShield) clearAppJobs() {
	q := &d.appJobs
	q.epoch++
	if q.cancel != nil {
		q.cancel()
		q.cancel = nil
	}
	clear(q.seen)
	for {
		select {
		case <-q.requests:
		default:
			return
		}
	}
}

func (d *desktopShield) queueApp(e Event, now int64) {
	if e.ID <= 0 || e.PID <= 4 || e.Program == "" || e.owner == nil || e.owner.Stamp == "" || e.owner.Started <= 0 ||
		e.Interface != "TCP table" && e.Interface != "Windows events" ||
		!strings.EqualFold(e.Program, imageName(e.owner.Path)) {
		return
	}
	q := &d.appJobs
	key := e.owner.Stamp
	if q.seen[key] > now {
		return
	}
	if len(q.seen) >= 4096 {
		for k, expiry := range q.seen {
			if expiry <= now {
				delete(q.seen, k)
			}
		}
		if len(q.seen) >= 4096 {
			for k := range q.seen {
				delete(q.seen, k)
				break
			}
		}
	}
	select {
	case q.requests <- programJob{e.ID, key, q.epoch}:
		q.seen[key] = now + (12 * time.Hour).Milliseconds()
	default:
		d.state.FilesSkipped++
		q.seen[key] = now + 30_000
	}
}

type appFileResult struct {
	Lookup
	Program string `json:"program"`
	Digest  string `json:"sha256"`
	Limited bool   `json:"limited"`
}

func (d *desktopShield) checkObservedApp(ctx context.Context, id int64, stamp string) (appFileResult, error) {
	var out appFileResult
	if id < 1 || d.files == nil || d.files.summarize == nil {
		return out, errors.New("select a current Windows connection")
	}
	if !d.appJobs.reading.TryLock() {
		return out, errors.New("another app is being checked. Try again in a moment")
	}
	defer d.appJobs.reading.Unlock()
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	info, src, err := d.recordedSource(ctx, id)
	if err != nil || info.PID <= 4 || src.Started <= 0 || src.Started/1_000_000 > info.Observed ||
		(info.Interface != "TCP table" && info.Interface != "Windows events") ||
		src.Path == "" || src.Stamp == "" || stamp != "" && stamp != src.Stamp ||
		!strings.EqualFold(src.Program, imageName(src.Path)) {
		return out, errors.New("this connection has no verified local program file")
	}
	f, err := d.files.summarize(ctx, src.Path, src.Stamp)
	if err != nil {
		return out, err
	}
	if ctx.Err() != nil || !d.app.settings().Programs {
		return out, errors.New("program check cancelled")
	}
	result, err := d.app.checkSummary(f.digest, f.shape)
	if err != nil {
		return out, err
	}
	return appFileResult{result, src.Program, f.digest, !result.Found && result.Assessment == nil}, nil
}

func (d *desktopShield) runAppChecks(ctx context.Context) {
	q := &d.appJobs
	// Single reader and short idle gap keep disk I/O off the event and
	// filtering paths. Stopping monitoring invalidates queued/stale results.
	for ctx.Err() == nil {
		var job programJob
		select {
		case <-ctx.Done():
			return
		case job = <-q.requests:
		}
		d.app.ops.Lock()
		if d.closed || q.epoch != job.epoch || !appCheckEnabled(d.app.settings()) || ctx.Err() != nil {
			d.app.ops.Unlock()
			continue
		}
		sub, cancel := context.WithCancel(ctx)
		q.cancel = cancel
		d.app.ops.Unlock()

		result, err := d.checkObservedApp(sub, job.id, job.stamp)
		cancel()
		d.app.ops.Lock()
		q.cancel = nil
		if !d.closed && q.epoch == job.epoch && appCheckEnabled(d.app.settings()) && ctx.Err() == nil {
			if err != nil {
				d.state.FilesSkipped++
				q.seen[job.stamp] = time.Now().Add(5 * time.Minute).UnixMilli()
			} else {
				d.state.FilesChecked++
				if !result.Test && (result.Found || result.Assessment != nil && result.Assessment.Review) {
					if err = d.reportAppCheck(result); err != nil {
						d.app.storageError(err)
					}
				}
			}
			d.publish()
		}
		d.app.ops.Unlock()
		select {
		case <-ctx.Done():
			return
		case <-time.After(350 * time.Millisecond):
		}
	}
}

// File evidence gets its own local record, with no network peer or executable
// path. It can never be converted into a Windows connection or filter.
func (d *desktopShield) reportAppCheck(r appFileResult) error {
	if r.Test || r.Program == "" || r.Digest == "" {
		return nil
	}
	now := time.Now().UnixMilli()
	e := Event{TS: now, Direction: "local", FileHash: r.Digest, Program: r.Program, Interface: "App check", Protocol: "File", Origin: "Indicators"}
	if !r.Found {
		if r.Assessment == nil || !r.Assessment.Review {
			return nil
		}
		e.Origin = "AI"
		mark(&e, 78, r.Assessment.Title, r.Program+" · "+r.Assessment.Detail+" No fingerprint match. Review only.")
	}
	batch := []Event{e}
	if err := d.app.ingest(batch, false); err != nil {
		return err
	}
	e = batch[0]
	if e.Severity != "" && e.Review == "pending" {
		d.state.FileWarnings++
		d.noticeFor(e, "alert", fmt.Sprintf("%s · %s. Review the file evidence in Threats.", r.Program, e.Title), now)
	}
	return nil
}
