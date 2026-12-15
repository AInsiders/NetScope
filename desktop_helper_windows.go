//go:build windows && amd64

package main

import (
	"context"
	"errors"
	"strconv"
	"sync/atomic"
	"time"

	"golang.org/x/sys/windows"
)

type reports struct {
	drops     chan networkSignal
	lost      atomic.Uint64
	available atomic.Bool
}

func (r *reports) run(ctx context.Context) {
	reader, err := openDropReader()
	if err != nil {
		return
	}
	defer reader.close()
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-tick.C:
			if ctx.Err() != nil {
				return
			}
			records, err := reader.read()
			r.available.Store(err == nil)
			for _, v := range records {
				select {
				case r.drops <- v:
				default:
					r.lost.Add(1)
				}
			}
		case <-ctx.Done():
			return
		}
	}
}
func (r *reports) poll(t *liveTrace, issue string, strict bool) shieldResult {
	result := shieldResult{State: streamHealth{Issue: issue}}
	var flows <-chan networkSignal
	if t != nil {
		result.State = t.status()
		flows = t.queue
		result.Batch = t.meters.drain(64)
	}
	result.State.Strict = strict
	result.State.DropReports = r.available.Load()
	result.State.Missed += r.lost.Load()
	for len(result.Batch) < 256 {
		select {
		case v := <-flows:
			result.Batch = append(result.Batch, v)
		case v := <-r.drops:
			result.Batch = append(result.Batch, v)
		default:
			return result
		}
	}
	return result
}
func runShieldHelper(id, pidText string) error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("Windows approval required")
	}
	pid, err := strconv.ParseUint(pidText, 10, 32)
	if err != nil || pid == 0 {
		return errors.New("invalid parent")
	}
	pipe, err := openPipeClient(id, uint32(pid))
	if err != nil {
		return err
	}
	defer pipe.close()
	w, err := newWindowsShield()
	if err != nil {
		_ = pipe.write(shieldResult{Error: err.Error()})
		return err
	}
	defer w.close()
	if err = pipe.write(shieldResult{}); err != nil {
		return err
	}
	t, err := startConnectionTrace()
	issue := ""
	if err != nil {
		issue = err.Error() + ". TCP snapshots continue."
	}
	defer t.close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := &reports{drops: make(chan networkSignal, 8192)}
	go r.run(ctx)
	// A disconnected, unresponsive or closing UI ends the session. Reads
	// and writes both have hard deadlines, including before the first poll.
	for {
		var request shieldRequest
		if err = pipe.read(&request); err != nil {
			return nil
		}
		if err = w.expire(time.Now()); err != nil {
			return err
		}
		var result shieldResult
		switch request.Action {
		case "poll":
			result = r.poll(t, issue, w.strict != nil)
		case "add":
			err = w.apply(request.Filter, time.UnixMilli(request.Until))
		case "remove":
			err = w.remove(request.Filter)
		case "restrictions":
			err = w.restrict(request.Mode, request.Items)
		case "replace-approvals":
			err = w.replaceApprovals(request.Mode, request.Items)
		case "managed":
			err = w.setManaged(request.Managed, time.Now())
		case "keep":
			err = w.keep()
		default:
			return errors.New("unsupported helper action")
		}
		if err != nil {
			result.Error = err.Error()
		}
		if err = pipe.write(result); err != nil {
			return err
		}
	}
}
