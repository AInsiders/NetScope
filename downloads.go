package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const maxDownloadBytes = 256 << 20

type fileState struct {
	info  os.FileInfo
	done  bool
	tries int
}
type fileTracker map[string]fileState

func partialFile(name string) bool {
	if strings.HasPrefix(name, ".") {
		return true
	}
	switch strings.ToLower(filepath.Ext(name)) {
	case ".tmp", ".part", ".crdownload", ".download", ".partial", ".filepart", ".opdownload":
		return true
	}
	return false
}

func sameVersion(a, b os.FileInfo) bool {
	return a != nil && b != nil && os.SameFile(a, b) && a.Mode() == b.Mode() && a.Size() == b.Size() && a.ModTime().Equal(b.ModTime())
}

// Hash a single completed local file through a confined root. No recursive
// walk, file writes, process launch, shell, payload retention or uploads.
func readDigest(ctx context.Context, root *os.Root, name string, expected os.FileInfo) (string, error) {
	if !filepath.IsLocal(name) || filepath.Base(name) != name || expected == nil || !expected.Mode().IsRegular() || !plainFile(expected) || expected.Size() <= 0 || expected.Size() > maxDownloadBytes {
		return "", errors.New("not an eligible download")
	}
	f, err := root.OpenFile(name, os.O_RDONLY|extraOpenFlags, 0)
	if err != nil {
		return "", err
	}
	defer f.Close()
	start, err := f.Stat()
	if err != nil || !sameVersion(expected, start) || !plainFile(start) {
		return "", errors.New("file changed while opening")
	}
	h := sha256.New()
	buf := make([]byte, 128<<10)
	var size int64
	for {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		n, err := f.Read(buf)
		size += int64(n)
		if size > expected.Size() {
			return "", errors.New("file still growing")
		}
		h.Write(buf[:n])
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", err
		}
	}
	end, err := root.Lstat(name)
	if err != nil || !sameVersion(expected, end) || size != expected.Size() {
		return "", errors.New("file changed during check")
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func (a *App) checkDownloads(ctx context.Context, root *os.Root, prev fileTracker) (fileTracker, error) {
	dir, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	entries, err := dir.ReadDir(25001)
	dir.Close()
	if err != nil && err != io.EOF {
		return nil, err
	}
	if len(entries) > 25000 {
		return nil, errors.New("too many directory entries. Select a smaller local folder")
	}
	next := fileTracker{}
	remaining := 8
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		name := entry.Name()
		if partialFile(name) || entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
			continue
		}
		info, err := root.Lstat(name)
		if err != nil || !info.Mode().IsRegular() || !plainFile(info) {
			continue
		}
		state, known := prev[name]
		if !known || !sameVersion(info, state.info) {
			// Establish the initial inventory without reading pre-existing contents.
			next[name] = fileState{info: info, done: prev == nil}
			continue
		}
		next[name] = state
		if state.done || remaining <= 0 {
			continue
		}
		if info.Size() <= 0 || info.Size() > maxDownloadBytes {
			a.skippedFiles.Add(1)
			state.done = true
			next[name] = state
			continue
		}
		remaining--
		hash, err := readDigest(ctx, root, name, info)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			state.tries++
			if state.tries >= 5 {
				state.done = true
				a.skippedFiles.Add(1)
			}
			next[name] = state
			continue
		}
		if !a.settings().Downloads {
			return next, nil
		}
		a.checked.Add(1)
		state.done = true
		next[name] = state
		e := Event{FileHash: hash, Direction: "local", Interface: "Downloads", Origin: "Downloads", Program: name, Protocol: "File", Transport: "File", TS: time.Now().UnixMilli(), Bytes: info.Size()}
		if a.seenIndicator(e) {
			// A local file has no attributed network peer. Never synthesize one.
			if err := a.ingest([]Event{e}, false); err != nil {
				return nil, err
			}
		}
	}
	return next, nil
}
func (a *App) watchStatus(state, msg string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.sys.Config.Downloads {
		a.sys.Watch = Status{state, msg}
	}
}
func (a *App) watchDownloads(ctx context.Context) {
	a.supervise(ctx, func(s Settings) bool { return s.Downloads }, func(ctx context.Context) error {
		path, err := downloadsPath(a.opt.WatchDir)
		if err != nil {
			return err
		}
		info, err := os.Lstat(path)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return errors.New("local Downloads folder unavailable. Use --watch-dir to pick a folder at launch")
		}
		root, err := os.OpenRoot(path)
		if err != nil {
			return errors.New("unable to open the local downloads folder")
		}
		defer root.Close()
		var tracker fileTracker
		timer := time.NewTicker(3 * time.Second)
		defer timer.Stop()
		for {
			tracker, err = a.checkDownloads(ctx, root, tracker)
			if err != nil {
				return err
			}
			a.watchStatus("running", fmt.Sprintf("Watching %s for new or changed files up to 256 MiB.", filepath.Base(path)))
			select {
			case <-ctx.Done():
				return nil
			case <-timer.C:
			}
		}
	}, a.watchStatus, 30*time.Second)
}
