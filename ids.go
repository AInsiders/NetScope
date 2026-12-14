package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var fastAlert = regexp.MustCompile(`^(\S+)\s+(?:\[([^]]+)\]\s+)?\[\*\*\]\s+\[(\d+:\d+:\d+)\]\s+(.*?)\s*\[\*\*\].*?\[Priority:\s*(\d+)\].*?\{(\w+)\}\s+(\S+)\s+->\s+(\S+)`)
var errSkip = errors.New("non-alert record")

func parseEndpoint(value string) (string, int) {
	if ep, err := netip.ParseAddrPort(value); err == nil {
		return ep.Addr().Unmap().String(), int(ep.Port())
	}
	if i := strings.LastIndexByte(value, ':'); i >= 0 {
		ip, err := netip.ParseAddr(value[:i])
		p, e := strconv.ParseUint(value[i+1:], 10, 16)
		if err == nil && e == nil {
			return ip.Unmap().String(), int(p)
		}
	}
	if ip, err := netip.ParseAddr(value); err == nil {
		return ip.Unmap().String(), 0
	}
	return "", 0
}
func idsTime(raw string, now time.Time) (stamp int64, inferred bool) {
	for _, format := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.999999999-0700", "06/01/02-15:04:05.999999999", "01/02/06-15:04:05.999999999", "01/02/2006-15:04:05.999999999", "01/02-15:04:05.999999999"} {
		if t, err := time.ParseInLocation(format, raw, time.Local); err == nil {
			if t.Year() == 0 {
				t = t.AddDate(now.Year(), 0, 0)
				if t.After(now.Add(48 * time.Hour)) {
					t = t.AddDate(-1, 0, 0)
				}
			}
			return t.UnixMilli(), false
		}
	}
	return now.UnixMilli(), true
}
func (a *App) parseAlert(line []byte, now time.Time) (Event, error) {
	e := Event{Origin: "Snort", Verdict: "flagged", Review: "pending", Interface: "IDS"}
	line = bytes.TrimSpace(line)
	if len(line) == 0 {
		return e, errSkip
	}
	if len(line) > 262144 {
		return e, errors.New("oversize log record")
	}
	var action string
	var priority int
	var metadataOnly bool
	type fileInfo struct {
		SHA256 string `json:"sha256"`
	}
	type dnsName struct {
		RRName string `json:"rrname"`
	}
	if line[0] == '{' {
		var j struct {
			Timestamp string     `json:"timestamp"`
			EventType string     `json:"event_type"`
			FileInfo  fileInfo   `json:"fileinfo"`
			Files     []fileInfo `json:"files"`
			SHA       string     `json:"sha256"`
			TLS       struct {
				SNI string `json:"sni"`
			} `json:"tls"`
			HTTP struct {
				Host string `json:"hostname"`
			} `json:"http"`
			DNS struct {
				RRName  string    `json:"rrname"`
				Queries []dnsName `json:"queries"`
			} `json:"dns"`
			Proto       string `json:"proto"`
			Source      string `json:"src_ap"`
			Destination string `json:"dst_ap"`
			Src         string `json:"src_addr"`
			Dst         string `json:"dst_addr"`
			SrcIP       string `json:"src_ip"`
			DestIP      string `json:"dest_ip"`
			SPort       int    `json:"src_port"`
			DPort       int    `json:"dst_port"`
			DestPort    int    `json:"dest_port"`
			Msg         string `json:"msg"`
			Class       string `json:"class"`
			Rule        string `json:"rule"`
			Action      string `json:"action"`
			Priority    int    `json:"priority"`
			Alert       *struct {
				Name     string `json:"signature"`
				Category string `json:"category"`
				GID      int    `json:"gid"`
				SID      int    `json:"signature_id"`
				Rev      int    `json:"rev"`
				Severity int    `json:"severity"`
				Action   string `json:"action"`
			} `json:"alert"`
		}
		if err := json.Unmarshal(line, &j); err != nil {
			return e, err
		}
		switch j.EventType {
		case "", "alert":
		case "fileinfo", "tls", "http", "dns":
			metadataOnly = true
		default:
			return e, errSkip
		}
		// Use only supported fields. Never open a path or request a hostname
		// supplied by a sensor. Prefer a known hash over unrelated attachments.
		for _, f := range append([]fileInfo{j.FileInfo, {j.SHA}}, j.Files...) {
			if len(f.SHA256) != 64 {
				continue
			}
			if _, err := hex.DecodeString(f.SHA256); err != nil {
				continue
			}
			hash := strings.ToLower(f.SHA256)
			if e.FileHash == "" {
				e.FileHash = hash
			}
			if a.seenIndicator(Event{FileHash: hash}) {
				e.FileHash = hash
				break
			}
		}
		host := j.TLS.SNI
		if host == "" {
			host = j.HTTP.Host
		}
		if host == "" {
			host = j.DNS.RRName
		}
		if host == "" && len(j.DNS.Queries) > 0 {
			host = j.DNS.Queries[0].RRName
		}
		host = strings.ToLower(strings.TrimSuffix(host, "."))
		if validDomain(host) {
			e.Domain = host
		}
		if metadataOnly && e.Domain == "" && e.FileHash == "" {
			return e, errSkip
		}
		e.TS, e.TimeInferred = idsTime(j.Timestamp, now)
		e.Transport = strings.ToUpper(j.Proto)
		if metadataOnly {
			e.Origin = "Suricata"
			e.Title = "Suricata " + j.EventType + " metadata"
			e.Src, e.Dst, e.SPort, e.DPort = j.SrcIP, j.DestIP, j.SPort, j.DestPort
		} else if j.Alert != nil {
			e.Origin = "Suricata"
			e.Src, e.Dst, e.SPort, e.DPort = j.SrcIP, j.DestIP, j.SPort, j.DestPort
			e.Title, e.Detail = j.Alert.Name, j.Alert.Category
			e.Signature = fmt.Sprintf("%d:%d:%d", j.Alert.GID, j.Alert.SID, j.Alert.Rev)
			priority, action = j.Alert.Severity, j.Alert.Action
		} else {
			e.Src, e.Dst, e.SPort, e.DPort = j.Src, j.Dst, j.SPort, j.DPort
			if e.Src == "" {
				e.Src, e.SPort = parseEndpoint(j.Source)
			}
			if e.Dst == "" {
				e.Dst, e.DPort = parseEndpoint(j.Destination)
			}
			e.Title, e.Detail, e.Signature = j.Msg, j.Class, j.Rule
			priority, action = j.Priority, j.Action
		}
	} else if m := fastAlert.FindStringSubmatch(string(line)); m != nil {
		e.TS, e.TimeInferred = idsTime(m[1], now)
		action, e.Signature, e.Title = m[2], m[3], m[4]
		priority, _ = strconv.Atoi(m[5])
		e.Transport = strings.ToUpper(m[6])
		e.Src, e.SPort = parseEndpoint(m[7])
		e.Dst, e.DPort = parseEndpoint(m[8])
	} else {
		return e, errors.New("unsupported IDS format")
	}
	src, er1 := netip.ParseAddr(e.Src)
	dst, er2 := netip.ParseAddr(e.Dst)
	if er1 != nil || er2 != nil || src.Zone() != "" || dst.Zone() != "" || e.SPort < 0 || e.SPort > 65535 || e.DPort < 0 || e.DPort > 65535 || e.Title == "" && e.Signature == "" || len(e.Title) > 1500 || len(e.Signature) > 160 || len(e.Transport) > 20 || len(e.Detail) > 4000 || len(action) > 64 {
		return e, errors.New("invalid alert fields")
	}
	e.Src, e.Dst = src.Unmap().String(), dst.Unmap().String()
	e.Direction = a.direction(src.Unmap(), dst.Unmap(), true)
	if e.Direction == "" {
		e.Direction = "unknown"
	}
	if e.Title == "" {
		e.Title = e.Origin + " signature " + e.Signature
	}
	switch priority {
	case 1:
		e.Severity = "critical"
		e.Score = 95
	case 2:
		e.Severity = "high"
		e.Score = 80
	case 3:
		e.Severity = "medium"
		e.Score = 60
	case 4:
		e.Severity = "low"
		e.Score = 38
	default:
		e.Severity = "medium"
		e.Score = 60
	}
	switch strings.ToLower(action) {
	case "drop", "block", "blocked", "dropped", "reject", "rejected":
		e.Verdict = "blocked"
	}
	if action != "" {
		e.Detail = strings.TrimSpace(e.Detail + " · IDS action: " + action)
		e.Detail = strings.TrimPrefix(e.Detail, "· ")
	}
	e.derive()
	e.Protocol = application(e.Port, e.Transport)
	if metadataOnly {
		if !a.seenIndicator(e) {
			return e, errSkip
		}
		e.Title, e.Detail, e.Verdict, e.Review, e.Severity, e.Score = "", "", "observed", "", "", 0
	}
	return e, nil
}

type ImportResult struct {
	Added   int `json:"added"`
	Skipped int `json:"skipped"`
	Invalid int `json:"invalid"`
}

func (a *App) readAlerts(data []byte, live bool) (res ImportResult, err error) {
	var events []Event
	now := time.Now()
	for line := range bytes.Lines(data) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		e, err := a.parseAlert(line, now)
		if errors.Is(err, errSkip) {
			res.Skipped++
			continue
		}
		if err != nil {
			res.Invalid++
			continue
		}
		if !live {
			e.Interface = "Imported IDS"
		}
		events = append(events, e)
	}
	if err := a.ingest(events, live); err != nil {
		return res, err
	}
	res.Added = len(events)
	if live {
		a.invalid.Add(uint64(res.Invalid))
	}
	return res, nil
}
func (a *App) idsStatus(state, message string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.sys.Config.IDS {
		a.sys.IDS = Status{state, message}
	}
}

func (a *App) tail(ctx context.Context) error {
	path := a.opt.IDSLog
	if path == "" {
		path = a.system().IDSInput
	}
	f, err := openAlertLog(path)
	if err != nil {
		return err
	}
	defer func() {
		if f != nil {
			f.Close()
		}
	}()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() {
		return errors.New("IDS input must be a regular file")
	}
	pos, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		return err
	}
	a.idsStatus("running", "Watching new alerts at the end of the log.")
	b := make([]byte, 256*1024)
	var partial []byte
	discard := false
	poll := time.NewTicker(500 * time.Millisecond)
	defer poll.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-poll.C:
		}
		next, err := os.Stat(path)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				a.idsStatus("waiting", "Waiting for the next log file…")
				continue
			}
			return err
		}
		if !os.SameFile(next, st) || next.Size() < pos {
			f.Close()
			f, err = openAlertLog(path)
			if err != nil {
				return err
			}
			st, err = f.Stat()
			if err != nil {
				return err
			}
			if !st.Mode().IsRegular() {
				return errors.New("the rotated IDS log must be a regular file")
			}
			pos = 0
			partial = nil
			discard = false
		}
		a.idsStatus("running", "Watching new IDS alerts.")
		for pos < next.Size() && ctx.Err() == nil {
			n, err := f.Read(b)
			if err != nil {
				if err == io.EOF {
					break
				}
				return err
			}
			pos += int64(n)
			partial = append(partial, b[:n]...)
			if discard {
				if idx := bytes.IndexByte(partial, '\n'); idx >= 0 {
					partial = partial[idx+1:]
					discard = false
				} else {
					partial = nil
					continue
				}
			}
			if end := bytes.LastIndexByte(partial, '\n'); end >= 0 {
				if _, err := a.readAlerts(partial[:end], true); err != nil {
					return err
				}
				partial = append([]byte(nil), partial[end+1:]...)
			}
			if len(partial) > 262144 {
				partial = nil
				discard = true
				a.invalid.Add(1)
			}
		}
	}
}
func (a *App) runSnort(ctx context.Context) error {
	// Only an operator-provided CLI path and config can launch a process. No
	// executable, script, path or shell argument comes from an HTTP request.
	child, cancel := context.WithCancel(ctx)
	defer cancel()
	replay := a.opt.Pcap != ""
	// Snort's -y includes the year, which is essential for historical captures.
	args := []string{"-q", "-y", "-c", a.opt.SnortConfig, "-A", "alert_json", "--lua", "alert_json = {file=false, fields='timestamp proto src_addr src_port dst_addr dst_port rule action msg class priority'}"}
	if a.opt.SnortRules != "" {
		args = append(args, "-R", a.opt.SnortRules)
	}
	if replay {
		args = append(args, "-r", a.opt.Pcap)
	} else {
		args = append(args, "-i", a.opt.Interface)
	}
	cmd := exec.CommandContext(child, a.opt.Snort, args...)
	cmd.Stderr = os.Stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err = cmd.Start(); err != nil {
		return err
	}
	if replay {
		a.idsStatus("running", "Running Snort 3 on the same offline capture.")
	} else {
		a.idsStatus("running", "Snort 3 is running. Reading JSON alerts.")
	}
	sc := bufio.NewScanner(stdout)
	sc.Buffer(make([]byte, 32768), 262144)
	var count int
	for sc.Scan() {
		var res ImportResult
		res, err = a.readAlerts(sc.Bytes(), !replay)
		count += res.Added
		if err != nil {
			cancel()
			break
		}
	}
	if sc.Err() != nil {
		cancel()
		err = sc.Err()
	}
	waitErr := cmd.Wait()
	if err != nil {
		return err
	}
	if waitErr != nil {
		return fmt.Errorf("Snort exited. Check the terminal and the configuration: %w", waitErr)
	}
	if replay {
		summary := fmt.Sprintf("Snort 3 analyzed the capture offline and returned %d alerts.", count)
		if count == 1 {
			summary = "Snort 3 analyzed the capture offline and returned 1 alert."
		}
		a.idsStatus("complete", summary)
		return nil
	}
	return errors.New("Snort has stopped. Check the terminal for details")
}
func (a *App) idsLoop(ctx context.Context) {
	run := a.tail
	if a.opt.SnortConfig != "" {
		run = a.runSnort
	}
	a.supervise(ctx, func(s Settings) bool { return s.IDS }, run, a.idsStatus, 20*time.Second)
}

// The file picker is only offered from a local, driverless monitor. It never
// accepts remote paths from a web request. Selection lasts for this session.
func (a *App) chooseLog(picker func() (string, error)) (bool, error) {
	if !a.picking.CompareAndSwap(false, true) {
		return false, errors.New("a file chooser is already open")
	}
	defer a.picking.Store(false)
	if picker == nil || !a.system().CanChooseLog {
		return false, errors.New("file selection is available in the Windows Monitor shortcut before a log is connected")
	}
	path, err := picker()
	if err != nil || path == "" {
		return false, err
	}
	info, err := os.Stat(path)
	if err != nil {
		return false, err
	}
	if !info.Mode().IsRegular() {
		return false, errors.New("select a regular alert log file")
	}
	a.ops.Lock()
	defer a.ops.Unlock()
	a.mu.Lock()
	a.sys.IDSInput = path
	a.sys.IDS = Status{"starting", "Opening your selected alert log…"}
	a.sys.CanChooseLog = false
	a.sys.Config.IDS = true
	a.mu.Unlock()
	a.audit("Connected a local IDS log for this session")
	return true, nil
}
