package main

import (
	"archive/zip"
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"time"

	"netscope/threatdb"
)

//go:embed companion/*.js companion/*.html companion/*.css
var companion embed.FS

var extensionID = regexp.MustCompile("^[a-p]{32}$")

func browserOrigin(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "chrome-extension" && extensionID.MatchString(u.Host) && u.Path == "" && u.User == nil && u.RawQuery == "" && u.Fragment == ""
}
func familyMAC(key, msg string) string {
	raw, err := hex.DecodeString(key)
	if err != nil || len(raw) != 32 {
		return ""
	}
	h := hmac.New(sha256.New, raw)
	_, _ = io.WriteString(h, msg)
	return hex.EncodeToString(h.Sum(nil))
}

type syncHello struct {
	Sites        string `json:"sites"`
	RequestSites bool   `json:"requestSites"`
	TS           int64  `json:"ts"`
	Nonce        string `json:"nonce"`
	Applied      int64  `json:"applied"`
	Failed       bool   `json:"failed"`
	MAC          string `json:"mac"`
}

func (h syncHello) text() string {
	return fmt.Sprintf("family-v2\n%s\n%d\n%d\n%t\n%t\n%s", h.Nonce, h.TS, h.Applied, h.Failed, h.RequestSites, h.Sites)
}
func (a *App) syncFamily(w http.ResponseWriter, r *http.Request) {
	var hello syncHello
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1024))
	now := time.Now().UnixMilli()
	f := &a.family
	f.mu.Lock()
	key := f.saved.Pair
	if !a.opt.Live || r.Method != "POST" || len(key) != 64 || err != nil || json.Unmarshal(raw, &hello) != nil || len(hello.Nonce) != 64 || len(hello.MAC) != 64 ||
		hello.TS < now-120_000 || hello.TS > now+120_000 || f.nonces[hello.Nonce] >= now || len(hello.Sites) != 0 && len(hello.Sites) != 64 ||
		!hmac.Equal([]byte(hello.MAC), []byte(familyMAC(key, hello.text()))) {
		f.mu.Unlock()
		reject(w, 403, errors.New("unpaired family companion"))
		return
	}
	if _, err := hex.DecodeString(hello.Nonce); err != nil {
		f.mu.Unlock()
		reject(w, 403, errors.New("invalid nonce"))
		return
	}
	// Every signed request is single use, including interleaved syncs from
	// several browser profiles. Keep only the active two-minute skew window.
	if f.nonces == nil {
		f.nonces = map[string]int64{}
	}
	for nonce, until := range f.nonces {
		if until < now {
			delete(f.nonces, nonce)
		}
	}
	if len(f.nonces) >= 2048 {
		f.mu.Unlock()
		reject(w, 429, errors.New("too many browser sync requests"))
		return
	}
	f.nonces[hello.Nonce] = hello.TS + 120_000
	policy := f.saved.Policy
	if !hello.RequestSites {
		f.lastSync, f.applied, f.syncProblem, f.appliedSites = now, hello.Applied, hello.Failed, hello.Sites
	}
	f.mu.Unlock()
	plan := a.planSites(policy.WebGuard, time.UnixMilli(now))
	if hello.RequestSites {
		if !f.sending.TryLock() {
			reject(w, 429, errors.New("another browser is updating"))
			return
		}
		defer f.sending.Unlock()
		serveSites(w, key, hello, plan)
		return
	}
	b, _ := json.Marshal(struct {
		familyPolicy
		Sites siteSummary `json:"sites"`
	}{policy, plan.siteSummary})
	send(w, 200, map[string]string{"payload": string(b), "mac": familyMAC(key, "policy-v1\n"+hello.Nonce+"\n"+string(b))})
}

func (a *App) familyBundle(host, session string) ([]byte, error) {
	f := &a.family
	f.mu.Lock()
	if !a.opt.Live || !f.authorized(session, time.Now().UnixMilli()) || len(f.saved.Pair) != 64 {
		f.mu.Unlock()
		return nil, errors.New("unlock the local parent panel to download the browser companion")
	}
	cfg := f.saved.Policy
	pair := f.saved.Pair
	groups := f.groups
	f.mu.Unlock()
	ip, port, err := net.SplitHostPort(host)
	if err != nil || ip != "127.0.0.1" && ip != "::1" && ip != "localhost" {
		return nil, errors.New("open NetScope on a loopback address")
	}
	pn, err := strconv.Atoi(port)
	if err != nil || pn < 1 || pn > 65535 {
		return nil, errors.New("a stable local dashboard port is required")
	}
	if ip == "localhost" {
		ip = "127.0.0.1"
	}
	endpoint := "http://" + net.JoinHostPort(ip, port) + "/api/family/sync"
	origin := "http://" + ip + "/*"
	if ip == "::1" {
		origin = "http://[::1]/*"
	}
	var data bytes.Buffer
	z := zip.NewWriter(&data)
	put := func(path string, b []byte) error {
		writer, err := z.Create(path)
		if err != nil {
			return err
		}
		_, err = writer.Write(b)
		return err
	}
	emit := func(path string, v any) error {
		b, err := json.Marshal(v)
		if err != nil {
			return err
		}
		return put(path, b)
	}
	for _, file := range []string{"worker.js", "status.html", "status.js", "status.css"} {
		b, err := companion.ReadFile("companion/" + file)
		if err != nil {
			return nil, err
		}
		if err = put(file, b); err != nil {
			return nil, err
		}
	}
	license, err := threatdb.FamilyLicense()
	if err != nil {
		return nil, err
	}
	if err = put("lists/NOTICE.txt", license); err != nil {
		return nil, err
	}
	var resources []map[string]any
	for _, g := range groups {
		path := "rules/" + g.ID + ".json"
		resources = append(resources, map[string]any{"id": g.ID, "enabled": false, "path": path})
		if g.File != "" {
			b, err := g.GzipSource()
			if err != nil {
				return nil, err
			}
			if err = put("lists/"+g.File+".gz", b); err != nil {
				return nil, err
			}
		}
		// Group domains per rule to stay comfortably within browser rule limits.
		rules := []map[string]any{}
		for i := 0; i < g.Count; i += 400 {
			rules = append(rules, map[string]any{
				"id": len(rules) + 1, "priority": 1, "action": map[string]string{"type": "block"},
				"condition": map[string]any{"requestDomains": g.Domains[i:min(i+400, g.Count)], "resourceTypes": []string{"main_frame", "sub_frame"}},
			})
		}
		if err = emit(path, rules); err != nil {
			return nil, err
		}
	}
	if err = emit("manifest.json", map[string]any{
		"manifest_version": 3, "name": "NetScope Family", "version": "1.1.0", "minimum_chrome_version": "120",
		"description": "Blocks known threat sites and applies family rules in this profile. Checks stay on this device.",
		"permissions": []string{"declarativeNetRequest", "alarms", "storage"}, "host_permissions": []string{origin},
		"background":              map[string]string{"service_worker": "worker.js"},
		"action":                  map[string]string{"default_title": "NetScope Family", "default_popup": "status.html"},
		"declarative_net_request": map[string]any{"rule_resources": resources},
	}); err != nil {
		return nil, err
	}
	// Only an HMAC key for the policy read endpoint is included. The PIN,
	// password verifier and full-access local dashboard token are never shared.
	if err = emit("pair.json", map[string]any{"url": endpoint, "key": pair, "initial": cfg}); err != nil {
		return nil, err
	}
	if err = z.Close(); err != nil {
		return nil, err
	}
	return data.Bytes(), nil
}
