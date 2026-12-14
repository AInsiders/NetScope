package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"netscope/threatdb"
)

const domainsURL = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.txt"
const addressesURL = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/ips/tif.txt"
const feedInterval = 8 * time.Hour

// The client accepts no user/IDS-supplied URLs, redirects, scripts or binary
// updates. There are no event fields, machine identifiers or local data in
// the request. Full lists are retrieved, never queries about individual peers.
func fetchList(ctx context.Context, client *http.Client, url string, limit int64) ([]byte, error) {
	if url != domainsURL && url != addressesURL {
		return nil, errors.New("unrecognized feed source")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "NetScope/1.1 (local defensive list refresh)")
	res, err := client.Do(req)
	if err != nil {
		return nil, errors.New("network list could not be retrieved over HTTPS")
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("feed server returned HTTP %d", res.StatusCode)
	}
	if res.ContentLength > limit {
		return nil, errors.New("feed exceeded download limit")
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil || int64(len(b)) > limit {
		return nil, errors.New("incomplete or oversized network list")
	}
	return b, nil
}
func compressList(b []byte) ([]byte, error) {
	var out bytes.Buffer
	z, _ := gzip.NewWriterLevel(&out, gzip.BestSpeed)
	if _, err := z.Write(b); err != nil {
		return nil, err
	}
	if err := z.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}
func (a *App) loadFeeds(s *System) {
	var d, p []byte
	err := a.db.QueryRow("SELECT domains,addresses FROM network_cache WHERE id=1 AND length(domains)<=? AND length(addresses)<=?", threatdb.MaxDomainsBytes, threatdb.MaxIPBytes).Scan(&d, &p)
	if errors.Is(err, sql.ErrNoRows) {
		return
	}
	if err == nil {
		d, err = threatdb.Inflate(d, threatdb.MaxDomainsBytes)
	}
	if err == nil {
		p, err = threatdb.Inflate(p, threatdb.MaxIPBytes)
	}
	if err == nil {
		var n *threatdb.Network
		n, err = threatdb.ParseNetwork(d, p)
		if err == nil {
			if !n.Updated.Before(a.library.Offline.Updated) && !n.Updated.After(time.Now().Add(time.Hour)) {
				a.network.Store(n)
				s.FeedStatus = Status{"ready", "Using the last validated network lists."}
			}
			return
		}
	}
	s.FeedStatus = Status{"error", "The cached update failed validation. Using the preloaded network lists."}
}
func (a *App) refreshFeeds(ctx context.Context, client *http.Client, now time.Time) error {
	if (!a.opt.Autopilot && a.desktop == nil) || !a.opt.Live || !a.settings().Refresh {
		return errors.New("automatic updates are off")
	}
	current := a.network.Load()
	d, err := fetchList(ctx, client, domainsURL, threatdb.MaxDomainsBytes)
	if err != nil {
		return err
	}
	p, err := fetchList(ctx, client, addressesURL, threatdb.MaxIPBytes)
	if err != nil {
		return err
	}
	n, err := threatdb.ParseNetwork(d, p)
	if err != nil {
		return err
	}
	if n.Updated.Before(current.Updated) || !a.currentList(n, now) {
		return errors.New("the upstream list is older than expected")
	}
	if n.Domains() < current.Domains()/2 || n.Domains() > current.Domains()*2 || n.Addresses() < current.Addresses()/2 || n.Addresses() > current.Addresses()*2 {
		return errors.New("unexpected change in list size")
	}
	if n.Updated.Equal(current.Updated) {
		return nil
	}
	if d, err = compressList(d); err != nil {
		return err
	}
	if p, err = compressList(p); err != nil {
		return err
	}
	a.ops.Lock()
	defer a.ops.Unlock()
	if !a.settings().Refresh || ctx.Err() != nil {
		return errors.New("network update paused")
	}
	if _, err = a.db.Exec("INSERT OR REPLACE INTO network_cache VALUES (1,?,?)", d, p); err != nil {
		return err
	}
	a.mu.Lock()
	a.network.Store(n)
	a.invalidateCandidates()
	a.mu.Unlock()
	if err := a.resolveDelisted(n, time.Now()); err != nil {
		a.storageError(err)
	}
	if d := a.desktop; d != nil {
		d.refreshDenials()
		d.listFloor.Store(n.Updated.UnixMilli())
		clear(d.first)
		d.reconcile(time.Now().UnixMilli())
		d.dirty = true
		d.publish()
	}
	a.audit(fmt.Sprintf("Network lists refreshed · %d domains · %d addresses", n.Domains(), n.Addresses()))
	return nil
}
func (a *App) requestRefresh() {
	select {
	case a.refreshNow <- struct{}{}:
	default:
	}
}
func (a *App) refreshLoop(ctx context.Context) {
	client := &http.Client{
		Transport:     &http.Transport{Proxy: http.ProxyFromEnvironment, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}},
		Timeout:       90 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	defer client.CloseIdleConnections()
	var tried time.Time
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	force := false
	for {
		if a.settings().Refresh && (force || time.Since(a.network.Load().Updated) >= feedInterval) && (tried.IsZero() || time.Since(tried) >= feedInterval || (force && time.Since(tried) > 5*time.Minute)) {
			tried = time.Now()
			a.mu.Lock()
			a.sys.FeedStatus = Status{"updating", "Checking both network lists…"}
			a.mu.Unlock()
			err := a.refreshFeeds(ctx, client, time.Now())
			if ctx.Err() != nil {
				return
			}
			status := Status{"ready", "Latest available network lists verified."}
			if err != nil {
				tried = time.Now().Add(-feedInterval + 30*time.Minute)
				status = Status{"error", err.Error() + ". Keeping the previous lists."}
				a.audit("Network list update failed · " + err.Error())
			}
			a.mu.Lock()
			a.sys.FeedStatus = status
			a.mu.Unlock()
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			force = false
		case <-a.refreshNow:
			force = true
		}
	}
}
