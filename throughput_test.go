package main

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"testing"
	"time"
)

// An opt-in benchmark using deterministic local traffic summaries only.
func TestLargeHistory(t *testing.T) {
	if os.Getenv("NETSCOPE_STRESS") != "1" {
		t.Skip("set NETSCOPE_STRESS=1 for a larger synthetic history")
	}
	a := testMonitor(t, Options{Pcap: "offline"})
	a.sys.Replay = false
	const count = 100000
	start := time.Now()
	var in, out, blocked, threats int64
	for j := 0; j < count; j += 1000 {
		batch := make([]Event, 1000)
		for i := range batch {
			n := j + i
			e := normalFlow()
			e.TS = start.Add(-time.Duration(count-n) * time.Second / 2).UnixMilli()
			e.Dst = fmt.Sprintf("198.51.100.%d", n%200+1)
			if n%2 == 0 {
				e.Direction = "inbound"
				e.Src, e.Dst = e.Dst, e.Src
				in += e.Bytes
			} else {
				out += e.Bytes
			}
			if n%47 == 0 {
				e.Severity = "medium"
				threats++
			}
			if n%71 == 0 {
				e.Verdict = "blocked"
				blocked++
			}
			e.derive()
			batch[i] = e
		}
		if err := saveEvents(a.db, batch); err != nil {
			t.Fatal(err)
		}
	}
	inserted := time.Now()
	o, err := a.overview(context.Background(), url.Values{"window": {"86400"}})
	duration := time.Since(inserted)
	if err != nil || o.Total.In != in || o.Total.Out != out || o.Total.Threats != threats || o.Total.Blocked != blocked || len(o.Peers) != 5 {
		t.Fatal("volume or alerts lost", err, o.Total)
	}
	now := time.Now().UnixMilli()
	f, err := makeFilter(url.Values{"window": {"0"}, "remote": {"198.51.100.0/25"}}, now)
	if err != nil {
		t.Fatal(err)
	}
	filtered := time.Now()
	page, err := queryPage(context.Background(), a.db, f, 25, 0, now)
	if err != nil || page.Total != 63500 || len(page.Events) != 25 {
		t.Fatal("filtered count", page.Total, err)
	}
	t.Logf("records %d, insert %v, 24h overview %v, CIDR filter %v", count, inserted.Sub(start), duration, time.Since(filtered))
}
