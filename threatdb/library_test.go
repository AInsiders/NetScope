package threatdb

import (
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestCatalog(t *testing.T) {
	l, err := Open()
	if err != nil {
		t.Fatal(err)
	}
	if !l.VerifySearch() {
		t.Fatal("binary search failed")
	}
	t.Log(l.Info.Files, l.Info.Families, l.Info.Domains, l.Info.Addresses, l.Info.Malware, l.Info.Issues, l.Offline.Updated)
	if l.Info.Files < 100000 || l.Info.Families < 1000 || l.Info.Domains < 500000 || l.Info.Addresses < 10000 || l.Info.Malware < 3000 || l.Info.Issues < 1500 {
		t.Fatal("metadata missing")
	}
	sum := 0
	for _, v := range l.Info.Kinds {
		sum += v
	}
	if sum != l.Info.Files {
		t.Fatal("file counts drifted")
	}
	for _, q := range [][2]string{{"issues", "CVE-2021-44228"}, {"malware", "WannaCry"}, {"families", "mirai"}} {
		result, err := l.Search(q[0], "", q[1], 0, 10)
		if err != nil || result.Total == 0 {
			t.Fatalf("catalog missing %v (%v)", q, err)
		}
	}
	if v, _ := l.Search("issues", "ransomware", "", 0, 10); v.Total == 0 || !v.Records[0].Ransomware {
		t.Fatal("ransomware filter failed")
	}
	if _, err = l.Search("bad", "", "", 0, 10); err == nil {
		t.Fatal("invalid section")
	}
	if _, err = l.Search("malware", "", strings.Repeat("A", 201), 0, 10); err == nil {
		t.Fatal("unbounded query")
	}
}

func TestRealIndicatorBoundaries(t *testing.T) {
	l, err := Open()
	if err != nil {
		t.Fatal(err)
	}
	n := l.Offline
	if !n.Fresh(n.Updated) || n.Fresh(n.Updated.Add(4*24*time.Hour)) || n.Fresh(n.Updated.Add(-time.Hour*5)) {
		t.Fatal("feed age bounds")
	}
	domain := n.domains[4]
	for _, v := range []string{domain, "a." + domain, strings.ToUpper(domain) + "."} {
		if _, ok := n.FindDomain(v); !ok {
			t.Fatal("domain or child missed")
		}
	}
	for _, v := range []string{domain + ".netscope.invalid", domain + "/", "invalid.", ".", "a.." + domain, "*.example.org", "localhost", "192.0.2.1"} {
		if _, ok := n.FindDomain(v); ok {
			t.Fatal("invalid domain matched")
		}
	}
	if n.HasIP(netip.MustParseAddr("127.0.0.1")) {
		t.Fatal("localhost in feed")
	}
	for _, v := range []string{"", strings.Repeat("z", 64), strings.Repeat("0", 64), strings.Repeat("A", 63)} {
		if _, ok := l.FindFile(v); ok {
			t.Fatal("invalid digest matched")
		}
	}
	h := sha256.Sum256([]byte("NetScope harmless fingerprint test\n"))
	if f, ok := l.FindFile(hex.EncodeToString(h[:])); !ok || !f.Test {
		t.Fatal("test digest missing")
	}
	if _, err := ParseNetwork([]byte("<html>"), []byte("bogus")); err == nil {
		t.Fatal("invalid update")
	}
}
