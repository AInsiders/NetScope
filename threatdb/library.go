// Package threatdb serves immutable local metadata for defensive matching.
// No URL in the catalog is visited. File contents never enter this package.
package threatdb

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"embed"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
)

// The index lives in read-only storage. Searching it needs no per-file Go
// objects, expanded hex strings or SQL inserts, even on first launch.
//
//go:embed data/files.bin
var digests string

//go:embed data/manifest.json data/catalog.json.gz data/tif.txt.gz data/tif-ips.txt.gz
var data embed.FS

const recordBytes = 36
const TestDigest = "ec3cbd9d07d3fe865c92369d68da65990dc23b1d5d8e2d74d695d2e3c20b1894"
const TestDomain = "risk-check.netscope.invalid"

type Manifest struct {
	FileModel   FileBenchmark     `json:"fileModel"`
	Version     int               `json:"version"`
	Snapshot    string            `json:"snapshot"`
	Files       int               `json:"files"`
	Kinds       map[string]int    `json:"kinds"`
	Families    int               `json:"families"`
	Domains     int               `json:"domains"`
	Addresses   int               `json:"addresses"`
	Malware     int               `json:"malware"`
	Ransomware  int               `json:"ransomware"`
	Research    ResearchSummary   `json:"research"`
	Issues      int               `json:"issues"`
	CISAVersion string            `json:"cisaVersion"`
	Checksums   map[string]string `json:"checksums,omitempty"`
}

type File struct {
	Source   string   `json:"source,omitempty"`
	Reports  []string `json:"reports,omitempty"`
	Family   string   `json:"family"`
	Platform string   `json:"platform"`
	Tags     []string `json:"tags"`
	Test     bool     `json:"test,omitempty"`
}

type Record struct {
	Techniques []string `json:"techniques,omitempty"`
	Notes      []string `json:"notes,omitempty"`
	Extensions []string `json:"extensions,omitempty"`
	Name       string   `json:"name"`
	ID         string   `json:"id,omitempty"`
	Source     string   `json:"source"`
	Count      int      `json:"count,omitempty"`
	Platforms  []string `json:"platforms,omitempty"`
	Aliases    []string `json:"aliases,omitempty"`
	Tags       []string `json:"tags,omitempty"`
	Vendor     string   `json:"vendor,omitempty"`
	Product    string   `json:"product,omitempty"`
	Ransomware bool     `json:"ransomware,omitempty"`
	Updated    string   `json:"updated,omitempty"`
	search     string
}

type Library struct {
	model   *fileForest
	Info    Manifest
	Offline *Network
	catalog struct {
		Labels   []File   `json:"labels"`
		Families []Record `json:"families"`
		Malware  []Record `json:"malware"`
		Issues   []Record `json:"issues"`
	}
	ransomware []Record
	reports    map[string][]string
	CVEs       map[string]Record
}

// Open validates all assets once, including in --self-test and offline replay.
var Open = sync.OnceValues(open)

func open() (*Library, error) {
	l := &Library{CVEs: make(map[string]Record)}
	manifest, err := data.ReadFile("data/manifest.json")
	if err != nil {
		return nil, err
	}
	if err = json.Unmarshal(manifest, &l.Info); err != nil {
		return nil, err
	}
	info := l.Info
	if info.Version != 1 || info.Files*recordBytes != len(digests) || info.Files == 0 || len(info.Checksums) != 4 {
		return nil, errors.New("invalid threat library index")
	}
	h := sha256.New()
	// Copy one chunk at a time, never the full index.
	for stream := digests; len(stream) > 0; {
		n := min(len(stream), 64<<10)
		h.Write([]byte(stream[:n]))
		stream = stream[n:]
	}
	if hex.EncodeToString(h.Sum(nil)) != info.Checksums["files.bin"] {
		return nil, errors.New("file index checksum failed")
	}
	blobs := map[string][]byte{}
	for _, key := range []string{"tif.txt.gz", "tif-ips.txt.gz", "catalog.json.gz"} {
		b, err := data.ReadFile("data/" + key)
		if err != nil || fmt.Sprintf("%x", sha256.Sum256(b)) != info.Checksums[key] {
			return nil, fmt.Errorf("threat library checksum failed for %s", key)
		}
		blobs[key], err = Inflate(b, MaxDomainsBytes)
		if err != nil {
			return nil, err
		}
	}
	l.Offline, err = ParseNetwork(blobs["tif.txt.gz"], blobs["tif-ips.txt.gz"])
	if err != nil {
		return nil, err
	}
	if err = json.Unmarshal(blobs["catalog.json.gz"], &l.catalog); err != nil {
		return nil, err
	}
	if info.Domains != l.Offline.Domains() || info.Addresses != l.Offline.Addresses() || info.Families != len(l.catalog.Families) || info.Malware != len(l.catalog.Malware) || info.Issues != len(l.catalog.Issues) {
		return nil, errors.New("threat library record count mismatch")
	}
	if err := l.loadFileModel(modelReport, modelBlob); err != nil {
		return nil, err
	}
	if err := l.attachResearch(); err != nil {
		return nil, err
	}
	for _, list := range [][]Record{l.catalog.Families, l.catalog.Malware, l.catalog.Issues, l.ransomware} {
		for i, r := range list {
			list[i].search = strings.ToLower(strings.Join([]string{r.Name, r.ID, r.Vendor, r.Product, r.Source, strings.Join(r.Aliases, " "), strings.Join(r.Tags, " "), strings.Join(r.Platforms, " "), strings.Join(r.Techniques, " "), strings.Join(r.Notes, " "), strings.Join(r.Extensions, " ")}, " "))
			if r.Vendor != "" {
				l.CVEs[r.ID] = r
			}
		}
	}
	for i := 0; i < len(digests); i += recordBytes {
		if i > 0 && digests[i-recordBytes:i-recordBytes+32] >= digests[i:i+32] || labelAt(i) >= len(l.catalog.Labels) {
			return nil, errors.New("corrupt or unsorted digest index")
		}
	}
	return l, nil
}

func Inflate(b []byte, limit int64) ([]byte, error) {
	gz, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	defer gz.Close()
	raw, err := io.ReadAll(io.LimitReader(gz, limit+1))
	if int64(len(raw)) > limit {
		return nil, errors.New("threat data exceeds expected size")
	}
	return raw, err
}

func labelAt(i int) int { return int(binary.LittleEndian.Uint32([]byte(digests[i+32 : i+36]))) }

func (l *Library) FindFile(hash string) (File, bool) {
	if len(hash) != 64 {
		return File{}, false
	}
	if strings.EqualFold(hash, TestDigest) {
		return File{Family: "NetScope harmless test", Platform: "Text", Test: true}, true
	}
	raw, err := hex.DecodeString(hash)
	if err != nil {
		return File{}, false
	}
	k := string(raw)
	pos := sort.Search(len(digests)/recordBytes, func(i int) bool { return digests[i*recordBytes:i*recordBytes+32] >= k }) * recordBytes
	if pos >= len(digests) || digests[pos:pos+32] != k {
		if reports := l.reports[k]; len(reports) > 0 {
			return File{Source: "ESET", Platform: "Research", Reports: reports}, true
		}
		return File{}, false
	}
	return l.catalog.Labels[labelAt(pos)], true
}

// VerifySearch exercises distributed index entries, separately from test data.
func (l *Library) VerifySearch() bool {
	for _, i := range []int{0, len(digests) / recordBytes / 2, len(digests)/recordBytes - 1} {
		x := i * recordBytes
		f, ok := l.FindFile(hex.EncodeToString([]byte(digests[x : x+32])))
		if !ok || f.Test || f.Platform == "" {
			return false
		}
	}
	return l.Offline.verify()
}

type Page struct {
	Records []Record `json:"records"`
	Total   int      `json:"total"`
}

func (l *Library) Search(section, filter, query string, offset, limit int) (Page, error) {
	p := Page{Records: []Record{}}
	list := l.catalog.Families
	switch section {
	case "", "families":
	case "malware":
		list = l.catalog.Malware
	case "ransomware":
		list = l.ransomware
	case "issues":
		list = l.catalog.Issues
	default:
		return p, errors.New("unknown reference catalog")
	}
	if len(query) > 200 || len(filter) > 64 || offset < 0 || limit < 1 || limit > 100 {
		return p, errors.New("invalid catalog request")
	}
	words := strings.Fields(strings.ToLower(query))
next:
	for _, r := range list {
		if filter != "" && r.Source != filter && !contains(r.Platforms, filter) && !contains(r.Tags, filter) && !(filter == "with notes" && len(r.Notes) > 0) && !(filter == "with extensions" && len(r.Extensions) > 0) && !(filter == "mapped" && len(r.Techniques) > 0) && !(filter == "ransomware" && r.Ransomware) {
			continue
		}
		for _, w := range words {
			if !strings.Contains(r.search, w) {
				continue next
			}
		}
		if p.Total >= offset && len(p.Records) < limit {
			p.Records = append(p.Records, r)
		}
		p.Total++
	}
	return p, nil
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if s == v {
			return true
		}
	}
	return false
}
