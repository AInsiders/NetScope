package threatdb

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
)

//go:embed data/research.json
var researchManifest []byte

//go:embed data/research.json.gz
var researchBlob []byte

const researchDigest = "371be5dd6a1ab0f6301fa029a570b6bdad823dff4fc418b3c5cd13d3f4eb1fc6"

type ResearchSummary struct {
	Schema     int    `json:"schema"`
	Snapshot   string `json:"snapshot"`
	Ransomware int    `json:"ransomware"`
	Additional int    `json:"additional"`
	Indicators int    `json:"indicators"`
	Behavior   int    `json:"behavior"`
	Links      int    `json:"links"`
	Notes      int    `json:"notes"`
	Extensions int    `json:"extensions"`
	SHA256     string `json:"sha256"`
}

type researchRecords struct {
	Ransomware []Record            `json:"ransomware"`
	Additional []Record            `json:"additional"`
	Behavior   map[string]Record   `json:"behavior"`
	Indicators map[string][]string `json:"indicators"`
}

func readResearch(manifest, blob []byte) (ResearchSummary, researchRecords, error) {
	var info ResearchSummary
	var records researchRecords
	invalid := errors.New("invalid defensive research supplement")
	if json.Unmarshal(manifest, &info) != nil || info.Schema != 1 || info.SHA256 != researchDigest || fmt.Sprintf("%x", sha256.Sum256(blob)) != researchDigest {
		return info, records, invalid
	}
	b, err := Inflate(blob, 8<<20)
	if err != nil || json.Unmarshal(b, &records) != nil || info.Behavior != len(records.Behavior) ||
		info.Ransomware != len(records.Ransomware) || info.Additional != len(records.Additional) ||
		info.Indicators != len(records.Indicators) {
		return info, records, invalid
	}
	links, notes, ext := 0, 0, 0
	for _, r := range records.Ransomware {
		if r.ID == "" || !r.Ransomware || r.Name == "" {
			return info, records, invalid
		}
		notes += len(r.Notes)
		ext += len(r.Extensions)
	}
	for _, r := range records.Behavior {
		links += len(r.Techniques)
	}
	if notes != info.Notes || ext != info.Extensions || links != info.Links {
		return info, records, invalid
	}
	return info, records, nil
}

func (l *Library) attachResearch() error {
	info, records, err := readResearch(researchManifest, researchBlob)
	if err != nil {
		return err
	}
	l.reports = map[string][]string{}
	for digest, names := range records.Indicators {
		raw, err := hex.DecodeString(digest)
		if err != nil || len(raw) != 32 || len(names) == 0 {
			return errors.New("invalid research file indicator")
		}
		if _, found := l.FindFile(digest); found {
			return errors.New("duplicate research file indicator")
		}
		l.reports[string(raw)] = names
	}
	for i, r := range l.catalog.Families {
		if contains(r.Tags, "ransom") {
			l.catalog.Families[i].Ransomware = true
		}
	}
	mapped := 0
	for i, r := range l.catalog.Malware {
		if r.Source != "MITRE ATT&CK" {
			continue
		}
		if match, ok := records.Behavior[r.ID]; ok {
			l.catalog.Malware[i].Tags = match.Tags
			l.catalog.Malware[i].Techniques = match.Techniques
			mapped++
		}
	}
	if mapped != info.Behavior {
		return errors.New("unmapped malware profile")
	}
	l.ransomware = records.Ransomware
	l.catalog.Malware = append(l.catalog.Malware, records.Additional...)
	sort.SliceStable(l.catalog.Malware, func(i, j int) bool {
		return strings.ToLower(l.catalog.Malware[i].Name) < strings.ToLower(l.catalog.Malware[j].Name)
	})
	l.Info.Research = info
	l.Info.Ransomware = info.Ransomware
	l.Info.Files += info.Indicators
	l.Info.Kinds["Research"] = info.Indicators
	l.Info.Malware += info.Additional
	return nil
}
