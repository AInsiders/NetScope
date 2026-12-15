package threatdb

import (
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"math"
)

// No code from the training environment is installed or evaluated. These are
// static tree splits and leaf contributions. Only user-selected files supply
// feature vectors. The result is advisory and cannot change an event or rule.
//
//go:embed data/file-model.json.gz
var modelBlob []byte

//go:embed data/file-model.json
var modelReport []byte

const (
	fileFeatureCount = 132
	reportDigest     = "a25b8c26ae314a20c77deab3dd8fe5e81519e665f0f6d27ecdcc035850faef4e"
)

type FileBenchmark struct {
	High              *FileBenchmark `json:"high,omitempty"`
	Training          int            `json:"training"`
	Test              int            `json:"test"`
	Malicious         int            `json:"malicious"`
	Detected          int            `json:"detected"`
	Benign            int            `json:"benign"`
	FalseAlerts       int            `json:"falseAlerts"`
	Challenge         int            `json:"challenge"`
	ChallengeDetected int            `json:"challengeDetected"`
}
type evaluation struct {
	Malicious, FlaggedMalicious, Benign, FlaggedBenign int
}
type modelMetadata struct {
	Schema, Width, Trees, Nodes int
	Cutoff, Sensitive           float64
	SHA256                      string
	Evaluation                  struct {
		Train           struct{ Rows int }
		Test, Challenge evaluation
		HighSensitivity struct{ Test, Challenge evaluation }
	}
}
type fileForest struct {
	Schema, Width int
	Roots         []int
	Nodes         [][4]float64
	Cutoff        float64
	sensitive     float64
}

func (l *Library) loadFileModel(report, blob []byte) error {
	var meta modelMetadata
	invalid := errors.New("Windows file model verification failed")
	if fmt.Sprintf("%x", sha256.Sum256(report)) != reportDigest || json.Unmarshal(report, &meta) != nil ||
		meta.Schema != 1 || meta.Width != fileFeatureCount || meta.Trees < 1 || meta.Trees > 4096 ||
		meta.Nodes < 1 || meta.Nodes > 200000 || meta.Cutoff <= 0 ||
		fmt.Sprintf("%x", sha256.Sum256(blob)) != meta.SHA256 {
		return invalid
	}
	raw, err := Inflate(blob, 12<<20)
	f := &fileForest{}
	if err != nil || json.Unmarshal(raw, f) != nil || f.Width != meta.Width || f.Schema != meta.Schema ||
		len(f.Roots) != meta.Trees || len(f.Nodes) != meta.Nodes || f.Cutoff != meta.Cutoff {
		return invalid
	}
	// Each child must point forward inside its own tree. Every leaf can
	// only contribute a finite constant and traversal depth is bounded.
	for i, index := range f.Roots {
		end := len(f.Nodes)
		if i+1 < len(f.Roots) {
			end = f.Roots[i+1]
		}
		if index < 0 || end > len(f.Nodes) || end <= index || end-index > 255 || i == 0 && index != 0 {
			return invalid
		}
		for j := index; j < end; j++ {
			n := f.Nodes[j]
			if n[0] == -1 {
				if n[2] != 0 || n[3] != 0 || math.Abs(n[1]) > 10 {
					return invalid
				}
				continue
			}
			if n[0] < 0 || n[0] >= fileFeatureCount || n[0] != math.Trunc(n[0]) {
				return invalid
			}
			for _, v := range n[2:] {
				if v != math.Trunc(v) || int(v) <= j || int(v) >= end {
					return invalid
				}
			}
		}
	}
	if meta.Sensitive >= meta.Cutoff {
		return invalid
	}
	f.sensitive = meta.Sensitive
	v := meta.Evaluation
	summary := func(t, c evaluation) FileBenchmark {
		return FileBenchmark{Training: v.Train.Rows, Test: t.Malicious + t.Benign, Malicious: t.Malicious, Detected: t.FlaggedMalicious, Benign: t.Benign, FalseAlerts: t.FlaggedBenign, Challenge: c.Malicious, ChallengeDetected: c.FlaggedMalicious}
	}
	l.Info.FileModel = summary(v.Test, v.Challenge)
	high := summary(v.HighSensitivity.Test, v.HighSensitivity.Challenge)
	l.Info.FileModel.High = &high
	l.model = f
	return nil
}

func (f *fileForest) score(x []float64) (float64, error) {
	invalid := errors.New("invalid Windows file summary")
	if f == nil || len(x) != fileFeatureCount || x[0] < 512 || x[0] > 256<<20 || x[1] > 8 ||
		x[2] < 1 || x[2] > 256 || x[3] < 64 || x[3] >= x[0] || x[4] < 1 || x[4] > 96 || x[5] > 1 {
		return 0, invalid
	}
	var numeric [fileFeatureCount]float64
	total := 0.
	for i, v := range x {
		if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 || v > math.Exp2(64) || i >= 70 && v > 1 {
			return 0, invalid
		}
		if i >= 70 && i < 102 {
			total += v
		}
		numeric[i] = float64(float32(v))
	}
	if math.Abs(total-1) > .00001 {
		return 0, invalid
	}
	result := 0.
	for _, i := range f.Roots {
		for {
			n := f.Nodes[i]
			if n[0] < 0 {
				result += n[1]
				break
			}
			if numeric[int(n[0])] <= n[1] {
				i = int(n[2])
			} else {
				i = int(n[3])
			}
		}
	}
	return result, nil
}

type FileAssessment struct {
	Review bool   `json:"review"`
	Title  string `json:"title"`
	Detail string `json:"detail"`
}

func (l *Library) AssessWindowsFile(x []float64, high bool) (*FileAssessment, error) {
	v, err := l.model.score(x)
	if err != nil {
		return nil, err
	}
	if v > l.model.Cutoff {
		return &FileAssessment{true, "Unfamiliar Windows file needs review", "The local model found a combination of file structure and byte patterns associated with malicious programs. Keep it closed. Verify its publisher and scan it with updated antivirus. Legitimate software can also trigger this warning."}, nil
	}
	if high && v > l.model.sensitive {
		return &FileAssessment{true, "Check this unfamiliar program", "High sensitivity picked up a weaker combination of unusual structural patterns. Legitimate programs can show these too. Check its source and have your antivirus scan it before opening."}, nil
	}
	return &FileAssessment{false, "No strong pattern detected", "The local model checked the program’s structure and byte distribution. New, disguised or unusual threats can still be missed. Verify the source and scan the file before opening it."}, nil
}
