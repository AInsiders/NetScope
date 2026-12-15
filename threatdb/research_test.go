package threatdb

import (
	"crypto/sha256"
	"encoding/hex"
	"math"
	"strings"
	"testing"
)

func TestPassiveResearchAndGuards(t *testing.T) {
	l, err := Open()
	if err != nil {
		t.Fatal(err)
	}
	if l.Info.Files != 1622315+6114 || l.Info.Malware != 4558+1005 || l.Info.Ransomware != 2218 ||
		l.Info.Research.Links != 12351 || l.Info.Research.Notes != 432 || l.Info.Research.Extensions != 734 {
		t.Fatal(l.Info.Research)
	}
	for key, names := range l.reports {
		f, found := l.FindFile(strings.ToUpper(hex.EncodeToString([]byte(key))))
		if !found || f.Test || f.Source != "ESET" || f.Reports[0] != names[0] {
			t.Fatal("missing research digest")
		}
	}
	for _, tc := range [][3]string{
		{"ransomware", "", "WannaCry"}, {"ransomware", "with extensions", ".aes"},
		{"ransomware", "with notes", "ransom_note.txt"}, {"families", "ransomware", "ransom"},
		{"malware", "File encryption for impact", "WannaCry T1486"}, {"malware", "Botnet", ""},
		{"malware", "Remote access", ""}, {"malware", "Information theft", ""}, {"malware", "mapped", "T1041"},
	} {
		p, err := l.Search(tc[0], tc[1], tc[2], 0, 5)
		if err != nil || p.Total == 0 || len(p.Records) > 5 {
			t.Fatal(tc, err, p.Total)
		}
	}
	for _, r := range l.ransomware {
		if strings.ContainsAny(strings.Join(append(append([]string{r.Name}, r.Extensions...), r.Notes...), ""), "@/\\<>") {
			t.Fatal("contact data or unsafe path")
		}
	}
	if _, _, err := readResearch(researchManifest, researchBlob[1:]); err == nil {
		t.Fatal("corrupt research accepted")
	}
	if _, _, err := readResearch([]byte("{}"), researchBlob); err == nil {
		t.Fatal("missing metadata accepted")
	}
}

func TestLocalModelContract(t *testing.T) {
	l, err := Open()
	if err != nil {
		t.Fatal(err)
	}
	if l.Info.FileModel.Training != 2060641 || l.Info.FileModel.Test != 511020 || l.Info.FileModel.High == nil || l.Info.FileModel.High.Detected <= l.Info.FileModel.Detected {
		t.Fatal("wrong model card")
	}
	invalid := &Library{}
	if invalid.loadFileModel(modelReport, modelBlob[1:]) == nil || invalid.loadFileModel(modelReport[1:], modelBlob) == nil {
		t.Fatal("damaged model accepted")
	}
	for _, shape := range [][]float64{nil, make([]float64, 132), make([]float64, 133), {math.NaN()}} {
		if _, err = l.AssessWindowsFile(shape, false); err == nil {
			t.Fatal("invalid summary accepted")
		}
	}
	d := sha256.Sum256([]byte("unlisted benign synthetic metadata check"))
	if _, found := l.FindFile(hex.EncodeToString(d[:])); found {
		t.Fatal("invented exact match")
	}
	v := make([]float64, fileFeatureCount)
	v[0], v[1], v[2], v[3], v[4], v[70] = 512, 0, 1, 64, 1, 1
	if _, err = l.AssessWindowsFile(v, false); err != nil {
		t.Fatal(err)
	}
	v[80] = math.NaN()
	if _, err = l.AssessWindowsFile(v, false); err == nil {
		t.Fatal("invalid frequency accepted")
	}
}
