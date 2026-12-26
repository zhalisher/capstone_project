package anomaly

import (
	"math"
	"testing"

	"vaultbackup/internal/model"
)

func h(s string) model.Hash { return model.HashOf([]byte(s)) }

func near(a, b float64) bool { return math.Abs(a-b) < 1e-9 }

func TestExtractCountsFiles(t *testing.T) {
	prev := []FileInfo{
		{"a.txt", h("a1"), 100}, {"b.txt", h("b1"), 100},
		{"c.docx", h("c1"), 100}, {"d.txt", h("d1"), 100},
	}
	cur := []model.FileEntry{
		{Path: "a.txt", Hash: h("a1"), Size: 100, Header: []byte("hello wo")},
		{Path: "b.txt", Hash: h("b2"), Size: 100, Header: []byte("changed ")},
		{Path: "c.docx", Hash: h("c2"), Size: 100, Header: []byte{0x91, 0x02, 0xFF, 0x00}},
		{Path: "e.locked", Hash: h("e1"), Size: 300, Header: []byte{1, 2, 3}},
	}
	st := model.ChunkStats{Chunks: 10, NewChunks: 4, LogicalBytes: 600, NewBytes: 300, NewEntropySum: 31.8, HighEntropyNew: 3}
	f := Extract(prev, cur, st)
	checks := map[string][2]float64{
		"reuse":    {f.ReuseRatio, 0.6},
		"entropy":  {f.NewEntropyMean, 7.95},
		"high":     {f.HighEntropyShare, 0.75},
		"changed":  {f.ChangedFiles, 2.0 / 3},
		"new":      {f.NewFiles, 0.25},
		"deleted":  {f.DeletedFiles, 0.25},
		"header":   {f.HeaderMismatch, 0.5}, // b.txt ok, c.docx broken, .locked unknown
		"size":     {f.SizeChange, 0.5},
		"newbytes": {f.NewBytesRatio, 0.5},
		"ext":      {f.UnknownExt, 0.25},
	}
	for name, c := range checks {
		if !near(c[0], c[1]) {
			t.Errorf("%s = %v, want %v", name, c[0], c[1])
		}
	}
}

func TestHeaderMatches(t *testing.T) {
	cases := []struct {
		path   string
		header []byte
		ok     bool
		known  bool
	}{
		{"report.docx", []byte("PK\x03\x04abcd"), true, true},
		{"report.docx", []byte{0x13, 0x88, 0xA1, 0x55}, false, true},
		{"photo.JPG", []byte{0xFF, 0xD8, 0xFF, 0xE0}, true, true},
		{"notes.txt", []byte("Привет"), true, true},
		{"notes.txt", []byte{0x00, 0x91, 0xF3}, false, true},
		{"scan.pdf", []byte("%PDF-1.7"), true, true},
		{"data.bin", []byte{1, 2, 3}, false, false},
	}
	for _, c := range cases {
		ok, known := HeaderMatches(c.path, c.header, 100)
		if ok != c.ok || known != c.known {
			t.Errorf("%s: got %v %v, want %v %v", c.path, ok, known, c.ok, c.known)
		}
	}
}

func encryptedLike() Features {
	return Features{ReuseRatio: 0.02, NewEntropyMean: 7.99, HighEntropyShare: 0.98, ChangedFiles: 0.95,
		HeaderMismatch: 0.9, NewBytesRatio: 0.97, SizeChange: 0.01}
}

func normalLike() Features {
	return Features{ReuseRatio: 0.92, NewEntropyMean: 6.1, HighEntropyShare: 0.2, ChangedFiles: 0.08,
		NewFiles: 0.03, NewBytesRatio: 0.06, SizeChange: 0.04}
}

func TestExplainGivesTwoReasonsWithNumbers(t *testing.T) {
	r := Explain(encryptedLike())
	if len(r) < 2 {
		t.Fatalf("want at least 2 reasons, got %v", r)
	}
	for _, x := range r {
		if ReasonText(x) == "" {
			t.Fatal("empty reason text")
		}
	}
	if len(Explain(normalLike())) < 2 {
		t.Fatal("explain always returns two reasons")
	}
}

func TestBaselineRules(t *testing.T) {
	for _, d := range []Detector{DefaultEntropyRule, DefaultDedupRatioRule} {
		bad, _ := d.Score(encryptedLike())
		good, _ := d.Score(normalLike())
		if bad.Label != model.LabelSuspicious || good.Label != model.LabelClean {
			t.Errorf("%s: %s / %s", d.Name(), bad.Label, good.Label)
		}
		if len(bad.Reasons) < 2 {
			t.Errorf("%s: suspicious result needs reasons", d.Name())
		}
	}
	// The entropy rule cannot tell new photos from encryption. This false
	// alarm is the reason for the model.
	photos := Features{ReuseRatio: 0.7, NewEntropyMean: 7.95, HighEntropyShare: 0.95, NewFiles: 0.2, NewBytesRatio: 0.3}
	if r, _ := DefaultEntropyRule.Score(photos); r.Label != model.LabelSuspicious {
		t.Error("expected the known false alarm of the entropy rule")
	}
}
