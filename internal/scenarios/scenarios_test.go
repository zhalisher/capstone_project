package scenarios

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"testing"

	"vaultbackup/internal/anomaly"
	"vaultbackup/internal/model"
)

// sample makes a small folder of office-like files.
func sample(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	rnd := rand.New(rand.NewSource(7))
	for i := 0; i < 30; i++ {
		_ = writeNew(dir, filepathf("docs/report-%02d.txt", i), []byte(sentence(rnd, 400+rnd.Intn(2000))))
	}
	_ = addArchive(dir, mustFiles(t, dir), rnd)
	_ = addPhotos(dir, rnd, 3)
	return dir
}

func filepathf(f string, a ...any) string { return filepath.ToSlash(fmtSprintf(f, a...)) }

func mustFiles(t *testing.T, d string) []string {
	f, err := Files(d)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestEncryptRefusesRealFolders(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "precious.txt")
	_ = os.WriteFile(p, []byte("do not touch"), 0o600)
	if _, err := Encrypt(dir, Attack{Share: 1}, rand.New(rand.NewSource(1))); !errors.Is(err, ErrNotScenarioDir) {
		t.Fatalf("want ErrNotScenarioDir, got %v", err)
	}
	if b, _ := os.ReadFile(p); string(b) != "do not touch" {
		t.Fatal("file was changed")
	}
	if err := NormalEdit(dir, rand.New(rand.NewSource(1))); !errors.Is(err, ErrNotScenarioDir) {
		t.Fatal("NormalEdit must refuse too")
	}
}

func TestEncryptModes(t *testing.T) {
	src := sample(t)
	for _, mode := range []Mode{Full, Partial} {
		dst := filepath.Join(t.TempDir(), "copy")
		if err := CopyTree(src, dst); err != nil {
			t.Fatal(err)
		}
		n, err := Encrypt(dst, Attack{Share: 1, Mode: mode, Rename: ".locked"}, rand.New(rand.NewSource(2)))
		if err != nil || n != len(mustFiles(t, src)) {
			t.Fatalf("%s: n=%d err=%v", mode, n, err)
		}
		orig, _ := os.ReadFile(filepath.Join(src, "docs/report-00.txt"))
		enc, err := os.ReadFile(filepath.Join(dst, "docs/report-00.txt.locked"))
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Equal(orig[:16], enc[:16]) {
			t.Fatalf("%s: header not encrypted", mode)
		}
		if mode == Partial && len(orig) > PartialBytes && !bytes.Equal(orig[PartialBytes:], enc[PartialBytes:]) {
			t.Fatal("partial mode must leave the tail")
		}
	}
	// the source stays untouched
	if _, err := os.Stat(filepath.Join(src, "docs/report-00.txt")); err != nil {
		t.Fatal(err)
	}
}

// T17 and T18 on simulated data: full encryption looks very different from a
// normal working day.
func TestFeaturesSeparateAttackFromNormal(t *testing.T) {
	src := sample(t)
	rows, err := BuildDataset(context.Background(), src, 2, 4, 64<<10, 1)
	if err != nil {
		t.Fatal(err)
	}
	var normalMax, fullMin = 0.0, 1.0
	for _, r := range rows {
		switch r.Scenario {
		case "normal":
			if r.Features.ChangedFiles > normalMax {
				normalMax = r.Features.ChangedFiles
			}
		case "full":
			if r.Features.HighEntropyShare < fullMin {
				fullMin = r.Features.HighEntropyShare
			}
		}
	}
	if normalMax >= 0.5 || fullMin < 0.5 {
		t.Fatalf("normal changed max %.2f, full high-entropy min %.2f", normalMax, fullMin)
	}
	if d, _ := anomaly.DefaultDedupRatioRule.Score(rows[len(rows)-5].Features); d.Label != model.LabelSuspicious {
		t.Fatalf("full encryption must trip the dedup rule: %+v", rows[len(rows)-5].Features)
	}
	var buf bytes.Buffer
	if err := WriteCSV(&buf, rows); err != nil || bytes.Count(buf.Bytes(), []byte("\n")) != len(rows)+1 {
		t.Fatal("bad CSV")
	}
}

func fmtSprintf(f string, a ...any) string { return fmt.Sprintf(f, a...) }
