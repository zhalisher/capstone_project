// Package benchmarks holds the storage experiment (research question RQ1):
// how much space fixed 1 MiB block deduplication saves against full copies
// and whole-file deduplication, for four kinds of edits.
//
// Run: go test ./benchmarks -run RQ1 -v
// With VB_RQ1_OUT=results/rq1.csv the table is also written to
// benchmarks/results/rq1.csv (go test runs inside the package folder).
package benchmarks

import (
	"bytes"
	"context"
	"encoding/csv"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"vaultbackup/internal/dedup"
	"vaultbackup/internal/fakes"
	"vaultbackup/internal/model"
	"vaultbackup/internal/recovery"
)

type folder map[string][]byte

func baseFolder(rnd *rand.Rand) folder {
	f := folder{}
	for i := 0; i < 20; i++ {
		b := make([]byte, 512<<10+rnd.Intn(4<<20)) // 0.5 to 4.5 MiB
		rnd.Read(b)
		f[fmt.Sprintf("file-%02d.bin", i)] = b
	}
	return f
}

func clone(f folder) folder {
	out := folder{}
	for k, v := range f {
		out[k] = append([]byte(nil), v...)
	}
	return out
}

// Each edit changes 5 of the 20 files.
var edits = map[string]func(b []byte, rnd *rand.Rand) []byte{
	"change in place": func(b []byte, rnd *rand.Rand) []byte {
		at := rnd.Intn(len(b) - 4096)
		rnd.Read(b[at : at+4096])
		return b
	},
	"append": func(b []byte, rnd *rand.Rand) []byte {
		extra := make([]byte, 4096)
		rnd.Read(extra)
		return append(b, extra...)
	},
	"insert": func(b []byte, rnd *rand.Rand) []byte {
		extra := make([]byte, 100)
		rnd.Read(extra)
		return append(extra, b...) // shifts every later fixed chunk boundary
	},
	"delete": func(b []byte, rnd *rand.Rand) []byte {
		at := rnd.Intn(len(b) - 4096)
		return append(b[:at:at], b[at+4096:]...)
	},
}

func total(f folder) int64 {
	n := int64(0)
	for _, v := range f {
		n += int64(len(v))
	}
	return n
}

type row struct {
	edit                         string
	run                          int
	full, fileLevel, blockLevel  int64
	backupMS, restoreMS          float64
	savingVsFull, savingVsFileLv float64
}

func measure(t *testing.T, edit string, run int) row {
	rnd := rand.New(rand.NewSource(int64(run + 1)))
	v1 := baseFolder(rnd)
	v2 := clone(v1)
	names := make([]string, 0, len(v2))
	for k := range v2 {
		names = append(names, k)
	}
	for _, i := range rnd.Perm(len(names))[:5] {
		v2[names[i]] = edits[edit](v2[names[i]], rnd)
	}

	// Full copies store both versions completely.
	full := total(v1) + total(v2)
	// Whole-file deduplication stores every distinct file once.
	fileLevel := total(v1)
	for k, b := range v2 {
		if !bytes.Equal(b, v1[k]) {
			fileLevel += int64(len(b))
		}
	}
	// Block deduplication with the real engine.
	st := fakes.NewMemStorage()
	e := &dedup.Engine{Chunker: dedup.NewFixedSize(model.ChunkSize), Index: fakes.NewMemIndex(), Store: st}
	const repo = "eeeeeeee-0000-0000-0000-000000000001"
	var stored int64
	var entries []model.FileEntry
	start := time.Now()
	for _, v := range []folder{v1, v2} {
		sess := e.NewSession(repo)
		for k, b := range v {
			fe, s, err := sess.ProcessFile(context.Background(), k, bytes.NewReader(b))
			if err != nil {
				t.Fatal(err)
			}
			stored += s.NewBytes
			entries = append(entries, fe)
		}
	}
	backup := time.Since(start)
	r := &recovery.Restorer{Store: st, TempDir: t.TempDir()}
	start = time.Now()
	for _, fe := range entries[len(v1):] {
		if err := r.Restore(context.Background(), repo, fe, discard{}); err != nil {
			t.Fatal(err)
		}
	}
	restore := time.Since(start)
	return row{edit, run, full, fileLevel, stored, float64(backup.Microseconds()) / 1000, float64(restore.Microseconds()) / 1000,
		100 * (1 - float64(stored)/float64(full)), 100 * (1 - float64(stored)/float64(fileLevel))}
}

type discard struct{}

func (discard) Write(p []byte) (int, error) { return len(p), nil }

func TestRQ1StorageSaving(t *testing.T) {
	if testing.Short() {
		t.Skip("storage experiment")
	}
	var rows []row
	for _, edit := range []string{"change in place", "append", "insert", "delete"} {
		for run := 0; run < 3; run++ {
			r := measure(t, edit, run)
			rows = append(rows, r)
			t.Logf("%-15s run %d: full %6.1f MiB, file-level %6.1f MiB, block %6.1f MiB, saving vs full %5.1f%%, vs file-level %5.1f%%",
				edit, run, mib(r.full), mib(r.fileLevel), mib(r.blockLevel), r.savingVsFull, r.savingVsFileLv)
		}
	}
	// Block deduplication must beat whole files for in-place edits and appends.
	for _, r := range rows {
		if (r.edit == "change in place" || r.edit == "append") && r.blockLevel >= r.fileLevel {
			t.Errorf("%s: block level stored %d, file level %d", r.edit, r.blockLevel, r.fileLevel)
		}
	}
	if out := os.Getenv("VB_RQ1_OUT"); out != "" {
		if err := writeCSV(out, rows); err != nil {
			t.Fatal(err)
		}
	}
}

func mib(n int64) float64 { return float64(n) / (1 << 20) }

func writeCSV(path string, rows []row) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	w := csv.NewWriter(f)
	_ = w.Write([]string{"edit", "run", "full_copy_bytes", "file_level_bytes", "block_level_bytes", "saving_vs_full_pct", "saving_vs_file_level_pct", "backup_ms", "restore_ms"})
	for _, r := range rows {
		_ = w.Write([]string{r.edit, strconv.Itoa(r.run), strconv.FormatInt(r.full, 10), strconv.FormatInt(r.fileLevel, 10),
			strconv.FormatInt(r.blockLevel, 10), fmt.Sprintf("%.2f", r.savingVsFull), fmt.Sprintf("%.2f", r.savingVsFileLv),
			fmt.Sprintf("%.1f", r.backupMS), fmt.Sprintf("%.1f", r.restoreMS)})
	}
	w.Flush()
	if err := w.Error(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
