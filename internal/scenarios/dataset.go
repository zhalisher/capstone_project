package scenarios

import (
	"context"
	"encoding/csv"
	"fmt"
	"io"
	"math/rand"
	"os"
	"path/filepath"
	"strconv"

	"vaultbackup/internal/anomaly"
	"vaultbackup/internal/dedup"
	"vaultbackup/internal/fakes"
	"vaultbackup/internal/model"
)

// Snapshotter backs up a folder in memory with the real dedup engine, so the
// training data has exactly the features the server computes.
type Snapshotter struct {
	Engine *dedup.Engine
	Repo   string
	prev   []anomaly.FileInfo
}

// NewSnapshotter uses fresh in-memory storage and the given chunk size.
func NewSnapshotter(chunkSize int) *Snapshotter {
	return &Snapshotter{
		Engine: &dedup.Engine{Chunker: dedup.NewFixedSize(chunkSize), Index: fakes.NewMemIndex(), Store: fakes.NewMemStorage()},
		Repo:   "dddddddd-0000-0000-0000-000000000001",
	}
}

// Backup processes every file of dir and returns the features compared with
// the previous Backup call. The first call has no previous version, so ok is
// false.
func (s *Snapshotter) Backup(ctx context.Context, dir string) (f anomaly.Features, ok bool, err error) {
	files, err := Files(dir)
	if err != nil {
		return f, false, err
	}
	sess := s.Engine.NewSession(s.Repo)
	var entries []model.FileEntry
	var st model.ChunkStats
	for _, rel := range files {
		fh, err := os.Open(filepath.Join(dir, filepath.FromSlash(rel)))
		if err != nil {
			return f, false, err
		}
		fe, fs, err := sess.ProcessFile(ctx, rel, fh)
		fh.Close()
		if err != nil {
			return f, false, err
		}
		entries = append(entries, fe)
		st.Add(fs)
	}
	had := s.prev != nil
	f = anomaly.Extract(s.prev, entries, st)
	s.prev = make([]anomaly.FileInfo, len(entries))
	for i, e := range entries {
		s.prev[i] = anomaly.FileInfo{Path: e.Path, Hash: e.Hash, Size: e.Size}
	}
	return f, had, nil
}

// Row is one labelled backup.
type Row struct {
	Run      int
	Step     int
	Scenario string // normal, full, partial or slow
	Label    int    // 1 for an attack
	Features anomaly.Features
}

// attacks used for every run. "full" rows are used for training; "partial"
// and "slow" rows are reported separately as harder cases.
var attacks = []struct {
	name string
	a    Attack
}{
	{"full", Attack{Share: 1.0, Mode: Full}},
	{"full", Attack{Share: 0.7, Mode: Full}},
	{"full", Attack{Share: 0.5, Mode: Full, Rename: ".locked"}},
	{"partial", Attack{Share: 1.0, Mode: Partial}},
	{"slow", Attack{Share: 0.1, Mode: Full}},
}

// BuildDataset makes runs independent histories from the files in src. Each
// run backs up the folder, applies `normalSteps` normal working days, and
// then applies every attack to a copy of the last clean state. Work happens
// in temporary folders that are deleted at the end.
func BuildDataset(ctx context.Context, src string, runs, normalSteps int, chunkSize int, seed int64) ([]Row, error) {
	var rows []Row
	for run := 0; run < runs; run++ {
		rnd := rand.New(rand.NewSource(seed + int64(run)))
		tmp, err := os.MkdirTemp("", "vbtool-dataset-*")
		if err != nil {
			return nil, err
		}
		r, err := buildRun(ctx, src, tmp, run, normalSteps, chunkSize, rnd)
		os.RemoveAll(tmp)
		if err != nil {
			return nil, err
		}
		rows = append(rows, r...)
	}
	return rows, nil
}

func buildRun(ctx context.Context, src, tmp string, run, steps, chunkSize int, rnd *rand.Rand) ([]Row, error) {
	work := filepath.Join(tmp, "work")
	if err := CopyTree(src, work); err != nil {
		return nil, err
	}
	snap := NewSnapshotter(chunkSize)
	if _, _, err := snap.Backup(ctx, work); err != nil {
		return nil, err
	}
	var rows []Row
	for step := 1; step <= steps; step++ {
		if err := NormalEdit(work, rnd); err != nil {
			return nil, err
		}
		f, _, err := snap.Backup(ctx, work)
		if err != nil {
			return nil, err
		}
		rows = append(rows, Row{run, step, "normal", 0, f})
	}
	for i, at := range attacks {
		attacked := filepath.Join(tmp, fmt.Sprintf("attack-%d", i))
		if err := CopyTree(work, attacked); err != nil {
			return nil, err
		}
		if _, err := Encrypt(attacked, at.a, rnd); err != nil {
			return nil, err
		}
		// Each attack is compared with the same last clean version.
		saved := snap.prev
		f, _, err := snap.Backup(ctx, attacked)
		snap.prev = saved
		if err != nil {
			return nil, err
		}
		rows = append(rows, Row{run, steps + 1 + i, at.name, 1, f})
	}
	return rows, nil
}

// WriteCSV writes rows with a header line.
func WriteCSV(w io.Writer, rows []Row) error {
	cw := csv.NewWriter(w)
	head := append([]string{"run", "step", "scenario", "label"}, anomaly.FeatureNames...)
	if err := cw.Write(head); err != nil {
		return err
	}
	for _, r := range rows {
		rec := []string{strconv.Itoa(r.Run), strconv.Itoa(r.Step), r.Scenario, strconv.Itoa(r.Label)}
		for _, v := range r.Features.Vector() {
			rec = append(rec, strconv.FormatFloat(v, 'g', 17, 64))
		}
		if err := cw.Write(rec); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}
