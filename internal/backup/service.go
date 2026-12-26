package backup

import (
	"archive/zip"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"vaultbackup/internal/anomaly"
	"vaultbackup/internal/db"
	"vaultbackup/internal/dedup"
	"vaultbackup/internal/model"
	"vaultbackup/internal/recovery"
)

var (
	// ErrTooLarge means the ZIP is bigger than the upload limit (FR2).
	ErrTooLarge = errors.New("the upload is larger than the limit")
	// ErrBusy means the server already runs the allowed number of uploads.
	ErrBusy = errors.New("the server is busy with other uploads, try again in a minute")
)

// Service is the Backup Manager of the Component diagram. It connects the
// application part (database, API) with the backup core (engine, restore,
// detector) through the shared interfaces.
type Service struct {
	Store        *db.Store
	Engine       *dedup.Engine
	Restorer     *recovery.Restorer
	Detector     anomaly.Detector // nil when no model could be loaded
	DetectorNote string           // why Detector is nil
	ModelID      string
	TempDir      string
	MaxUpload    int64
	Limits       ZipLimits
	Log          *slog.Logger
	sem          chan struct{}
}

// SetParallel limits how many uploads run at once. Each upload has its own
// reader and queue, so the limit also caps memory.
func (s *Service) SetParallel(n int) { s.sem = make(chan struct{}, n) }

// Result describes a finished upload.
type Result struct {
	Snapshot *db.Snapshot
	Stats    model.ChunkStats
	Duration time.Duration
}

// SavingPercent is the share of this upload that did not need new storage.
func (r Result) SavingPercent() float64 {
	if r.Stats.LogicalBytes == 0 {
		return 100
	}
	return 100 * (1 - float64(r.Stats.NewBytes)/float64(r.Stats.LogicalBytes))
}

// Upload saves the ZIP to a temporary file, checks it, processes every file
// through the dedup engine, commits the version and then scores it.
func (s *Service) Upload(ctx context.Context, acct *db.Account, repoID string, body io.Reader, src model.Source) (*Result, error) {
	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	default:
		return nil, ErrBusy
	}
	start := time.Now()
	repo, err := s.Store.Repo(ctx, acct.ID, repoID)
	if err != nil {
		return nil, err
	}
	tmp, err := os.CreateTemp(s.TempDir, "upload-*.zip")
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	n, err := io.Copy(tmp, io.LimitReader(body, s.MaxUpload+1))
	if err != nil {
		return nil, fmt.Errorf("receive upload: %w", err)
	}
	if n > s.MaxUpload {
		return nil, ErrTooLarge
	}
	zr, err := zip.NewReader(tmp, n)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBadZip, err)
	}
	files, err := SafeFiles(zr, s.Limits)
	if err != nil {
		return nil, err
	}

	snap, err := s.Store.CreateSnapshot(ctx, repo.ID, acct.ID, src, n)
	if err != nil {
		return nil, err
	}
	fail := func(cause error) (*Result, error) {
		// Use a fresh context: the request may already be cancelled.
		if err := s.Store.FailSnapshot(context.Background(), snap.ID, cause.Error()); err != nil {
			s.Log.Error("mark version failed", "snapshot", snap.ID, "err", err)
		}
		s.Log.Warn("upload failed", "repo", repo.ID, "version", snap.Number, "err", cause)
		return nil, cause
	}

	sess := s.Engine.NewSession(repo.ID)
	entries := make([]model.FileEntry, 0, len(files))
	var stats model.ChunkStats
	for _, zf := range files {
		rc, err := zf.Open()
		if err != nil {
			return fail(fmt.Errorf("%w: %v", ErrBadZip, err))
		}
		entry, st, err := sess.ProcessFile(ctx, zf.Path, &countingReader{r: rc, limit: int64(zf.f.UncompressedSize64)})
		rc.Close()
		if err != nil {
			return fail(fmt.Errorf("process %s: %w", zf.Path, err))
		}
		entries = append(entries, entry)
		stats.Add(st)
	}
	if err := s.Store.CommitSnapshot(ctx, snap, entries, stats); err != nil {
		return fail(fmt.Errorf("save file list: %w", err))
	}

	// Scoring runs after the commit and never blocks or deletes a backup. A
	// scoring error leaves the version COMPLETED without a label (AD8).
	if err := s.score(ctx, repo.ID, snap, entries, stats); err != nil {
		s.Log.Error("score version", "snapshot", snap.ID, "err", err)
	}
	final, err := s.Store.Snapshot(ctx, acct.ID, snap.ID)
	if err != nil {
		return nil, err
	}
	res := &Result{Snapshot: final, Stats: stats, Duration: time.Since(start)}
	s.Log.Info("backup completed", "repo", repo.ID, "version", final.Number, "files", len(entries),
		"bytes", stats.LogicalBytes, "new_bytes", stats.NewBytes, "ms", res.Duration.Milliseconds(),
		"label", labelOf(final))
	return res, nil
}

func labelOf(s *db.Snapshot) string {
	if s.Risk == nil {
		return ""
	}
	return string(s.Risk.Label)
}

func (s *Service) score(ctx context.Context, repoID string, snap *db.Snapshot, entries []model.FileEntry, st model.ChunkStats) error {
	prev, ok, err := s.Store.PreviousFiles(ctx, repoID, snap.Number)
	if err != nil {
		return err
	}
	var res anomaly.RiskResult
	switch {
	case !ok:
		res = anomaly.RiskResult{Label: model.LabelNotScored, Note: "first version, nothing to compare with"}
	case s.Detector == nil:
		res = anomaly.RiskResult{Label: model.LabelNotScored, Note: s.DetectorNote}
	default:
		res, err = s.Detector.Score(anomaly.Extract(prev, entries, st))
		if err != nil {
			res = anomaly.RiskResult{Label: model.LabelNotScored, Note: "detector error: " + err.Error()}
		}
	}
	cleanID := ""
	if res.Label == model.LabelSuspicious {
		if cleanID, _, err = s.Store.LastClean(ctx, repoID, snap.Number); err != nil {
			return err
		}
	}
	modelID := s.ModelID
	if res.Label == model.LabelNotScored {
		modelID = ""
	}
	return s.Store.SaveRisk(ctx, snap.ID, modelID, res, cleanID)
}

// Restore rebuilds a file of the caller and writes it to the writer that
// open returns. open is called only after the file is found, so the caller
// can set headers with the file name. The writer receives bytes only after
// every check has passed (AD7).
func (s *Service) Restore(ctx context.Context, acct *db.Account, fileID string, open func(*db.File) io.Writer) error {
	f, err := s.Store.FileForRestore(ctx, acct.ID, fileID)
	if err != nil {
		return err
	}
	rerr := s.Restorer.Restore(ctx, f.RepoID, f.Entry, open(f))
	if err := s.Store.LogRestore(context.Background(), f.ID, acct.ID, rerr); err != nil {
		s.Log.Error("log restore", "err", err)
	}
	if rerr != nil {
		s.Log.Warn("restore failed", "file", f.ID, "err", rerr)
	}
	return rerr
}

// RecoverAfterRestart marks unfinished uploads as FAILED and removes
// leftover temporary files. The server calls it at start (S4, S5).
func (s *Service) RecoverAfterRestart(ctx context.Context) error {
	n, err := s.Store.FailPendingSnapshots(ctx)
	if err != nil {
		return err
	}
	if n > 0 {
		s.Log.Warn("marked unfinished uploads as FAILED", "count", n)
	}
	entries, _ := os.ReadDir(s.TempDir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "upload-") || strings.HasPrefix(e.Name(), "restore-") {
			_ = os.Remove(filepath.Join(s.TempDir, e.Name()))
		}
	}
	return s.Store.DeleteExpiredSessions(ctx)
}
