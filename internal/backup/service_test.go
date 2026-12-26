package backup_test

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"

	"vaultbackup/internal/anomaly"
	"vaultbackup/internal/backup"
	"vaultbackup/internal/db"
	"vaultbackup/internal/db/dbtest"
	"vaultbackup/internal/dedup"
	"vaultbackup/internal/fakes"
	"vaultbackup/internal/model"
	"vaultbackup/internal/recovery"
)

type env struct {
	svc   *backup.Service
	store *db.Store
	st    *fakes.MemStorage
	acct  *db.Account
	repo  *db.Repo
}

func newEnv(t *testing.T, det anomaly.Detector) *env {
	t.Helper()
	conn := dbtest.New(t)
	store := &db.Store{DB: conn}
	st := fakes.NewMemStorage()
	svc := &backup.Service{
		Store:    store,
		Engine:   &dedup.Engine{Chunker: dedup.NewFixedSize(4096), Index: db.ChunkIndex{DB: conn}, Store: st, Workers: 4},
		Restorer: &recovery.Restorer{Store: st, TempDir: t.TempDir()},
		Detector: det, DetectorNote: "no model in this test",
		TempDir: t.TempDir(), MaxUpload: 10 << 20,
		Limits: backup.ZipLimits{MaxFiles: 1000, MaxUnpacked: 50 << 20},
		Log:    slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	svc.SetParallel(2)
	ctx := context.Background()
	acct, err := store.CreateAccount(ctx, "user@office.kz", "User", "h", model.RoleUser, "")
	if err != nil {
		t.Fatal(err)
	}
	repo, err := store.CreateRepo(ctx, acct.ID, "Docs")
	if err != nil {
		t.Fatal(err)
	}
	return &env{svc, store, st, acct, repo}
}

func zipOf(t *testing.T, files map[string][]byte) []byte {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range files {
		w, _ := zw.Create(name)
		_, _ = w.Write(body)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func random(n int) []byte { b := make([]byte, n); _, _ = rand.Read(b); return b }

func (e *env) upload(t *testing.T, files map[string][]byte) *backup.Result {
	t.Helper()
	res, err := e.svc.Upload(context.Background(), e.acct, e.repo.ID, bytes.NewReader(zipOf(t, files)), model.SourceWeb)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// The full path through the service: upload, deduplicate, restore.
func TestUploadDeduplicateRestore(t *testing.T) {
	e := newEnv(t, anomaly.DefaultDedupRatioRule)
	files := map[string][]byte{"report.txt": bytes.Repeat([]byte("quarterly report "), 2000), "photo.jpg": random(20000), "empty.txt": {}}
	r1 := e.upload(t, files)
	if r1.Snapshot.Status != model.StatusCompleted || r1.Snapshot.Files != 3 || r1.Snapshot.Risk.Label != model.LabelNotScored {
		t.Fatalf("first upload: %+v %+v", r1.Snapshot, r1.Snapshot.Risk)
	}
	// T02: the same folder again stores nothing new and is not suspicious.
	r2 := e.upload(t, files)
	if r2.Stats.NewChunks != 0 || r2.Snapshot.Number != 2 || r2.Snapshot.Risk.Label != model.LabelClean {
		t.Fatalf("second upload: new %d, %+v", r2.Stats.NewChunks, r2.Snapshot.Risk)
	}
	list, _ := e.store.ListFiles(context.Background(), e.acct.ID, r2.Snapshot.ID)
	for _, f := range list {
		var out bytes.Buffer
		err := e.svc.Restore(context.Background(), e.acct, f.ID, func(*db.File) io.Writer { return &out })
		if err != nil || !bytes.Equal(out.Bytes(), files[f.Entry.Path]) {
			t.Fatalf("restore %s: %v", f.Entry.Path, err)
		}
	}
}

// S7, T06: a damaged chunk is detected at restore and logged.
func TestRestoreDetectsDamage(t *testing.T) {
	e := newEnv(t, nil)
	data := random(10000)
	r := e.upload(t, map[string][]byte{"contract.pdf": data})
	f, _ := e.store.ListFiles(context.Background(), e.acct.ID, r.Snapshot.ID)
	full, _ := e.store.FileForRestore(context.Background(), e.acct.ID, f[0].ID)
	_ = e.st.Corrupt(e.repo.ID, full.Entry.Chunks[1].Hash)
	var out bytes.Buffer
	err := e.svc.Restore(context.Background(), e.acct, f[0].ID, func(*db.File) io.Writer { return &out })
	if !errors.Is(err, recovery.ErrIntegrity) || out.Len() != 0 {
		t.Fatalf("want integrity error and no bytes, got %v and %d bytes", err, out.Len())
	}
	o, _ := e.store.Overview(context.Background())
	if o.IntegrityErrors != 1 {
		t.Fatal("failed restore must be logged")
	}
}

// T08 and T13: when chunks cannot be written (for example a full disk), the
// version becomes FAILED, never COMPLETED, and older versions still restore.
func TestFailedUploadLeavesOldVersionsSafe(t *testing.T) {
	e := newEnv(t, nil)
	old := random(9000)
	r1 := e.upload(t, map[string][]byte{"a.bin": old})
	e.st.FailPut = errors.New("no space left on device")
	_, err := e.svc.Upload(context.Background(), e.acct, e.repo.ID, bytes.NewReader(zipOf(t, map[string][]byte{"a.bin": random(9000)})), model.SourceWeb)
	if err == nil {
		t.Fatal("want an error")
	}
	e.st.FailPut = nil
	snaps, _ := e.store.ListSnapshots(context.Background(), e.acct.ID, e.repo.ID)
	if len(snaps) != 2 || snaps[0].Status != model.StatusFailed || !strings.Contains(snaps[0].Error, "no space") {
		t.Fatalf("versions: %+v", snaps)
	}
	f, _ := e.store.ListFiles(context.Background(), e.acct.ID, r1.Snapshot.ID)
	var out bytes.Buffer
	if err := e.svc.Restore(context.Background(), e.acct, f[0].ID, func(*db.File) io.Writer { return &out }); err != nil || !bytes.Equal(out.Bytes(), old) {
		t.Fatalf("old version must restore: %v", err)
	}
}

// S5: a version left PENDING by a crash is marked FAILED at the next start.
func TestRecoverAfterRestart(t *testing.T) {
	e := newEnv(t, nil)
	snap, _ := e.store.CreateSnapshot(context.Background(), e.repo.ID, e.acct.ID, model.SourceVbtool, 1)
	if err := e.svc.RecoverAfterRestart(context.Background()); err != nil {
		t.Fatal(err)
	}
	got, _ := e.store.Snapshot(context.Background(), e.acct.ID, snap.ID)
	if got.Status != model.StatusFailed {
		t.Fatalf("status %s", got.Status)
	}
}

// T22: without a model, backups are saved and labelled NOT_SCORED with a reason.
func TestNoModelMeansNotScored(t *testing.T) {
	e := newEnv(t, nil)
	e.upload(t, map[string][]byte{"a.txt": []byte("one")})
	r := e.upload(t, map[string][]byte{"a.txt": []byte("two")})
	if r.Snapshot.Status != model.StatusCompleted || r.Snapshot.Risk.Label != model.LabelNotScored || r.Snapshot.Risk.Note == "" {
		t.Fatalf("%+v", r.Snapshot.Risk)
	}
}

func TestUploadLimitsAndBadInput(t *testing.T) {
	e := newEnv(t, nil)
	e.svc.MaxUpload = 1000
	_, err := e.svc.Upload(context.Background(), e.acct, e.repo.ID, bytes.NewReader(zipOf(t, map[string][]byte{"x": random(5000)})), model.SourceWeb)
	if !errors.Is(err, backup.ErrTooLarge) {
		t.Fatalf("want ErrTooLarge, got %v", err)
	}
	e.svc.MaxUpload = 1 << 20
	if _, err := e.svc.Upload(context.Background(), e.acct, e.repo.ID, strings.NewReader("not a zip"), model.SourceWeb); !errors.Is(err, backup.ErrBadZip) {
		t.Fatalf("want ErrBadZip, got %v", err)
	}
	other, _ := e.store.CreateAccount(context.Background(), "other@office.kz", "O", "h", model.RoleUser, "")
	if _, err := e.svc.Upload(context.Background(), other, e.repo.ID, bytes.NewReader(zipOf(t, map[string][]byte{"x": {1}})), model.SourceWeb); !errors.Is(err, db.ErrNotFound) {
		t.Fatalf("another user's repository must be not found, got %v", err)
	}
	snaps, _ := e.store.ListSnapshots(context.Background(), e.acct.ID, e.repo.ID)
	if len(snaps) != 0 {
		t.Fatal("rejected uploads must not create versions")
	}
}
