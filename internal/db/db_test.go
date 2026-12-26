package db_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"vaultbackup/internal/anomaly"
	"vaultbackup/internal/db"
	"vaultbackup/internal/db/dbtest"
	"vaultbackup/internal/model"
)

func setup(t *testing.T) (*db.Store, context.Context) {
	return &db.Store{DB: dbtest.New(t)}, context.Background()
}

func user(t *testing.T, s *db.Store, email string) *db.Account {
	a, err := s.CreateAccount(context.Background(), email, "Test User", "hash", model.RoleUser, "")
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestMigrateTwiceIsSafe(t *testing.T) {
	s, ctx := setup(t)
	if err := db.Migrate(ctx, s.DB); err != nil {
		t.Fatal(err)
	}
}

func TestAccountsAndSessions(t *testing.T) {
	s, ctx := setup(t)
	a := user(t, s, "Aigerim@Office.kz")
	if _, err := s.CreateAccount(ctx, "aigerim@office.kz", "x", "h", model.RoleUser, ""); !errors.Is(err, db.ErrConflict) {
		t.Fatalf("duplicate email: %v", err)
	}
	if err := s.CreateSession(ctx, a.ID, "tok", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if got, err := s.SessionAccount(ctx, "tok"); err != nil || got.ID != a.ID {
		t.Fatalf("session: %v", err)
	}
	// T27: a blocked account loses its sessions and cannot use tokens.
	if _, err := s.CreateAPIToken(ctx, a.ID, "laptop", "api", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := s.SetActive(ctx, a.ID, false); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SessionAccount(ctx, "tok"); !errors.Is(err, db.ErrNotFound) {
		t.Fatal("blocked account must lose its session")
	}
	if _, err := s.TokenAccount(ctx, "api"); !errors.Is(err, db.ErrNotFound) {
		t.Fatal("blocked account must not use its token")
	}
	_ = s.SetActive(ctx, a.ID, true)
	if got, err := s.TokenAccount(ctx, "api"); err != nil || got.ID != a.ID {
		t.Fatal("token works again after unblocking")
	}
}

func TestExpiredTokenIsRejected(t *testing.T) {
	s, ctx := setup(t)
	a := user(t, s, "a@x.kz")
	_, _ = s.CreateAPIToken(ctx, a.ID, "old", "expired", time.Now().Add(-time.Minute))
	if _, err := s.TokenAccount(ctx, "expired"); !errors.Is(err, db.ErrNotFound) {
		t.Fatal("expired token must fail")
	}
}

// T07: another user cannot see a repository, version or file.
func TestOwnerFilter(t *testing.T) {
	s, ctx := setup(t)
	owner, other := user(t, s, "owner@x.kz"), user(t, s, "other@x.kz")
	repo, err := s.CreateRepo(ctx, owner.ID, "Accounting")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Repo(ctx, other.ID, repo.ID); !errors.Is(err, db.ErrNotFound) {
		t.Fatal("other user must not see the repository")
	}
	if _, err := s.ListSnapshots(ctx, other.ID, repo.ID); !errors.Is(err, db.ErrNotFound) {
		t.Fatal("other user must not list versions")
	}
	if _, err := s.Repo(ctx, other.ID, "not-a-uuid"); !errors.Is(err, db.ErrNotFound) {
		t.Fatal("bad id is simply not found")
	}
}

func commitOne(t *testing.T, s *db.Store, repoID, by string, files ...model.FileEntry) *db.Snapshot {
	ctx := context.Background()
	idx := db.ChunkIndex{DB: s.DB}
	snap, err := s.CreateSnapshot(ctx, repoID, by, model.SourceWeb, 100)
	if err != nil {
		t.Fatal(err)
	}
	var st model.ChunkStats
	for _, f := range files {
		for _, c := range f.Chunks {
			_ = idx.Add(ctx, repoID, c.Hash, c.Size, 4)
		}
		st.LogicalBytes += f.Size
	}
	if err := s.CommitSnapshot(ctx, snap, files, st); err != nil {
		t.Fatal(err)
	}
	return snap
}

func file(path, content string) model.FileEntry {
	h := model.HashOf([]byte(content))
	return model.FileEntry{Path: path, Size: int64(len(content)), Hash: h,
		Chunks: []model.ChunkRef{{Position: 0, Hash: h, Size: len(content)}}}
}

// T04: two versions of the same path are kept apart, and numbers grow.
func TestVersionsAndFiles(t *testing.T) {
	s, ctx := setup(t)
	a := user(t, s, "a@x.kz")
	repo, _ := s.CreateRepo(ctx, a.ID, "Docs")
	v1 := commitOne(t, s, repo.ID, a.ID, file("report.txt", "version one"))
	v2 := commitOne(t, s, repo.ID, a.ID, file("report.txt", "version two"))
	if v1.Number != 1 || v2.Number != 2 {
		t.Fatalf("numbers %d %d", v1.Number, v2.Number)
	}
	f1, _ := s.ListFiles(ctx, a.ID, v1.ID)
	f2, _ := s.ListFiles(ctx, a.ID, v2.ID)
	if len(f1) != 1 || len(f2) != 1 || f1[0].Entry.Hash == f2[0].Entry.Hash {
		t.Fatal("versions must keep their own content")
	}
	got, err := s.FileForRestore(ctx, a.ID, f1[0].ID)
	if err != nil || len(got.Entry.Chunks) != 1 || got.RepoID != repo.ID {
		t.Fatalf("restore lookup: %v", err)
	}
	prev, ok, err := s.PreviousFiles(ctx, repo.ID, v2.Number)
	if err != nil || !ok || len(prev) != 1 || prev[0].Hash != f1[0].Entry.Hash {
		t.Fatal("previous files must be version 1")
	}
}

// T08: unfinished versions become FAILED at start, and a commit without a
// chunk in the index is refused.
func TestPendingAndBrokenCommits(t *testing.T) {
	s, ctx := setup(t)
	a := user(t, s, "a@x.kz")
	repo, _ := s.CreateRepo(ctx, a.ID, "Docs")
	snap, _ := s.CreateSnapshot(ctx, repo.ID, a.ID, model.SourceVbtool, 10)
	err := s.CommitSnapshot(ctx, snap, []model.FileEntry{file("x.txt", "never indexed")}, model.ChunkStats{})
	if err == nil {
		t.Fatal("commit with a missing chunk must fail")
	}
	if n, err := s.FailPendingSnapshots(ctx); err != nil || n != 1 {
		t.Fatalf("fail pending: %d %v", n, err)
	}
	got, _ := s.Snapshot(ctx, a.ID, snap.ID)
	if got.Status != model.StatusFailed {
		t.Fatalf("status %s", got.Status)
	}
	if files, _ := s.ListFiles(ctx, a.ID, snap.ID); len(files) != 0 {
		t.Fatal("a failed version has no files")
	}
}

// T20: the last clean version is found before a suspicious one.
func TestRiskAndLastClean(t *testing.T) {
	s, ctx := setup(t)
	a := user(t, s, "a@x.kz")
	repo, _ := s.CreateRepo(ctx, a.ID, "Docs")
	model1, err := s.EnsureModel(ctx, "model-v1", "abc", "2026-12-26")
	if err != nil {
		t.Fatal(err)
	}
	v1 := commitOne(t, s, repo.ID, a.ID, file("a.txt", "1"))
	_ = s.SaveRisk(ctx, v1.ID, model1, anomaly.RiskResult{Label: model.LabelNotScored, Note: "first version"}, "")
	v2 := commitOne(t, s, repo.ID, a.ID, file("a.txt", "2"))
	_ = s.SaveRisk(ctx, v2.ID, model1, anomaly.RiskResult{Label: model.LabelClean, Score: 0.1}, "")
	v3 := commitOne(t, s, repo.ID, a.ID, file("a.txt", "3"))
	id, num, err := s.LastClean(ctx, repo.ID, v3.Number)
	if err != nil || id != v2.ID || num != 2 {
		t.Fatalf("last clean %s %d %v", id, num, err)
	}
	reasons := []anomaly.Reason{{Feature: "changed_files", Value: 0.9}, {Feature: "reuse_ratio", Value: 0.02}}
	if err := s.SaveRisk(ctx, v3.ID, model1, anomaly.RiskResult{Label: model.LabelSuspicious, Score: 0.97, Reasons: reasons}, id); err != nil {
		t.Fatal(err)
	}
	got, _ := s.Snapshot(ctx, a.ID, v3.ID)
	if got.Risk == nil || got.Risk.Label != model.LabelSuspicious || len(got.Risk.Reasons) != 2 || got.Risk.CleanNumber != 2 || got.Risk.Model != "model-v1" {
		t.Fatalf("risk: %+v", got.Risk)
	}
	// FR-14: feedback is saved.
	if err := s.SetFeedback(ctx, a.ID, v3.ID, "false_alarm"); err != nil {
		t.Fatal(err)
	}
	got, _ = s.Snapshot(ctx, a.ID, v3.ID)
	if got.Risk.Feedback != "false_alarm" {
		t.Fatal("feedback not saved")
	}
	o, err := s.Overview(ctx)
	if err != nil || len(o.Alerts) != 1 || o.Completed != 3 {
		t.Fatalf("overview: %+v %v", o, err)
	}
}

// T16: statistics match the stored chunks.
func TestRepoStatistics(t *testing.T) {
	s, ctx := setup(t)
	a := user(t, s, "a@x.kz")
	repo, _ := s.CreateRepo(ctx, a.ID, "Docs")
	same := file("a.txt", "the same content in both versions")
	commitOne(t, s, repo.ID, a.ID, same)
	commitOne(t, s, repo.ID, a.ID, same)
	r, _ := s.Repo(ctx, a.ID, repo.ID)
	if r.LogicalBytes != 2*same.Size || r.PhysicalBytes != same.Size || r.SavingPercent() != 50 {
		t.Fatalf("stats %+v saving %.1f", r, r.SavingPercent())
	}
}
