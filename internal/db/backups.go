package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"vaultbackup/internal/anomaly"
	"vaultbackup/internal/model"
)

// Repo is one user's private backup space.
type Repo struct {
	ID            string
	OwnerID       string
	Name          string
	CreatedAt     time.Time
	Snapshots     int
	LogicalBytes  int64 // size of all finished versions together
	PhysicalBytes int64 // bytes of unique chunks on disk
}

// SavingPercent is how much space deduplication saves against full copies.
func (r Repo) SavingPercent() float64 {
	if r.LogicalBytes == 0 {
		return 0
	}
	return 100 * (1 - float64(r.PhysicalBytes)/float64(r.LogicalBytes))
}

const repoSelect = `SELECT r.repository_id, r.owner_id, r.name, r.created_at,
	(SELECT count(*) FROM snapshots s WHERE s.repository_id = r.repository_id AND s.status = 'COMPLETED'),
	(SELECT COALESCE(sum(s.logical_size), 0) FROM snapshots s WHERE s.repository_id = r.repository_id AND s.status = 'COMPLETED'),
	(SELECT COALESCE(sum(c.size), 0) FROM chunks c WHERE c.repository_id = r.repository_id)
	FROM repositories r`

func scanRepo(row interface{ Scan(...any) error }) (*Repo, error) {
	var r Repo
	err := row.Scan(&r.ID, &r.OwnerID, &r.Name, &r.CreatedAt, &r.Snapshots, &r.LogicalBytes, &r.PhysicalBytes)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &r, err
}

// CreateRepo adds a repository for owner.
func (s *Store) CreateRepo(ctx context.Context, ownerID, name string) (*Repo, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 100 {
		return nil, fmt.Errorf("a repository name needs 1 to 100 characters")
	}
	var id string
	err := s.DB.QueryRowContext(ctx, `INSERT INTO repositories (owner_id, name) VALUES ($1, $2) RETURNING repository_id`, ownerID, name).Scan(&id)
	if isUnique(err) {
		return nil, ErrConflict
	}
	if err != nil {
		return nil, err
	}
	return s.Repo(ctx, ownerID, id)
}

// Repo returns a repository only if owner owns it.
func (s *Store) Repo(ctx context.Context, ownerID, repoID string) (*Repo, error) {
	if !isUUID(repoID) {
		return nil, ErrNotFound
	}
	return scanRepo(s.DB.QueryRowContext(ctx, repoSelect+` WHERE r.repository_id = $1 AND r.owner_id = $2`, repoID, ownerID))
}

func (s *Store) ListRepos(ctx context.Context, ownerID string) ([]Repo, error) {
	rows, err := s.DB.QueryContext(ctx, repoSelect+` WHERE r.owner_id = $1 ORDER BY r.name`, ownerID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Repo
	for rows.Next() {
		r, err := scanRepo(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *r)
	}
	return out, rows.Err()
}

// --- snapshots ---

// Snapshot is one backup version.
type Snapshot struct {
	ID            string
	RepositoryID  string
	CreatedBy     string
	Number        int
	Source        model.Source
	Status        model.SnapshotStatus
	ZipBytes      int64
	LogicalBytes  int64
	PhysicalBytes int64
	Files         int
	Error         string
	ReceivedAt    time.Time
	CompletedAt   *time.Time
	Risk          *Risk
}

// Risk is the stored detector result of a snapshot.
type Risk struct {
	Label           model.RiskLabel
	Score           float64
	Model           string
	Note            string
	Reasons         []anomaly.Reason
	CleanSnapshotID string
	CleanNumber     int
	Feedback        string
	ScoredAt        time.Time
}

const snapCols = `s.snapshot_id, s.repository_id, s.created_by, s.number, s.source, s.status, s.zip_size,
	s.logical_size, s.physical_size, s.file_count, COALESCE(s.error, ''), s.received_at, s.completed_at`

func scanSnapshot(row interface{ Scan(...any) error }) (*Snapshot, error) {
	var x Snapshot
	err := row.Scan(&x.ID, &x.RepositoryID, &x.CreatedBy, &x.Number, &x.Source, &x.Status, &x.ZipBytes,
		&x.LogicalBytes, &x.PhysicalBytes, &x.Files, &x.Error, &x.ReceivedAt, &x.CompletedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &x, err
}

// CreateSnapshot starts a new PENDING version with the next number. Users do
// not see PENDING versions as finished (AD5).
func (s *Store) CreateSnapshot(ctx context.Context, repoID, createdBy string, src model.Source, zipBytes int64) (*Snapshot, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	// Lock the repository row so two uploads never get the same number.
	if _, err := tx.ExecContext(ctx, `SELECT 1 FROM repositories WHERE repository_id = $1 FOR UPDATE`, repoID); err != nil {
		return nil, err
	}
	x, err := scanSnapshot(tx.QueryRowContext(ctx, `INSERT INTO snapshots AS s (repository_id, created_by, number, source, status, zip_size)
		VALUES ($1, $2, (SELECT COALESCE(max(number), 0) + 1 FROM snapshots WHERE repository_id = $1), $3, 'PENDING', $4)
		RETURNING `+snapCols, repoID, createdBy, src, zipBytes))
	if err != nil {
		return nil, err
	}
	return x, tx.Commit()
}

// CommitSnapshot saves the file list and sets COMPLETED in one transaction.
// It runs only after every chunk is on disk and in the index. If the server
// stops before this commit, the version never shows as finished (AD5).
func (s *Store) CommitSnapshot(ctx context.Context, snap *Snapshot, files []model.FileEntry, st model.ChunkStats) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	insFile, err := tx.PrepareContext(ctx, `INSERT INTO file_entries (snapshot_id, path, size, sha256) VALUES ($1, $2, $3, $4) RETURNING file_id`)
	if err != nil {
		return err
	}
	defer insFile.Close()
	insChunk, err := tx.PrepareContext(ctx, `INSERT INTO file_chunks (file_id, position, chunk_id)
		SELECT $1, $2, chunk_id FROM chunks WHERE repository_id = $3 AND sha256 = $4`)
	if err != nil {
		return err
	}
	defer insChunk.Close()
	for _, f := range files {
		var fileID string
		if err := insFile.QueryRowContext(ctx, snap.ID, f.Path, f.Size, f.Hash[:]).Scan(&fileID); err != nil {
			if isUnique(err) {
				return fmt.Errorf("the upload contains %q twice", f.Path)
			}
			return err
		}
		for _, c := range f.Chunks {
			res, err := insChunk.ExecContext(ctx, fileID, c.Position, snap.RepositoryID, c.Hash[:])
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n != 1 {
				return fmt.Errorf("chunk %s of %q is not in the index", c.Hash, f.Path)
			}
		}
	}
	res, err := tx.ExecContext(ctx, `UPDATE snapshots SET status = 'COMPLETED', logical_size = $2, physical_size = $3,
		file_count = $4, completed_at = now() WHERE snapshot_id = $1 AND status = 'PENDING'`,
		snap.ID, st.LogicalBytes, st.NewBytes, len(files))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return fmt.Errorf("version %d is no longer pending", snap.Number)
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	snap.Status = model.StatusCompleted
	snap.LogicalBytes, snap.PhysicalBytes, snap.Files = st.LogicalBytes, st.NewBytes, len(files)
	return nil
}

// FailSnapshot marks a version as FAILED and records why.
func (s *Store) FailSnapshot(ctx context.Context, snapID, reason string) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE snapshots SET status = 'FAILED', error = $2, completed_at = now()
		WHERE snapshot_id = $1 AND status = 'PENDING'`, snapID, reason)
	return err
}

// FailPendingSnapshots marks every unfinished version as FAILED. The server
// runs it at start, after a crash or a restart (S4, S5).
func (s *Store) FailPendingSnapshots(ctx context.Context) (int64, error) {
	res, err := s.DB.ExecContext(ctx, `UPDATE snapshots SET status = 'FAILED', error = 'server stopped during upload',
		completed_at = now() WHERE status = 'PENDING'`)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// ListSnapshots returns the versions of a repository the owner owns, newest
// first, with their risk results.
func (s *Store) ListSnapshots(ctx context.Context, ownerID, repoID string) ([]Snapshot, error) {
	if _, err := s.Repo(ctx, ownerID, repoID); err != nil {
		return nil, err
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT `+snapCols+` FROM snapshots s WHERE s.repository_id = $1 ORDER BY s.number DESC`, repoID)
	if err != nil {
		return nil, err
	}
	var out []Snapshot
	for rows.Next() {
		x, err := scanSnapshot(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, *x)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		if out[i].Risk, err = s.risk(ctx, out[i].ID); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// Snapshot returns one version if owner owns its repository.
func (s *Store) Snapshot(ctx context.Context, ownerID, snapID string) (*Snapshot, error) {
	if !isUUID(snapID) {
		return nil, ErrNotFound
	}
	x, err := scanSnapshot(s.DB.QueryRowContext(ctx, `SELECT `+snapCols+` FROM snapshots s
		JOIN repositories r USING (repository_id) WHERE s.snapshot_id = $1 AND r.owner_id = $2`, snapID, ownerID))
	if err != nil {
		return nil, err
	}
	x.Risk, err = s.risk(ctx, x.ID)
	return x, err
}

// File is a file of a finished version.
type File struct {
	ID         string
	SnapshotID string
	RepoID     string
	Entry      model.FileEntry
}

// ListFiles returns the files of a version the owner owns.
func (s *Store) ListFiles(ctx context.Context, ownerID, snapID string) ([]File, error) {
	if _, err := s.Snapshot(ctx, ownerID, snapID); err != nil {
		return nil, err
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT f.file_id, f.path, f.size, f.sha256 FROM file_entries f WHERE f.snapshot_id = $1 ORDER BY f.path`, snapID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []File
	for rows.Next() {
		var f File
		var h []byte
		if err := rows.Scan(&f.ID, &f.Entry.Path, &f.Entry.Size, &h); err != nil {
			return nil, err
		}
		copy(f.Entry.Hash[:], h)
		f.SnapshotID = snapID
		out = append(out, f)
	}
	return out, rows.Err()
}

// FileForRestore returns a file with its ordered chunk list, only if owner
// owns it. An administrator who is not the owner gets ErrNotFound (T26).
func (s *Store) FileForRestore(ctx context.Context, ownerID, fileID string) (*File, error) {
	if !isUUID(fileID) {
		return nil, ErrNotFound
	}
	var f File
	var h []byte
	err := s.DB.QueryRowContext(ctx, `SELECT f.file_id, f.snapshot_id, s.repository_id, f.path, f.size, f.sha256
		FROM file_entries f JOIN snapshots s USING (snapshot_id) JOIN repositories r ON r.repository_id = s.repository_id
		WHERE f.file_id = $1 AND r.owner_id = $2 AND s.status = 'COMPLETED'`, fileID, ownerID).
		Scan(&f.ID, &f.SnapshotID, &f.RepoID, &f.Entry.Path, &f.Entry.Size, &h)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	copy(f.Entry.Hash[:], h)
	rows, err := s.DB.QueryContext(ctx, `SELECT fc.position, c.sha256, c.size FROM file_chunks fc
		JOIN chunks c USING (chunk_id) WHERE fc.file_id = $1 ORDER BY fc.position`, fileID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var c model.ChunkRef
		var ch []byte
		if err := rows.Scan(&c.Position, &ch, &c.Size); err != nil {
			return nil, err
		}
		copy(c.Hash[:], ch)
		f.Entry.Chunks = append(f.Entry.Chunks, c)
	}
	return &f, rows.Err()
}

// PreviousFiles returns the files of the newest finished version before
// number. ok is false when there is none.
func (s *Store) PreviousFiles(ctx context.Context, repoID string, number int) (files []anomaly.FileInfo, ok bool, err error) {
	var prevID string
	err = s.DB.QueryRowContext(ctx, `SELECT snapshot_id FROM snapshots WHERE repository_id = $1 AND number < $2
		AND status = 'COMPLETED' ORDER BY number DESC LIMIT 1`, repoID, number).Scan(&prevID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT path, size, sha256 FROM file_entries WHERE snapshot_id = $1`, prevID)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	files = []anomaly.FileInfo{}
	for rows.Next() {
		var fi anomaly.FileInfo
		var h []byte
		if err := rows.Scan(&fi.Path, &fi.Size, &h); err != nil {
			return nil, false, err
		}
		copy(fi.Hash[:], h)
		files = append(files, fi)
	}
	return files, true, rows.Err()
}

// LogRestore records a restore attempt and its result.
func (s *Store) LogRestore(ctx context.Context, fileID, accountID string, restoreErr error) error {
	status, msg := "OK", sql.NullString{}
	if restoreErr != nil {
		status, msg = "ERROR", sql.NullString{String: restoreErr.Error(), Valid: true}
	}
	_, err := s.DB.ExecContext(ctx, `INSERT INTO restore_requests (file_id, requested_by, status, error) VALUES ($1, $2, $3, $4)`,
		fileID, accountID, status, msg)
	return err
}

// --- chunk index ---

// ChunkIndex is the PostgreSQL implementation of dedup.ChunkIndex.
type ChunkIndex struct{ DB *sql.DB }

func (c ChunkIndex) Has(ctx context.Context, repoID string, h model.Hash) (bool, error) {
	var ok bool
	err := c.DB.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM chunks WHERE repository_id = $1 AND sha256 = $2)`, repoID, h[:]).Scan(&ok)
	return ok, err
}

// Add records a chunk. The unique key keeps one row if two workers add the
// same chunk at once.
func (c ChunkIndex) Add(ctx context.Context, repoID string, h model.Hash, size int, entropy float64) error {
	_, err := c.DB.ExecContext(ctx, `INSERT INTO chunks (repository_id, sha256, size, entropy) VALUES ($1, $2, $3, $4)
		ON CONFLICT (repository_id, sha256) DO NOTHING`, repoID, h[:], size, entropy)
	return err
}

func isUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, r := range s {
		switch {
		case i == 8 || i == 13 || i == 18 || i == 23:
			if r != '-' {
				return false
			}
		case (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F'):
		default:
			return false
		}
	}
	return true
}
