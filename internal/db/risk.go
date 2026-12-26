package db

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"vaultbackup/internal/anomaly"
	"vaultbackup/internal/model"
)

// EnsureModel registers a detection model version and returns its ID.
func (s *Store) EnsureModel(ctx context.Context, version, sha256, trainedAt string) (string, error) {
	var trained sql.NullTime
	if t, err := time.Parse("2006-01-02", trainedAt); err == nil {
		trained = sql.NullTime{Time: t, Valid: true}
	}
	var id string
	err := s.DB.QueryRowContext(ctx, `INSERT INTO detection_models (version, sha256, trained_at) VALUES ($1, $2, $3)
		ON CONFLICT (version, sha256) DO UPDATE SET trained_at = EXCLUDED.trained_at RETURNING model_id`,
		version, sha256, trained).Scan(&id)
	return id, err
}

// SaveRisk stores the detector result of a snapshot with its reasons.
func (s *Store) SaveRisk(ctx context.Context, snapID, modelID string, r anomaly.RiskResult, cleanSnapID string) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var id string
	err = tx.QueryRowContext(ctx, `INSERT INTO risk_assessments (snapshot_id, model_id, clean_snapshot_id, label, score, note)
		VALUES ($1, NULLIF($2, '')::uuid, NULLIF($3, '')::uuid, $4, $5, $6) RETURNING assessment_id`,
		snapID, modelID, cleanSnapID, r.Label, r.Score, r.Note).Scan(&id)
	if err != nil {
		return err
	}
	for i, reason := range r.Reasons {
		if _, err := tx.ExecContext(ctx, `INSERT INTO risk_reasons (assessment_id, position, feature, value) VALUES ($1, $2, $3, $4)`,
			id, i, reason.Feature, reason.Value); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) risk(ctx context.Context, snapID string) (*Risk, error) {
	var r Risk
	var assessID string
	var cleanID sql.NullString
	var cleanNum sql.NullInt64
	var feedback sql.NullString
	err := s.DB.QueryRowContext(ctx, `SELECT ra.assessment_id, ra.label, ra.score, COALESCE(m.version, ''), ra.note,
		ra.clean_snapshot_id, cs.number, ra.feedback, ra.scored_at
		FROM risk_assessments ra LEFT JOIN detection_models m USING (model_id)
		LEFT JOIN snapshots cs ON cs.snapshot_id = ra.clean_snapshot_id
		WHERE ra.snapshot_id = $1`, snapID).
		Scan(&assessID, &r.Label, &r.Score, &r.Model, &r.Note, &cleanID, &cleanNum, &feedback, &r.ScoredAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	r.CleanSnapshotID, r.CleanNumber, r.Feedback = cleanID.String, int(cleanNum.Int64), feedback.String
	rows, err := s.DB.QueryContext(ctx, `SELECT feature, value FROM risk_reasons WHERE assessment_id = $1 ORDER BY position`, assessID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var x anomaly.Reason
		if err := rows.Scan(&x.Feature, &x.Value); err != nil {
			return nil, err
		}
		r.Reasons = append(r.Reasons, x)
	}
	return &r, rows.Err()
}

// LastClean finds the newest finished version before number that is safe to
// restore: labelled CLEAN, marked as a false alarm by the user, or the very
// first version, which has nothing to compare with (FR-13).
func (s *Store) LastClean(ctx context.Context, repoID string, number int) (id string, num int, err error) {
	err = s.DB.QueryRowContext(ctx, `SELECT s.snapshot_id, s.number FROM snapshots s
		LEFT JOIN risk_assessments ra USING (snapshot_id)
		WHERE s.repository_id = $1 AND s.number < $2 AND s.status = 'COMPLETED'
		  AND (ra.label = 'CLEAN' OR ra.feedback = 'false_alarm'
		       OR s.number = (SELECT min(number) FROM snapshots WHERE repository_id = $1 AND status = 'COMPLETED'))
		ORDER BY s.number DESC LIMIT 1`, repoID, number).Scan(&id, &num)
	if errors.Is(err, sql.ErrNoRows) {
		return "", 0, nil
	}
	return id, num, err
}

// SetFeedback records what the user says about a warning (FR-14).
func (s *Store) SetFeedback(ctx context.Context, ownerID, snapID, mark string) error {
	if mark != "false_alarm" && mark != "confirmed" {
		return errors.New("mark must be false_alarm or confirmed")
	}
	if _, err := s.Snapshot(ctx, ownerID, snapID); err != nil {
		return err
	}
	res, err := s.DB.ExecContext(ctx, `UPDATE risk_assessments SET feedback = $2, feedback_at = now() WHERE snapshot_id = $1`, snapID, mark)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// --- administrator overview (no file contents, no file names) ---

// Overview is what the administrator sees (FR-16).
type Overview struct {
	Accounts, Repos, Completed, Failed, Pending int
	LogicalBytes, PhysicalBytes                 int64
	IntegrityErrors                             int
	Users                                       []UserSummary
	Alerts                                      []Alert
}

type UserSummary struct {
	ID, Email, FullName string
	Role                model.Role
	IsActive            bool
	Repos               int
	PhysicalBytes       int64
	CreatedAt           time.Time
}

type Alert struct {
	SnapshotID, Email, RepoName string
	Number                      int
	Score                       float64
	Feedback                    string
	ScoredAt                    time.Time
}

func (s *Store) Overview(ctx context.Context) (*Overview, error) {
	var o Overview
	err := s.DB.QueryRowContext(ctx, `SELECT
		(SELECT count(*) FROM accounts), (SELECT count(*) FROM repositories),
		(SELECT count(*) FROM snapshots WHERE status = 'COMPLETED'),
		(SELECT count(*) FROM snapshots WHERE status = 'FAILED'),
		(SELECT count(*) FROM snapshots WHERE status = 'PENDING'),
		(SELECT COALESCE(sum(logical_size), 0) FROM snapshots WHERE status = 'COMPLETED'),
		(SELECT COALESCE(sum(size), 0) FROM chunks),
		(SELECT count(*) FROM restore_requests WHERE status = 'ERROR')`).
		Scan(&o.Accounts, &o.Repos, &o.Completed, &o.Failed, &o.Pending, &o.LogicalBytes, &o.PhysicalBytes, &o.IntegrityErrors)
	if err != nil {
		return nil, err
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT a.account_id, a.email, a.full_name, a.role, a.is_active, a.created_at,
		(SELECT count(*) FROM repositories r WHERE r.owner_id = a.account_id),
		(SELECT COALESCE(sum(c.size), 0) FROM chunks c JOIN repositories r USING (repository_id) WHERE r.owner_id = a.account_id)
		FROM accounts a ORDER BY a.email`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var u UserSummary
		if err := rows.Scan(&u.ID, &u.Email, &u.FullName, &u.Role, &u.IsActive, &u.CreatedAt, &u.Repos, &u.PhysicalBytes); err != nil {
			rows.Close()
			return nil, err
		}
		o.Users = append(o.Users, u)
	}
	rows.Close()
	rows, err = s.DB.QueryContext(ctx, `SELECT s.snapshot_id, a.email, r.name, s.number, ra.score, COALESCE(ra.feedback, ''), ra.scored_at
		FROM risk_assessments ra JOIN snapshots s USING (snapshot_id) JOIN repositories r ON r.repository_id = s.repository_id
		JOIN accounts a ON a.account_id = r.owner_id WHERE ra.label = 'SUSPICIOUS' ORDER BY ra.scored_at DESC LIMIT 100`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var al Alert
		if err := rows.Scan(&al.SnapshotID, &al.Email, &al.RepoName, &al.Number, &al.Score, &al.Feedback, &al.ScoredAt); err != nil {
			return nil, err
		}
		o.Alerts = append(o.Alerts, al)
	}
	return &o, rows.Err()
}
