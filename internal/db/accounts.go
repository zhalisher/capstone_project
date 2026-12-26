package db

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/lib/pq"

	"vaultbackup/internal/model"
)

// Store runs all queries. Every query for backup data takes the ID of the
// signed in user and filters by owner (AD6).
type Store struct{ DB *sql.DB }

// Account is a user or an administrator.
type Account struct {
	ID           string
	Email        string
	FullName     string
	Role         model.Role
	Department   string
	OfficeName   string
	IsActive     bool
	CreatedAt    time.Time
	PasswordHash string
}

// IsAdmin reports whether the account has the admin role.
func (a *Account) IsAdmin() bool { return a.Role == model.RoleAdmin }

const accountCols = `account_id, email, full_name, role, department, COALESCE(office_name, ''), is_active, created_at, password_hash`

// accountColsA is accountCols with the table alias a, for joins.
const accountColsA = `a.account_id, a.email, a.full_name, a.role, a.department, COALESCE(a.office_name, ''), a.is_active, a.created_at, a.password_hash`

func scanAccount(row interface{ Scan(...any) error }) (*Account, error) {
	var a Account
	err := row.Scan(&a.ID, &a.Email, &a.FullName, &a.Role, &a.Department, &a.OfficeName, &a.IsActive, &a.CreatedAt, &a.PasswordHash)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &a, err
}

func isUnique(err error) bool {
	var pe *pq.Error
	return errors.As(err, &pe) && pe.Code == "23505"
}

// CreateAccount adds an account. Emails are stored in lower case.
func (s *Store) CreateAccount(ctx context.Context, email, fullName, passwordHash string, role model.Role, department string) (*Account, error) {
	row := s.DB.QueryRowContext(ctx, `INSERT INTO accounts (email, full_name, password_hash, role, department)
		VALUES ($1, $2, $3, $4, $5) RETURNING `+accountCols,
		strings.ToLower(strings.TrimSpace(email)), strings.TrimSpace(fullName), passwordHash, role, department)
	a, err := scanAccount(row)
	if isUnique(err) {
		return nil, ErrConflict
	}
	return a, err
}

func (s *Store) AccountByEmail(ctx context.Context, email string) (*Account, error) {
	return scanAccount(s.DB.QueryRowContext(ctx, `SELECT `+accountCols+` FROM accounts WHERE email = $1`,
		strings.ToLower(strings.TrimSpace(email))))
}

func (s *Store) Account(ctx context.Context, id string) (*Account, error) {
	return scanAccount(s.DB.QueryRowContext(ctx, `SELECT `+accountCols+` FROM accounts WHERE account_id = $1`, id))
}

// SetActive blocks or unblocks an account. Blocking also ends its sessions,
// but keeps its data (FR-17).
func (s *Store) SetActive(ctx context.Context, id string, active bool) error {
	res, err := s.DB.ExecContext(ctx, `UPDATE accounts SET is_active = $2 WHERE account_id = $1`, id, active)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	if !active {
		_, err = s.DB.ExecContext(ctx, `DELETE FROM sessions WHERE account_id = $1`, id)
	}
	return err
}

// --- sessions ---

// CreateSession stores the hash of a new session token.
func (s *Store) CreateSession(ctx context.Context, accountID, tokenHash string, expires time.Time) error {
	_, err := s.DB.ExecContext(ctx, `INSERT INTO sessions (account_id, token_hash, expires_at) VALUES ($1, $2, $3)`,
		accountID, tokenHash, expires)
	return err
}

// SessionAccount returns the active account of a valid session.
func (s *Store) SessionAccount(ctx context.Context, tokenHash string) (*Account, error) {
	return scanAccount(s.DB.QueryRowContext(ctx, `SELECT `+accountColsA+`
		FROM sessions s JOIN accounts a USING (account_id)
		WHERE s.token_hash = $1 AND s.expires_at > now() AND a.is_active`, tokenHash))
}

func (s *Store) DeleteSession(ctx context.Context, tokenHash string) error {
	_, err := s.DB.ExecContext(ctx, `DELETE FROM sessions WHERE token_hash = $1`, tokenHash)
	return err
}

// DeleteExpiredSessions removes old sessions. The server calls it at start.
func (s *Store) DeleteExpiredSessions(ctx context.Context) error {
	_, err := s.DB.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at <= now()`)
	return err
}

// --- API tokens for vbtool ---

// APIToken describes a token. The token itself is shown only once.
type APIToken struct {
	ID         string
	Name       string
	ExpiresAt  time.Time
	LastUsedAt *time.Time
	CreatedAt  time.Time
}

func (s *Store) CreateAPIToken(ctx context.Context, accountID, name, tokenHash string, expires time.Time) (*APIToken, error) {
	var t APIToken
	err := s.DB.QueryRowContext(ctx, `INSERT INTO api_tokens (account_id, name, token_hash, expires_at)
		VALUES ($1, $2, $3, $4) RETURNING token_id, name, expires_at, last_used_at, created_at`,
		accountID, name, tokenHash, expires).Scan(&t.ID, &t.Name, &t.ExpiresAt, &t.LastUsedAt, &t.CreatedAt)
	return &t, err
}

func (s *Store) ListAPITokens(ctx context.Context, accountID string) ([]APIToken, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT token_id, name, expires_at, last_used_at, created_at
		FROM api_tokens WHERE account_id = $1 ORDER BY created_at DESC`, accountID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []APIToken
	for rows.Next() {
		var t APIToken
		if err := rows.Scan(&t.ID, &t.Name, &t.ExpiresAt, &t.LastUsedAt, &t.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// RevokeAPIToken deletes a token of the account. The next request with it
// fails at once.
func (s *Store) RevokeAPIToken(ctx context.Context, accountID, tokenID string) error {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM api_tokens WHERE token_id = $1 AND account_id = $2`, tokenID, accountID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// TokenAccount returns the active account of a valid API token and records
// when the token was last used.
func (s *Store) TokenAccount(ctx context.Context, tokenHash string) (*Account, error) {
	return scanAccount(s.DB.QueryRowContext(ctx, `WITH t AS (
			UPDATE api_tokens SET last_used_at = now()
			WHERE token_hash = $1 AND expires_at > now() RETURNING account_id)
		SELECT `+accountColsA+` FROM t JOIN accounts a USING (account_id) WHERE a.is_active`, tokenHash))
}
