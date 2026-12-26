// Package dbtest gives each integration test its own empty schema in a test
// database. Set VB_TEST_DATABASE_URL to run these tests, for example
//
//	VB_TEST_DATABASE_URL=postgres://vaultbackup:vaultbackup@localhost:5432/vaultbackup_test?sslmode=disable
//
// Without it the tests are skipped, so `go test ./...` still works anywhere.
package dbtest

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"net/url"
	"os"
	"testing"

	"vaultbackup/internal/db"
)

// New returns a connection whose search_path points to a fresh migrated
// schema. The schema is dropped when the test ends.
func New(t testing.TB) *sql.DB {
	t.Helper()
	base := os.Getenv("VB_TEST_DATABASE_URL")
	if base == "" {
		t.Skip("set VB_TEST_DATABASE_URL to run database tests")
	}
	ctx := context.Background()
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	schema := "t_" + hex.EncodeToString(b)
	admin, err := db.Open(ctx, base)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.ExecContext(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	conn, err := db.Open(ctx, u.String())
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Migrate(ctx, conn); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		conn.Close()
		_, _ = admin.ExecContext(context.Background(), "DROP SCHEMA "+schema+" CASCADE")
		admin.Close()
	})
	return conn
}
