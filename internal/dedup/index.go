package dedup

import (
	"context"

	"vaultbackup/internal/model"
)

// ChunkIndex knows which chunks a repository already stores.
// Daryn implements it on PostgreSQL (internal/db), and tests use
// fakes.MemIndex.
type ChunkIndex interface {
	// Has reports whether the repository already holds a chunk with hash h.
	Has(ctx context.Context, repoID string, h model.Hash) (bool, error)
	// Add records a chunk. It is called only after the chunk file is safely
	// on disk (AD3). Adding a chunk that already exists is not an error.
	Add(ctx context.Context, repoID string, h model.Hash, size int, entropy float64) error
}
