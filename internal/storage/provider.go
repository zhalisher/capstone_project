// Package storage keeps chunk bytes outside the database.
package storage

import (
	"context"
	"errors"

	"vaultbackup/internal/model"
)

// ErrNotFound means the chunk file does not exist.
var ErrNotFound = errors.New("chunk not found")

// Provider stores chunk bytes. Every repository has its own folder, so no
// chunk file is ever shared between repositories (D2 and D3 in A3).
type Provider interface {
	// Put stores data under its hash. Storing a chunk that already exists
	// is not an error and never overwrites the old file.
	Put(ctx context.Context, repoID string, h model.Hash, data []byte) error
	// Get returns the bytes of a chunk or ErrNotFound.
	Get(ctx context.Context, repoID string, h model.Hash) ([]byte, error)
	// Has reports whether a chunk file exists.
	Has(ctx context.Context, repoID string, h model.Hash) (bool, error)
}
