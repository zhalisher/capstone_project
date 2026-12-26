// Package recovery rebuilds a file from its chunks and checks it (AD7).
package recovery

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"

	"vaultbackup/internal/model"
	"vaultbackup/internal/storage"
)

// ErrIntegrity means a chunk or the whole file does not match its hash.
// The user gets an error instead of a broken file.
var ErrIntegrity = errors.New("integrity check failed")

// Restorer rebuilds files. TempDir is where a file is built before it is
// sent. It needs free space as large as the biggest file.
type Restorer struct {
	Store   storage.Provider
	TempDir string
}

// Restore builds the file in a temporary file, checks every chunk and then
// the size and SHA-256 of the whole file. Only when both checks pass does it
// copy the file to w. If a check fails, nothing is written to w.
func (r *Restorer) Restore(ctx context.Context, repoID string, f model.FileEntry, w io.Writer) error {
	tmp, err := os.CreateTemp(r.TempDir, "restore-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()

	whole := sha256.New()
	var size int64
	for i, c := range f.Chunks {
		if err := ctx.Err(); err != nil {
			return err
		}
		if c.Position != i {
			return fmt.Errorf("%w: chunk list out of order at %d", ErrIntegrity, i)
		}
		data, err := r.Store.Get(ctx, repoID, c.Hash)
		if errors.Is(err, storage.ErrNotFound) {
			return fmt.Errorf("%w: chunk %d (%s) is missing", ErrIntegrity, i, short(c.Hash))
		}
		if err != nil {
			return err
		}
		if len(data) != c.Size || model.HashOf(data) != c.Hash {
			return fmt.Errorf("%w: chunk %d (%s) is damaged", ErrIntegrity, i, short(c.Hash))
		}
		if _, err := tmp.Write(data); err != nil {
			return err
		}
		whole.Write(data)
		size += int64(len(data))
	}
	var got model.Hash
	copy(got[:], whole.Sum(nil))
	if size != f.Size || got != f.Hash {
		return fmt.Errorf("%w: the rebuilt file does not match the original SHA-256", ErrIntegrity)
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return err
	}
	_, err = io.Copy(w, tmp)
	return err
}

func short(h model.Hash) string { return h.String()[:12] }
