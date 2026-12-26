package storage

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"

	"vaultbackup/internal/model"
)

// Local keeps chunks as files on the server disk, at
// <Root>/<repository_id>/<sha256>. One folder per repository keeps chunks of
// different repositories apart, so deleting one repository never touches
// another (D2, D3).
type Local struct{ Root string }

// NewLocal creates the root folder if needed.
func NewLocal(root string) (*Local, error) {
	if err := os.MkdirAll(root, 0o750); err != nil {
		return nil, err
	}
	return &Local{Root: root}, nil
}

// Repository IDs are UUIDs. Anything else is rejected, so a repository ID can
// never point outside the chunk store.
var repoIDPattern = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)

func (l *Local) path(repoID string, h model.Hash) (string, error) {
	if !repoIDPattern.MatchString(repoID) {
		return "", fmt.Errorf("invalid repository id %q", repoID)
	}
	return filepath.Join(l.Root, repoID, h.String()), nil
}

// Put writes the chunk to a temporary file, calls fsync and then links it to
// its final name. A crash leaves at most a temporary file, never a half
// written chunk under a real name (AD5). An existing chunk is never
// overwritten.
func (l *Local) Put(_ context.Context, repoID string, h model.Hash, data []byte) error {
	final, err := l.path(repoID, h)
	if err != nil {
		return err
	}
	if _, err := os.Stat(final); err == nil {
		return nil
	}
	dir := filepath.Dir(final)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	// Link fails if the final name already exists, so two workers that save
	// the same chunk at once both succeed and nothing is overwritten.
	if err := os.Link(tmpName, final); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	return syncDir(dir)
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func (l *Local) Get(_ context.Context, repoID string, h model.Hash) ([]byte, error) {
	p, err := l.path(repoID, h)
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotFound
	}
	return b, err
}

func (l *Local) Has(_ context.Context, repoID string, h model.Hash) (bool, error) {
	p, err := l.path(repoID, h)
	if err != nil {
		return false, err
	}
	_, err = os.Stat(p)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}
