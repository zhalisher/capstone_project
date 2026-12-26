package recovery_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"testing"

	"vaultbackup/internal/dedup"
	"vaultbackup/internal/fakes"
	"vaultbackup/internal/model"
	"vaultbackup/internal/recovery"
)

const repo = "bbbbbbbb-0000-0000-0000-000000000001"

func backup(t *testing.T, data []byte) (model.FileEntry, *fakes.MemStorage, *recovery.Restorer) {
	t.Helper()
	st := fakes.NewMemStorage()
	e := &dedup.Engine{Chunker: dedup.NewFixedSize(1024), Index: fakes.NewMemIndex(), Store: st}
	fe, _, err := e.NewSession(repo).ProcessFile(context.Background(), "doc.bin", bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	return fe, st, &recovery.Restorer{Store: st, TempDir: t.TempDir()}
}

func random(n int) []byte { b := make([]byte, n); _, _ = rand.Read(b); return b }

// T05: a restored file equals the original byte for byte.
func TestRestoreMatchesOriginal(t *testing.T) {
	data := random(5*1024 + 99)
	fe, _, r := backup(t, data)
	var out bytes.Buffer
	if err := r.Restore(context.Background(), repo, fe, &out); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out.Bytes(), data) {
		t.Fatal("restored bytes differ")
	}
}

// T11: an empty file restores to an empty file.
func TestRestoreEmpty(t *testing.T) {
	fe, _, r := backup(t, nil)
	var out bytes.Buffer
	if err := r.Restore(context.Background(), repo, fe, &out); err != nil || out.Len() != 0 {
		t.Fatalf("empty restore: %v, %d bytes", err, out.Len())
	}
}

// T06: a damaged chunk makes the restore fail, and no bytes reach the user.
func TestDamagedChunkFails(t *testing.T) {
	fe, st, r := backup(t, random(4*1024))
	if err := st.Corrupt(repo, fe.Chunks[2].Hash); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	err := r.Restore(context.Background(), repo, fe, &out)
	if !errors.Is(err, recovery.ErrIntegrity) || out.Len() != 0 {
		t.Fatalf("want integrity error and no output, got %v and %d bytes", err, out.Len())
	}
}

// T06: a missing chunk makes the restore fail too.
func TestMissingChunkFails(t *testing.T) {
	fe, st, r := backup(t, random(4*1024))
	st.Delete(repo, fe.Chunks[0].Hash)
	var out bytes.Buffer
	if err := r.Restore(context.Background(), repo, fe, &out); !errors.Is(err, recovery.ErrIntegrity) || out.Len() != 0 {
		t.Fatalf("want integrity error, got %v", err)
	}
}

// A wrong file hash in the file list is also caught.
func TestWrongFileHashFails(t *testing.T) {
	fe, _, r := backup(t, random(2048))
	fe.Hash[0] ^= 1
	var out bytes.Buffer
	if err := r.Restore(context.Background(), repo, fe, &out); !errors.Is(err, recovery.ErrIntegrity) {
		t.Fatalf("want integrity error, got %v", err)
	}
}
