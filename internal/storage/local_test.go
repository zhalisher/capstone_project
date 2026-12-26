package storage

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"vaultbackup/internal/model"
)

const repoA = "11111111-1111-1111-1111-111111111111"
const repoB = "22222222-2222-2222-2222-222222222222"

func TestPutGetRoundTrip(t *testing.T) {
	ctx := context.Background()
	l, err := NewLocal(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("hello chunk")
	h := model.HashOf(data)
	if err := l.Put(ctx, repoA, h, data); err != nil {
		t.Fatal(err)
	}
	got, err := l.Get(ctx, repoA, h)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("got %q, %v", got, err)
	}
	if _, err := os.Stat(filepath.Join(l.Root, repoA, h.String())); err != nil {
		t.Fatalf("chunk is not at <repo>/<sha256>: %v", err)
	}
}

func TestRepositoriesAreSeparate(t *testing.T) {
	ctx := context.Background()
	l, _ := NewLocal(t.TempDir())
	data := []byte("same content")
	h := model.HashOf(data)
	_ = l.Put(ctx, repoA, h, data)
	if ok, _ := l.Has(ctx, repoB, h); ok {
		t.Fatal("repository B must not see a chunk of repository A")
	}
	if _, err := l.Get(ctx, repoB, h); !errors.Is(err, ErrNotFound) {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
}

func TestPutNeverOverwrites(t *testing.T) {
	ctx := context.Background()
	l, _ := NewLocal(t.TempDir())
	data := []byte("original")
	h := model.HashOf(data)
	_ = l.Put(ctx, repoA, h, data)
	if err := l.Put(ctx, repoA, h, []byte("something else")); err != nil {
		t.Fatal(err)
	}
	got, _ := l.Get(ctx, repoA, h)
	if !bytes.Equal(got, data) {
		t.Fatal("existing chunk was overwritten")
	}
}

// T12: two writers save the same chunk at once. One file remains and no temp
// files are left behind.
func TestConcurrentPut(t *testing.T) {
	ctx := context.Background()
	l, _ := NewLocal(t.TempDir())
	data := bytes.Repeat([]byte("x"), 4096)
	h := model.HashOf(data)
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := l.Put(ctx, repoA, h, data); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	entries, _ := os.ReadDir(filepath.Join(l.Root, repoA))
	if len(entries) != 1 {
		t.Fatalf("want 1 file, got %d", len(entries))
	}
}

func TestRejectsBadRepositoryID(t *testing.T) {
	l, _ := NewLocal(t.TempDir())
	for _, id := range []string{"../etc", "a/b", "", "x y"} {
		if err := l.Put(context.Background(), id, model.Hash{}, []byte("x")); err == nil {
			t.Errorf("repository id %q must be rejected", id)
		}
	}
}
