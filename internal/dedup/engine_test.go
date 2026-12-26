package dedup_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	mrand "math/rand"
	"runtime"
	"testing"

	"vaultbackup/internal/dedup"
	"vaultbackup/internal/fakes"
	"vaultbackup/internal/model"
)

const repo = "aaaaaaaa-0000-0000-0000-000000000001"
const small = 1024 // small chunks keep the tests fast

func newEngine(size int) (*dedup.Engine, *fakes.MemIndex, *fakes.MemStorage) {
	idx, st := fakes.NewMemIndex(), fakes.NewMemStorage()
	return &dedup.Engine{Chunker: dedup.NewFixedSize(size), Index: idx, Store: st, Workers: 4}, idx, st
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

func process(t *testing.T, e *dedup.Engine, data []byte) (model.FileEntry, model.ChunkStats) {
	t.Helper()
	fe, st, err := e.NewSession(repo).ProcessFile(context.Background(), "f.bin", bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	return fe, st
}

func TestFileEntryIsComplete(t *testing.T) {
	e, _, _ := newEngine(small)
	data := randBytes(10*small + 7)
	fe, st := process(t, e, data)
	if fe.Size != int64(len(data)) || fe.Hash != model.HashOf(data) {
		t.Fatal("wrong size or file hash")
	}
	if len(fe.Chunks) != 11 || st.Chunks != 11 || st.NewChunks != 11 {
		t.Fatalf("chunks %d, stats %+v", len(fe.Chunks), st)
	}
	for i, c := range fe.Chunks {
		end := (i + 1) * small
		if end > len(data) {
			end = len(data)
		}
		if c.Position != i || c.Hash != model.HashOf(data[i*small:end]) {
			t.Fatalf("chunk %d out of order", i)
		}
	}
	if !bytes.Equal(fe.Header, data[:dedup.HeaderSize]) {
		t.Fatal("header not kept")
	}
}

// T02: the same file uploaded twice adds 0 new chunks (S3).
func TestSecondUploadAddsNothing(t *testing.T) {
	e, idx, st := newEngine(small)
	data := randBytes(8 * small)
	process(t, e, data)
	_, s2 := process(t, e, data)
	if s2.NewChunks != 0 || s2.ReusedChunks() != 8 || idx.Len(repo) != 8 || st.Puts != 8 {
		t.Fatalf("second upload: %+v, index %d, puts %d", s2, idx.Len(repo), st.Puts)
	}
}

// T03: one changed chunk of four stores one new chunk, so two versions take 5
// chunks instead of 8, a saving of 37.5%.
func TestOneChangedChunk(t *testing.T) {
	e, idx, _ := newEngine(small)
	v1 := randBytes(4 * small)
	v2 := append([]byte(nil), v1...)
	copy(v2[2*small:], randBytes(small))
	process(t, e, v1)
	_, s2 := process(t, e, v2)
	if s2.NewChunks != 1 || idx.Len(repo) != 5 {
		t.Fatalf("want 1 new chunk and 5 stored, got %d and %d", s2.NewChunks, idx.Len(repo))
	}
	saving := 1 - float64(idx.Len(repo))/8
	if saving != 0.375 {
		t.Fatalf("saving %.3f, want 0.375", saving)
	}
}

func TestDuplicateChunksInOneFile(t *testing.T) {
	e, idx, st := newEngine(small)
	block := randBytes(small)
	data := bytes.Repeat(block, 20)
	fe, s := process(t, e, data)
	if s.NewChunks != 1 || idx.Len(repo) != 1 || st.Puts != 1 || len(fe.Chunks) != 20 {
		t.Fatalf("stats %+v, index %d, puts %d", s, idx.Len(repo), st.Puts)
	}
}

func TestEmptyFile(t *testing.T) {
	e, _, _ := newEngine(small)
	fe, s := process(t, e, nil)
	if fe.Size != 0 || len(fe.Chunks) != 0 || s.Chunks != 0 || fe.Hash != model.HashOf(nil) {
		t.Fatalf("empty file: %+v %+v", fe, s)
	}
}

func TestEntropyOnlyForNewChunks(t *testing.T) {
	// Entropy needs enough bytes to be stable, so this test uses 64 KiB chunks.
	e, _, _ := newEngine(64 << 10)
	data := randBytes(4 * 64 << 10)
	_, s1 := process(t, e, data)
	if s1.HighEntropyNew != 4 || s1.NewEntropySum/4 < 7.7 {
		t.Fatalf("random data must look high entropy: %+v", s1)
	}
	_, s2 := process(t, e, data)
	if s2.NewEntropySum != 0 || s2.HighEntropyNew != 0 {
		t.Fatalf("reused chunks must not add entropy: %+v", s2)
	}
	text := bytes.Repeat([]byte("plain office text "), 300)
	_, s3 := process(t, e, text)
	if s3.HighEntropyNew != 0 {
		t.Fatal("text must not look encrypted")
	}
}

// A full disk or any storage error stops the file with an error (T13).
func TestStorageErrorStopsFile(t *testing.T) {
	e, idx, st := newEngine(small)
	st.FailPut = errors.New("no space left on device")
	_, _, err := e.NewSession(repo).ProcessFile(context.Background(), "f", bytes.NewReader(randBytes(50*small)))
	if err == nil {
		t.Fatal("want an error")
	}
	if idx.Len(repo) != 0 {
		t.Fatal("no hash may enter the index when the chunk file was not written")
	}
}

// endless gives a long stream of pseudo random bytes without holding it in
// memory.
type endless struct {
	r    *mrand.Rand
	left int64
}

func (s *endless) Read(p []byte) (int, error) {
	if s.left <= 0 {
		return 0, io.EOF
	}
	if int64(len(p)) > s.left {
		p = p[:s.left]
	}
	n, _ := s.r.Read(p)
	s.left -= int64(n)
	return n, nil
}

// T10 and S2: a large file is processed as a stream. Extra memory stays far
// below the size of the file because the queue holds at most 16 chunks.
func TestLargeFileUsesLittleMemory(t *testing.T) {
	if testing.Short() {
		t.Skip("large file test")
	}
	const size = 256 << 20
	e, _, _ := newEngine(model.ChunkSize)
	e.Store = discard{}
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	peak := uint64(0)
	stop := make(chan struct{})
	sampled := make(chan struct{})
	go func() {
		defer close(sampled)
		var m runtime.MemStats
		for {
			select {
			case <-stop:
				return
			default:
				runtime.ReadMemStats(&m)
				if m.HeapInuse > peak {
					peak = m.HeapInuse
				}
				runtime.Gosched()
			}
		}
	}()
	_, s, err := e.NewSession(repo).ProcessFile(context.Background(), "big", &endless{mrand.New(mrand.NewSource(1)), size})
	close(stop)
	<-sampled
	if err != nil {
		t.Fatal(err)
	}
	runtime.ReadMemStats(&after)
	if s.LogicalBytes != size {
		t.Fatalf("processed %d bytes", s.LogicalBytes)
	}
	extra := int64(peak) - int64(before.HeapInuse)
	t.Logf("peak extra heap %d MiB for a %d MiB file", extra>>20, size>>20)
	if extra > 128<<20 {
		t.Fatalf("extra memory %d MiB is above the 128 MiB target", extra>>20)
	}
}

type discard struct{}

func (discard) Put(context.Context, string, model.Hash, []byte) error   { return nil }
func (discard) Get(context.Context, string, model.Hash) ([]byte, error) { return nil, nil }
func (discard) Has(context.Context, string, model.Hash) (bool, error)   { return false, nil }

func TestEntropyValues(t *testing.T) {
	if dedup.Entropy(nil) != 0 || dedup.Entropy(bytes.Repeat([]byte{7}, 100)) != 0 {
		t.Fatal("constant data has entropy 0")
	}
	all := make([]byte, 256)
	for i := range all {
		all[i] = byte(i)
	}
	if e := dedup.Entropy(all); e < 7.999 || e > 8.001 {
		t.Fatalf("uniform bytes give 8 bits, got %f", e)
	}
}

func BenchmarkEngine64MiB(b *testing.B) {
	data := randBytes(64 << 20)
	b.SetBytes(int64(len(data)))
	for i := 0; i < b.N; i++ {
		e, _, _ := newEngine(model.ChunkSize)
		e.Store = discard{}
		if _, _, err := e.NewSession(repo).ProcessFile(context.Background(), "b", bytes.NewReader(data)); err != nil {
			b.Fatal(err)
		}
	}
}
