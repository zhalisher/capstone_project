package dedup

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"runtime"
	"sync"

	"vaultbackup/internal/model"
	"vaultbackup/internal/storage"
)

// Engine runs the backup pipeline for chunks (AD1, AD2, AD3):
//
//	reader -> queue of QueueSize chunks -> Workers -> chunk store and index
//
// The reader cuts the file into chunks and puts them into a bounded Go
// channel. When the channel is full, the reader waits, so memory stays small
// however big the file is. One worker per CPU core hashes each chunk, looks
// it up in the index and stores only new chunks.
type Engine struct {
	Chunker   ChunkingStrategy
	Index     ChunkIndex
	Store     storage.Provider
	Workers   int // default: number of CPU cores
	QueueSize int // default: 16
}

// HeaderSize is how many first bytes of each file the engine keeps for the
// detector.
const HeaderSize = 8

func (e *Engine) workers() int {
	if e.Workers > 0 {
		return e.Workers
	}
	return runtime.NumCPU()
}

func (e *Engine) queue() int {
	if e.QueueSize > 0 {
		return e.QueueSize
	}
	return 16
}

// Session processes the files of one upload into one repository. It makes
// sure that a chunk which appears twice in the same upload is stored and
// counted as new only once.
type Session struct {
	e        *Engine
	repoID   string
	mu       sync.Mutex
	inflight map[model.Hash]chan struct{}
}

// NewSession starts a session for one upload.
func (e *Engine) NewSession(repoID string) *Session {
	return &Session{e: e, repoID: repoID, inflight: map[model.Hash]chan struct{}{}}
}

type job struct {
	pos  int
	data []byte
}

type result struct {
	ref     model.ChunkRef
	isNew   bool
	entropy float64
}

// ProcessFile reads one file to the end and returns its entry and stats. It
// returns only after every new chunk is on disk and in the index.
func (s *Session) ProcessFile(ctx context.Context, path string, r io.Reader) (model.FileEntry, model.ChunkStats, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	jobs := make(chan job, s.e.queue())
	results := make(chan result, s.e.queue())
	var firstErr error
	var errOnce sync.Once
	fail := func(err error) {
		errOnce.Do(func() { firstErr = err; cancel() })
	}

	// Reader: hashes the whole file and feeds the queue.
	fileHash := sha256.New()
	var header []byte
	var size int64
	go func() {
		defer close(jobs)
		pos := 0
		err := s.e.Chunker.Split(io.TeeReader(r, fileHash), func(c []byte) error {
			if len(header) < HeaderSize {
				need := HeaderSize - len(header)
				if need > len(c) {
					need = len(c)
				}
				header = append(header, c[:need]...)
			}
			size += int64(len(c))
			select {
			case jobs <- job{pos, c}: // waits here when the queue is full (AD2)
				pos++
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		})
		if err != nil {
			fail(err)
		}
	}()

	// Workers.
	var wg sync.WaitGroup
	for i := 0; i < s.e.workers(); i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				res, err := s.store(ctx, j)
				if err != nil {
					fail(err)
					continue
				}
				select {
				case results <- res:
				case <-ctx.Done():
				}
			}
		}()
	}
	go func() { wg.Wait(); close(results) }()

	var refs []model.ChunkRef
	var st model.ChunkStats
	for res := range results {
		refs = append(refs, res.ref)
		st.Chunks++
		st.LogicalBytes += int64(res.ref.Size)
		if res.isNew {
			st.NewChunks++
			st.NewBytes += int64(res.ref.Size)
			st.NewEntropySum += res.entropy
			if res.entropy >= HighEntropy {
				st.HighEntropyNew++
			}
		}
	}
	if firstErr != nil {
		return model.FileEntry{}, model.ChunkStats{}, firstErr
	}
	if err := ctx.Err(); err != nil && !errors.Is(err, context.Canceled) {
		return model.FileEntry{}, model.ChunkStats{}, err
	}
	// Workers finish in any order, so put the chunks back in file order.
	ordered := make([]model.ChunkRef, len(refs))
	for _, ref := range refs {
		ordered[ref.Position] = ref
	}
	var fh model.Hash
	copy(fh[:], fileHash.Sum(nil))
	return model.FileEntry{Path: path, Size: size, Hash: fh, Chunks: ordered, Header: header}, st, nil
}

// store handles one chunk: hash, look up, and for a new chunk write the file
// first and only then add the hash to the index (AD3, AD5).
func (s *Session) store(ctx context.Context, j job) (result, error) {
	h := model.HashOf(j.data)
	ref := model.ChunkRef{Position: j.pos, Hash: h, Size: len(j.data)}

	// Only one worker handles a given hash within this upload. The others wait
	// for it and then count the chunk as reused.
	s.mu.Lock()
	if ch, busy := s.inflight[h]; busy {
		s.mu.Unlock()
		select {
		case <-ch:
		case <-ctx.Done():
			return result{}, ctx.Err()
		}
		return result{ref: ref}, nil
	}
	done := make(chan struct{})
	s.inflight[h] = done
	s.mu.Unlock()
	defer close(done)

	exists, err := s.e.Index.Has(ctx, s.repoID, h)
	if err != nil {
		return result{}, err
	}
	if exists {
		return result{ref: ref}, nil
	}
	// Entropy is measured only for new chunks, so known data costs nothing
	// extra (AD9).
	ent := Entropy(j.data)
	if err := s.e.Store.Put(ctx, s.repoID, h, j.data); err != nil {
		return result{}, err
	}
	if err := s.e.Index.Add(ctx, s.repoID, h, len(j.data), ent); err != nil {
		return result{}, err
	}
	return result{ref: ref, isNew: true, entropy: ent}, nil
}
