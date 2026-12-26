// Package fakes holds in-memory versions of the shared interfaces. Each of
// you can test your own part before the other part exists. The server never
// uses them.
package fakes

import (
	"context"
	"errors"
	"sync"

	"vaultbackup/internal/anomaly"
	"vaultbackup/internal/model"
	"vaultbackup/internal/storage"
)

type key struct {
	repo string
	hash model.Hash
}

// MemIndex is a ChunkIndex in memory.
type MemIndex struct {
	mu sync.Mutex
	m  map[key]int
}

func NewMemIndex() *MemIndex { return &MemIndex{m: map[key]int{}} }

func (x *MemIndex) Has(_ context.Context, repo string, h model.Hash) (bool, error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	_, ok := x.m[key{repo, h}]
	return ok, nil
}

func (x *MemIndex) Add(_ context.Context, repo string, h model.Hash, size int, _ float64) error {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.m[key{repo, h}] = size
	return nil
}

// Len returns the number of chunks stored for a repository.
func (x *MemIndex) Len(repo string) int {
	x.mu.Lock()
	defer x.mu.Unlock()
	n := 0
	for k := range x.m {
		if k.repo == repo {
			n++
		}
	}
	return n
}

// MemStorage is a storage.Provider in memory.
type MemStorage struct {
	mu   sync.Mutex
	m    map[key][]byte
	Puts int // number of chunks actually written
	// FailPut makes every Put fail, for example to imitate a full disk.
	FailPut error
}

func NewMemStorage() *MemStorage { return &MemStorage{m: map[key][]byte{}} }

func (s *MemStorage) Put(_ context.Context, repo string, h model.Hash, data []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.FailPut != nil {
		return s.FailPut
	}
	if _, ok := s.m[key{repo, h}]; ok {
		return nil
	}
	s.m[key{repo, h}] = append([]byte(nil), data...)
	s.Puts++
	return nil
}

func (s *MemStorage) Get(_ context.Context, repo string, h model.Hash) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.m[key{repo, h}]
	if !ok {
		return nil, storage.ErrNotFound
	}
	return append([]byte(nil), b...), nil
}

func (s *MemStorage) Has(_ context.Context, repo string, h model.Hash) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.m[key{repo, h}]
	return ok, nil
}

// Corrupt flips one byte of a stored chunk. Tests use it for S7.
func (s *MemStorage) Corrupt(repo string, h model.Hash) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.m[key{repo, h}]
	if !ok || len(b) == 0 {
		return errors.New("no such chunk")
	}
	b[0] ^= 0xFF
	return nil
}

// Delete removes a stored chunk. Tests use it for a missing chunk.
func (s *MemStorage) Delete(repo string, h model.Hash) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, key{repo, h})
}

// StaticDetector always returns the same result. Daryn uses it until the
// real model is ready.
type StaticDetector struct{ Result anomaly.RiskResult }

func (d StaticDetector) Name() string { return "static" }

func (d StaticDetector) Score(anomaly.Features) (anomaly.RiskResult, error) { return d.Result, nil }
