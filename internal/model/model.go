// Package model holds the types that both parts of VaultBackup share.
// The backup core (Alisher) and the application (Daryn) only talk to each
// other through these types and the interfaces in dedup, storage, recovery
// and anomaly. Change this file only when both of you agree.
package model

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
)

// Hash is a SHA-256 digest. It names a chunk and checks a whole file.
type Hash [32]byte

// HashOf returns the SHA-256 of b.
func HashOf(b []byte) Hash { return sha256.Sum256(b) }

// String returns the hash as 64 lowercase hex characters.
func (h Hash) String() string { return hex.EncodeToString(h[:]) }

// ParseHash reads a hash written by String.
func ParseHash(s string) (Hash, error) {
	var h Hash
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != len(h) {
		return h, fmt.Errorf("invalid hash %q", s)
	}
	copy(h[:], b)
	return h, nil
}

// ChunkRef says which chunk stands at which position in a file.
type ChunkRef struct {
	Position int
	Hash     Hash
	Size     int
}

// FileEntry is one file inside a snapshot.
type FileEntry struct {
	Path   string
	Size   int64
	Hash   Hash
	Chunks []ChunkRef
	// Header holds the first bytes of the file. The detector uses it to
	// check that a file still starts the way its type expects. It is not
	// stored in the database.
	Header []byte
}

// ChunkStats counts what happened to the chunks of a file or a snapshot.
type ChunkStats struct {
	Chunks         int     // all chunks
	NewChunks      int     // chunks stored for the first time
	LogicalBytes   int64   // size of all files
	NewBytes       int64   // bytes written to the chunk store
	NewEntropySum  float64 // sum of the entropy of new chunks, bits per byte
	HighEntropyNew int     // new chunks with entropy of at least 7.9
}

// Add adds o to s.
func (s *ChunkStats) Add(o ChunkStats) {
	s.Chunks += o.Chunks
	s.NewChunks += o.NewChunks
	s.LogicalBytes += o.LogicalBytes
	s.NewBytes += o.NewBytes
	s.NewEntropySum += o.NewEntropySum
	s.HighEntropyNew += o.HighEntropyNew
}

// ReusedChunks is the number of chunks that were already stored.
func (s ChunkStats) ReusedChunks() int { return s.Chunks - s.NewChunks }

// SnapshotStatus is the state of one backup version.
type SnapshotStatus string

const (
	StatusPending   SnapshotStatus = "PENDING"
	StatusCompleted SnapshotStatus = "COMPLETED"
	StatusFailed    SnapshotStatus = "FAILED"
)

// RiskLabel is the result of the ransomware detector.
type RiskLabel string

const (
	LabelClean      RiskLabel = "CLEAN"
	LabelSuspicious RiskLabel = "SUSPICIOUS"
	LabelNotScored  RiskLabel = "NOT_SCORED"
)

// Role is the role of an account.
type Role string

const (
	RoleUser  Role = "USER"
	RoleAdmin Role = "ADMIN"
)

// Source says how a backup reached the server.
type Source string

const (
	SourceWeb    Source = "WEB"
	SourceVbtool Source = "VBTOOL"
)

// ChunkSize is the fixed chunk size of the MVP, 1 MiB.
const ChunkSize = 1 << 20
