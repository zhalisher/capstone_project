package dedup

import "io"

// ChunkingStrategy cuts a stream into chunks. The MVP uses FixedSize.
// A content defined chunker can be added later behind the same interface
// without changing the Backup Manager or the Restore component (S11).
type ChunkingStrategy interface {
	// Name is stored for documentation and logs, for example "fixed-1MiB".
	Name() string
	// Split reads r to the end and calls emit once for every chunk, in
	// order. emit owns the slice it receives. If emit returns an error,
	// Split stops and returns that error.
	Split(r io.Reader, emit func(chunk []byte) error) error
}
