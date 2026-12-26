package dedup

import (
	"errors"
	"fmt"
	"io"
)

// FixedSize cuts a stream into chunks of exactly Size bytes. Only the last
// chunk can be shorter. An empty stream gives no chunks (AD1).
type FixedSize struct{ Size int }

// NewFixedSize returns a fixed size chunker.
func NewFixedSize(size int) FixedSize { return FixedSize{Size: size} }

func (f FixedSize) Name() string { return fmt.Sprintf("fixed-%d", f.Size) }

// Split reads at most one chunk at a time, so a large file never sits in
// memory as a whole.
func (f FixedSize) Split(r io.Reader, emit func([]byte) error) error {
	if f.Size <= 0 {
		return errors.New("chunk size must be positive")
	}
	for {
		buf := make([]byte, f.Size)
		n, err := io.ReadFull(r, buf)
		if n > 0 {
			if e := emit(buf[:n]); e != nil {
				return e
			}
		}
		switch {
		case err == nil:
			continue
		case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
			return nil
		default:
			return err
		}
	}
}
