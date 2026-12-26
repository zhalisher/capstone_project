package dedup

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

func split(t *testing.T, size int, data []byte) [][]byte {
	t.Helper()
	var out [][]byte
	if err := NewFixedSize(size).Split(bytes.NewReader(data), func(c []byte) error {
		out = append(out, c)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

// T01: a file of 1 MiB plus 1 byte gives two chunks.
func TestSplitBoundary(t *testing.T) {
	const mib = 1 << 20
	cases := []struct {
		size, chunks, last int
	}{{mib + 1, 2, 1}, {mib, 1, mib}, {mib - 1, 1, mib - 1}, {3 * mib, 3, mib}}
	for _, c := range cases {
		got := split(t, mib, make([]byte, c.size))
		if len(got) != c.chunks || len(got[len(got)-1]) != c.last {
			t.Errorf("size %d: got %d chunks, last %d", c.size, len(got), len(got[len(got)-1]))
		}
	}
}

// T11: an empty file gives no chunks and no error.
func TestSplitEmpty(t *testing.T) {
	if got := split(t, 1<<20, nil); len(got) != 0 {
		t.Fatalf("want 0 chunks, got %d", len(got))
	}
}

func TestSplitKeepsBytes(t *testing.T) {
	data := bytes.Repeat([]byte("abcdefg"), 1000)
	var joined []byte
	for _, c := range split(t, 100, data) {
		joined = append(joined, c...)
	}
	if !bytes.Equal(joined, data) {
		t.Fatal("chunks do not rebuild the input")
	}
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("disk error") }

func TestSplitPassesErrors(t *testing.T) {
	err := NewFixedSize(10).Split(errReader{}, func([]byte) error { return nil })
	if err == nil {
		t.Fatal("want read error")
	}
	stop := errors.New("stop")
	err = NewFixedSize(2).Split(bytes.NewReader([]byte("abcd")), func([]byte) error { return stop })
	if !errors.Is(err, stop) {
		t.Fatalf("want stop error, got %v", err)
	}
	_ = io.EOF
}
