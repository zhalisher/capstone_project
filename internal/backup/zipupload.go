// Package backup runs an upload from the ZIP file to a finished, scored
// version, and restores files.
package backup

import (
	"archive/zip"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
	"unicode/utf8"
)

// ErrBadZip means the upload is not a safe ZIP archive.
var ErrBadZip = errors.New("bad zip archive")

// ZipLimits protect the server from zip bombs and odd archives.
type ZipLimits struct {
	MaxFiles    int
	MaxUnpacked int64 // all files together after unpacking
}

// ZipFile is one regular file inside an upload.
type ZipFile struct {
	Path string
	f    *zip.File
}

// Open returns a reader for the file.
func (z ZipFile) Open() (io.ReadCloser, error) { return z.f.Open() }

// SafeFiles checks every entry of the archive and returns the regular files
// in archive order. It rejects absolute paths, "..", links and archives that
// are too big when unpacked (T15).
func SafeFiles(zr *zip.Reader, lim ZipLimits) ([]ZipFile, error) {
	var out []ZipFile
	var total uint64
	seen := map[string]bool{}
	for _, f := range zr.File {
		name := fileName(f)
		if f.FileInfo().IsDir() || strings.HasSuffix(name, "/") {
			continue
		}
		if !f.Mode().IsRegular() {
			return nil, fmt.Errorf("%w: %q is not a regular file", ErrBadZip, name)
		}
		clean, err := cleanPath(name)
		if err != nil {
			return nil, err
		}
		if seen[clean] {
			return nil, fmt.Errorf("%w: %q appears twice", ErrBadZip, clean)
		}
		seen[clean] = true
		total += f.UncompressedSize64
		if lim.MaxUnpacked > 0 && total > uint64(lim.MaxUnpacked) {
			return nil, fmt.Errorf("%w: unpacked size is above the limit of %d bytes", ErrBadZip, lim.MaxUnpacked)
		}
		out = append(out, ZipFile{Path: clean, f: f})
		if lim.MaxFiles > 0 && len(out) > lim.MaxFiles {
			return nil, fmt.Errorf("%w: more than %d files", ErrBadZip, lim.MaxFiles)
		}
	}
	return out, nil
}

func cleanPath(name string) (string, error) {
	n := strings.ReplaceAll(name, "\\", "/")
	if n == "" || strings.HasPrefix(n, "/") || (len(n) > 1 && n[1] == ':') {
		return "", fmt.Errorf("%w: absolute path %q", ErrBadZip, name)
	}
	for _, part := range strings.Split(n, "/") {
		if part == ".." {
			return "", fmt.Errorf("%w: path %q leaves the folder", ErrBadZip, name)
		}
	}
	c := path.Clean(n)
	if c == "." || strings.ContainsRune(c, 0) {
		return "", fmt.Errorf("%w: bad path %q", ErrBadZip, name)
	}
	return c, nil
}

// fileName returns the entry name as UTF-8. Old Windows tools store
// Cyrillic names in the DOS code page 866 without the UTF-8 flag (S13).
func fileName(f *zip.File) string {
	if !f.NonUTF8 || utf8.ValidString(f.Name) {
		return f.Name
	}
	return decodeCP866(f.Name)
}

func decodeCP866(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c < 0x80:
			b.WriteByte(c)
		case c <= 0xAF: // А..п
			b.WriteRune(rune(0x0410 + int(c-0x80)))
		case c >= 0xE0 && c <= 0xEF: // р..я
			b.WriteRune(rune(0x0440 + int(c-0xE0)))
		case c == 0xF0:
			b.WriteRune('Ё')
		case c == 0xF1:
			b.WriteRune('ё')
		default:
			b.WriteRune('_')
		}
	}
	return b.String()
}

// countingReader stops reading when an entry unpacks to more bytes than its
// header claims, which is a zip bomb trick.
type countingReader struct {
	r     io.Reader
	n     int64
	limit int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	if c.n > c.limit {
		return n, fmt.Errorf("%w: entry unpacks to more bytes than declared", ErrBadZip)
	}
	return n, err
}
