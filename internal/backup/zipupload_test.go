package backup

import (
	"archive/zip"
	"bytes"
	"errors"
	"io/fs"
	"testing"
)

type entry struct {
	name string
	body string
	mode fs.FileMode
	raw  bool // write the name bytes without the UTF-8 flag
}

func makeZip(t *testing.T, entries ...entry) *zip.Reader {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range entries {
		h := &zip.FileHeader{Name: e.name, Method: zip.Deflate, NonUTF8: e.raw}
		if e.mode != 0 {
			h.SetMode(e.mode)
		}
		w, err := zw.CreateHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte(e.body))
	}
	_ = zw.Close()
	zr, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	return zr
}

func TestSafeFilesAcceptsNormalArchive(t *testing.T) {
	zr := makeZip(t, entry{name: "docs/"}, entry{name: "docs/a.txt", body: "a"}, entry{name: "Отчет 2026.docx", body: "PK"},
		entry{name: "win\\style\\path.txt", body: "w"})
	files, err := SafeFiles(zr, ZipLimits{MaxFiles: 10, MaxUnpacked: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"docs/a.txt", "Отчет 2026.docx", "win/style/path.txt"}
	for i, f := range files {
		if f.Path != want[i] {
			t.Errorf("file %d: %q, want %q", i, f.Path, want[i])
		}
	}
}

// T15: paths that leave the folder are refused.
func TestSafeFilesRejectsTraversal(t *testing.T) {
	for _, name := range []string{"../etc/passwd", "a/../../b", "/etc/passwd", "C:/Windows/x", "..\\evil.txt"} {
		_, err := SafeFiles(makeZip(t, entry{name: name, body: "x"}), ZipLimits{})
		if !errors.Is(err, ErrBadZip) {
			t.Errorf("%q: want ErrBadZip, got %v", name, err)
		}
	}
}

func TestSafeFilesRejectsLinksAndDuplicates(t *testing.T) {
	if _, err := SafeFiles(makeZip(t, entry{name: "link", body: "/etc/passwd", mode: fs.ModeSymlink | 0o777}), ZipLimits{}); !errors.Is(err, ErrBadZip) {
		t.Error("symlink must be refused")
	}
	if _, err := SafeFiles(makeZip(t, entry{name: "a.txt", body: "1"}, entry{name: "./a.txt", body: "2"}), ZipLimits{}); !errors.Is(err, ErrBadZip) {
		t.Error("duplicate path must be refused")
	}
}

// Zip bomb guard: too many files or too many unpacked bytes.
func TestSafeFilesLimits(t *testing.T) {
	big := entry{name: "big.txt", body: string(bytes.Repeat([]byte("0"), 10_000))}
	if _, err := SafeFiles(makeZip(t, big), ZipLimits{MaxUnpacked: 1000}); !errors.Is(err, ErrBadZip) {
		t.Error("unpacked limit not enforced")
	}
	if _, err := SafeFiles(makeZip(t, entry{name: "a", body: "1"}, entry{name: "b", body: "2"}), ZipLimits{MaxFiles: 1}); !errors.Is(err, ErrBadZip) {
		t.Error("file count limit not enforced")
	}
}

// S13: old Windows tools write Cyrillic names in code page 866.
func TestCP866Names(t *testing.T) {
	cp866 := string([]byte{0x8e, 0xe2, 0xe7, 0xa5, 0xe2, '.', 't', 'x', 't'}) // "Отчет.txt"
	files, err := SafeFiles(makeZip(t, entry{name: cp866, body: "x", raw: true}), ZipLimits{})
	if err != nil {
		t.Fatal(err)
	}
	if files[0].Path != "Отчет.txt" {
		t.Fatalf("got %q", files[0].Path)
	}
}
