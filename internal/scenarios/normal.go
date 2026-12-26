// Package scenarios builds test folders for the detector: normal office
// edits and simulated ransomware. It never touches real user data. All
// changes happen in copies marked with a marker file.
package scenarios

import (
	"archive/zip"
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Marker is created at the root of every scenario folder. Encrypt refuses to
// run in a folder without it.
const Marker = ".vbtool-scenario"

// ErrNotScenarioDir means the folder was not created by vbtool scenario.
var ErrNotScenarioDir = errors.New("refusing to change a folder that was not created by vbtool scenario")

// CopyTree copies src into a new folder dst and marks dst as a scenario
// folder. Symbolic links are skipped.
func CopyTree(src, dst string) error {
	if _, err := os.Stat(dst); err == nil {
		return fmt.Errorf("%s already exists", dst)
	}
	if err := os.MkdirAll(dst, 0o750); err != nil {
		return err
	}
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		if rel == "." || d.Name() == Marker {
			return nil
		}
		target := filepath.Join(dst, rel)
		switch {
		case d.IsDir():
			return os.MkdirAll(target, 0o750)
		case d.Type().IsRegular():
			return copyFile(p, target)
		}
		return nil
	})
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dst, Marker), []byte("created by vbtool scenario\n"), 0o640)
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o640)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// IsScenarioDir reports whether dir carries the marker file.
func IsScenarioDir(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, Marker))
	return err == nil
}

// Files lists the regular files of a folder in a stable order, without the
// marker file. Paths are relative and use forward slashes.
func Files(dir string) ([]string, error) {
	var out []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type().IsRegular() && d.Name() != Marker {
			rel, _ := filepath.Rel(dir, p)
			out = append(out, filepath.ToSlash(rel))
		}
		return nil
	})
	sort.Strings(out)
	return out, err
}

var textExt = map[string]bool{".txt": true, ".csv": true, ".md": true, ".json": true, ".xml": true, ".html": true, ".log": true}

// NormalEdit changes a scenario folder the way a normal working day does.
// It edits a few text files and office documents, sometimes adds new files
// (including photos and archives, which look random), and sometimes deletes
// one file.
func NormalEdit(dir string, rnd *rand.Rand) error {
	if !IsScenarioDir(dir) {
		return ErrNotScenarioDir
	}
	files, err := Files(dir)
	if err != nil {
		return err
	}
	if len(files) == 0 {
		return errors.New("scenario folder is empty")
	}
	// Edit 2% to 12% of the files, at least one.
	n := 1 + rnd.Intn(max(1, len(files)/9))
	for _, i := range rnd.Perm(len(files))[:min(n, len(files))] {
		if err := editFile(filepath.Join(dir, filepath.FromSlash(files[i])), rnd); err != nil {
			return err
		}
	}
	// Sometimes new files arrive.
	switch r := rnd.Float64(); {
	case r < 0.25:
		if err := addPhotos(dir, rnd, 1+rnd.Intn(4)); err != nil {
			return err
		}
	case r < 0.40:
		if err := addArchive(dir, files, rnd); err != nil {
			return err
		}
	case r < 0.70:
		name := fmt.Sprintf("notes/note-%d.txt", rnd.Intn(1e6))
		if err := writeNew(dir, name, []byte(sentence(rnd, 20+rnd.Intn(200)))); err != nil {
			return err
		}
	}
	// Rarely a file is deleted.
	if rnd.Float64() < 0.15 && len(files) > 5 {
		victim := files[rnd.Intn(len(files))]
		if err := os.Remove(filepath.Join(dir, filepath.FromSlash(victim))); err != nil {
			return err
		}
	}
	return nil
}

func editFile(p string, rnd *rand.Rand) error {
	ext := strings.ToLower(filepath.Ext(p))
	data, err := os.ReadFile(p)
	if err != nil {
		return err
	}
	switch {
	case textExt[ext]:
		if rnd.Intn(2) == 0 || len(data) < 50 {
			data = append(data, []byte("\n"+sentence(rnd, 5+rnd.Intn(40)))...)
		} else {
			at := rnd.Intn(len(data))
			data = append(data[:at:at], append([]byte(sentence(rnd, 3)), data[at:]...)...)
		}
	case ext == ".docx" || ext == ".xlsx" || ext == ".pptx" || ext == ".zip":
		// Office saves a whole new ZIP container, so the file looks new even
		// after a small edit.
		if d, err := rezip(data, rnd); err == nil {
			data = d
		} else {
			data = append(data, sentence(rnd, 3)...)
		}
	default:
		// Other binary files: a small change in the middle keeps the header.
		if len(data) > 64 {
			at := 16 + rnd.Intn(len(data)-32)
			data[at] ^= byte(1 + rnd.Intn(255))
		}
	}
	return os.WriteFile(p, data, 0o640)
}

// rezip writes the ZIP again with one text entry changed.
func rezip(data []byte, rnd *rand.Rand) ([]byte, error) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	edited := false
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			return nil, err
		}
		body, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			return nil, err
		}
		if !edited && strings.HasSuffix(f.Name, ".xml") {
			body = append(body, []byte("<!-- "+sentence(rnd, 4)+" -->")...)
			edited = true
		}
		w, err := zw.Create(f.Name)
		if err != nil {
			return nil, err
		}
		if _, err := w.Write(body); err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeNew(dir, rel string, data []byte) error {
	p := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		return err
	}
	return os.WriteFile(p, data, 0o640)
}

// addPhotos adds files that start like JPEG images and are as random as
// compressed photo data.
func addPhotos(dir string, rnd *rand.Rand, n int) error {
	for i := 0; i < n; i++ {
		body := make([]byte, 40_000+rnd.Intn(400_000))
		rnd.Read(body)
		copy(body, []byte{0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 'J', 'F', 'I', 'F'})
		if err := writeNew(dir, fmt.Sprintf("photos/IMG_%05d.jpg", rnd.Intn(100000)), body); err != nil {
			return err
		}
	}
	return nil
}

// addArchive packs a few existing files into a new ZIP archive.
func addArchive(dir string, files []string, rnd *rand.Rand) error {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, i := range rnd.Perm(len(files))[:min(5, len(files))] {
		data, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(files[i])))
		if err != nil {
			return err
		}
		w, err := zw.Create(filepath.Base(files[i]))
		if err != nil {
			return err
		}
		if _, err := w.Write(data); err != nil {
			return err
		}
	}
	if err := zw.Close(); err != nil {
		return err
	}
	return writeNew(dir, fmt.Sprintf("archive/backup-%d.zip", rnd.Intn(1e6)), buf.Bytes())
}

var words = strings.Fields(`invoice contract client payment report salary office meeting plan budget
order delivery tax quarter account bank supplier project deadline review sales total amount date
договор счет оплата отчет клиент шарт есеп төлем келісім`)

func sentence(rnd *rand.Rand, n int) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(words[rnd.Intn(len(words))])
	}
	return b.String() + "."
}
