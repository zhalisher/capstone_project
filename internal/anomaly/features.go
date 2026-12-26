package anomaly

import (
	"bytes"
	"math"
	"path"
	"strings"
	"unicode/utf8"

	"vaultbackup/internal/model"
)

// FileInfo is what the detector needs to know about a file of the previous
// version.
type FileInfo struct {
	Path string
	Hash model.Hash
	Size int64
}

// Extract compares a new backup with the previous finished backup of the
// same repository and returns the 10 features.
func Extract(prev []FileInfo, cur []model.FileEntry, st model.ChunkStats) Features {
	var f Features
	f.ReuseRatio = ratio(float64(st.ReusedChunks()), float64(st.Chunks), 1)
	f.NewEntropyMean = ratio(st.NewEntropySum, float64(st.NewChunks), 0)
	f.HighEntropyShare = ratio(float64(st.HighEntropyNew), float64(st.NewChunks), 0)
	f.NewBytesRatio = ratio(float64(st.NewBytes), float64(st.LogicalBytes), 0)

	before := make(map[string]FileInfo, len(prev))
	oldExt := map[string]bool{}
	var prevSize int64
	for _, p := range prev {
		before[p.Path] = p
		oldExt[ext(p.Path)] = true
		prevSize += p.Size
	}
	var common, changed, added, unknown, typed, mismatch int
	var curSize int64
	seen := make(map[string]bool, len(cur))
	for _, c := range cur {
		seen[c.Path] = true
		curSize += c.Size
		if !oldExt[ext(c.Path)] {
			unknown++
		}
		touched := false
		if p, ok := before[c.Path]; ok {
			common++
			if p.Hash != c.Hash {
				changed++
				touched = true
			}
		} else {
			added++
			touched = true
		}
		if touched {
			if ok, known := HeaderMatches(c.Path, c.Header, c.Size); known {
				typed++
				if !ok {
					mismatch++
				}
			}
		}
	}
	deleted := 0
	for _, p := range prev {
		if !seen[p.Path] {
			deleted++
		}
	}
	f.ChangedFiles = ratio(float64(changed), float64(common), 0)
	f.NewFiles = ratio(float64(added), float64(len(cur)), 0)
	f.DeletedFiles = ratio(float64(deleted), float64(len(prev)), 0)
	f.HeaderMismatch = ratio(float64(mismatch), float64(typed), 0)
	f.UnknownExt = ratio(float64(unknown), float64(len(cur)), 0)
	f.SizeChange = math.Abs(float64(curSize-prevSize)) / math.Max(float64(prevSize), 1)
	return f
}

func ratio(a, b, empty float64) float64 {
	if b == 0 {
		return empty
	}
	return a / b
}

func ext(p string) string { return strings.ToLower(path.Ext(p)) }

var magic = map[string][][]byte{
	".pdf":  {[]byte("%PDF")},
	".png":  {[]byte("\x89PNG")},
	".jpg":  {{0xFF, 0xD8, 0xFF}},
	".jpeg": {{0xFF, 0xD8, 0xFF}},
	".gif":  {[]byte("GIF8")},
	".bmp":  {[]byte("BM")},
	".gz":   {{0x1F, 0x8B}},
	".7z":   {{'7', 'z', 0xBC, 0xAF}},
	".rar":  {[]byte("Rar!")},
	".rtf":  {[]byte("{\\rtf")},
	".doc":  {{0xD0, 0xCF, 0x11, 0xE0}},
	".xls":  {{0xD0, 0xCF, 0x11, 0xE0}},
	".ppt":  {{0xD0, 0xCF, 0x11, 0xE0}},
}

var zipLike = map[string]bool{".zip": true, ".docx": true, ".xlsx": true, ".pptx": true,
	".odt": true, ".ods": true, ".odp": true, ".jar": true, ".epub": true}

var textLike = map[string]bool{".txt": true, ".csv": true, ".md": true, ".json": true,
	".xml": true, ".html": true, ".htm": true, ".log": true, ".ini": true, ".yaml": true,
	".yml": true, ".go": true, ".py": true, ".sql": true, ".tsv": true}

// HeaderMatches checks whether a file starts the way its extension expects.
// known is false for types the detector does not know.
func HeaderMatches(p string, header []byte, size int64) (ok, known bool) {
	e := ext(p)
	if size == 0 {
		return true, zipLike[e] || textLike[e] || magic[e] != nil
	}
	switch {
	case zipLike[e]:
		return bytes.HasPrefix(header, []byte("PK\x03\x04")) || bytes.HasPrefix(header, []byte("PK\x05\x06")), true
	case textLike[e]:
		return looksLikeText(header), true
	case e == ".mp4" || e == ".mov":
		return len(header) >= 8 && string(header[4:8]) == "ftyp", true
	}
	sigs, has := magic[e]
	if !has {
		return false, false
	}
	for _, s := range sigs {
		if bytes.HasPrefix(header, s) {
			return true, true
		}
	}
	return false, true
}

func looksLikeText(b []byte) bool {
	if bytes.IndexByte(b, 0) >= 0 {
		return false
	}
	// The header may cut a multibyte letter, so allow an incomplete last rune.
	for len(b) > 0 {
		r, n := utf8.DecodeRune(b)
		if r == utf8.RuneError && n == 1 {
			return len(b) < utf8.UTFMax && !utf8.FullRune(b)
		}
		if r < 0x20 && r != '\n' && r != '\r' && r != '\t' {
			return false
		}
		b = b[n:]
	}
	return true
}
