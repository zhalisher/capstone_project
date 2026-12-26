package scenarios

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"fmt"
	"io"
	mrand "math/rand"
	"os"
	"path/filepath"
)

// Mode says how much of each file the simulated ransomware encrypts.
type Mode string

const (
	// Full encrypts the whole file.
	Full Mode = "full"
	// Partial encrypts only the first PartialBytes of each file, like fast
	// ransomware that breaks headers only (T19).
	Partial Mode = "partial"
)

// PartialBytes is how much a partial attack encrypts per file.
const PartialBytes = 4096

// Attack describes one simulated attack.
type Attack struct {
	Share  float64 // share of files to encrypt, 0 to 1
	Mode   Mode
	Rename string // extension to add, for example ".locked", or empty
}

// Encrypt simulates ransomware on a scenario folder with AES-256-CTR and a
// random key that is thrown away. It refuses to run in any folder without
// the marker file, so it cannot damage real data. It returns the number of
// files it encrypted.
func Encrypt(dir string, a Attack, rnd *mrand.Rand) (int, error) {
	if !IsScenarioDir(dir) {
		return 0, ErrNotScenarioDir
	}
	if a.Share <= 0 || a.Share > 1 {
		return 0, fmt.Errorf("share must be in (0, 1], got %v", a.Share)
	}
	if a.Mode == "" {
		a.Mode = Full
	}
	if a.Mode != Full && a.Mode != Partial {
		return 0, fmt.Errorf("unknown mode %q", a.Mode)
	}
	files, err := Files(dir)
	if err != nil {
		return 0, err
	}
	key := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return 0, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return 0, err
	}
	n := int(float64(len(files))*a.Share + 0.5)
	if n == 0 && len(files) > 0 {
		n = 1
	}
	count := 0
	for _, i := range rnd.Perm(len(files))[:n] {
		p := filepath.Join(dir, filepath.FromSlash(files[i]))
		data, err := os.ReadFile(p)
		if err != nil {
			return count, err
		}
		iv := make([]byte, aes.BlockSize)
		if _, err := io.ReadFull(rand.Reader, iv); err != nil {
			return count, err
		}
		part := data
		if a.Mode == Partial && len(part) > PartialBytes {
			part = data[:PartialBytes]
		}
		cipher.NewCTR(block, iv).XORKeyStream(part, part)
		if a.Mode == Full {
			data = append(data, iv...) // many families append their own footer
		}
		if err := os.WriteFile(p, data, 0o640); err != nil {
			return count, err
		}
		if a.Rename != "" {
			if err := os.Rename(p, p+a.Rename); err != nil {
				return count, err
			}
		}
		count++
	}
	return count, nil
}
