package dedup

import "math"

// Entropy returns the Shannon entropy of b in bits per byte, from 0 to 8.
// Plain text is around 4 to 5. Encrypted and well compressed data is close
// to 8.
func Entropy(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	var counts [256]int
	for _, c := range b {
		counts[c]++
	}
	n := float64(len(b))
	h := 0.0
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return h
}

// HighEntropy is the level above which a chunk looks encrypted or compressed.
const HighEntropy = 7.9
