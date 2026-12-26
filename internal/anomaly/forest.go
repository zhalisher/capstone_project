package anomaly

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"vaultbackup/internal/model"
)

// Forest is a Random Forest trained in Python (ml/train.py) and exported to
// JSON. The server only reads the trees, so Go needs no Python and no cgo
// (AD8, AD9).
type Forest struct {
	Version   string   `json:"version"`
	TrainedAt string   `json:"trained_at"`
	Features  []string `json:"features"`
	Threshold float64  `json:"threshold"`
	Trees     []Tree   `json:"trees"`
	// SHA256 is the checksum of the model file. It is set by LoadForest.
	SHA256 string `json:"-"`
}

// Tree uses the arrays of a scikit-learn tree. A node with Left == -1 is a
// leaf. Value is the share of encrypted backups in that leaf.
type Tree struct {
	Feature   []int     `json:"feature"`
	Threshold []float64 `json:"threshold"`
	Left      []int     `json:"left"`
	Right     []int     `json:"right"`
	Value     []float64 `json:"value"`
}

// LoadForest reads a model file. If wantSHA is not empty, the file must have
// that SHA-256, so the server never runs a model that was changed by mistake.
func LoadForest(path, wantSHA string) (*Forest, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(b)
	got := hex.EncodeToString(sum[:])
	if wantSHA != "" && wantSHA != got {
		return nil, fmt.Errorf("model checksum %s does not match the expected %s", got, wantSHA)
	}
	var f Forest
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, fmt.Errorf("read model: %w", err)
	}
	if err := f.validate(); err != nil {
		return nil, err
	}
	f.SHA256 = got
	return &f, nil
}

func (f *Forest) validate() error {
	if len(f.Features) != len(FeatureNames) {
		return fmt.Errorf("model has %d features, want %d", len(f.Features), len(FeatureNames))
	}
	for i, n := range FeatureNames {
		if f.Features[i] != n {
			return fmt.Errorf("model feature %d is %q, want %q", i, f.Features[i], n)
		}
	}
	if len(f.Trees) == 0 {
		return errors.New("model has no trees")
	}
	for ti, t := range f.Trees {
		n := len(t.Left)
		if n == 0 || len(t.Right) != n || len(t.Feature) != n || len(t.Threshold) != n || len(t.Value) != n {
			return fmt.Errorf("tree %d is malformed", ti)
		}
		for i := 0; i < n; i++ {
			if t.Left[i] == -1 {
				continue
			}
			if t.Left[i] <= i || t.Left[i] >= n || t.Right[i] <= i || t.Right[i] >= n ||
				t.Feature[i] < 0 || t.Feature[i] >= len(FeatureNames) {
				return fmt.Errorf("tree %d node %d is malformed", ti, i)
			}
		}
	}
	return nil
}

// Predict returns the probability that a backup is encrypted. Like
// scikit-learn it compares features as float32, so Go and Python give the
// same answer (test T23).
func (f *Forest) Predict(x []float64) float64 {
	sum := 0.0
	for _, t := range f.Trees {
		node := 0
		for t.Left[node] != -1 {
			if float64(float32(x[t.Feature[node]])) <= t.Threshold[node] {
				node = t.Left[node]
			} else {
				node = t.Right[node]
			}
		}
		sum += t.Value[node]
	}
	return sum / float64(len(f.Trees))
}

func (f *Forest) Name() string { return "random-forest/" + f.Version }

func (f *Forest) Score(feat Features) (RiskResult, error) {
	p := f.Predict(feat.Vector())
	res := RiskResult{Label: model.LabelClean, Score: p, Model: f.Name()}
	if p >= f.Threshold {
		res.Label = model.LabelSuspicious
		res.Reasons = Explain(feat)
	}
	return res, nil
}
