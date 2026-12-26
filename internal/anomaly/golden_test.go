package anomaly

import (
	"encoding/csv"
	"math"
	"os"
	"strconv"
	"testing"

	"vaultbackup/internal/model"
)

// T23: the Go code gives the same probability as scikit-learn for every held
// out backup in ml/models/golden.csv.
func TestForestMatchesPython(t *testing.T) {
	f, err := LoadForest("../../ml/models/model-v1.json", "")
	if err != nil {
		t.Fatal(err)
	}
	fh, err := os.Open("../../ml/models/golden.csv")
	if err != nil {
		t.Fatal(err)
	}
	defer fh.Close()
	rows, err := csv.NewReader(fh).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) < 2 {
		t.Fatal("golden file is empty")
	}
	for i, row := range rows[1:] {
		x := make([]float64, len(FeatureNames))
		for j := range x {
			x[j], _ = strconv.ParseFloat(row[j], 64)
		}
		want, _ := strconv.ParseFloat(row[len(FeatureNames)], 64)
		if got := f.Predict(x); math.Abs(got-want) > 1e-9 {
			t.Fatalf("row %d: Go %v, Python %v", i+1, got, want)
		}
	}
	t.Logf("%d predictions match", len(rows)-1)
}

func TestShippedModelSeparatesExamples(t *testing.T) {
	f, err := LoadForest("../../ml/models/model-v1.json", "")
	if err != nil {
		t.Fatal(err)
	}
	if r, _ := f.Score(encryptedLike()); r.Label != model.LabelSuspicious {
		t.Errorf("encrypted example scored %v", r.Score)
	}
	if r, _ := f.Score(normalLike()); r.Label != model.LabelClean {
		t.Errorf("normal example scored %v", r.Score)
	}
}
