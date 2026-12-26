package anomaly

import "vaultbackup/internal/model"

// EntropyRule is the first baseline. It warns when the new data of a backup
// looks random. Photos and archives also look random, which is why a single
// entropy threshold gives false alarms [Davies et al.].
type EntropyRule struct{ Min float64 }

// DedupRatioRule is the second baseline. It warns when a backup reuses
// almost nothing, like the threshold rules in industry patents.
type DedupRatioRule struct{ MaxReuse float64 }

// Default thresholds of the baselines. The training script uses the same
// numbers.
var (
	DefaultEntropyRule    = EntropyRule{Min: 7.8}
	DefaultDedupRatioRule = DedupRatioRule{MaxReuse: 0.2}
)

func (r EntropyRule) Name() string { return "entropy-rule" }

func (r EntropyRule) Score(f Features) (RiskResult, error) {
	score := clamp((f.NewEntropyMean - 6) / 2)
	return decide(r.Name(), f, f.NewEntropyMean >= r.Min, score), nil
}

func (r DedupRatioRule) Name() string { return "dedup-ratio-rule" }

func (r DedupRatioRule) Score(f Features) (RiskResult, error) {
	return decide(r.Name(), f, f.ReuseRatio <= r.MaxReuse, clamp(1-f.ReuseRatio)), nil
}

func decide(name string, f Features, suspicious bool, score float64) RiskResult {
	res := RiskResult{Label: model.LabelClean, Score: score, Model: name}
	if suspicious {
		res.Label = model.LabelSuspicious
		res.Reasons = Explain(f)
	}
	return res
}

func clamp(x float64) float64 {
	switch {
	case x < 0:
		return 0
	case x > 1:
		return 1
	}
	return x
}
