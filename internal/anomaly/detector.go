// Package anomaly scores a finished backup for signs of mass encryption.
package anomaly

import "vaultbackup/internal/model"

// Reason is one number that explains a risk label.
type Reason struct {
	Feature string
	Value   float64
}

// RiskResult is what a detector says about one snapshot.
type RiskResult struct {
	Label   model.RiskLabel
	Score   float64  // 0 to 1, higher means more likely encrypted
	Reasons []Reason // at least two when the label is SUSPICIOUS
	Model   string   // model version or rule name
	Note    string   // why a snapshot was NOT_SCORED
}

// Detector turns features into a risk result. The Random Forest and the
// two baseline rules all implement it.
type Detector interface {
	Name() string
	Score(f Features) (RiskResult, error)
}

// Features are the 10 numbers that describe one backup compared with the
// previous finished backup of the same repository. All of them come from
// work the backup already does, so scoring is cheap (AD9).
type Features struct {
	ReuseRatio       float64 // reused chunks / all chunks
	NewEntropyMean   float64 // mean entropy of new chunks, 0 to 8 bits per byte
	HighEntropyShare float64 // new chunks with entropy >= 7.9 / new chunks
	ChangedFiles     float64 // files whose content changed / files in both versions
	NewFiles         float64 // files not in the previous version / files now
	DeletedFiles     float64 // files gone since the previous version / files before
	HeaderMismatch   float64 // changed or new files whose first bytes do not match their type
	SizeChange       float64 // |size now - size before| / size before
	NewBytesRatio    float64 // new bytes / all bytes
	UnknownExt       float64 // files with an extension the previous version did not have
}

// FeatureNames is the fixed order of features in the model file and the CSV.
var FeatureNames = []string{
	"reuse_ratio", "new_entropy_mean", "high_entropy_share", "changed_files",
	"new_files", "deleted_files", "header_mismatch", "size_change",
	"new_bytes_ratio", "unknown_ext",
}

// Vector returns the features in the order of FeatureNames.
func (f Features) Vector() []float64 {
	return []float64{f.ReuseRatio, f.NewEntropyMean, f.HighEntropyShare, f.ChangedFiles,
		f.NewFiles, f.DeletedFiles, f.HeaderMismatch, f.SizeChange, f.NewBytesRatio, f.UnknownExt}
}

// FromVector builds Features from a vector in the order of FeatureNames.
func FromVector(v []float64) Features {
	return Features{v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7], v[8], v[9]}
}
