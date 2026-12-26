package anomaly

import (
	"fmt"
	"sort"
)

// Explain picks the features that make a backup look encrypted, most
// important first. A SUSPICIOUS label always gets at least two reasons with
// numbers (FR-12).
func Explain(f Features) []Reason {
	type cand struct {
		r      Reason
		weight float64 // how far past its alarm level the feature is
	}
	var all []cand
	add := func(name string, v, alarm float64, higherIsWorse bool) {
		w := v / alarm
		if !higherIsWorse {
			w = (1 - v) / (1 - alarm)
		}
		all = append(all, cand{Reason{name, v}, w})
	}
	add("changed_files", f.ChangedFiles, 0.3, true)
	add("high_entropy_share", f.HighEntropyShare, 0.5, true)
	add("reuse_ratio", f.ReuseRatio, 0.5, false)
	add("header_mismatch", f.HeaderMismatch, 0.2, true)
	add("new_bytes_ratio", f.NewBytesRatio, 0.5, true)
	add("unknown_ext", f.UnknownExt, 0.2, true)
	add("deleted_files", f.DeletedFiles, 0.2, true)
	sort.SliceStable(all, func(i, j int) bool { return all[i].weight > all[j].weight })
	var out []Reason
	for _, c := range all {
		if c.weight >= 1 || len(out) < 2 {
			out = append(out, c.r)
		}
		if len(out) == 3 {
			break
		}
	}
	return out
}

// ReasonText turns a reason into a plain sentence for the user.
func ReasonText(r Reason) string {
	pct := r.Value * 100
	switch r.Feature {
	case "changed_files":
		return fmt.Sprintf("%.0f%% of files changed since the last version", pct)
	case "high_entropy_share":
		return fmt.Sprintf("%.0f%% of the new data looks encrypted", pct)
	case "new_entropy_mean":
		return fmt.Sprintf("the new data is almost random (entropy %.2f of 8)", r.Value)
	case "reuse_ratio":
		return fmt.Sprintf("only %.0f%% of the data could be reused from earlier versions", pct)
	case "header_mismatch":
		return fmt.Sprintf("%.0f%% of changed files no longer start like their file type", pct)
	case "new_bytes_ratio":
		return fmt.Sprintf("%.0f%% of this backup is new data", pct)
	case "unknown_ext":
		return fmt.Sprintf("%.0f%% of files have a file extension that did not exist before", pct)
	case "deleted_files":
		return fmt.Sprintf("%.0f%% of files were deleted", pct)
	case "new_files":
		return fmt.Sprintf("%.0f%% of files are new", pct)
	case "size_change":
		return fmt.Sprintf("the total size changed by %.0f%%", pct)
	}
	return fmt.Sprintf("%s = %.2f", r.Feature, r.Value)
}
