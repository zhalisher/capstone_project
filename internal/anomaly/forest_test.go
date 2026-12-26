package anomaly

import (
	"os"
	"path/filepath"
	"testing"

	"vaultbackup/internal/model"
)

const tinyModel = `{"version":"test","features":["reuse_ratio","new_entropy_mean","high_entropy_share","changed_files","new_files","deleted_files","header_mismatch","size_change","new_bytes_ratio","unknown_ext"],
"threshold":0.5,"trees":[
 {"feature":[0,-2,-2],"threshold":[0.3,-2,-2],"left":[1,-1,-1],"right":[2,-1,-1],"value":[0.5,1.0,0.0]},
 {"feature":[1,-2,-2],"threshold":[7.5,-2,-2],"left":[1,-1,-1],"right":[2,-1,-1],"value":[0.5,0.0,1.0]}]}`

func writeModel(t *testing.T, body string) string {
	p := filepath.Join(t.TempDir(), "m.json")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestForestPredict(t *testing.T) {
	f, err := LoadForest(writeModel(t, tinyModel), "")
	if err != nil {
		t.Fatal(err)
	}
	if p := f.Predict(encryptedLike().Vector()); p != 1 {
		t.Fatalf("encrypted p=%v", p)
	}
	if p := f.Predict(normalLike().Vector()); p != 0 {
		t.Fatalf("normal p=%v", p)
	}
	r, _ := f.Score(encryptedLike())
	if r.Label != model.LabelSuspicious || len(r.Reasons) < 2 {
		t.Fatalf("score: %+v", r)
	}
}

// T22: a broken or changed model file is refused, so the server can fall
// back to NOT_SCORED instead of using a wrong model.
func TestForestRejectsBadFiles(t *testing.T) {
	if _, err := LoadForest(writeModel(t, `{"version":"x"}`), ""); err == nil {
		t.Error("model without features must fail")
	}
	if _, err := LoadForest(writeModel(t, tinyModel), "00ff"); err == nil {
		t.Error("checksum mismatch must fail")
	}
	if _, err := LoadForest(filepath.Join(t.TempDir(), "missing.json"), ""); err == nil {
		t.Error("missing file must fail")
	}
}
