package config

import "testing"

func TestParseBytes(t *testing.T) {
	cases := map[string]int64{"1GiB": 1 << 30, "5 GiB": 5 << 30, "500MiB": 500 << 20, "1024": 1024, "2KB": 2000}
	for in, want := range cases {
		if got, err := ParseBytes(in); err != nil || got != want {
			t.Errorf("%s: got %d, %v", in, got, err)
		}
	}
	for _, bad := range []string{"", "abc", "-1MiB", "0"} {
		if _, err := ParseBytes(bad); err == nil {
			t.Errorf("%q must fail", bad)
		}
	}
}

// S12: the upload limit is a setting, not code.
func TestUploadLimitIsASetting(t *testing.T) {
	t.Setenv("VB_MAX_UPLOAD", "5GiB")
	c, err := Load()
	if err != nil || c.MaxUploadBytes != 5<<30 {
		t.Fatalf("got %d, %v", c.MaxUploadBytes, err)
	}
	t.Setenv("VB_DETECTOR", "magic")
	if _, err := Load(); err == nil {
		t.Fatal("unknown detector must fail")
	}
}
