// Package config reads the server settings from environment variables.
package config

import (
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// Config holds every server setting. See .env.example for the defaults.
type Config struct {
	Addr               string        // VB_ADDR, default :8080
	DatabaseURL        string        // VB_DATABASE_URL
	DataDir            string        // VB_DATA_DIR, chunk store and temporary files
	MaxUploadBytes     int64         // VB_MAX_UPLOAD, default 1GiB (FR2)
	MaxUnpackedBytes   int64         // VB_MAX_UNPACKED, zip bomb guard, default 4GiB
	MaxFilesPerUpload  int           // VB_MAX_FILES, default 100000
	MaxParallelUploads int           // VB_MAX_PARALLEL_UPLOADS, default 2
	Workers            int           // VB_WORKERS, default number of CPU cores
	QueueSize          int           // VB_QUEUE, default 16 (AD2)
	Detector           string        // VB_DETECTOR: forest, entropy or dedup
	ModelPath          string        // VB_MODEL_PATH
	ModelSHA256        string        // VB_MODEL_SHA256, optional expected checksum
	SessionTTL         time.Duration // VB_SESSION_HOURS, default 12
	TokenTTL           time.Duration // VB_TOKEN_DAYS, default 90
	CookieSecure       bool          // VB_COOKIE_SECURE, true behind HTTPS
}

// Load reads the environment.
func Load() (Config, error) {
	c := Config{
		Addr:               env("VB_ADDR", ":8080"),
		DatabaseURL:        env("VB_DATABASE_URL", "postgres://vaultbackup:vaultbackup@localhost:5432/vaultbackup?sslmode=disable"),
		DataDir:            env("VB_DATA_DIR", "./data"),
		Detector:           env("VB_DETECTOR", "forest"),
		ModelPath:          env("VB_MODEL_PATH", "ml/models/model-v1.json"),
		ModelSHA256:        os.Getenv("VB_MODEL_SHA256"),
		MaxFilesPerUpload:  100000,
		MaxParallelUploads: 2,
		Workers:            runtime.NumCPU(),
		QueueSize:          16,
		SessionTTL:         12 * time.Hour,
		TokenTTL:           90 * 24 * time.Hour,
	}
	var err error
	if c.MaxUploadBytes, err = bytesEnv("VB_MAX_UPLOAD", "1GiB"); err != nil {
		return c, err
	}
	if c.MaxUnpackedBytes, err = bytesEnv("VB_MAX_UNPACKED", "4GiB"); err != nil {
		return c, err
	}
	ints := []struct {
		key string
		dst *int
	}{{"VB_MAX_FILES", &c.MaxFilesPerUpload}, {"VB_MAX_PARALLEL_UPLOADS", &c.MaxParallelUploads},
		{"VB_WORKERS", &c.Workers}, {"VB_QUEUE", &c.QueueSize}}
	for _, i := range ints {
		if v := os.Getenv(i.key); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n <= 0 {
				return c, fmt.Errorf("%s must be a positive number", i.key)
			}
			*i.dst = n
		}
	}
	if v := os.Getenv("VB_SESSION_HOURS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			return c, fmt.Errorf("VB_SESSION_HOURS must be a positive number")
		}
		c.SessionTTL = time.Duration(n) * time.Hour
	}
	if v := os.Getenv("VB_TOKEN_DAYS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			return c, fmt.Errorf("VB_TOKEN_DAYS must be a positive number")
		}
		c.TokenTTL = time.Duration(n) * 24 * time.Hour
	}
	c.CookieSecure = os.Getenv("VB_COOKIE_SECURE") == "true"
	switch c.Detector {
	case "forest", "entropy", "dedup":
	default:
		return c, fmt.Errorf("VB_DETECTOR must be forest, entropy or dedup")
	}
	return c, nil
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func bytesEnv(k, def string) (int64, error) {
	n, err := ParseBytes(env(k, def))
	if err != nil {
		return 0, fmt.Errorf("%s: %w", k, err)
	}
	return n, nil
}

// ParseBytes reads sizes like 1GiB, 500MiB or 1048576.
func ParseBytes(s string) (int64, error) {
	s = strings.TrimSpace(s)
	units := []struct {
		suffix string
		mult   int64
	}{{"GiB", 1 << 30}, {"MiB", 1 << 20}, {"KiB", 1 << 10}, {"GB", 1e9}, {"MB", 1e6}, {"KB", 1e3}, {"B", 1}}
	mult := int64(1)
	for _, u := range units {
		if strings.HasSuffix(s, u.suffix) {
			mult = u.mult
			s = strings.TrimSpace(strings.TrimSuffix(s, u.suffix))
			break
		}
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || f <= 0 {
		return 0, fmt.Errorf("invalid size %q", s)
	}
	return int64(f * float64(mult)), nil
}
