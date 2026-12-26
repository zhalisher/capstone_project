// Package app wires all parts of the server together. The server command
// and the end-to-end tests both use it.
package app

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"vaultbackup/internal/anomaly"
	"vaultbackup/internal/api"
	"vaultbackup/internal/auth"
	"vaultbackup/internal/backup"
	"vaultbackup/internal/config"
	"vaultbackup/internal/db"
	"vaultbackup/internal/dedup"
	"vaultbackup/internal/model"
	"vaultbackup/internal/recovery"
	"vaultbackup/internal/storage"
	"vaultbackup/internal/web"
)

// App is a ready server.
type App struct {
	Config  config.Config
	DB      *sql.DB
	Store   *db.Store
	Auth    *auth.Auth
	Backups *backup.Service
	Handler http.Handler
	Log     *slog.Logger
}

// New connects to the database, applies migrations, loads the detector and
// builds the HTTP handler. If conn is nil, it opens cfg.DatabaseURL.
func New(ctx context.Context, cfg config.Config, conn *sql.DB, log *slog.Logger) (*App, error) {
	if conn == nil {
		var err error
		if conn, err = db.Open(ctx, cfg.DatabaseURL); err != nil {
			return nil, err
		}
	}
	if err := db.Migrate(ctx, conn); err != nil {
		return nil, fmt.Errorf("migrate: %w", err)
	}
	store := &db.Store{DB: conn}

	chunkDir := filepath.Join(cfg.DataDir, "chunks")
	tmpDir := filepath.Join(cfg.DataDir, "tmp")
	if err := os.MkdirAll(tmpDir, 0o750); err != nil {
		return nil, err
	}
	chunks, err := storage.NewLocal(chunkDir)
	if err != nil {
		return nil, err
	}
	engine := &dedup.Engine{
		Chunker:   dedup.NewFixedSize(model.ChunkSize),
		Index:     db.ChunkIndex{DB: conn},
		Store:     chunks,
		Workers:   cfg.Workers,
		QueueSize: cfg.QueueSize,
	}
	svc := &backup.Service{
		Store:     store,
		Engine:    engine,
		Restorer:  &recovery.Restorer{Store: chunks, TempDir: tmpDir},
		TempDir:   tmpDir,
		MaxUpload: cfg.MaxUploadBytes,
		Limits:    backup.ZipLimits{MaxFiles: cfg.MaxFilesPerUpload, MaxUnpacked: cfg.MaxUnpackedBytes},
		Log:       log,
	}
	svc.SetParallel(cfg.MaxParallelUploads)
	if err := setupDetector(ctx, cfg, store, svc, log); err != nil {
		return nil, err
	}
	if err := svc.RecoverAfterRestart(ctx); err != nil {
		return nil, err
	}

	a := &auth.Auth{Store: store, SessionTTL: cfg.SessionTTL, TokenTTL: cfg.TokenTTL, CookieSecure: cfg.CookieSecure, Log: log}
	mux := http.NewServeMux()
	(&api.API{Store: store, Auth: a, Backups: svc, Log: log}).Register(mux)
	pages, err := web.New(store, a, svc, log, cfg.MaxUploadBytes)
	if err != nil {
		return nil, err
	}
	pages.Register(mux)

	return &App{Config: cfg, DB: conn, Store: store, Auth: a, Backups: svc, Handler: withMiddleware(mux, log), Log: log}, nil
}

// setupDetector loads the Random Forest or a baseline rule. If the model
// cannot be loaded, the server still runs and labels backups NOT_SCORED
// (T22). No data is lost.
func setupDetector(ctx context.Context, cfg config.Config, store *db.Store, svc *backup.Service, log *slog.Logger) error {
	var d anomaly.Detector
	version, sum, trained := "", "", ""
	switch cfg.Detector {
	case "entropy":
		d, version = anomaly.DefaultEntropyRule, anomaly.DefaultEntropyRule.Name()
	case "dedup":
		d, version = anomaly.DefaultDedupRatioRule, anomaly.DefaultDedupRatioRule.Name()
	default:
		f, err := anomaly.LoadForest(cfg.ModelPath, cfg.ModelSHA256)
		if err != nil {
			log.Error("detector model not loaded, backups will be NOT_SCORED", "path", cfg.ModelPath, "err", err)
			svc.DetectorNote = "the detection model could not be loaded"
			return nil
		}
		d, version, sum, trained = f, f.Version, f.SHA256, f.TrainedAt
		log.Info("detector model loaded", "version", f.Version, "sha256", f.SHA256, "trees", len(f.Trees))
	}
	id, err := store.EnsureModel(ctx, version, sum, trained)
	if err != nil {
		return err
	}
	svc.Detector, svc.ModelID = d, id
	return nil
}

// withMiddleware adds security headers and a log line per request.
func withMiddleware(next http.Handler, log *slog.Logger) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'")
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		if r.URL.Path != "/healthz" && r.URL.Path != "/static/htmx.min.js" {
			// Never log tokens, cookies or file contents.
			log.Info("request", "method", r.Method, "path", r.URL.Path, "status", rec.status, "ms", time.Since(start).Milliseconds())
		}
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (s *statusRecorder) WriteHeader(code int) {
	s.status = code
	s.ResponseWriter.WriteHeader(code)
}

// Unwrap lets http.ResponseController reach the real writer.
func (s *statusRecorder) Unwrap() http.ResponseWriter { return s.ResponseWriter }
