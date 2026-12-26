// Package api is the JSON REST API. vbtool and scripts use it with a
// personal API token; the browser can use it with the session cookie.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"vaultbackup/internal/anomaly"
	"vaultbackup/internal/apitypes"
	"vaultbackup/internal/auth"
	"vaultbackup/internal/backup"
	"vaultbackup/internal/db"
	"vaultbackup/internal/model"
	"vaultbackup/internal/recovery"
)

// API holds the dependencies of the handlers.
type API struct {
	Store   *db.Store
	Auth    *auth.Auth
	Backups *backup.Service
	Log     *slog.Logger
}

// Register adds the API routes to mux.
func (a *API) Register(mux *http.ServeMux) {
	user := func(h http.HandlerFunc) http.Handler { return a.Auth.RequireAPI(false, h) }
	admin := func(h http.HandlerFunc) http.Handler { return a.Auth.RequireAPI(true, h) }

	mux.HandleFunc("GET /healthz", a.health)
	mux.Handle("GET /api/me", user(a.me))
	mux.Handle("GET /api/repos", user(a.listRepos))
	mux.Handle("POST /api/repos", user(a.createRepo))
	mux.Handle("GET /api/repos/{id}/snapshots", user(a.listSnapshots))
	mux.Handle("POST /api/repos/{id}/snapshots", user(a.upload))
	mux.Handle("GET /api/snapshots/{id}", user(a.snapshot))
	mux.Handle("POST /api/snapshots/{id}/feedback", user(a.feedback))
	mux.Handle("GET /api/files/{id}/content", user(a.download))
	mux.Handle("GET /api/admin/overview", admin(a.overview))
	mux.Handle("POST /api/admin/users/{id}/block", admin(a.setActive(false)))
	mux.Handle("POST /api/admin/users/{id}/unblock", admin(a.setActive(true)))
}

// health is called by the uptime check every minute (S4).
func (a *API) health(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if err := a.Store.DB.PingContext(ctx); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "database unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (a *API) me(w http.ResponseWriter, r *http.Request) {
	acct := auth.AccountFrom(r.Context())
	writeJSON(w, http.StatusOK, apitypes.Me{ID: acct.ID, Email: acct.Email, FullName: acct.FullName, Role: string(acct.Role)})
}

func (a *API) listRepos(w http.ResponseWriter, r *http.Request) {
	repos, err := a.Store.ListRepos(r.Context(), auth.AccountFrom(r.Context()).ID)
	if err != nil {
		a.fail(w, err)
		return
	}
	out := make([]apitypes.Repo, 0, len(repos))
	for _, x := range repos {
		out = append(out, RepoJSON(x))
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) createRepo(w http.ResponseWriter, r *http.Request) {
	var req apitypes.CreateRepoRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "send JSON like {\"name\": \"Accounting\"}")
		return
	}
	repo, err := a.Store.CreateRepo(r.Context(), auth.AccountFrom(r.Context()).ID, req.Name)
	if err != nil {
		a.fail(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, RepoJSON(*repo))
}

func (a *API) listSnapshots(w http.ResponseWriter, r *http.Request) {
	list, err := a.Store.ListSnapshots(r.Context(), auth.AccountFrom(r.Context()).ID, r.PathValue("id"))
	if err != nil {
		a.fail(w, err)
		return
	}
	out := make([]apitypes.Snapshot, 0, len(list))
	for i := range list {
		out = append(out, SnapshotJSON(&list[i]))
	}
	writeJSON(w, http.StatusOK, out)
}

// upload accepts a multipart form with a "file" field, or a raw body with
// Content-Type application/zip.
func (a *API) upload(w http.ResponseWriter, r *http.Request) {
	acct := auth.AccountFrom(r.Context())
	src := model.SourceWeb
	if auth.KindFrom(r.Context()) == auth.ViaToken {
		src = model.SourceVbtool
	}
	body, closeBody, err := ZipBody(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	defer closeBody()
	res, err := a.Backups.Upload(r.Context(), acct, r.PathValue("id"), body, src)
	if err != nil {
		a.fail(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, UploadJSON(res))
}

// ZipBody finds the ZIP in a request without reading it into memory.
func ZipBody(r *http.Request) (io.Reader, func(), error) {
	ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	switch ct {
	case "application/zip", "application/octet-stream":
		return r.Body, func() {}, nil
	case "multipart/form-data":
		mr, err := r.MultipartReader()
		if err != nil {
			return nil, nil, err
		}
		for {
			part, err := mr.NextPart()
			if err != nil {
				return nil, nil, errors.New("the form has no file field")
			}
			if part.FormName() == "file" {
				return part, func() { part.Close() }, nil
			}
			part.Close()
		}
	}
	return nil, nil, errors.New("send the ZIP as multipart/form-data (field \"file\") or application/zip")
}

func (a *API) snapshot(w http.ResponseWriter, r *http.Request) {
	acct := auth.AccountFrom(r.Context())
	s, err := a.Store.Snapshot(r.Context(), acct.ID, r.PathValue("id"))
	if err != nil {
		a.fail(w, err)
		return
	}
	files, err := a.Store.ListFiles(r.Context(), acct.ID, s.ID)
	if err != nil {
		a.fail(w, err)
		return
	}
	out := apitypes.SnapshotDetail{Snapshot: SnapshotJSON(s), FileList: make([]apitypes.File, 0, len(files))}
	for _, f := range files {
		out.FileList = append(out.FileList, apitypes.File{ID: f.ID, Path: f.Entry.Path, Size: f.Entry.Size, SHA256: f.Entry.Hash.String()})
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) feedback(w http.ResponseWriter, r *http.Request) {
	var req apitypes.FeedbackRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<12)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "send JSON like {\"mark\": \"false_alarm\"}")
		return
	}
	if err := a.Store.SetFeedback(r.Context(), auth.AccountFrom(r.Context()).ID, r.PathValue("id"), req.Mark); err != nil {
		a.fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) download(w http.ResponseWriter, r *http.Request) {
	ServeRestore(w, r, a.Backups, a.Log)
}

// ServeRestore streams a restored file. Headers for a download are sent only
// with the first byte, so a failed check still gets a clean error answer.
func ServeRestore(w http.ResponseWriter, r *http.Request, svc *backup.Service, log *slog.Logger) {
	lw := &lazyWriter{w: w}
	err := svc.Restore(r.Context(), auth.AccountFrom(r.Context()), r.PathValue("id"), func(f *db.File) io.Writer {
		name := f.Entry.Path[strings.LastIndex(f.Entry.Path, "/")+1:]
		lw.header = func() {
			h := w.Header()
			h.Set("Content-Type", "application/octet-stream")
			h.Set("Content-Length", strconv.FormatInt(f.Entry.Size, 10))
			h.Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": name}))
			h.Set("X-Content-SHA256", f.Entry.Hash.String())
		}
		return lw
	})
	if err != nil && !lw.started {
		switch {
		case errors.Is(err, db.ErrNotFound):
			writeError(w, http.StatusNotFound, "not found")
		case errors.Is(err, recovery.ErrIntegrity):
			writeError(w, http.StatusConflict, "the file failed its integrity check and was not sent: "+err.Error())
		default:
			log.Error("restore", "err", err)
			writeError(w, http.StatusInternalServerError, "restore failed")
		}
		return
	}
	if err == nil && !lw.started {
		_, _ = lw.Write(nil) // an empty file still gets its headers
	}
}

type lazyWriter struct {
	w       http.ResponseWriter
	header  func()
	started bool
	size    int64
}

func (l *lazyWriter) Write(p []byte) (int, error) {
	if !l.started {
		l.started = true
		if l.header != nil {
			l.header()
		}
		l.w.WriteHeader(http.StatusOK)
	}
	l.size += int64(len(p))
	return l.w.Write(p)
}

func (a *API) overview(w http.ResponseWriter, r *http.Request) {
	o, err := a.Store.Overview(r.Context())
	if err != nil {
		a.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, o)
}

func (a *API) setActive(active bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		admin := auth.AccountFrom(r.Context())
		target := r.PathValue("id")
		if target == admin.ID {
			writeError(w, http.StatusBadRequest, "you cannot block yourself")
			return
		}
		if err := a.Store.SetActive(r.Context(), target, active); err != nil {
			a.fail(w, err)
			return
		}
		// Who blocked whom and when goes to the log (security baseline).
		a.Log.Info("account status changed", "admin", admin.Email, "account", target, "active", active)
		w.WriteHeader(http.StatusNoContent)
	}
}

// fail maps errors to status codes without leaking internal details.
func (a *API) fail(w http.ResponseWriter, err error) {
	code, msg := StatusOf(err)
	if code == http.StatusInternalServerError {
		a.Log.Error("request failed", "err", err)
	}
	writeError(w, code, msg)
}

// StatusOf turns an error into an HTTP status and a safe message.
func StatusOf(err error) (int, string) {
	switch {
	case errors.Is(err, db.ErrNotFound):
		return http.StatusNotFound, "not found"
	case errors.Is(err, db.ErrConflict):
		return http.StatusConflict, "this name is already taken"
	case errors.Is(err, backup.ErrTooLarge):
		return http.StatusRequestEntityTooLarge, err.Error()
	case errors.Is(err, backup.ErrBadZip):
		return http.StatusBadRequest, err.Error()
	case errors.Is(err, backup.ErrBusy):
		return http.StatusTooManyRequests, err.Error()
	case strings.Contains(err.Error(), "repository name"), strings.Contains(err.Error(), "mark must be"):
		return http.StatusBadRequest, err.Error()
	}
	return http.StatusInternalServerError, "internal error"
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, apitypes.Error{Error: msg})
}

// --- conversions shared with the web pages ---

func RepoJSON(r db.Repo) apitypes.Repo {
	return apitypes.Repo{ID: r.ID, Name: r.Name, CreatedAt: r.CreatedAt, Snapshots: r.Snapshots,
		LogicalBytes: r.LogicalBytes, PhysicalBytes: r.PhysicalBytes, SavingPercent: round1(r.SavingPercent())}
}

func SnapshotJSON(s *db.Snapshot) apitypes.Snapshot {
	out := apitypes.Snapshot{ID: s.ID, RepositoryID: s.RepositoryID, Number: s.Number, Status: string(s.Status),
		Source: string(s.Source), ReceivedAt: s.ReceivedAt, CompletedAt: s.CompletedAt, Files: s.Files,
		ZipBytes: s.ZipBytes, LogicalBytes: s.LogicalBytes, PhysicalBytes: s.PhysicalBytes}
	if s.Risk != nil {
		out.Risk = RiskJSON(s.Risk)
	}
	return out
}

func RiskJSON(r *db.Risk) *apitypes.Risk {
	out := &apitypes.Risk{Label: string(r.Label), Score: round3(r.Score), Model: r.Model, Note: r.Note,
		LastCleanSnapshotID: r.CleanSnapshotID, LastCleanNumber: r.CleanNumber, Feedback: r.Feedback}
	for _, x := range r.Reasons {
		out.Reasons = append(out.Reasons, apitypes.RiskReason{Feature: x.Feature, Value: round3(x.Value), Text: anomaly.ReasonText(x)})
	}
	return out
}

func UploadJSON(res *backup.Result) apitypes.UploadResult {
	return apitypes.UploadResult{Snapshot: SnapshotJSON(res.Snapshot), NewChunks: res.Stats.NewChunks,
		ReusedChunks: res.Stats.ReusedChunks(), SavingPercent: round1(res.SavingPercent()), DurationMS: res.Duration.Milliseconds()}
}

func round1(x float64) float64 { return float64(int64(x*10+0.5)) / 10 }
func round3(x float64) float64 { return float64(int64(x*1000+0.5)) / 1000 }
