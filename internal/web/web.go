// Package web serves the HTML pages. They are rendered on the server with
// html/template, and htmx sends the upload form and the feedback buttons
// without a full page reload (A1 decision AD10).
package web

import (
	"embed"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"vaultbackup/internal/anomaly"
	"vaultbackup/internal/api"
	"vaultbackup/internal/auth"
	"vaultbackup/internal/backup"
	"vaultbackup/internal/db"
	"vaultbackup/internal/model"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static
var staticFS embed.FS

// Web holds the dependencies of the pages.
type Web struct {
	Store     *db.Store
	Auth      *auth.Auth
	Backups   *backup.Service
	Log       *slog.Logger
	MaxUpload int64
	pages     map[string]*template.Template
	partials  *template.Template
}

var funcs = template.FuncMap{
	"bytes":     human,
	"pct":       func(x float64) string { return fmt.Sprintf("%.1f%%", x) },
	"when":      func(t any) string { return when(t) },
	"reason":    func(r anomaly.Reason) string { return anomaly.ReasonText(r) },
	"shorthash": func(h model.Hash) string { return h.String()[:16] + "…" },
}

// New parses the templates.
func New(store *db.Store, a *auth.Auth, svc *backup.Service, log *slog.Logger, maxUpload int64) (*Web, error) {
	w := &Web{Store: store, Auth: a, Backups: svc, Log: log, MaxUpload: maxUpload, pages: map[string]*template.Template{}}
	shared := []string{"templates/layout.html", "templates/risk.html", "templates/feedback.html", "templates/upload_result.html"}
	for _, p := range []string{"login", "register", "repos", "repo", "snapshot", "tokens", "admin"} {
		t, err := template.New(p).Funcs(funcs).ParseFS(templateFS, append(shared, "templates/"+p+".html")...)
		if err != nil {
			return nil, err
		}
		w.pages[p] = t
	}
	var err error
	w.partials, err = template.New("partials").Funcs(funcs).ParseFS(templateFS, shared[1:]...)
	return w, err
}

// Register adds the page routes to mux.
func (w *Web) Register(mux *http.ServeMux) {
	page := func(h http.HandlerFunc) http.Handler { return w.Auth.RequirePage(false, h) }
	admin := func(h http.HandlerFunc) http.Handler { return w.Auth.RequirePage(true, h) }
	static, _ := fs.Sub(staticFS, "static")
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServer(http.FS(static))))

	mux.HandleFunc("GET /login", w.loginForm)
	mux.HandleFunc("POST /login", w.login)
	mux.HandleFunc("GET /register", w.registerForm)
	mux.HandleFunc("POST /register", w.register)
	mux.HandleFunc("POST /logout", w.logout)
	mux.Handle("GET /{$}", page(w.repos))
	mux.Handle("POST /repos", page(w.createRepo))
	mux.Handle("GET /repos/{id}", page(w.repo))
	mux.Handle("POST /repos/{id}/upload", page(w.upload))
	mux.Handle("GET /snapshots/{id}", page(w.snapshot))
	mux.Handle("POST /snapshots/{id}/feedback", page(w.feedback))
	mux.Handle("GET /files/{id}/download", page(w.download))
	mux.Handle("GET /tokens", page(w.tokens))
	mux.Handle("POST /tokens", page(w.createToken))
	mux.Handle("POST /tokens/{id}/revoke", page(w.revokeToken))
	mux.Handle("GET /admin", admin(w.admin))
	mux.Handle("POST /admin/users/{id}/block", admin(w.setActive(false)))
	mux.Handle("POST /admin/users/{id}/unblock", admin(w.setActive(true)))
}

type pageData struct {
	Title   string
	Account *db.Account
	Error   string
	// page specific fields
	Email, FullName string
	Repos           []db.Repo
	Repo            *db.Repo
	Snapshots       []db.Snapshot
	Snapshot        *db.Snapshot
	Files           []db.File
	Tokens          []db.APIToken
	NewToken        string
	BaseURL         string
	MaxUpload       int64
	Overview        *db.Overview
}

func (w *Web) render(rw http.ResponseWriter, r *http.Request, name string, code int, d pageData) {
	if d.Account == nil {
		d.Account = auth.AccountFrom(r.Context())
	}
	rw.Header().Set("Content-Type", "text/html; charset=utf-8")
	rw.Header().Set("X-Frame-Options", "DENY")
	rw.WriteHeader(code)
	if err := w.pages[name].ExecuteTemplate(rw, "layout", d); err != nil {
		w.Log.Error("render", "page", name, "err", err)
	}
}

func (w *Web) partial(rw http.ResponseWriter, name string, data any) {
	rw.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := w.partials.ExecuteTemplate(rw, name, data); err != nil {
		w.Log.Error("render partial", "name", name, "err", err)
	}
}

func (w *Web) failPage(rw http.ResponseWriter, r *http.Request, err error) {
	code, msg := api.StatusOf(err)
	if code == http.StatusInternalServerError {
		w.Log.Error("page failed", "path", r.URL.Path, "err", err)
	}
	http.Error(rw, fmt.Sprintf("%d %s", code, msg), code)
}

// --- sign in ---

func (w *Web) loginForm(rw http.ResponseWriter, r *http.Request) {
	w.render(rw, r, "login", http.StatusOK, pageData{Title: "Sign in"})
}

func (w *Web) login(rw http.ResponseWriter, r *http.Request) {
	email, password := r.FormValue("email"), r.FormValue("password")
	if _, err := w.Auth.Login(r.Context(), rw, email, password); err != nil {
		msg := "Something went wrong, please try again."
		if errors.Is(err, auth.ErrBadLogin) || errors.Is(err, auth.ErrBlocked) {
			msg = err.Error()
		} else {
			w.Log.Error("login", "err", err)
		}
		w.render(rw, r, "login", http.StatusUnauthorized, pageData{Title: "Sign in", Error: msg, Email: email})
		return
	}
	http.Redirect(rw, r, "/", http.StatusSeeOther)
}

func (w *Web) registerForm(rw http.ResponseWriter, r *http.Request) {
	w.render(rw, r, "register", http.StatusOK, pageData{Title: "Create an account"})
}

// register creates USER accounts only. Administrators are created with the
// server command create-admin (FR-15).
func (w *Web) register(rw http.ResponseWriter, r *http.Request) {
	d := pageData{Title: "Create an account", Email: r.FormValue("email"), FullName: r.FormValue("full_name")}
	password := r.FormValue("password")
	if strings.TrimSpace(d.FullName) == "" || !strings.Contains(d.Email, "@") {
		d.Error = "Enter your name and a valid email."
		w.render(rw, r, "register", http.StatusBadRequest, d)
		return
	}
	hash, err := auth.HashPassword(password)
	if err != nil {
		d.Error = err.Error()
		w.render(rw, r, "register", http.StatusBadRequest, d)
		return
	}
	if _, err := w.Store.CreateAccount(r.Context(), d.Email, d.FullName, hash, model.RoleUser, ""); err != nil {
		if errors.Is(err, db.ErrConflict) {
			d.Error = "An account with this email already exists."
			w.render(rw, r, "register", http.StatusConflict, d)
			return
		}
		w.failPage(rw, r, err)
		return
	}
	if _, err := w.Auth.Login(r.Context(), rw, d.Email, password); err != nil {
		w.failPage(rw, r, err)
		return
	}
	http.Redirect(rw, r, "/", http.StatusSeeOther)
}

func (w *Web) logout(rw http.ResponseWriter, r *http.Request) {
	w.Auth.Logout(rw, r)
	http.Redirect(rw, r, "/login", http.StatusSeeOther)
}

// --- repositories and versions ---

func (w *Web) repos(rw http.ResponseWriter, r *http.Request) {
	repos, err := w.Store.ListRepos(r.Context(), auth.AccountFrom(r.Context()).ID)
	if err != nil {
		w.failPage(rw, r, err)
		return
	}
	w.render(rw, r, "repos", http.StatusOK, pageData{Title: "Repositories", Repos: repos})
}

func (w *Web) createRepo(rw http.ResponseWriter, r *http.Request) {
	acct := auth.AccountFrom(r.Context())
	repo, err := w.Store.CreateRepo(r.Context(), acct.ID, r.FormValue("name"))
	if err != nil {
		_, msg := api.StatusOf(err)
		repos, _ := w.Store.ListRepos(r.Context(), acct.ID)
		w.render(rw, r, "repos", http.StatusBadRequest, pageData{Title: "Repositories", Repos: repos, Error: msg})
		return
	}
	http.Redirect(rw, r, "/repos/"+repo.ID, http.StatusSeeOther)
}

func (w *Web) repo(rw http.ResponseWriter, r *http.Request) {
	acct := auth.AccountFrom(r.Context())
	repo, err := w.Store.Repo(r.Context(), acct.ID, r.PathValue("id"))
	if err != nil {
		w.failPage(rw, r, err)
		return
	}
	snaps, err := w.Store.ListSnapshots(r.Context(), acct.ID, repo.ID)
	if err != nil {
		w.failPage(rw, r, err)
		return
	}
	w.render(rw, r, "repo", http.StatusOK, pageData{Title: repo.Name, Repo: repo, Snapshots: snaps, MaxUpload: w.MaxUpload})
}

// upload is the htmx target of the upload form. Choose a ZIP and press
// Start backup: two actions (S10).
func (w *Web) upload(rw http.ResponseWriter, r *http.Request) {
	body, closeBody, err := api.ZipBody(r)
	if err != nil {
		w.partial(rw, "upload_result", map[string]any{"Error": err.Error()})
		return
	}
	defer closeBody()
	res, err := w.Backups.Upload(r.Context(), auth.AccountFrom(r.Context()), r.PathValue("id"), body, model.SourceWeb)
	if err != nil {
		code, msg := api.StatusOf(err)
		if code == http.StatusInternalServerError {
			w.Log.Error("web upload", "err", err)
			msg = "The backup failed. Your older versions are safe. Please try again."
		}
		w.partial(rw, "upload_result", map[string]any{"Error": msg})
		return
	}
	w.partial(rw, "upload_result", map[string]any{"Result": res})
}

func (w *Web) snapshot(rw http.ResponseWriter, r *http.Request) {
	acct := auth.AccountFrom(r.Context())
	snap, err := w.Store.Snapshot(r.Context(), acct.ID, r.PathValue("id"))
	if err != nil {
		w.failPage(rw, r, err)
		return
	}
	repo, err := w.Store.Repo(r.Context(), acct.ID, snap.RepositoryID)
	if err != nil {
		w.failPage(rw, r, err)
		return
	}
	files, err := w.Store.ListFiles(r.Context(), acct.ID, snap.ID)
	if err != nil {
		w.failPage(rw, r, err)
		return
	}
	w.render(rw, r, "snapshot", http.StatusOK, pageData{Title: fmt.Sprintf("Version %d", snap.Number), Repo: repo, Snapshot: snap, Files: files})
}

func (w *Web) feedback(rw http.ResponseWriter, r *http.Request) {
	acct := auth.AccountFrom(r.Context())
	if err := w.Store.SetFeedback(r.Context(), acct.ID, r.PathValue("id"), r.FormValue("mark")); err != nil {
		w.failPage(rw, r, err)
		return
	}
	snap, err := w.Store.Snapshot(r.Context(), acct.ID, r.PathValue("id"))
	if err != nil {
		w.failPage(rw, r, err)
		return
	}
	w.partial(rw, "feedback", pageData{Snapshot: snap})
}

func (w *Web) download(rw http.ResponseWriter, r *http.Request) {
	api.ServeRestore(rw, r, w.Backups, w.Log)
}

// --- API tokens ---

func (w *Web) tokens(rw http.ResponseWriter, r *http.Request) {
	w.renderTokens(rw, r, "")
}

func (w *Web) renderTokens(rw http.ResponseWriter, r *http.Request, newToken string) {
	list, err := w.Store.ListAPITokens(r.Context(), auth.AccountFrom(r.Context()).ID)
	if err != nil {
		w.failPage(rw, r, err)
		return
	}
	scheme := "http"
	if r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https" {
		scheme = "https"
	}
	rw.Header().Set("Cache-Control", "no-store")
	w.render(rw, r, "tokens", http.StatusOK, pageData{Title: "API tokens", Tokens: list, NewToken: newToken, BaseURL: scheme + "://" + r.Host})
}

func (w *Web) createToken(rw http.ResponseWriter, r *http.Request) {
	plain, _, err := w.Auth.CreateAPIToken(r.Context(), auth.AccountFrom(r.Context()), r.FormValue("name"))
	if err != nil {
		w.failPage(rw, r, err)
		return
	}
	w.renderTokens(rw, r, plain)
}

func (w *Web) revokeToken(rw http.ResponseWriter, r *http.Request) {
	if err := w.Store.RevokeAPIToken(r.Context(), auth.AccountFrom(r.Context()).ID, r.PathValue("id")); err != nil {
		w.failPage(rw, r, err)
		return
	}
	http.Redirect(rw, r, "/tokens", http.StatusSeeOther)
}

// --- administration ---

func (w *Web) admin(rw http.ResponseWriter, r *http.Request) {
	o, err := w.Store.Overview(r.Context())
	if err != nil {
		w.failPage(rw, r, err)
		return
	}
	w.render(rw, r, "admin", http.StatusOK, pageData{Title: "Administration", Overview: o})
}

func (w *Web) setActive(active bool) http.HandlerFunc {
	return func(rw http.ResponseWriter, r *http.Request) {
		admin := auth.AccountFrom(r.Context())
		target := r.PathValue("id")
		if target != admin.ID {
			if err := w.Store.SetActive(r.Context(), target, active); err != nil {
				w.failPage(rw, r, err)
				return
			}
			w.Log.Info("account status changed", "admin", admin.Email, "account", target, "active", active)
		}
		http.Redirect(rw, r, "/admin", http.StatusSeeOther)
	}
}

// --- helpers ---

func human(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

func when(v any) string {
	switch t := v.(type) {
	case time.Time:
		return t.Local().Format("2006-01-02 15:04")
	case *time.Time:
		if t == nil {
			return "-"
		}
		return t.Local().Format("2006-01-02 15:04")
	}
	return ""
}
