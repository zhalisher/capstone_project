// Package e2e runs the whole server over HTTP: web sign in, vbtool upload
// with a token, restore with SHA-256 check, ransomware warning, roles and
// blocking. It needs VB_TEST_DATABASE_URL, like the other database tests.
package e2e

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand"
	"mime/multipart"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vaultbackup/internal/app"
	"vaultbackup/internal/auth"
	"vaultbackup/internal/client"
	"vaultbackup/internal/config"
	"vaultbackup/internal/db"
	"vaultbackup/internal/db/dbtest"
	"vaultbackup/internal/model"
	"vaultbackup/internal/scenarios"
)

type server struct {
	*httptest.Server
	app *app.App
}

func start(t *testing.T) *server {
	t.Helper()
	conn := dbtest.New(t)
	cfg := config.Config{
		DataDir: t.TempDir(), MaxUploadBytes: 64 << 20, MaxUnpackedBytes: 256 << 20, MaxFilesPerUpload: 10000,
		MaxParallelUploads: 2, Workers: 4, QueueSize: 16, Detector: "forest",
		ModelPath: "../../ml/models/model-v1.json", SessionTTL: time.Hour, TokenTTL: time.Hour,
	}
	a, err := app.New(context.Background(), cfg, conn, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	s := &server{httptest.NewServer(a.Handler), a}
	t.Cleanup(s.Close)
	return s
}

// account creates a user (or admin) and a vbtool token for it.
func (s *server) account(t *testing.T, email string, role model.Role) (*db.Account, string) {
	t.Helper()
	hash, _ := auth.HashPassword("password-123")
	acct, err := s.app.Store.CreateAccount(context.Background(), email, "Test "+email, hash, role, "")
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := s.app.Auth.CreateAPIToken(context.Background(), acct, "test")
	if err != nil {
		t.Fatal(err)
	}
	return acct, token
}

// browser signs in through the login form and keeps the cookie.
func (s *server) browser(t *testing.T, email string) *http.Client {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar}
	resp, err := c.PostForm(s.URL+"/login", url.Values{"email": {email}, "password": {"password-123"}})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Your repositories") {
		t.Fatalf("login failed: %d %s", resp.StatusCode, body)
	}
	return c
}

func sampleFolder(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "office")
	rnd := rand.New(rand.NewSource(3))
	write := func(name string, data []byte) {
		p := filepath.Join(dir, filepath.FromSlash(name))
		_ = os.MkdirAll(filepath.Dir(p), 0o750)
		if err := os.WriteFile(p, data, 0o640); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 40; i++ {
		var b strings.Builder
		for j := 0; j < 300+rnd.Intn(3000); j++ {
			fmt.Fprintf(&b, "invoice %d client %d amount %d\n", rnd.Intn(1e5), rnd.Intn(500), rnd.Intn(1e6))
		}
		write(fmt.Sprintf("docs/invoice-%02d.txt", i), []byte(b.String()))
	}
	big := make([]byte, 3<<20+123) // more than one 1 MiB chunk
	rnd.Read(big)
	copy(big, []byte{0xFF, 0xD8, 0xFF, 0xE0})
	write("photos/team.jpg", big)
	write("empty.txt", nil)
	write("Отчеты/годовой отчет.txt", []byte("Жылдық есеп 2026"))
	return dir
}

func sha(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

// The main user journey with vbtool: back up, back up again, restore,
// simulate ransomware and get a warning that points to the last clean version.
func TestVbtoolJourney(t *testing.T) {
	s := start(t)
	_, token := s.account(t, "accountant@office.kz", model.RoleUser)
	ctx := context.Background()
	c := client.New(s.URL, token)

	repo, err := c.CreateRepo(ctx, "Accounting")
	if err != nil {
		t.Fatal(err)
	}
	src := sampleFolder(t)
	work := filepath.Join(t.TempDir(), "work")
	if err := scenarios.CopyTree(src, work); err != nil {
		t.Fatal(err)
	}

	r1, err := c.Backup(ctx, repo.ID, work)
	if err != nil {
		t.Fatal(err)
	}
	if r1.Snapshot.Status != "COMPLETED" || r1.Snapshot.Source != "VBTOOL" || r1.Snapshot.Files != 43 || r1.Snapshot.Risk.Label != "NOT_SCORED" {
		t.Fatalf("first backup: %+v risk %+v", r1.Snapshot, r1.Snapshot.Risk)
	}

	// The same folder again: 0 new chunks, CLEAN.
	r2, err := c.Backup(ctx, repo.ID, work)
	if err != nil {
		t.Fatal(err)
	}
	if r2.NewChunks != 0 || r2.Snapshot.Risk.Label != "CLEAN" {
		t.Fatalf("second backup: new %d risk %+v", r2.NewChunks, r2.Snapshot.Risk)
	}

	// Restore every file of version 1 and compare SHA-256 with the original.
	detail, err := c.Snapshot(ctx, r1.Snapshot.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range detail.FileList {
		orig, err := os.ReadFile(filepath.Join(work, filepath.FromSlash(f.Path)))
		if err != nil {
			t.Fatalf("%s: %v", f.Path, err)
		}
		var out bytes.Buffer
		if err := c.Download(ctx, f.ID, &out); err != nil {
			t.Fatalf("restore %s: %v", f.Path, err)
		}
		if sha(out.Bytes()) != sha(orig) || f.SHA256 != sha(orig) {
			t.Fatalf("%s: restored file differs", f.Path)
		}
	}

	// A normal working day stays CLEAN.
	if err := scenarios.NormalEdit(work, rand.New(rand.NewSource(9))); err != nil {
		t.Fatal(err)
	}
	r3, err := c.Backup(ctx, repo.ID, work)
	if err != nil {
		t.Fatal(err)
	}
	if r3.Snapshot.Risk.Label != "CLEAN" {
		t.Fatalf("normal day flagged: %+v", r3.Snapshot.Risk)
	}

	// Ransomware encrypts the folder before the evening backup (S8, T17, T20).
	if _, err := scenarios.Encrypt(work, scenarios.Attack{Share: 1, Mode: scenarios.Full}, rand.New(rand.NewSource(1))); err != nil {
		t.Fatal(err)
	}
	r4, err := c.Backup(ctx, repo.ID, work)
	if err != nil {
		t.Fatal(err)
	}
	risk := r4.Snapshot.Risk
	if r4.Snapshot.Status != "COMPLETED" || risk.Label != "SUSPICIOUS" || len(risk.Reasons) < 2 || risk.LastCleanNumber != 3 {
		t.Fatalf("attack: status %s risk %+v", r4.Snapshot.Status, risk)
	}
	for _, reason := range risk.Reasons {
		if reason.Text == "" {
			t.Fatal("every reason needs a plain sentence")
		}
	}
	t.Logf("warning: %s; %s; last clean version %d", risk.Reasons[0].Text, risk.Reasons[1].Text, risk.LastCleanNumber)

	hist, err := c.History(ctx, repo.ID)
	if err != nil || len(hist) != 4 || hist[0].Number != 4 {
		t.Fatalf("history: %v %d", err, len(hist))
	}
}

// S6, T07: another user gets 404 for every ID of the first user, with a
// session and with a token. At least 50 negative requests.
func TestOtherUserSeesNothing(t *testing.T) {
	s := start(t)
	s.account(t, "owner@office.kz", model.RoleUser)
	_, ownerToken := s.account(t, "owner2@office.kz", model.RoleUser)
	_, otherToken := s.account(t, "other@office.kz", model.RoleUser)
	ctx := context.Background()
	owner := client.New(s.URL, ownerToken)
	repo, _ := owner.CreateRepo(ctx, "Private")
	res, err := owner.Backup(ctx, repo.ID, sampleFolder(t))
	if err != nil {
		t.Fatal(err)
	}
	detail, _ := owner.Snapshot(ctx, res.Snapshot.ID)

	other := client.New(s.URL, otherToken)
	attempts := 0
	check := func(err error) {
		attempts++
		var ce *client.Error
		if !errors.As(err, &ce) || ce.Status != http.StatusNotFound {
			t.Fatalf("attempt %d: want 404, got %v", attempts, err)
		}
	}
	for i := 0; i < 10; i++ {
		_, err := other.History(ctx, repo.ID)
		check(err)
		_, err = other.Snapshot(ctx, res.Snapshot.ID)
		check(err)
		check(other.Download(ctx, detail.FileList[i].ID, io.Discard))
		_, err = other.Backup(ctx, repo.ID, sampleFolder(t))
		check(err)
	}
	// The same through the web pages with a session cookie.
	s.account(t, "webuser@office.kz", model.RoleUser)
	web := s.browser(t, "webuser@office.kz")
	for _, p := range []string{"/repos/" + repo.ID, "/snapshots/" + res.Snapshot.ID, "/files/" + detail.FileList[0].ID + "/download"} {
		for i := 0; i < 4; i++ {
			resp, err := web.Get(s.URL + p)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			attempts++
			if resp.StatusCode != http.StatusNotFound {
				t.Fatalf("%s: want 404, got %d", p, resp.StatusCode)
			}
		}
	}
	if attempts < 50 {
		t.Fatalf("only %d negative requests", attempts)
	}
	repos, _ := other.ListRepos(ctx)
	if len(repos) != 0 {
		t.Fatal("other user must not list the repository")
	}
}

// T25, T26, T27: roles and blocking.
func TestRolesAndBlocking(t *testing.T) {
	s := start(t)
	userAcct, userToken := s.account(t, "user@office.kz", model.RoleUser)
	_, adminToken := s.account(t, "admin@office.kz", model.RoleAdmin)
	ctx := context.Background()
	user := client.New(s.URL, userToken)
	repo, _ := user.CreateRepo(ctx, "Docs")
	res, err := user.Backup(ctx, repo.ID, sampleFolder(t))
	if err != nil {
		t.Fatal(err)
	}
	detail, _ := user.Snapshot(ctx, res.Snapshot.ID)

	// T25: a user cannot open admin pages or admin API.
	web := s.browser(t, "user@office.kz")
	resp, _ := web.Get(s.URL + "/admin")
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("user on /admin: %d", resp.StatusCode)
	}
	if code := call(t, s, userToken, http.MethodGet, "/api/admin/overview"); code != http.StatusForbidden {
		t.Fatalf("user on admin API: %d", code)
	}

	// T26: the admin sees statistics but cannot restore the user's file.
	admin := client.New(s.URL, adminToken)
	if err := admin.Download(ctx, detail.FileList[0].ID, io.Discard); err == nil {
		t.Fatal("admin must not restore another user's file")
	}
	if code := call(t, s, adminToken, http.MethodGet, "/api/admin/overview"); code != http.StatusOK {
		t.Fatalf("admin overview: %d", code)
	}
	adminWeb := s.browser(t, "admin@office.kz")
	page := get(t, adminWeb, s.URL+"/admin")
	if !strings.Contains(page, "user@office.kz") || strings.Contains(page, "invoice-00.txt") {
		t.Fatal("admin page must list accounts but no file names")
	}

	// T27: blocking stops the session and the token; data stays.
	if code := call(t, s, adminToken, http.MethodPost, "/api/admin/users/"+userAcct.ID+"/block"); code != http.StatusNoContent {
		t.Fatalf("block: %d", code)
	}
	if _, err := user.ListRepos(ctx); err == nil {
		t.Fatal("blocked token must fail")
	}
	resp, _ = web.Get(s.URL + "/")
	resp.Body.Close()
	if resp.Request.URL.Path != "/login" {
		t.Fatal("blocked session must end")
	}
	if code := call(t, s, adminToken, http.MethodPost, "/api/admin/users/"+userAcct.ID+"/unblock"); code != http.StatusNoContent {
		t.Fatalf("unblock: %d", code)
	}
	again, err := user.Snapshot(ctx, res.Snapshot.ID)
	if err != nil || len(again.FileList) != len(detail.FileList) {
		t.Fatal("data must be intact after unblocking")
	}
}

// The web journey: register, create a repository, upload with the htmx
// form, open the version, restore a file, create and revoke a token.
func TestWebJourney(t *testing.T) {
	s := start(t)
	jar, _ := cookiejar.New(nil)
	web := &http.Client{Jar: jar}
	resp, err := web.PostForm(s.URL+"/register", url.Values{"full_name": {"Aigerim"}, "email": {"aigerim@office.kz"}, "password": {"password-123"}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	resp, err = web.PostForm(s.URL+"/repos", url.Values{"name": {"Contracts"}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	repoPath := resp.Request.URL.Path
	if !strings.HasPrefix(repoPath, "/repos/") {
		t.Fatalf("after create: %s", repoPath)
	}

	// Choose a ZIP and press Start backup.
	var zipBuf bytes.Buffer
	if err := client.ZipDir(sampleFolder(t), &zipBuf); err != nil {
		t.Fatal(err)
	}
	var form bytes.Buffer
	mw := multipart.NewWriter(&form)
	fw, _ := mw.CreateFormFile("file", "office.zip")
	_, _ = fw.Write(zipBuf.Bytes())
	_ = mw.Close()
	req, _ := http.NewRequest(http.MethodPost, s.URL+repoPath+"/upload", &form)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("HX-Request", "true")
	req.Header.Set("Origin", s.URL)
	resp, err = web.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(body), "Version 1 is saved") {
		t.Fatalf("upload result: %s", body)
	}
	page := get(t, web, s.URL+repoPath)
	if !strings.Contains(page, "COMPLETED") {
		t.Fatal("history must show the version")
	}
	i := strings.Index(page, `href="/snapshots/`)
	snapPath := page[i+6 : i+6+len("/snapshots/")+36]
	snapPage := get(t, web, s.URL+snapPath)
	j := strings.Index(snapPage, `href="/files/`)
	if j < 0 {
		t.Fatal("version page must list files")
	}
	filePath := snapPage[j+6 : j+6+len("/files/")+36+len("/download")]
	resp, err = web.Get(s.URL + filePath)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("X-Content-SHA256") != sha(data) {
		t.Fatalf("download: %d", resp.StatusCode)
	}

	// Tokens: create one, use it, revoke it.
	resp, err = web.PostForm(s.URL+"/tokens", url.Values{"name": {"office-pc"}})
	if err != nil {
		t.Fatal(err)
	}
	tp, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	k := strings.Index(string(tp), "vb_")
	token := string(tp)[k : k+46]
	if code := call(t, s, token, http.MethodGet, "/api/me"); code != http.StatusOK {
		t.Fatalf("new token: %d", code)
	}
	tokens := get(t, web, s.URL+"/tokens")
	m := strings.Index(tokens, `action="/tokens/`)
	revoke := tokens[m+8 : m+8+len("/tokens/")+36+len("/revoke")]
	resp, _ = web.PostForm(s.URL+revoke, nil)
	resp.Body.Close()
	if code := call(t, s, token, http.MethodGet, "/api/me"); code != http.StatusUnauthorized {
		t.Fatalf("revoked token: %d", code)
	}

	// A cross-site form post is refused.
	req, _ = http.NewRequest(http.MethodPost, s.URL+"/repos", strings.NewReader("name=evil"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "http://evil.example")
	resp, _ = web.Do(req)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-site post: %d", resp.StatusCode)
	}
}

func TestHealth(t *testing.T) {
	s := start(t)
	resp, err := http.Get(s.URL + "/healthz")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("healthz: %v", err)
	}
	resp.Body.Close()
}

func call(t *testing.T, s *server, token, method, path string) int {
	t.Helper()
	req, _ := http.NewRequest(method, s.URL+path, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func get(t *testing.T, c *http.Client, u string) string {
	t.Helper()
	resp, err := c.Get(u)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return string(b)
}
