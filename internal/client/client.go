// Package client talks to the VaultBackup REST API. vbtool uses it.
package client

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"vaultbackup/internal/apitypes"
	"vaultbackup/internal/scenarios"
)

// Client sends requests with a personal API token. vbtool runs at night
// without a person, so it cannot use a browser session.
type Client struct {
	BaseURL string
	Token   string
	HTTP    *http.Client
}

// New returns a client for the server at baseURL.
func New(baseURL, token string) *Client {
	return &Client{BaseURL: strings.TrimRight(baseURL, "/"), Token: token, HTTP: &http.Client{Timeout: 30 * time.Minute}}
}

// Error is an error answer from the server.
type Error struct {
	Status  int
	Message string
}

func (e *Error) Error() string { return fmt.Sprintf("server answered %d: %s", e.Status, e.Message) }

func (c *Client) newRequest(ctx context.Context, method, path string, body io.Reader) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	return req, nil
}

func (c *Client) send(req *http.Request, out any) error {
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		var e apitypes.Error
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
		if json.Unmarshal(b, &e) != nil || e.Error == "" {
			e.Error = strings.TrimSpace(string(b))
		}
		return &Error{resp.StatusCode, e.Error}
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

func (c *Client) getJSON(ctx context.Context, path string, out any) error {
	req, err := c.newRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return err
	}
	return c.send(req, out)
}

// Me returns the account that owns the token.
func (c *Client) Me(ctx context.Context) (apitypes.Me, error) {
	var m apitypes.Me
	return m, c.getJSON(ctx, "/api/me", &m)
}

// ListRepos returns the caller's repositories.
func (c *Client) ListRepos(ctx context.Context) ([]apitypes.Repo, error) {
	var r []apitypes.Repo
	return r, c.getJSON(ctx, "/api/repos", &r)
}

// CreateRepo creates a repository.
func (c *Client) CreateRepo(ctx context.Context, name string) (apitypes.Repo, error) {
	var r apitypes.Repo
	body, _ := json.Marshal(apitypes.CreateRepoRequest{Name: name})
	req, err := c.newRequest(ctx, http.MethodPost, "/api/repos", bytes.NewReader(body))
	if err != nil {
		return r, err
	}
	req.Header.Set("Content-Type", "application/json")
	return r, c.send(req, &r)
}

// History lists the versions of a repository, newest first.
func (c *Client) History(ctx context.Context, repoID string) ([]apitypes.Snapshot, error) {
	var s []apitypes.Snapshot
	return s, c.getJSON(ctx, "/api/repos/"+repoID+"/snapshots", &s)
}

// Snapshot returns one version with its files and risk result.
func (c *Client) Snapshot(ctx context.Context, id string) (apitypes.SnapshotDetail, error) {
	var s apitypes.SnapshotDetail
	return s, c.getJSON(ctx, "/api/snapshots/"+id, &s)
}

// Download restores one file into w. The server checks every chunk and the
// whole file first, so w receives either the exact file or nothing.
func (c *Client) Download(ctx context.Context, fileID string, w io.Writer) error {
	req, err := c.newRequest(ctx, http.MethodGet, "/api/files/"+fileID+"/content", nil)
	if err != nil {
		return err
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		var e apitypes.Error
		_ = json.NewDecoder(resp.Body).Decode(&e)
		return &Error{resp.StatusCode, e.Error}
	}
	_, err = io.Copy(w, resp.Body)
	return err
}

// Backup packs dir into a ZIP and uploads it as a new version. The ZIP is
// streamed, so vbtool never holds the whole folder in memory.
func (c *Client) Backup(ctx context.Context, repoID, dir string) (apitypes.UploadResult, error) {
	var res apitypes.UploadResult
	if st, err := os.Stat(dir); err != nil || !st.IsDir() {
		return res, fmt.Errorf("%s is not a folder", dir)
	}
	pr, pw := io.Pipe()
	mw := multipart.NewWriter(pw)
	go func() {
		part, err := mw.CreateFormFile("file", filepath.Base(filepath.Clean(dir))+".zip")
		if err == nil {
			err = ZipDir(dir, part)
		}
		if err == nil {
			err = mw.Close()
		}
		pw.CloseWithError(err)
	}()
	req, err := c.newRequest(ctx, http.MethodPost, "/api/repos/"+repoID+"/snapshots", pr)
	if err != nil {
		return res, err
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	return res, c.send(req, &res)
}

// ZipDir writes the regular files of dir into w as a ZIP archive with UTF-8
// names. Symbolic links and the scenario marker file are skipped.
func ZipDir(dir string, w io.Writer) error {
	zw := zip.NewWriter(w)
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.Type().IsRegular() || d.Name() == scenarios.Marker {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		hdr, err := zip.FileInfoHeader(info)
		if err != nil {
			return err
		}
		hdr.Name = filepath.ToSlash(rel)
		hdr.Method = zip.Deflate
		out, err := zw.CreateHeader(hdr)
		if err != nil {
			return err
		}
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = io.Copy(out, f)
		return err
	})
	if err != nil {
		return err
	}
	return zw.Close()
}
