package auth

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"vaultbackup/internal/apitypes"
	"vaultbackup/internal/db"
)

// CookieName is the name of the session cookie.
const CookieName = "vb_session"

// TokenPrefix marks vbtool API tokens, so leaked tokens are easy to find.
const TokenPrefix = "vb_"

// Kind says how a request proved who it is.
type Kind int

const (
	ViaSession Kind = iota + 1
	ViaToken
)

// Auth signs users in and checks every request.
type Auth struct {
	Store        *db.Store
	SessionTTL   time.Duration
	TokenTTL     time.Duration
	CookieSecure bool
	Log          *slog.Logger
}

type ctxKey struct{}

type identity struct {
	acct *db.Account
	kind Kind
}

// AccountFrom returns the signed in account of a request.
func AccountFrom(ctx context.Context) *db.Account {
	if id, ok := ctx.Value(ctxKey{}).(identity); ok {
		return id.acct
	}
	return nil
}

// KindFrom says whether the request used a session or an API token.
func KindFrom(ctx context.Context) Kind {
	if id, ok := ctx.Value(ctxKey{}).(identity); ok {
		return id.kind
	}
	return 0
}

// ErrBadLogin is returned for a wrong email or password, without saying which.
var ErrBadLogin = errors.New("wrong email or password")

// ErrBlocked means the administrator blocked the account.
var ErrBlocked = errors.New("this account is blocked, ask your administrator")

// Login checks the password and starts a session. It sets the cookie on w.
func (a *Auth) Login(ctx context.Context, w http.ResponseWriter, email, password string) (*db.Account, error) {
	acct, err := a.Store.AccountByEmail(ctx, email)
	if errors.Is(err, db.ErrNotFound) {
		_, _ = CheckPassword(dummyHash, password)
		return nil, ErrBadLogin
	}
	if err != nil {
		return nil, err
	}
	ok, err := CheckPassword(acct.PasswordHash, password)
	if err != nil || !ok {
		return nil, ErrBadLogin
	}
	if !acct.IsActive {
		return nil, ErrBlocked
	}
	plain, hash, err := NewToken("")
	if err != nil {
		return nil, err
	}
	expires := time.Now().Add(a.SessionTTL)
	if err := a.Store.CreateSession(ctx, acct.ID, hash, expires); err != nil {
		return nil, err
	}
	http.SetCookie(w, &http.Cookie{Name: CookieName, Value: plain, Path: "/", Expires: expires,
		HttpOnly: true, Secure: a.CookieSecure, SameSite: http.SameSiteLaxMode})
	return acct, nil
}

// Logout ends the session of the request.
func (a *Auth) Logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(CookieName); err == nil {
		_ = a.Store.DeleteSession(r.Context(), HashToken(c.Value))
	}
	http.SetCookie(w, &http.Cookie{Name: CookieName, Value: "", Path: "/", MaxAge: -1, HttpOnly: true,
		Secure: a.CookieSecure, SameSite: http.SameSiteLaxMode})
}

// identify finds the account of a request from a Bearer token or the
// session cookie. Blocked accounts and expired sessions or tokens fail.
func (a *Auth) identify(r *http.Request) (identity, bool) {
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		acct, err := a.Store.TokenAccount(r.Context(), HashToken(strings.TrimPrefix(h, "Bearer ")))
		if err == nil {
			return identity{acct, ViaToken}, true
		}
		return identity{}, false
	}
	if c, err := r.Cookie(CookieName); err == nil && c.Value != "" {
		acct, err := a.Store.SessionAccount(r.Context(), HashToken(c.Value))
		if err == nil {
			return identity{acct, ViaSession}, true
		}
	}
	return identity{}, false
}

// sameOrigin blocks cross-site form posts that use the session cookie.
// Requests with an API token are not sent by browsers, so they pass.
func sameOrigin(r *http.Request) bool {
	if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
		return true
	}
	origin := r.Header.Get("Origin")
	if origin == "" {
		origin = r.Header.Get("Referer")
	}
	if origin == "" {
		return true // non-browser clients; SameSite=Lax still protects the cookie
	}
	u, err := url.Parse(origin)
	return err == nil && u.Host == r.Host
}

// RequireAPI protects JSON endpoints. It answers 401 or 403 as JSON.
func (a *Auth) RequireAPI(adminOnly bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, ok := a.identify(r)
		switch {
		case !ok:
			writeJSONError(w, http.StatusUnauthorized, "sign in or send a valid API token")
		case id.kind == ViaSession && !sameOrigin(r):
			writeJSONError(w, http.StatusForbidden, "cross-site request refused")
		case adminOnly && !id.acct.IsAdmin():
			writeJSONError(w, http.StatusForbidden, "administrators only")
		default:
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, id)))
		}
	})
}

// RequirePage protects HTML pages. It sends visitors to the sign-in page.
func (a *Auth) RequirePage(adminOnly bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, ok := a.identify(r)
		if !ok || id.kind != ViaSession {
			if r.Header.Get("HX-Request") == "true" {
				w.Header().Set("HX-Redirect", "/login")
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		if !sameOrigin(r) {
			http.Error(w, "cross-site request refused", http.StatusForbidden)
			return
		}
		if adminOnly && !id.acct.IsAdmin() {
			http.Error(w, "403 forbidden: administrators only", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, id)))
	})
}

// CreateAPIToken makes a new token for vbtool and returns it once.
func (a *Auth) CreateAPIToken(ctx context.Context, acct *db.Account, name string) (string, *db.APIToken, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		name = "vbtool"
	}
	plain, hash, err := NewToken(TokenPrefix)
	if err != nil {
		return "", nil, err
	}
	t, err := a.Store.CreateAPIToken(ctx, acct.ID, name, hash, time.Now().Add(a.TokenTTL))
	return plain, t, err
}

func writeJSONError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(apitypes.Error{Error: msg})
}
