package auth

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPasswordHash(t *testing.T) {
	h, err := HashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$argon2id$v=19$m=65536,t=3,p=2$") {
		t.Fatalf("unexpected format %s", h)
	}
	if ok, _ := CheckPassword(h, "correct horse battery"); !ok {
		t.Fatal("right password rejected")
	}
	if ok, _ := CheckPassword(h, "wrong horse battery"); ok {
		t.Fatal("wrong password accepted")
	}
	h2, _ := HashPassword("correct horse battery")
	if h == h2 {
		t.Fatal("two hashes of one password must differ because of the salt")
	}
	if _, err := HashPassword("short"); err == nil {
		t.Fatal("short password must fail")
	}
}

func TestTokens(t *testing.T) {
	a, ha, _ := NewToken(TokenPrefix)
	b, _, _ := NewToken(TokenPrefix)
	if a == b || !strings.HasPrefix(a, "vb_") || HashToken(a) != ha || len(ha) != 64 {
		t.Fatal("bad token")
	}
}

func TestSameOrigin(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "http://backup.office.kz/repos", nil)
	r.Header.Set("Origin", "http://evil.example")
	if sameOrigin(r) {
		t.Fatal("cross-site post must be refused")
	}
	r.Header.Set("Origin", "http://backup.office.kz")
	if !sameOrigin(r) {
		t.Fatal("same-site post must pass")
	}
}
