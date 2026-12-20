package auth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/martinsaul/logbook/internal/store"
)

func newGate(t *testing.T, pinned ...Identity) (*Gate, *store.Store, string) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	file := filepath.Join(dir, "setup-code.txt")
	g, err := NewGate(context.Background(), GateConfig{Store: st, Pinned: pinned, SetupFile: file})
	if err != nil {
		t.Fatal(err)
	}
	return g, st, file
}

// complete runs Complete as a provider would, returning the response.
func complete(g *Gate, id Identity, claim string) (*httptest.ResponseRecorder, error) {
	rec := httptest.NewRecorder()
	err := g.Complete(rec, httptest.NewRequest("GET", "/admin/auth/callback", nil), id, claim)
	return rec, err
}

func hasCookie(rec *httptest.ResponseRecorder, name string) bool {
	for _, c := range rec.Result().Cookies() {
		if c.Name == name && c.MaxAge >= 0 && c.Value != "" {
			return true
		}
	}
	return false
}

// redeem enters the code from the file and returns the claim cookie.
func redeem(t *testing.T, g *Gate, file string) *http.Cookie {
	t.Helper()
	rec := httptest.NewRecorder()
	if err := g.Redeem(rec, readCode(t, file)); err != nil {
		t.Fatal(err)
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == SetupCookie {
			if !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteStrictMode || c.MaxAge != 600 {
				t.Fatalf("claim cookie %+v", c)
			}
			return c
		}
	}
	t.Fatal("no claim cookie")
	return nil
}

func TestGateFirstIdentityBindsSecondRefused(t *testing.T) {
	g, st, file := newGate(t)
	if g.Setup() == nil {
		t.Fatal("no setup with an empty store")
	}
	alice := Identity{Provider: "exchange", Subject: "first-sub", Label: "auth.example.com"}
	// Without a claim, an unbound identity is refused.
	if _, err := complete(g, alice, ""); !errors.Is(err, ErrRefused) {
		t.Fatalf("unclaimed: %v", err)
	}
	ck := redeem(t, g, file)
	req := httptest.NewRequest("GET", "/admin/setup", nil)
	req.AddCookie(ck)
	claim := g.Claim(req)
	if claim == "" {
		t.Fatal("claim cookie not recognized")
	}
	rec, err := complete(g, alice, claim)
	if err != nil || !hasCookie(rec, SessionCookie) {
		t.Fatalf("first identity: %v", err)
	}
	if ok, _ := st.IsAdminIdentity(context.Background(), "exchange", "first-sub"); !ok {
		t.Fatal("first identity not stored")
	}
	if g.Setup() != nil || g.Claim(req) != "" {
		t.Fatal("setup still open after binding")
	}
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Fatal("setup code file not deleted")
	}
	// A second identity holding the same (now dead) claim is refused...
	if _, err := complete(g, Identity{Provider: "passkey", Subject: "other"}, claim); !errors.Is(err, ErrRefused) {
		t.Fatalf("second identity: %v", err)
	}
	// ...and the bound one signs in again without any claim.
	if _, err := complete(g, alice, ""); err != nil {
		t.Fatalf("returning admin: %v", err)
	}
	// Restarting with a bound admin generates no code.
	g2, err := NewGate(context.Background(), GateConfig{Store: st, SetupFile: file})
	if err != nil || g2.Setup() != nil {
		t.Fatalf("setup after binding: %v", err)
	}
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Fatal("code written with an admin bound")
	}
}

// LOGBOOK_ADMIN_SUB: the pinned exchange subject is admin with an empty store,
// and nothing else is (not even the same subject from another provider).
func TestGateLegacyPinnedSub(t *testing.T) {
	g, _, file := newGate(t, Identity{Provider: "exchange", Subject: "owner-sub"})
	if g.Setup() != nil {
		t.Fatal("setup code with a pinned admin")
	}
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Fatal("code file written with a pinned admin")
	}
	if rec, err := complete(g, Identity{Provider: "exchange", Subject: "owner-sub"}, ""); err != nil || !hasCookie(rec, SessionCookie) {
		t.Fatalf("pinned sub: %v", err)
	}
	for _, id := range []Identity{{Provider: "exchange", Subject: "someone-else"}, {Provider: "passkey", Subject: "owner-sub"}} {
		if _, err := complete(g, id, ""); !errors.Is(err, ErrRefused) {
			t.Fatalf("%+v admitted: %v", id, err)
		}
	}
}

func TestGateAdminNeedsCSRF(t *testing.T) {
	g, _, _ := newGate(t, Identity{Provider: "exchange", Subject: "owner-sub"})
	rec, _ := complete(g, Identity{Provider: "exchange", Subject: "owner-sub"}, "")
	ck := rec.Result().Cookies()[0]
	get := httptest.NewRequest("GET", "/admin/", nil)
	get.AddCookie(ck)
	id, ok := g.Admin(get)
	if !ok || id.Subject != "owner-sub" {
		t.Fatalf("admin %+v %v", id, ok)
	}
	_, csrf, _ := g.Sessions().Get(get)
	post := httptest.NewRequest("POST", "/admin/passkey/register/begin", nil)
	post.AddCookie(ck)
	if _, ok := g.Admin(post); ok {
		t.Fatal("POST without CSRF accepted")
	}
	post.Header.Set("X-CSRF", csrf)
	if _, ok := g.Admin(post); !ok {
		t.Fatal("POST with CSRF refused")
	}
}
