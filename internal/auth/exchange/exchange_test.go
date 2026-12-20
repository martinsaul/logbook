package exchange

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/martinsaul/logbook/internal/auth"
	"github.com/martinsaul/logbook/internal/store"
)

// fakeFlow stands in for the sign-in service: Finish returns sub when the
// state matches.
type fakeFlow struct{ sub string }

func (fakeFlow) Start() (string, string) { return "https://auth.example.com/authorize?state=s1", "s1" }
func (f fakeFlow) Finish(_ context.Context, q url.Values, state string) (string, error) {
	if q.Get("state") != state {
		return "", errors.New("state mismatch")
	}
	return f.sub, nil
}

func setup(t *testing.T, sub string, pinned ...auth.Identity) (http.Handler, *auth.Gate, *store.Store, string) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	p := NewWithFlow(fakeFlow{sub: sub}, "https://auth.example.com")
	file := filepath.Join(dir, "setup-code.txt")
	g, err := auth.NewGate(context.Background(), auth.GateConfig{Store: st, Providers: []auth.Provider{p}, Pinned: pinned, SetupFile: file})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	p.Routes(mux, g)
	return mux, g, st, file
}

func get(h http.Handler, path string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	req := httptest.NewRequest("GET", path, nil)
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func cookie(rec *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, c := range rec.Result().Cookies() {
		if c.Name == name && c.MaxAge >= 0 {
			return c
		}
	}
	return nil
}

// The pinned LOGBOOK_ADMIN_SUB signs in with an empty store; anyone else is refused.
func TestCallbackPinnedSub(t *testing.T) {
	h, _, _, _ := setup(t, "owner-sub", auth.Identity{Provider: Name, Subject: "owner-sub"})
	start := get(h, "/admin/auth/start")
	if start.Code != http.StatusFound || !strings.HasPrefix(start.Header().Get("Location"), "https://auth.example.com/") {
		t.Fatalf("start: %d %s", start.Code, start.Header().Get("Location"))
	}
	state := cookie(start, auth.StateCookie)
	cb := get(h, "/admin/auth/callback?state=s1&code=x", state)
	if cb.Header().Get("Location") != "/admin/" || cookie(cb, auth.SessionCookie) == nil {
		t.Fatalf("pinned sub: %d %s", cb.Code, cb.Header().Get("Location"))
	}

	h, _, _, _ = setup(t, "someone-else", auth.Identity{Provider: Name, Subject: "owner-sub"})
	cb = get(h, "/admin/auth/callback?state=s1&code=x", cookie(get(h, "/admin/auth/start"), auth.StateCookie))
	if cb.Header().Get("Location") != "/admin/login?error=Sign-in+failed" || cookie(cb, auth.SessionCookie) != nil {
		t.Fatalf("other sub: %s", cb.Header().Get("Location"))
	}
}

// The claim cookie is SameSite=Strict, so it doesn't come back on the
// cross-site callback: the provider holds the claim from the start instead.
func TestCallbackBindsUnderSetupClaim(t *testing.T) {
	h, g, st, file := setup(t, "new-owner")
	code, _ := os.ReadFile(file)
	rec := httptest.NewRecorder()
	if err := g.Redeem(rec, string(code)); err != nil {
		t.Fatal(err)
	}
	claim := cookie(rec, auth.SetupCookie)
	start := get(h, "/admin/auth/start", claim)
	cb := get(h, "/admin/auth/callback?state=s1&code=x", cookie(start, auth.StateCookie)) // no claim cookie
	if cb.Header().Get("Location") != "/admin/" {
		t.Fatalf("claimed callback: %s", cb.Header().Get("Location"))
	}
	if ok, _ := st.IsAdminIdentity(context.Background(), Name, "new-owner"); !ok || g.Setup() != nil {
		t.Fatal("exchange identity not bound")
	}
}

// Without a claim, an unbound sub is refused even while setup is open.
func TestCallbackUnclaimedRefused(t *testing.T) {
	h, g, _, _ := setup(t, "drive-by")
	cb := get(h, "/admin/auth/callback?state=s1&code=x", cookie(get(h, "/admin/auth/start"), auth.StateCookie))
	if cb.Header().Get("Location") != "/admin/login?error=Sign-in+failed" || g.Setup() == nil {
		t.Fatalf("unclaimed: %s", cb.Header().Get("Location"))
	}
}

func TestNewNamesMissingSettings(t *testing.T) {
	_, err := New(auth.Env{Setting: func(string) string { return "" }})
	if err == nil {
		t.Fatal("unconfigured exchange accepted")
	}
	for _, want := range []string{"LOGBOOK_SIGNIN_ORIGIN", "LOGBOOK_SIGNIN_REDIRECT", "LOGBOOK_SIGNIN_EXCHANGE_URL", "LOGBOOK_SIGNIN_JWK", "LOGBOOK_SIGNIN_KID", "LOGBOOK_TOKEN_ISSUER"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error doesn't mention %s: %v", want, err)
		}
	}
}
