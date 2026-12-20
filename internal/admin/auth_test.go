package admin

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/martinsaul/logbook/internal/auth"
	"github.com/martinsaul/logbook/internal/auth/exchange"
	"github.com/martinsaul/logbook/internal/auth/passkey"
	"github.com/martinsaul/logbook/internal/store"
)

type stubFlow struct{}

func (stubFlow) Start() (string, string) { return "https://auth.example.com/authorize", "s1" }
func (stubFlow) Finish(context.Context, url.Values, string) (string, error) {
	return "sub", nil
}

// authServer builds the admin with the named providers enabled.
func authServer(t *testing.T, names ...string) (*Server, *store.Store, string) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	var providers []auth.Provider
	for _, n := range names {
		switch n {
		case "passkey":
			conf := map[string]string{"LOGBOOK_ADMIN_URL": "https://blog-admin.example.com"}
			p, err := passkey.New(auth.Env{Setting: func(k string) string { return conf[k] }, Store: st})
			if err != nil {
				t.Fatal(err)
			}
			providers = append(providers, p)
		case "exchange":
			providers = append(providers, exchange.NewWithFlow(stubFlow{}, "https://auth.example.com"))
		}
	}
	file := filepath.Join(dir, "setup-code.txt")
	g, err := auth.NewGate(context.Background(), auth.GateConfig{Store: st, Providers: providers, SetupFile: file})
	if err != nil {
		t.Fatal(err)
	}
	return New(st, g, dir, nil), st, file
}

func serve(h http.Handler, method, path string, form url.Values, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	var req *http.Request
	if form != nil {
		req = httptest.NewRequest(method, path, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else {
		req = httptest.NewRequest(method, path, nil)
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestSetupPages(t *testing.T) {
	s, _, file := authServer(t, "passkey", "exchange")
	h := s.Handler()
	login := serve(h, "GET", "/admin/login", nil)
	if !strings.Contains(login.Body.String(), `href="/admin/setup"`) {
		t.Fatal("login page doesn't offer setup")
	}
	form := serve(h, "GET", "/admin/setup", nil)
	if form.Code != 200 || !strings.Contains(form.Body.String(), `name="code"`) || !strings.Contains(form.Body.String(), file) {
		t.Fatalf("setup form: %d", form.Code)
	}
	code, _ := os.ReadFile(file)
	if strings.Contains(form.Body.String(), strings.TrimSpace(string(code))) {
		t.Fatal("setup page shows the code")
	}
	if r := serve(h, "POST", "/admin/setup", url.Values{"code": {"WRONG"}}); r.Code != http.StatusBadRequest {
		t.Fatalf("wrong code: %d", r.Code)
	}
	ok := serve(h, "POST", "/admin/setup", url.Values{"code": {string(code)}})
	var claim *http.Cookie
	for _, c := range ok.Result().Cookies() {
		if c.Name == auth.SetupCookie {
			claim = c
		}
	}
	if ok.Code != http.StatusSeeOther || claim == nil {
		t.Fatalf("right code: %d", ok.Code)
	}
	page := serve(h, "GET", "/admin/setup", nil, claim).Body.String()
	for _, want := range []string{`data-endpoint="/admin/passkey/register"`, "Create a passkey",
		`<script src="/admin/static/passkey.js" defer></script>`, `href="/admin/auth/start"`} {
		if !strings.Contains(page, want) {
			t.Errorf("claimed setup page lacks %s", want)
		}
	}
	// The admin CSP still allows only same-origin scripts, and the page has no inline script.
	if csp := login.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'self';") {
		t.Errorf("csp %q", csp)
	}
	if strings.Contains(page, "<script>") {
		t.Error("inline script on the setup page")
	}
}

func TestSetupWrongCodeLimit(t *testing.T) {
	s, _, file := authServer(t, "passkey")
	h := s.Handler()
	for i := 0; i < 5; i++ {
		serve(h, "POST", "/admin/setup", url.Values{"code": {"WRONG"}})
	}
	code, _ := os.ReadFile(file)
	if r := serve(h, "POST", "/admin/setup", url.Values{"code": {string(code)}}); r.Code != http.StatusTooManyRequests {
		t.Fatalf("sixth try: %d", r.Code)
	}
}

// Once an admin exists, setup is gone and the login page offers the providers.
func TestSetupClosedOnceBound(t *testing.T) {
	_, st, file := authServer(t, "passkey")
	if err := st.ClaimAdmin(context.Background(), "passkey", "handle", "Laptop"); err != nil {
		t.Fatal(err)
	}
	g, _ := auth.NewGate(context.Background(), auth.GateConfig{Store: st, SetupFile: file})
	h := New(st, g, t.TempDir(), nil).Handler()
	if r := serve(h, "GET", "/admin/setup", nil); r.Code != http.StatusNotFound {
		t.Fatalf("setup page: %d", r.Code)
	}
	if r := serve(h, "POST", "/admin/setup", url.Values{"code": {"X"}}); r.Code != http.StatusNotFound {
		t.Fatalf("setup post: %d", r.Code)
	}
}

func signIn(s *Server) (*http.Cookie, string) {
	rec := httptest.NewRecorder()
	s.sessions.Create(rec, auth.Identity{Provider: "passkey", Subject: "handle"})
	c := rec.Result().Cookies()[0]
	req := httptest.NewRequest("GET", "/", nil)
	req.AddCookie(c)
	_, csrf, _ := s.sessions.Get(req)
	return c, csrf
}

func TestDisabledProviderRoutes404(t *testing.T) {
	zs, _, _ := authServer(t, "exchange")
	h := zs.Handler()
	session, _ := signIn(zs)
	for _, path := range []string{"/admin/passkey/login/begin", "/admin/passkey/register/begin"} {
		if r := serve(h, "POST", path, nil); r.Code != http.StatusNotFound {
			t.Errorf("exchange only: POST %s = %d", path, r.Code)
		}
	}
	if r := serve(h, "GET", "/admin/passkeys", nil, session); r.Code != http.StatusNotFound {
		t.Errorf("exchange only: passkeys page = %d", r.Code)
	}
	if r := serve(h, "GET", "/admin/auth/start", nil); r.Code != http.StatusFound {
		t.Errorf("exchange only: start = %d", r.Code)
	}
	if strings.Contains(serve(h, "GET", "/admin/", nil, session).Body.String(), `href="/admin/passkeys"`) {
		t.Error("passkeys nav shown with passkeys off")
	}

	ps, _, _ := authServer(t, "passkey")
	h = ps.Handler()
	for _, path := range []string{"/admin/auth/start", "/admin/auth/callback"} {
		if r := serve(h, "GET", path, nil); r.Code != http.StatusNotFound {
			t.Errorf("passkey only: GET %s = %d", path, r.Code)
		}
	}
}

func TestPasskeysPageCantRemoveLast(t *testing.T) {
	s, st, _ := authServer(t, "passkey")
	ctx := context.Background()
	a := &store.Passkey{CredentialID: []byte("cred-a"), UserHandle: "handle", PublicKey: []byte("k"), Label: "Laptop"}
	b := &store.Passkey{CredentialID: []byte("cred-b"), UserHandle: "handle", PublicKey: []byte("k"), Label: "Phone"}
	st.AddPasskey(ctx, a)
	st.AddPasskey(ctx, b)
	h := s.Handler()
	session, csrf := signIn(s)
	page := serve(h, "GET", "/admin/passkeys", nil, session).Body.String()
	if !strings.Contains(page, "Laptop") || !strings.Contains(page, "Phone") || !strings.Contains(page, `data-endpoint="/admin/passkey/register"`) {
		t.Fatal("passkeys page lacks the list or the add button")
	}
	path := func(p *store.Passkey) string { return "/admin/passkeys/" + strconv.FormatInt(p.ID, 10) }
	if r := serve(h, "POST", path(a), url.Values{"action": {"remove"}}, session); r.Code != http.StatusForbidden {
		t.Fatalf("remove without csrf: %d", r.Code)
	}
	if r := serve(h, "POST", path(a), url.Values{"action": {"remove"}, "csrf": {csrf}}, session); r.Header().Get("Location") != "/admin/passkeys?flash=Removed" {
		t.Fatalf("remove: %d %s", r.Code, r.Header().Get("Location"))
	}
	r := serve(h, "POST", path(b), url.Values{"action": {"remove"}, "csrf": {csrf}}, session)
	if !strings.Contains(r.Header().Get("Location"), "error=") {
		t.Fatalf("removing the last: %s", r.Header().Get("Location"))
	}
	if left, _ := st.Passkeys(ctx, ""); len(left) != 1 || left[0].Label != "Phone" {
		t.Fatalf("left %+v", left)
	}
}
