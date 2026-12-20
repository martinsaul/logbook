package passkey

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/descope/virtualwebauthn"

	"github.com/martinsaul/logbook/internal/auth"
	"github.com/martinsaul/logbook/internal/store"
)

const origin = "https://blog-admin.example.com"

var rp = virtualwebauthn.RelyingParty{ID: "blog-admin.example.com", Name: "Test blog", Origin: origin}

type rig struct {
	t    *testing.T
	st   *store.Store
	gate *auth.Gate
	h    http.Handler
	code string
}

func newRig(t *testing.T) *rig {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	conf := map[string]string{"LOGBOOK_ADMIN_URL": origin + "/"}
	p, err := New(auth.Env{Setting: func(n string) string { return conf[n] }, Store: st, SiteName: "Test blog"})
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "setup-code.txt")
	g, err := auth.NewGate(context.Background(), auth.GateConfig{Store: st, Providers: []auth.Provider{p}, SetupFile: file})
	if err != nil {
		t.Fatal(err)
	}
	code, _ := os.ReadFile(file)
	mux := http.NewServeMux()
	p.Routes(mux, g)
	return &rig{t: t, st: st, gate: g, h: mux, code: strings.TrimSpace(string(code))}
}

// browser keeps cookies, like the real one.
type browser struct {
	r    *rig
	jar  map[string]*http.Cookie
	csrf string
}

func (r *rig) browser() *browser { return &browser{r: r, jar: map[string]*http.Cookie{}} }

func (b *browser) keep(rec *httptest.ResponseRecorder) {
	for _, c := range rec.Result().Cookies() {
		if c.MaxAge < 0 {
			delete(b.jar, c.Name)
		} else {
			b.jar[c.Name] = c
		}
	}
}

func (b *browser) post(path, body string) (int, map[string]any) {
	req := httptest.NewRequest("POST", path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if b.csrf != "" {
		req.Header.Set("X-CSRF", b.csrf)
	}
	for _, c := range b.jar {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	b.r.h.ServeHTTP(rec, req)
	b.keep(rec)
	var out map[string]any
	json.Unmarshal(rec.Body.Bytes(), &out)
	if _, ok := out["publicKey"]; ok {
		out["raw"] = rec.Body.String()
	}
	return rec.Code, out
}

// claim enters the setup code in this browser.
func (b *browser) claim() {
	rec := httptest.NewRecorder()
	if err := b.r.gate.Redeem(rec, b.r.code); err != nil {
		b.r.t.Fatal(err)
	}
	b.keep(rec)
}

// signedIn reports whether the browser holds an admin session, picking up its CSRF token.
func (b *browser) signedIn() bool {
	req := httptest.NewRequest("GET", "/admin/", nil)
	for _, c := range b.jar {
		req.AddCookie(c)
	}
	id, csrf, ok := b.r.gate.Sessions().Get(req)
	b.csrf = csrf
	return ok && id.Provider == Name
}

// register runs a registration ceremony with a software authenticator.
func (b *browser) register(authn *virtualwebauthn.Authenticator, cred virtualwebauthn.Credential, label string) (int, map[string]any) {
	b.r.t.Helper()
	code, out := b.post("/admin/passkey/register/begin", `{"label":"`+label+`"}`)
	if code != http.StatusOK {
		return code, out
	}
	opts, err := virtualwebauthn.ParseAttestationOptions(out["raw"].(string))
	if err != nil {
		b.r.t.Fatal(err)
	}
	authn.Options.UserHandle = []byte(opts.UserID)
	return b.post("/admin/passkey/register/finish", virtualwebauthn.CreateAttestationResponse(rp, *authn, cred, *opts))
}

// login runs a discoverable login ceremony.
func (b *browser) login(authn virtualwebauthn.Authenticator, cred virtualwebauthn.Credential) (int, map[string]any) {
	b.r.t.Helper()
	code, out := b.post("/admin/passkey/login/begin", `{}`)
	if code != http.StatusOK {
		return code, out
	}
	if !strings.Contains(out["raw"].(string), `"userVerification":"required"`) {
		b.r.t.Fatalf("login doesn't require user verification: %s", out["raw"])
	}
	opts, err := virtualwebauthn.ParseAssertionOptions(out["raw"].(string))
	if err != nil {
		b.r.t.Fatal(err)
	}
	return b.post("/admin/passkey/login/finish", virtualwebauthn.CreateAssertionResponse(rp, authn, cred, *opts))
}

func TestClaimRegisterThenLogin(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	authn := virtualwebauthn.NewAuthenticator()
	cred := virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2)

	// Without the setup code (or a session), registration is refused.
	stranger := r.browser()
	if code, _ := stranger.register(&authn, cred, "Nope"); code != http.StatusForbidden {
		t.Fatalf("registration without a claim: %d", code)
	}

	owner := r.browser()
	owner.claim()
	code, out := owner.register(&authn, cred, "Laptop")
	if code != http.StatusOK || out["redirect"] != "/admin/" || !owner.signedIn() {
		t.Fatalf("claim registration: %d %v", code, out)
	}
	pks, _ := r.st.Passkeys(ctx, "")
	if len(pks) != 1 || pks[0].Label != "Laptop" {
		t.Fatalf("stored %+v", pks)
	}
	if ok, _ := r.st.IsAdminIdentity(ctx, Name, pks[0].UserHandle); !ok || r.gate.Setup() != nil {
		t.Fatal("passkey identity not bound as admin, or setup still open")
	}

	// A fresh browser signs in with the passkey, no username.
	authn.AddCredential(cred)
	b := r.browser()
	if code, out := b.login(authn, cred); code != http.StatusOK || out["redirect"] != "/admin/" || !b.signedIn() {
		t.Fatalf("login: %d %v", code, out)
	}
	if pks, _ := r.st.Passkeys(ctx, ""); pks[0].LastUsedAt == nil {
		t.Fatal("last use not recorded")
	}
	// The ceremony is single use.
	if code, _ := b.post("/admin/passkey/login/finish", "{}"); code != http.StatusBadRequest {
		t.Fatalf("finish without a ceremony: %d", code)
	}

	// The signed-in admin adds a second passkey under the same identity...
	cred2 := virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2)
	authn2 := virtualwebauthn.NewAuthenticator()
	if code, out := b.register(&authn2, cred2, "Phone"); code != http.StatusOK || !strings.HasPrefix(out["redirect"].(string), "/admin/passkeys") {
		t.Fatalf("admin registration: %d %v", code, out)
	}
	pks, _ = r.st.Passkeys(ctx, "")
	if len(pks) != 2 || pks[1].UserHandle != pks[0].UserHandle {
		t.Fatalf("second passkey %+v", pks)
	}
	authn2.AddCredential(cred2)
	if code, _ := r.browser().login(authn2, cred2); code != http.StatusOK {
		t.Fatalf("login with the second passkey: %d", code)
	}
	// ...but not without the CSRF token.
	b.csrf = "wrong"
	if code, _ := b.register(&authn2, virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2), "X"); code != http.StatusForbidden {
		t.Fatalf("registration without CSRF: %d", code)
	}
}

// User verification is enforced, and an unknown credential gets nowhere.
func TestLoginRefusals(t *testing.T) {
	r := newRig(t)
	authn := virtualwebauthn.NewAuthenticator()
	cred := virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2)
	owner := r.browser()
	owner.claim()
	if code, out := owner.register(&authn, cred, "Laptop"); code != http.StatusOK {
		t.Fatalf("register: %d %v", code, out)
	}
	authn.AddCredential(cred)

	noUV := authn
	noUV.Options.UserNotVerified = true
	if code, _ := r.browser().login(noUV, cred); code != http.StatusForbidden {
		t.Fatalf("login without user verification: %d", code)
	}
	other := virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2)
	if code, _ := r.browser().login(authn, other); code != http.StatusForbidden {
		t.Fatalf("unknown credential: %d", code)
	}
	if code, _ := r.browser().post("/admin/passkey/login/begin", ""); code != http.StatusOK {
		t.Fatalf("begin: %d", code)
	}
	req := httptest.NewRequest("POST", "/admin/passkey/login/begin", strings.NewReader("a=b"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	r.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("form post: %d", rec.Code)
	}
}

// Registering without user verification is refused too, and leaves no admin.
func TestRegisterNeedsUserVerification(t *testing.T) {
	r := newRig(t)
	authn := virtualwebauthn.NewAuthenticatorWithOptions(virtualwebauthn.AuthenticatorOptions{UserNotVerified: true})
	owner := r.browser()
	owner.claim()
	if code, _ := owner.register(&authn, virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2), "Key"); code != http.StatusBadRequest {
		t.Fatalf("registration without UV: %d", code)
	}
	if n, _ := r.st.AdminIdentityCount(context.Background()); n != 0 || r.gate.Setup() == nil {
		t.Fatal("unverified registration bound an admin")
	}
}

func TestConfig(t *testing.T) {
	for name, conf := range map[string]map[string]string{
		"no origin":      {},
		"http":           {"LOGBOOK_ADMIN_URL": "http://blog-admin.example.com"},
		"foreign rp id":  {"LOGBOOK_ADMIN_URL": origin, "LOGBOOK_PASSKEY_RP_ID": "example.org"},
		"partial suffix": {"LOGBOOK_ADMIN_URL": origin, "LOGBOOK_PASSKEY_RP_ID": "min.example.com"},
	} {
		if _, err := New(auth.Env{Setting: func(n string) string { return conf[n] }}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for name, conf := range map[string]map[string]string{
		"admin url":       {"LOGBOOK_ADMIN_URL": origin + "/admin"},
		"explicit origin": {"LOGBOOK_PASSKEY_ORIGIN": origin, "LOGBOOK_PASSKEY_RP_ID": "example.com"},
		"localhost":       {"LOGBOOK_PASSKEY_ORIGIN": "http://localhost:8081"},
	} {
		if _, err := New(auth.Env{Setting: func(n string) string { return conf[n] }}); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}
