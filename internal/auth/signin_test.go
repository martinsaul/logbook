package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// Neutral protocol values for the fake token service.
const (
	testIssuer    = "test-issuer"
	testTenant    = "test-tenant"
	testTokenType = "test-signin+jwt"
)

type rig struct {
	z         *SignInFlow
	key       *ecdsa.PrivateKey
	kid       string
	claims    func(nonce string) jwt.MapClaims // what the fake token service issues
	gotReq    map[string]string
	gotAuth   string
	lastNonce *string
}

func newRig(t *testing.T, adminSub string) *rig {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	b64 := func(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
	x, y := make([]byte, 32), make([]byte, 32)
	key.X.FillBytes(x)
	key.Y.FillBytes(y)
	jwk := fmt.Sprintf(`{"kty":"EC","crv":"P-256","x":%q,"y":%q}`, b64(x), b64(y))
	sum := sha256.Sum256([]byte(fmt.Sprintf(`{"crv":"P-256","kty":"EC","x":%q,"y":%q}`, b64(x), b64(y))))
	r := &rig{key: key, kid: b64(sum[:])}
	r.claims = func(nonce string) jwt.MapClaims {
		now := time.Now().Unix()
		return jwt.MapClaims{"iss": testIssuer, "aud": "logbook", "azp": "logbook-admin", "sub": "owner-sub",
			"tnt": testTenant, "nonce": nonce, "amr": []string{"webauthn"}, "jti": randB64(8), "iat": now, "exp": now + 60}
	}
	var lastNonce string
	tokensvc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.gotAuth = req.Header.Get("Authorization")
		json.NewDecoder(req.Body).Decode(&r.gotReq)
		tok := jwt.NewWithClaims(jwt.SigningMethodES256, r.claims(lastNonce))
		tok.Header["typ"] = testTokenType
		tok.Header["kid"] = r.kid
		s, _ := tok.SignedString(key)
		json.NewEncoder(w).Encode(map[string]any{"token": s, "kid": r.kid, "expires_at": 0})
	}))
	t.Cleanup(tokensvc.Close)
	secret := filepath.Join(t.TempDir(), "secret")
	os.WriteFile(secret, []byte("caller-secret\n"), 0o600)
	z, err := NewSignInFlow(SignInConfig{Origin: "https://auth.example", ClientID: "logbook-admin",
		RedirectURI: "https://blog.example/admin/auth/callback", ExchangeURL: tokensvc.URL + "/signin/exchange", CallerSecretFile: secret,
		SigninJWK: jwk, SigninKID: r.kid, Issuer: testIssuer, Tenant: testTenant, TokenType: testTokenType, AdminSub: adminSub})
	if err != nil {
		t.Fatal(err)
	}
	r.z = z
	r.z.http = tokensvc.Client()
	r.lastNonce = &lastNonce
	return r
}

// start begins a flow and lets the fake token service echo its nonce, as a real one would.
func (r *rig) start() (string, string) {
	authz, state := r.z.Start()
	r.z.mu.Lock()
	*r.lastNonce = r.z.txs[state].nonce
	r.z.mu.Unlock()
	return authz, state
}

func callback(t *testing.T, authorize string, extra url.Values) (url.Values, string) {
	t.Helper()
	u, _ := url.Parse(authorize)
	q := u.Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("client_id") != "logbook-admin" {
		t.Fatalf("authorize params %v", q)
	}
	cb := url.Values{"code": {"abc123"}, "state": {q.Get("state")}, "iss": {"https://auth.example"}}
	for k, v := range extra {
		cb[k] = v
	}
	return cb, q.Get("state")
}

func TestSignInHappyPath(t *testing.T) {
	r := newRig(t, "owner-sub")
	authz, state := r.start()
	cb, _ := callback(t, authz, nil)
	sub, err := r.z.Finish(context.Background(), cb, state)
	if err != nil || sub != "owner-sub" {
		t.Fatalf("sub=%q err=%v", sub, err)
	}
	if r.gotAuth != "Bearer caller-secret" || r.gotReq["code"] != "abc123" || r.gotReq["redirect_uri"] != "https://blog.example/admin/auth/callback" {
		t.Fatalf("exchange request %v %q", r.gotReq, r.gotAuth)
	}
	// PKCE verifier must hash to the challenge we sent.
	u, _ := url.Parse(authz)
	sum := sha256.Sum256([]byte(r.gotReq["code_verifier"]))
	if base64.RawURLEncoding.EncodeToString(sum[:]) != u.Query().Get("code_challenge") {
		t.Fatal("verifier does not match challenge")
	}
	// The state is single-use.
	if _, err := r.z.Finish(context.Background(), cb, state); err == nil {
		t.Fatal("state replay accepted")
	}
}

func TestSignInRefusals(t *testing.T) {
	cases := map[string]struct {
		adminSub string
		mutate   func(c jwt.MapClaims)
		cb       url.Values
		cookie   string
	}{
		"unbound admin":   {adminSub: ""},
		"other sub":       {adminSub: "someone-else"},
		"wrong aud":       {adminSub: "owner-sub", mutate: func(c jwt.MapClaims) { c["aud"] = "other-service" }},
		"aud array":       {adminSub: "owner-sub", mutate: func(c jwt.MapClaims) { c["aud"] = []string{"logbook"} }},
		"wrong azp":       {adminSub: "owner-sub", mutate: func(c jwt.MapClaims) { c["azp"] = "other-client" }},
		"wrong nonce":     {adminSub: "owner-sub", mutate: func(c jwt.MapClaims) { c["nonce"] = "nope" }},
		"no webauthn":     {adminSub: "owner-sub", mutate: func(c jwt.MapClaims) { c["amr"] = []string{"pwd"} }},
		"other tenant":    {adminSub: "owner-sub", mutate: func(c jwt.MapClaims) { c["tnt"] = "other-tenant" }},
		"long lifetime":   {adminSub: "owner-sub", mutate: func(c jwt.MapClaims) { c["exp"] = c["iat"].(int64) + 3600 }},
		"expired":         {adminSub: "owner-sub", mutate: func(c jwt.MapClaims) { c["iat"], c["exp"] = int64(1), int64(61) }},
		"wrong iss param": {adminSub: "owner-sub", cb: url.Values{"iss": {"https://evil.example"}}},
		"error param":     {adminSub: "owner-sub", cb: url.Values{"error": {"access_denied"}}},
		"cookie mismatch": {adminSub: "owner-sub", cookie: "other"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, c.adminSub)
			if c.mutate != nil {
				base := r.claims
				r.claims = func(n string) jwt.MapClaims { m := base(n); c.mutate(m); return m }
			}
			authz, state := r.start()
			cb, _ := callback(t, authz, c.cb)
			if c.cookie != "" {
				state = c.cookie
			}
			if sub, err := r.z.Finish(context.Background(), cb, state); err == nil {
				t.Fatalf("accepted, sub=%q", sub)
			}
		})
	}
}

func TestSignInJTIReplay(t *testing.T) {
	r := newRig(t, "owner-sub")
	base := r.claims
	r.claims = func(n string) jwt.MapClaims { m := base(n); m["jti"] = "fixed"; return m }
	for i, want := range []bool{true, false} {
		authz, state := r.start()
		cb, _ := callback(t, authz, nil)
		_, err := r.z.Finish(context.Background(), cb, state)
		if (err == nil) != want {
			t.Fatalf("attempt %d: err=%v", i, err)
		}
	}
}

func TestPinRejectsWrongKID(t *testing.T) {
	if _, err := pinKey(`{"kty":"EC","crv":"P-256","x":"AAAA","y":"AAAA"}`, "nope"); err == nil {
		t.Fatal("accepted bad pin")
	}
}
