// Package auth signs the site owner into the admin through an external sign-in
// service and verifies agents' bearer tokens on the draft API.
//
// The admin flow is an OIDC-like authorize -> callback (PKCE, state, nonce)
// against the sign-in service, followed by a code exchange at the token
// service, which returns a short-lived ES256 JWT verified under a pinned key.
package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// SignInConfig wires the redirect sign-in.
type SignInConfig struct {
	Origin           string // the sign-in service, e.g. https://auth.example.com (serves /authorize)
	ClientID         string // this site's client id at the sign-in service
	RedirectURI      string // exact, must be on the sign-in service's allowlist
	ExchangeURL      string // the token service's code-exchange endpoint
	CallerSecretFile string // bearer secret this site presents to the exchange endpoint
	SigninJWK        string // the token service's ES256 sign-in public key, pinned
	SigninKID        string // its RFC 7638 thumbprint
	Issuer           string // required "iss" of sign-in tokens
	Tenant           string // required "tnt" claim; empty = not checked
	TokenType        string // required JOSE "typ" header; empty = not checked
	AdminSub         string // the owner's sub; empty = refuse everyone, log the sub
}

const (
	audience = "logbook"
	txTTL    = 5 * time.Minute
)

type pendingTx struct {
	verifier, nonce string
	expires         time.Time
}

// SignInFlow runs the authorize -> callback -> token exchange flow.
type SignInFlow struct {
	cfg    SignInConfig
	key    *ecdsa.PublicKey
	http   *http.Client
	now    func() time.Time
	mu     sync.Mutex
	txs    map[string]pendingTx // state -> tx
	jtis   map[string]time.Time
	secret func() (string, error)
}

func NewSignInFlow(cfg SignInConfig) (*SignInFlow, error) {
	if cfg.Origin == "" || cfg.ClientID == "" || cfg.RedirectURI == "" || cfg.ExchangeURL == "" || cfg.Issuer == "" {
		return nil, errors.New("signin: origin, client id, redirect uri, exchange url and issuer are required")
	}
	if u, err := url.Parse(cfg.RedirectURI); err != nil || u.Scheme != "https" {
		return nil, errors.New("signin: redirect uri must be https")
	}
	key, err := pinKey(cfg.SigninJWK, cfg.SigninKID)
	if err != nil {
		return nil, err
	}
	z := &SignInFlow{cfg: cfg, key: key, http: &http.Client{Timeout: 10 * time.Second}, now: time.Now,
		txs: map[string]pendingTx{}, jtis: map[string]time.Time{}}
	z.secret = func() (string, error) {
		b, err := os.ReadFile(cfg.CallerSecretFile)
		return strings.TrimSpace(string(b)), err
	}
	if cfg.AdminSub == "" {
		slog.Warn("signin: LOGBOOK_ADMIN_SUB unset; every sign-in will be refused and its sub logged")
	}
	return z, nil
}

// Start returns the authorize URL and the state to bind to the browser.
func (z *SignInFlow) Start() (authorizeURL, state string) {
	verifier, state, nonce := randB64(32), randB64(24), randB64(24)
	sum := sha256.Sum256([]byte(verifier))
	z.mu.Lock()
	z.gc()
	z.txs[state] = pendingTx{verifier: verifier, nonce: nonce, expires: z.now().Add(txTTL)}
	z.mu.Unlock()
	q := url.Values{
		"client_id":             {z.cfg.ClientID},
		"redirect_uri":          {z.cfg.RedirectURI},
		"response_type":         {"code"},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(sum[:])},
		"code_challenge_method": {"S256"},
		"state":                 {state},
		"nonce":                 {nonce},
	}
	return z.cfg.Origin + "/authorize?" + q.Encode(), state
}

// Finish validates the callback, exchanges the code and returns the
// admin's sub. cookieState is the state bound to this browser by Start.
func (z *SignInFlow) Finish(ctx context.Context, q url.Values, cookieState string) (string, error) {
	if e := q.Get("error"); e != "" {
		return "", fmt.Errorf("authorize error %q", e)
	}
	if iss := q.Get("iss"); iss != "" && iss != z.cfg.Origin { // RFC 9207
		return "", fmt.Errorf("iss %q", iss)
	}
	state := q.Get("state")
	if state == "" || subtle.ConstantTimeCompare([]byte(state), []byte(cookieState)) != 1 {
		return "", errors.New("state mismatch")
	}
	z.mu.Lock()
	tx, ok := z.txs[state]
	delete(z.txs, state) // single use either way
	z.mu.Unlock()
	if !ok || z.now().After(tx.expires) {
		return "", errors.New("unknown or expired state")
	}
	code := q.Get("code")
	if code == "" || len(code) > 512 {
		return "", errors.New("bad code")
	}
	token, err := z.exchange(ctx, code, tx.verifier)
	if err != nil {
		return "", err
	}
	sub, err := z.verify(token, tx.nonce)
	if err != nil {
		return "", err
	}
	if z.cfg.AdminSub == "" {
		slog.Warn("signin: unbound sign-in refused; set LOGBOOK_ADMIN_SUB if this was you", "sub", sub)
		return "", errors.New("admin sub not configured")
	}
	if subtle.ConstantTimeCompare([]byte(sub), []byte(z.cfg.AdminSub)) != 1 {
		slog.Warn("signin: sign-in by non-admin sub refused", "sub", sub)
		return "", errors.New("not the admin")
	}
	return sub, nil
}

func (z *SignInFlow) exchange(ctx context.Context, code, verifier string) (string, error) {
	secret, err := z.secret()
	if err != nil || secret == "" {
		return "", fmt.Errorf("caller secret unavailable: %v", err)
	}
	body, _ := json.Marshal(map[string]string{"code": code, "code_verifier": verifier, "redirect_uri": z.cfg.RedirectURI})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, z.cfg.ExchangeURL, strings.NewReader(string(body)))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+secret)
	resp, err := z.http.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("token exchange status %d", resp.StatusCode)
	}
	var out struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || out.Token == "" {
		return "", errors.New("token exchange: no token")
	}
	return out.Token, nil
}

// verify checks the 60 s ES256 sign-in token under the pinned key.
func (z *SignInFlow) verify(token, nonce string) (string, error) {
	now := z.now()
	p := jwt.NewParser(jwt.WithValidMethods([]string{"ES256"}), jwt.WithIssuer(z.cfg.Issuer),
		jwt.WithExpirationRequired(), jwt.WithIssuedAt(), jwt.WithTimeFunc(func() time.Time { return now }))
	mc := jwt.MapClaims{}
	_, err := p.ParseWithClaims(token, mc, func(t *jwt.Token) (any, error) {
		if typ, _ := t.Header["typ"].(string); z.cfg.TokenType != "" && typ != z.cfg.TokenType {
			return nil, fmt.Errorf("typ %q", typ)
		}
		if kid, _ := t.Header["kid"].(string); kid != z.cfg.SigninKID {
			return nil, fmt.Errorf("kid %q not pinned", kid)
		}
		return z.key, nil
	})
	if err != nil {
		return "", err
	}
	if aud, ok := mc["aud"].(string); !ok || aud != audience {
		return "", fmt.Errorf("aud %v", mc["aud"])
	}
	if azp, _ := mc["azp"].(string); azp != z.cfg.ClientID {
		return "", fmt.Errorf("azp %q", azp)
	}
	if n, _ := mc["nonce"].(string); subtle.ConstantTimeCompare([]byte(n), []byte(nonce)) != 1 {
		return "", errors.New("nonce mismatch")
	}
	if !hasString(mc["amr"], "webauthn") {
		return "", errors.New("amr lacks webauthn")
	}
	if tnt, _ := mc["tnt"].(string); z.cfg.Tenant != "" && tnt != z.cfg.Tenant {
		return "", fmt.Errorf("tnt %q", tnt)
	}
	iat, _ := mc["iat"].(float64)
	exp, _ := mc["exp"].(float64)
	if iat == 0 || exp-iat > 60 {
		return "", errors.New("lifetime")
	}
	sub, _ := mc["sub"].(string)
	jti, _ := mc["jti"].(string)
	if sub == "" || jti == "" {
		return "", errors.New("sub/jti missing")
	}
	z.mu.Lock()
	defer z.mu.Unlock()
	if _, dup := z.jtis[jti]; dup {
		return "", errors.New("jti replay")
	}
	z.jtis[jti] = time.Unix(int64(exp), 0)
	return sub, nil
}

func (z *SignInFlow) gc() {
	now := z.now()
	for k, t := range z.txs {
		if now.After(t.expires) {
			delete(z.txs, k)
		}
	}
	for k, e := range z.jtis {
		if now.After(e) {
			delete(z.jtis, k)
		}
	}
	if len(z.txs) > 1000 { // cap pending flows; an attacker can't grow memory unbounded
		for k := range z.txs {
			delete(z.txs, k)
			break
		}
	}
}

func pinKey(jwkJSON, kid string) (*ecdsa.PublicKey, error) {
	var k struct{ Kty, Crv, X, Y string }
	if err := json.Unmarshal([]byte(jwkJSON), &k); err != nil {
		return nil, fmt.Errorf("signin jwk: %w", err)
	}
	if k.Kty != "EC" || k.Crv != "P-256" {
		return nil, errors.New("signin jwk must be EC P-256")
	}
	canon := fmt.Sprintf(`{"crv":%q,"kty":%q,"x":%q,"y":%q}`, k.Crv, k.Kty, k.X, k.Y)
	sum := sha256.Sum256([]byte(canon))
	if tp := base64.RawURLEncoding.EncodeToString(sum[:]); tp != kid {
		return nil, fmt.Errorf("signin kid %q is not the jwk thumbprint %q", kid, tp)
	}
	xb, err1 := base64.RawURLEncoding.DecodeString(k.X)
	yb, err2 := base64.RawURLEncoding.DecodeString(k.Y)
	if err1 != nil || err2 != nil || len(xb) != 32 || len(yb) != 32 {
		return nil, errors.New("signin jwk coordinates invalid")
	}
	pub := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(xb), Y: new(big.Int).SetBytes(yb)}
	if !pub.Curve.IsOnCurve(pub.X, pub.Y) {
		return nil, errors.New("signin jwk not on curve")
	}
	return pub, nil
}

func hasString(v any, want string) bool {
	list, _ := v.([]any)
	for _, x := range list {
		if s, _ := x.(string); s == want {
			return true
		}
	}
	return false
}

func randB64(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}
