package auth

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestAgentVerifierAudiences(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{"kty": "RSA", "kid": "k1",
			"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes())}}})
	}))
	defer jwks.Close()
	v := NewAgentVerifier(jwks.URL, "test-issuer", "test-tenant")
	sign := func(c jwt.MapClaims) string {
		base := jwt.MapClaims{"iss": "test-issuer", "sub": "agent-uuid", "name": "Ada", "tnt": "test-tenant", "exp": time.Now().Add(time.Minute).Unix()}
		for k, val := range c {
			base[k] = val
		}
		tok := jwt.NewWithClaims(jwt.SigningMethodRS256, base)
		tok.Header["kid"] = "k1"
		s, _ := tok.SignedString(key)
		return s
	}
	if a, err := v.Verify(sign(jwt.MapClaims{"aud": "logbook-agent"})); err != nil || a.ID != "agent-uuid" || a.Name != "Ada" {
		t.Fatalf("valid token: %v %v", a, err)
	}
	for name, c := range map[string]jwt.MapClaims{
		"admin aud":     {"aud": "logbook"},
		"both auds":     {"aud": []string{"logbook-agent", "logbook"}},
		"other service": {"aud": "other-service"},
		"other tenant":  {"aud": "logbook-agent", "tnt": "other-tenant"},
		"wrong issuer":  {"aud": "logbook-agent", "iss": "evil"},
		"expired":       {"aud": "logbook-agent", "exp": time.Now().Add(-time.Minute).Unix()},
		"no sub":        {"aud": "logbook-agent", "sub": ""},
	} {
		if _, err := v.Verify(sign(c)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestAgentVerifierTenantOptional(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{"kty": "RSA", "kid": "k1",
			"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes())}}})
	}))
	defer jwks.Close()
	v := NewAgentVerifier(jwks.URL, "test-issuer", "")
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{"iss": "test-issuer", "sub": "agent-uuid",
		"aud": "logbook-agent", "exp": time.Now().Add(time.Minute).Unix()})
	tok.Header["kid"] = "k1"
	s, _ := tok.SignedString(key)
	if _, err := v.Verify(s); err != nil {
		t.Fatalf("no tenant configured, token without tnt: %v", err)
	}
}
