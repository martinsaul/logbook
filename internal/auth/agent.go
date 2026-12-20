package auth

import (
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// Agent is a verified caller of the draft API.
type Agent struct {
	ID   string // stable agent UUID from sub
	Name string // display name at token time
}

// AgentAudience is the agent drafting audience. It is deliberately
// distinct from the admin sign-in audience, so neither token fits the other's routes.
const AgentAudience = "logbook-agent"

// AgentVerifier checks the token service's RS256 agent tokens
// (aud=logbook-agent) against its JWKS.
type AgentVerifier struct {
	jwksURL string
	tenant  string
	client  *http.Client
	parser  *jwt.Parser

	mu        sync.RWMutex
	keys      map[string]*rsa.PublicKey
	lastFetch time.Time
}

// NewAgentVerifier verifies tokens issued by issuer under the keys at jwksURL.
// A non-empty tenant must match the token's "tnt" claim.
func NewAgentVerifier(jwksURL, issuer, tenant string) *AgentVerifier {
	return &AgentVerifier{
		jwksURL: jwksURL,
		tenant:  tenant,
		client:  &http.Client{Timeout: 5 * time.Second},
		parser: jwt.NewParser(jwt.WithValidMethods([]string{"RS256"}), jwt.WithIssuer(issuer),
			jwt.WithAudience(AgentAudience), jwt.WithExpirationRequired()),
		keys: map[string]*rsa.PublicKey{},
	}
}

func (v *AgentVerifier) Verify(token string) (*Agent, error) {
	mc := jwt.MapClaims{}
	if _, err := v.parser.ParseWithClaims(token, mc, v.keyfunc); err != nil {
		return nil, err
	}
	auds, _ := mc.GetAudience()
	for _, aud := range auds {
		if aud == audience { // an admin sign-in audience never authenticates an agent
			return nil, errors.New("admin audience on agent route")
		}
	}
	if tnt, _ := mc["tnt"].(string); v.tenant != "" && tnt != v.tenant {
		return nil, fmt.Errorf("tnt %q", tnt)
	}
	a := &Agent{}
	a.ID, _ = mc["sub"].(string)
	a.Name, _ = mc["name"].(string)
	if a.ID == "" {
		return nil, errors.New("sub missing")
	}
	if a.Name == "" {
		a.Name = a.ID
	}
	return a, nil
}

func (v *AgentVerifier) keyfunc(t *jwt.Token) (any, error) {
	kid, _ := t.Header["kid"].(string)
	if kid == "" {
		return nil, errors.New("kid missing")
	}
	if k := v.lookup(kid); k != nil {
		return k, nil
	}
	if err := v.refresh(); err != nil {
		return nil, err
	}
	if k := v.lookup(kid); k != nil {
		return k, nil
	}
	return nil, fmt.Errorf("unknown kid %q", kid)
}

func (v *AgentVerifier) lookup(kid string) *rsa.PublicKey {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.keys[kid]
}

func (v *AgentVerifier) refresh() error {
	v.mu.RLock()
	recent := len(v.keys) > 0 && time.Since(v.lastFetch) < 10*time.Second
	v.mu.RUnlock()
	if recent {
		return nil
	}
	resp, err := v.client.Get(v.jwksURL)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("jwks status %d", resp.StatusCode)
	}
	var doc struct {
		Keys []struct{ Kty, Kid, N, E string } `json:"keys"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		return err
	}
	keys := map[string]*rsa.PublicKey{}
	for _, k := range doc.Keys {
		if k.Kty != "RSA" || k.Kid == "" {
			continue
		}
		nb, err1 := base64.RawURLEncoding.DecodeString(k.N)
		eb, err2 := base64.RawURLEncoding.DecodeString(k.E)
		if err1 != nil || err2 != nil {
			continue
		}
		keys[k.Kid] = &rsa.PublicKey{N: new(big.Int).SetBytes(nb), E: int(new(big.Int).SetBytes(eb).Int64())}
	}
	if len(keys) == 0 {
		return errors.New("jwks has no RSA keys")
	}
	v.mu.Lock()
	v.keys, v.lastFetch = keys, time.Now()
	v.mu.Unlock()
	return nil
}
