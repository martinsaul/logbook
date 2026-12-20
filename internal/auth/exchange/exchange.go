// Package exchange is the external sign-in provider: the owner signs in at a
// separate sign-in service (auth.SignInFlow), and the verified subject is
// handed to the common identity layer. Enable it with
// LOGBOOK_AUTH_PROVIDERS=exchange.
package exchange

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/martinsaul/logbook/internal/auth"
)

// Name is the provider's config name, and the provider of its identities
// (LOGBOOK_ADMIN_SUB pins one of them).
const Name = "exchange"

func init() { auth.Register(Name, New) }

// Flow is the sign-in flow; *auth.SignInFlow in production.
type Flow interface {
	Start() (authorizeURL, state string)
	Finish(ctx context.Context, q url.Values, cookieState string) (sub string, err error)
}

// Provider runs the sign-in flow on /admin/auth/start and /admin/auth/callback
// (the callback URL is on the sign-in service's allowlist: don't move it).
type Provider struct {
	flow   Flow
	origin string // the sign-in service, for the button and the admin CSP
	mu     sync.Mutex
	claims map[string]claim // state -> the setup claim the flow started under
}

type claim struct {
	ticket  string
	expires time.Time
}

// ConfigFrom reads the sign-in settings. Renamed variables still accept their
// old names through setting.
func ConfigFrom(setting func(string) string) auth.SignInConfig {
	return auth.SignInConfig{
		Origin:           strings.TrimRight(setting("LOGBOOK_SIGNIN_ORIGIN"), "/"),
		ClientID:         cmpOr(setting("LOGBOOK_SIGNIN_CLIENT"), "logbook-admin"),
		RedirectURI:      setting("LOGBOOK_SIGNIN_REDIRECT"),
		ExchangeURL:      setting("LOGBOOK_SIGNIN_EXCHANGE_URL"),
		CallerSecretFile: cmpOr(setting("LOGBOOK_SIGNIN_CALLER_SECRET_FILE"), "/run/secrets/logbook-signin-caller"),
		SigninJWK:        setting("LOGBOOK_SIGNIN_JWK"),
		SigninKID:        setting("LOGBOOK_SIGNIN_KID"),
		Issuer:           setting("LOGBOOK_TOKEN_ISSUER"),
		Tenant:           setting("LOGBOOK_TOKEN_TENANT"),
		TokenType:        setting("LOGBOOK_SIGNIN_TOKEN_TYPE"),
	}
}

// New builds the provider from the environment, naming any missing settings.
func New(env auth.Env) (auth.Provider, error) {
	cfg := ConfigFrom(env.Setting)
	var missing []string
	for _, v := range []struct{ name, val string }{
		{"LOGBOOK_SIGNIN_ORIGIN", cfg.Origin},
		{"LOGBOOK_SIGNIN_REDIRECT", cfg.RedirectURI},
		{"LOGBOOK_SIGNIN_EXCHANGE_URL", cfg.ExchangeURL},
		{"LOGBOOK_SIGNIN_JWK", cfg.SigninJWK},
		{"LOGBOOK_SIGNIN_KID", cfg.SigninKID},
		{"LOGBOOK_TOKEN_ISSUER", cfg.Issuer},
	} {
		if v.val == "" {
			missing = append(missing, v.name)
		}
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("external sign-in is not configured; set %s", strings.Join(missing, ", "))
	}
	if cfg.TokenType == "" {
		slog.Warn("LOGBOOK_SIGNIN_TOKEN_TYPE unset: the typ header of sign-in tokens is not checked")
	}
	f, err := auth.NewSignInFlow(cfg)
	if err != nil {
		return nil, err
	}
	return NewWithFlow(f, cfg.Origin), nil
}

// NewWithFlow wraps a flow; origin is the sign-in service's.
func NewWithFlow(f Flow, origin string) *Provider {
	return &Provider{flow: f, origin: origin, claims: map[string]claim{}}
}

func (p *Provider) Name() string { return Name }

func (p *Provider) Label() string {
	if u, err := url.Parse(p.origin); err == nil && u.Host != "" {
		return "Sign in with " + u.Host
	}
	return "Sign in"
}

func (p *Provider) Button(enroll bool) auth.Button {
	return auth.Button{Label: p.Label(), Href: "/admin/auth/start"}
}

// Origin is the sign-in service, which the admin CSP must allow.
func (p *Provider) Origin() string { return p.origin }

func (p *Provider) Routes(mux *http.ServeMux, done auth.Completer) {
	mux.HandleFunc("GET /admin/auth/start", func(w http.ResponseWriter, r *http.Request) {
		u, state := p.flow.Start()
		// The trip through the sign-in service is cross-site, so the Strict
		// claim cookie won't come back with the callback: hold it here.
		if t := done.Claim(r); t != "" {
			p.hold(state, t)
		}
		http.SetCookie(w, &http.Cookie{Name: auth.StateCookie, Value: state, Path: "/", HttpOnly: true,
			Secure: true, SameSite: http.SameSiteLaxMode, MaxAge: 300}) // Lax: it must survive the top-level redirect back
		http.Redirect(w, r, u, http.StatusFound)
	})
	mux.HandleFunc("GET /admin/auth/callback", func(w http.ResponseWriter, r *http.Request) {
		c, _ := r.Cookie(auth.StateCookie)
		http.SetCookie(w, &http.Cookie{Name: auth.StateCookie, Value: "", Path: "/", HttpOnly: true, Secure: true, MaxAge: -1})
		state := ""
		if c != nil {
			state = c.Value
		}
		sub, err := p.flow.Finish(r.Context(), r.URL.Query(), state)
		if err == nil {
			id := auth.Identity{Provider: Name, Subject: sub, Label: strings.TrimPrefix(p.Label(), "Sign in with ")}
			err = done.Complete(w, r, id, p.take(state))
		}
		if err != nil {
			if !errors.Is(err, auth.ErrRefused) {
				slog.Warn("admin sign-in failed", "provider", Name, "err", err)
			}
			http.Redirect(w, r, "/admin/login?error=Sign-in+failed", http.StatusFound)
			return
		}
		http.Redirect(w, r, "/admin/", http.StatusFound)
	})
}

const claimHold = 5 * time.Minute // as long as the flow's own state lives

func (p *Provider) hold(state, ticket string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	for k, c := range p.claims {
		if now.After(c.expires) {
			delete(p.claims, k)
		}
	}
	if len(p.claims) < 100 {
		p.claims[state] = claim{ticket: ticket, expires: now.Add(claimHold)}
	}
}

func (p *Provider) take(state string) string {
	if state == "" {
		return ""
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	c, ok := p.claims[state]
	delete(p.claims, state)
	if !ok || time.Now().After(c.expires) {
		return ""
	}
	return c.ticket
}

func cmpOr(v, def string) string {
	if v != "" {
		return v
	}
	return def
}
