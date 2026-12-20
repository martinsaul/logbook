package auth

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"

	"github.com/martinsaul/logbook/internal/store"
)

// ErrRefused is a sign-in by an identity that isn't the admin.
var ErrRefused = errors.New("not the admin")

// GateConfig wires the common identity layer.
type GateConfig struct {
	Store     *store.Store
	Providers []Provider
	// Pinned identities are the admin without a stored binding: the exchange
	// subject in LOGBOOK_ADMIN_SUB, the loopback dev sign-in.
	Pinned []Identity
	// SetupFile receives the first-run setup code; "" = never generate one.
	SetupFile string
}

// Gate is the common identity layer. Providers only authenticate; the Gate
// decides who the admin is (a pinned identity, or one bound in the store, the
// first of them through the setup code) and owns the sessions.
type Gate struct {
	st        *store.Store
	providers []Provider
	pinned    []Identity
	sessions  *Sessions
	setup     *Setup // nil when an admin existed at startup
}

// NewGate opens the gate. With no admin bound or pinned, it writes a new setup
// code to SetupFile; otherwise it deletes any stale one.
func NewGate(ctx context.Context, cfg GateConfig) (*Gate, error) {
	g := &Gate{st: cfg.Store, providers: cfg.Providers, pinned: cfg.Pinned, sessions: NewSessions()}
	if cfg.SetupFile == "" {
		return g, nil
	}
	n, err := cfg.Store.AdminIdentityCount(ctx)
	if err != nil {
		return nil, err
	}
	if n > 0 || len(cfg.Pinned) > 0 {
		if err := os.Remove(cfg.SetupFile); err != nil && !errors.Is(err, os.ErrNotExist) {
			slog.Warn("can't remove the old setup code file", "file", cfg.SetupFile, "err", err)
		}
		return g, nil
	}
	if g.setup, err = NewSetup(cfg.SetupFile); err != nil {
		return nil, fmt.Errorf("setup code: %w", err)
	}
	return g, nil
}

// Providers are the enabled sign-in providers, in configured order.
func (g *Gate) Providers() []Provider { return g.providers }

// Sessions is the admin session store.
func (g *Gate) Sessions() *Sessions { return g.sessions }

// Setup returns the first-run setup while it is open, else nil.
func (g *Gate) Setup() *Setup {
	if g.setup == nil || !g.setup.Active() {
		return nil
	}
	return g.setup
}

// Redeem checks a setup code and, if right, binds a claim ticket to the browser.
func (g *Gate) Redeem(w http.ResponseWriter, code string) error {
	s := g.Setup()
	if s == nil {
		return ErrSetupClosed
	}
	ticket, err := s.Redeem(code)
	if err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{Name: SetupCookie, Value: ticket, Path: "/", HttpOnly: true, Secure: true,
		SameSite: http.SameSiteStrictMode, MaxAge: int(claimTTL.Seconds())})
	return nil
}

func (g *Gate) Claim(r *http.Request) string {
	s := g.Setup()
	c, err := r.Cookie(SetupCookie)
	if s == nil || err != nil || !s.Claiming(c.Value) {
		return ""
	}
	return c.Value
}

func (g *Gate) Complete(w http.ResponseWriter, r *http.Request, id Identity, claim string) error {
	if id.Provider == "" || id.Subject == "" {
		return errors.New("empty identity")
	}
	ok, err := g.isAdmin(r.Context(), id)
	if err != nil {
		return err
	}
	if !ok {
		if s := g.Setup(); s != nil && s.Claiming(claim) {
			if err := g.st.ClaimAdmin(r.Context(), id.Provider, id.Subject, id.Label); err != nil {
				slog.Warn("auth: setup claim lost", "provider", id.Provider, "sub", id.Subject, "err", err)
				return ErrRefused
			}
			if err := s.Done(); err != nil {
				slog.Error("auth: can't delete the setup code file", "file", s.Path(), "err", err)
			}
			slog.Info("auth: first admin bound; setup closed", "provider", id.Provider, "sub", id.Subject)
			http.SetCookie(w, &http.Cookie{Name: SetupCookie, Value: "", Path: "/", HttpOnly: true, Secure: true,
				SameSite: http.SameSiteStrictMode, MaxAge: -1})
			ok = true
		}
	}
	if !ok {
		slog.Warn("auth: sign-in by an unbound identity refused", "provider", id.Provider, "sub", id.Subject)
		return ErrRefused
	}
	g.sessions.Create(w, id)
	return nil
}

func (g *Gate) isAdmin(ctx context.Context, id Identity) (bool, error) {
	for _, p := range g.pinned {
		if p.Provider == id.Provider && subtle.ConstantTimeCompare([]byte(p.Subject), []byte(id.Subject)) == 1 {
			return true, nil
		}
	}
	return g.st.IsAdminIdentity(ctx, id.Provider, id.Subject)
}

func (g *Gate) Admin(r *http.Request) (Identity, bool) {
	id, csrf, ok := g.sessions.Get(r)
	if !ok {
		return Identity{}, false
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead && !CSRFOK(csrf, r.Header.Get("X-CSRF")) {
		return Identity{}, false
	}
	return id, true
}

func (g *Gate) Link(r *http.Request, id Identity) error {
	if _, ok := g.Admin(r); !ok {
		return ErrRefused
	}
	return g.st.AddAdminIdentity(r.Context(), id.Provider, id.Subject, id.Label)
}
