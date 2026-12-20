package auth

import (
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/martinsaul/logbook/internal/store"
)

// Identity is someone a provider has authenticated: the provider's name and
// its stable subject for them. Label is for display only (a passkey's name,
// the sign-in service's host) and never decides anything.
type Identity struct {
	Provider, Subject, Label string
}

// Button is how the login and setup pages offer a provider: a plain link, or
// a button a static script drives in the page (Href is then its endpoint).
type Button struct {
	Label  string
	Href   string
	Script string // e.g. /admin/static/passkey.js; "" = a plain link
}

// Provider is an admin sign-in method, compiled in and enabled by
// LOGBOOK_AUTH_PROVIDERS. It authenticates someone and hands the identity to
// the Completer, which alone decides whether that is the admin.
type Provider interface {
	Name() string  // the config name, e.g. "passkey"
	Label() string // the login button's text
	// Button is the login page's button, or with enroll the setup page's,
	// which must create the site's first credential.
	Button(enroll bool) Button
	// Routes registers the provider's endpoints; a disabled provider's are
	// never registered, so they 404.
	Routes(mux *http.ServeMux, done Completer)
}

// Completer is the common identity layer providers report to (see Gate).
type Completer interface {
	// Complete signs id in when it is the admin. claim is the setup claim
	// the flow started under (Claim at its start), so that a flow which
	// leaves the site, and comes back without the SameSite=Strict claim
	// cookie, can still bind the first admin. A refusal is logged; the
	// error is for the provider to show as "Sign-in failed".
	Complete(w http.ResponseWriter, r *http.Request, id Identity, claim string) error
	// Claim returns the valid setup claim r holds, or "".
	Claim(r *http.Request) string
	// Admin returns the signed-in admin's identity; on anything but GET it
	// also requires the session's CSRF token in X-CSRF.
	Admin(r *http.Request) (Identity, bool)
	// Link binds another identity to the signed-in admin (callers check
	// Admin first), e.g. a passkey the admin registers.
	Link(r *http.Request, id Identity) error
}

// Env is what a provider factory may read.
type Env struct {
	Setting  func(name string) string // a config variable ("" = unset), with deprecated names and build defaults applied
	Store    *store.Store
	SiteName string
}

// Factory builds an enabled provider, failing with what to configure.
type Factory func(Env) (Provider, error)

var factories = map[string]Factory{}

// Register makes a provider available under name; call it from init.
func Register(name string, f Factory) {
	if _, dup := factories[name]; dup {
		panic("auth: provider registered twice: " + name)
	}
	factories[name] = f
}

// Registered lists the compiled-in provider names, sorted.
func Registered() []string {
	var names []string
	for n := range factories {
		names = append(names, n)
	}
	slices.Sort(names)
	return names
}

// Build constructs the named providers, in order. An unknown name is an error,
// and only the enabled providers are constructed, so a disabled one's missing
// configuration never matters.
func Build(names []string, env Env) ([]Provider, error) {
	if len(names) == 0 {
		return nil, fmt.Errorf("no auth providers enabled; set LOGBOOK_AUTH_PROVIDERS to some of: %s", strings.Join(Registered(), ", "))
	}
	var out []Provider
	seen := map[string]bool{}
	for _, n := range names {
		n = strings.ToLower(n)
		if seen[n] {
			continue
		}
		seen[n] = true
		f, ok := factories[n]
		if !ok {
			return nil, fmt.Errorf("unknown auth provider %q in LOGBOOK_AUTH_PROVIDERS; built in: %s", n, strings.Join(Registered(), ", "))
		}
		p, err := f(env)
		if err != nil {
			return nil, fmt.Errorf("auth provider %s: %w", n, err)
		}
		out = append(out, p)
	}
	return out, nil
}
