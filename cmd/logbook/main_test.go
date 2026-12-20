package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/martinsaul/logbook/internal/auth"
	"github.com/martinsaul/logbook/internal/store"
)

// clearEnv unsets every sign-in/token/auth variable, current and deprecated, and
// any per-build defaults, for the test.
func clearEnv(t *testing.T) {
	t.Helper()
	names := []string{
		"LOGBOOK_SIGNIN_ORIGIN", "LOGBOOK_SIGNIN_CLIENT", "LOGBOOK_SIGNIN_REDIRECT", "LOGBOOK_SIGNIN_EXCHANGE_URL",
		"LOGBOOK_SIGNIN_CALLER_SECRET_FILE", "LOGBOOK_TOKEN_JWKS", "LOGBOOK_SIGNIN_JWK", "LOGBOOK_SIGNIN_KID",
		"LOGBOOK_TOKEN_ISSUER", "LOGBOOK_TOKEN_TENANT", "LOGBOOK_SIGNIN_TOKEN_TYPE", "LOGBOOK_ADMIN_SUB", "LOGBOOK_DEV_SIGNIN",
		"LOGBOOK_OLD_EXCHANGE_BASE", "LOGBOOK_OLD_JWKS", "LOGBOOK_AUTH_PROVIDERS", "LOGBOOK_ADMIN_URL",
		"LOGBOOK_PASSKEY_ORIGIN", "LOGBOOK_PASSKEY_RP_ID", "LOGBOOK_SETUP_CODE_FILE",
	}
	for _, olds := range legacyEnv {
		for _, l := range olds {
			names = append(names, l.old)
		}
	}
	for _, k := range names {
		t.Setenv(k, "")
	}
	saved := builtDefaults
	builtDefaults = map[string]string{}
	t.Cleanup(func() { builtDefaults = saved })
}

// withLegacy registers extra deprecated names for one test, as a build's init would.
func withLegacy(t *testing.T, name string, l legacyName) {
	t.Helper()
	saved := legacyEnv[name]
	legacyEnv[name] = append(append([]legacyName(nil), saved...), l)
	t.Cleanup(func() { legacyEnv[name] = saved })
}

func TestSignInConfigNewNames(t *testing.T) {
	clearEnv(t)
	t.Setenv("LOGBOOK_SIGNIN_ORIGIN", "https://auth.example.com/")
	t.Setenv("LOGBOOK_SIGNIN_CLIENT", "blog-admin")
	t.Setenv("LOGBOOK_SIGNIN_REDIRECT", "https://admin.example.com/admin/auth/callback")
	t.Setenv("LOGBOOK_SIGNIN_EXCHANGE_URL", "https://tokens.example.com/custom/exchange")
	t.Setenv("LOGBOOK_SIGNIN_CALLER_SECRET_FILE", "/run/secrets/caller")
	t.Setenv("LOGBOOK_TOKEN_ISSUER", "test-issuer")
	c := signInConfigFromEnv()
	if c.Origin != "https://auth.example.com" || c.ClientID != "blog-admin" || c.RedirectURI != "https://admin.example.com/admin/auth/callback" ||
		c.ExchangeURL != "https://tokens.example.com/custom/exchange" || c.CallerSecretFile != "/run/secrets/caller" || c.Issuer != "test-issuer" {
		t.Fatalf("%+v", c)
	}
}

// The deprecated names keep an existing deployment working unchanged.
func TestSignInConfigOldNamesFallback(t *testing.T) {
	clearEnv(t)
	withLegacy(t, "LOGBOOK_SIGNIN_EXCHANGE_URL", legacyName{old: "LOGBOOK_OLD_EXCHANGE_BASE",
		convert: func(v string) string { return strings.TrimRight(v, "/") + "/signin/exchange" }})
	withLegacy(t, "LOGBOOK_TOKEN_JWKS", legacyName{old: "LOGBOOK_OLD_JWKS"})
	t.Setenv("LOGBOOK_AUTH_ORIGIN", "https://auth.example.com")
	t.Setenv("LOGBOOK_AUTH_CLIENT", "blog-admin")
	t.Setenv("LOGBOOK_AUTH_REDIRECT", "https://admin.example.com/admin/auth/callback")
	t.Setenv("LOGBOOK_OLD_EXCHANGE_BASE", "https://tokens.example.com/")
	t.Setenv("LOGBOOK_OLD_JWKS", "http://tokens:8090/.well-known/jwks.json")
	c := signInConfigFromEnv()
	if c.Origin != "https://auth.example.com" || c.ClientID != "blog-admin" || c.RedirectURI != "https://admin.example.com/admin/auth/callback" {
		t.Fatalf("%+v", c)
	}
	// A registered conversion applies to the old value.
	if c.ExchangeURL != "https://tokens.example.com/signin/exchange" {
		t.Fatalf("exchange url %q", c.ExchangeURL)
	}
	if got := setting("LOGBOOK_TOKEN_JWKS"); got != "http://tokens:8090/.well-known/jwks.json" {
		t.Fatalf("jwks fallback %q", got)
	}
}

func TestBuiltDefaults(t *testing.T) {
	clearEnv(t)
	builtDefaults["LOGBOOK_TOKEN_ISSUER"] = "built-issuer"
	if c := signInConfigFromEnv(); c.Issuer != "built-issuer" {
		t.Fatalf("built default: %+v", c)
	}
	t.Setenv("LOGBOOK_TOKEN_ISSUER", "env-issuer")
	if c := signInConfigFromEnv(); c.Issuer != "env-issuer" {
		t.Fatalf("env must beat the built default: %+v", c)
	}
}

func TestSignInConfigNewNameWins(t *testing.T) {
	clearEnv(t)
	withLegacy(t, "LOGBOOK_TOKEN_JWKS", legacyName{old: "LOGBOOK_OLD_JWKS"})
	t.Setenv("LOGBOOK_AUTH_ORIGIN", "https://old.example.com")
	t.Setenv("LOGBOOK_SIGNIN_ORIGIN", "https://new.example.com")
	t.Setenv("LOGBOOK_OLD_JWKS", "https://old-tokens.example.com/jwks")
	t.Setenv("LOGBOOK_TOKEN_JWKS", "https://new-tokens.example.com/jwks")
	if c := signInConfigFromEnv(); c.Origin != "https://new.example.com" {
		t.Fatalf("%+v", c)
	}
	if got := setting("LOGBOOK_TOKEN_JWKS"); got != "https://new-tokens.example.com/jwks" {
		t.Fatalf("jwks %q", got)
	}
}

func TestSignInDefaults(t *testing.T) {
	clearEnv(t)
	c := signInConfigFromEnv()
	if c.ClientID != "logbook-admin" || c.CallerSecretFile != "/run/secrets/logbook-signin-caller" || c.Origin != "" || c.ExchangeURL != "" {
		t.Fatalf("%+v", c)
	}
}

func openStore(t *testing.T) (*store.Store, string) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st, dir
}

func providerNames(g *auth.Gate) string {
	var n []string
	for _, p := range g.Providers() {
		n = append(n, p.Name())
	}
	return strings.Join(n, ",")
}

// The default provider is passkey; it needs the admin origin, and says so.
func TestNewAuthDefaultsToPasskey(t *testing.T) {
	clearEnv(t)
	st, dir := openStore(t)
	ctx := context.Background()
	if _, _, err := newAuth(ctx, st, ":8081", dir, "Logbook"); err == nil || !strings.Contains(err.Error(), "LOGBOOK_ADMIN_URL") {
		t.Fatalf("passkey without an origin: %v", err)
	}
	t.Setenv("LOGBOOK_ADMIN_URL", "https://blog-admin.example.com/")
	g, origin, err := newAuth(ctx, st, ":8081", dir, "Logbook")
	if err != nil || providerNames(g) != "passkey" || origin != "" {
		t.Fatalf("providers %q origin %q err %v", providerNames(g), origin, err)
	}
	// No admin yet: a setup code file in the data dir.
	if g.Setup() == nil || g.Setup().Path() != filepath.Join(dir, "setup-code.txt") {
		t.Fatal("no setup code on first run")
	}
}

// Only an enabled provider's config is required: exchange's missing settings
// are named only when it is enabled. Unknown names stop startup.
func TestNewAuthProviders(t *testing.T) {
	clearEnv(t)
	st, dir := openStore(t)
	ctx := context.Background()
	t.Setenv("LOGBOOK_AUTH_PROVIDERS", "exchange")
	_, _, err := newAuth(ctx, st, ":8081", dir, "")
	if err == nil {
		t.Fatal("unconfigured exchange accepted")
	}
	for _, want := range []string{"LOGBOOK_SIGNIN_ORIGIN", "LOGBOOK_SIGNIN_REDIRECT", "LOGBOOK_SIGNIN_EXCHANGE_URL", "LOGBOOK_SIGNIN_JWK", "LOGBOOK_SIGNIN_KID", "LOGBOOK_TOKEN_ISSUER"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error doesn't mention %s: %v", want, err)
		}
	}
	t.Setenv("LOGBOOK_AUTH_PROVIDERS", "passkey,ldap")
	t.Setenv("LOGBOOK_ADMIN_URL", "https://blog-admin.example.com")
	if _, _, err := newAuth(ctx, st, ":8081", dir, ""); err == nil || !strings.Contains(err.Error(), `"ldap"`) {
		t.Fatalf("unknown provider: %v", err)
	}
}

// LOGBOOK_ADMIN_SUB pins the exchange owner: no setup code is generated.
func TestNewAuthLegacyAdminSubSkipsSetup(t *testing.T) {
	clearEnv(t)
	st, dir := openStore(t)
	t.Setenv("LOGBOOK_ADMIN_URL", "https://blog-admin.example.com")
	t.Setenv("LOGBOOK_ADMIN_SUB", "owner-sub")
	g, _, err := newAuth(context.Background(), st, ":8081", dir, "")
	if err != nil || g.Setup() != nil {
		t.Fatalf("setup with a pinned sub: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "setup-code.txt")); !os.IsNotExist(err) {
		t.Fatal("setup code written with a pinned sub")
	}
}

func TestNewAuthDevSignIn(t *testing.T) {
	clearEnv(t)
	st, dir := openStore(t)
	t.Setenv("LOGBOOK_DEV_SIGNIN", "1")
	if _, _, err := newAuth(context.Background(), st, ":8081", dir, ""); err == nil {
		t.Fatal("dev sign-in on a non-loopback listener accepted")
	}
	g, _, err := newAuth(context.Background(), st, "127.0.0.1:8081", dir, "")
	if err != nil || providerNames(g) != "dev" || g.Setup() != nil {
		t.Fatalf("dev sign-in on loopback: %q %v", providerNames(g), err)
	}
}

func TestLoadLinter(t *testing.T) {
	l, err := loadLinter("")
	if err != nil || len(l.Lint("example-corp.net")) != 0 {
		t.Fatalf("built-in linter: %v", err)
	}
	path := filepath.Join(t.TempDir(), "patterns")
	os.WriteFile(path, []byte("# comment\n\\bexample-corp\\.net\\b\tinternal domain\n"), 0o600)
	l, err = loadLinter(path)
	if err != nil {
		t.Fatal(err)
	}
	if w := l.Lint("see example-corp.net"); len(w) != 1 || !strings.HasPrefix(w[0], "internal domain") {
		t.Fatalf("patterns file: %v", w)
	}
	if _, err := loadLinter(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("missing patterns file accepted")
	}
}

func TestSplitList(t *testing.T) {
	if got := strings.Join(splitList(" Ada, ,Brook,"), "|"); got != "Ada|Brook" {
		t.Fatalf("%q", got)
	}
}

func TestAnalyticsConfig(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("LOGBOOK_ANALYTICS_KEY_FILE", filepath.Join(dir, "missing"))
	t.Setenv("LOGBOOK_ANALYTICS_RETENTION_DAYS", "")
	if key, days := analyticsConfig(); key != nil || days != 0 {
		t.Fatalf("missing key: %x %d", key, days)
	}
	bad := filepath.Join(dir, "bad")
	os.WriteFile(bad, []byte("not hex"), 0o600)
	t.Setenv("LOGBOOK_ANALYTICS_KEY_FILE", bad)
	t.Setenv("LOGBOOK_ANALYTICS_RETENTION_DAYS", "soon")
	if key, days := analyticsConfig(); key != nil || days != 0 {
		t.Fatalf("bad key or retention: %x %d", key, days)
	}
	good := filepath.Join(dir, "good")
	os.WriteFile(good, []byte(strings.Repeat("ab", 32)+"\n"), 0o600)
	t.Setenv("LOGBOOK_ANALYTICS_KEY_FILE", good)
	t.Setenv("LOGBOOK_ANALYTICS_RETENTION_DAYS", "90")
	if key, days := analyticsConfig(); len(key) != 32 || days != 90 {
		t.Fatalf("good: %x %d", key, days)
	}
}
