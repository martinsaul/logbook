package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// clearEnv unsets every sign-in/token variable, current and deprecated, and
// any per-build defaults, for the test.
func clearEnv(t *testing.T) {
	t.Helper()
	names := []string{
		"LOGBOOK_SIGNIN_ORIGIN", "LOGBOOK_SIGNIN_CLIENT", "LOGBOOK_SIGNIN_REDIRECT", "LOGBOOK_SIGNIN_EXCHANGE_URL",
		"LOGBOOK_SIGNIN_CALLER_SECRET_FILE", "LOGBOOK_TOKEN_JWKS", "LOGBOOK_SIGNIN_JWK", "LOGBOOK_SIGNIN_KID",
		"LOGBOOK_TOKEN_ISSUER", "LOGBOOK_TOKEN_TENANT", "LOGBOOK_SIGNIN_TOKEN_TYPE", "LOGBOOK_ADMIN_SUB", "LOGBOOK_DEV_SIGNIN",
		"LOGBOOK_OLD_EXCHANGE_BASE", "LOGBOOK_OLD_JWKS",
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

// With nothing configured, startup refuses and names what to set.
func TestNewSignInNamesMissingVars(t *testing.T) {
	clearEnv(t)
	_, _, err := newSignIn(":8081")
	if err == nil {
		t.Fatal("unconfigured sign-in accepted")
	}
	for _, want := range []string{"LOGBOOK_SIGNIN_ORIGIN", "LOGBOOK_SIGNIN_REDIRECT", "LOGBOOK_SIGNIN_EXCHANGE_URL", "LOGBOOK_SIGNIN_JWK", "LOGBOOK_SIGNIN_KID", "LOGBOOK_TOKEN_ISSUER"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error doesn't mention %s: %v", want, err)
		}
	}
	t.Setenv("LOGBOOK_DEV_SIGNIN", "1")
	if _, _, err := newSignIn(":8081"); err == nil {
		t.Fatal("dev sign-in on a non-loopback listener accepted")
	}
	if _, _, err := newSignIn("127.0.0.1:8081"); err != nil {
		t.Fatalf("dev sign-in on loopback: %v", err)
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
