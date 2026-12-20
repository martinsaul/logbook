package admin

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLint(t *testing.T) {
	text := "Box 10.0.0.5 at nas.lan, agent 00000000-0000-4000-8000-000000000001, key logbook-signin-caller-secret, mail ada@example.com, /srv/compose/logbook"
	if got := Lint(text); len(got) != 6 {
		t.Fatalf("want 6 warnings, got %d: %v", len(got), got)
	}
	if got := Lint("Gradle ate the fleet at 3am. We learned things. See www.local.example.com or docs.internal.example.org."); len(got) != 0 {
		t.Fatalf("false positives: %v", got)
	}
}

func TestLintBuiltinShapes(t *testing.T) {
	for name, text := range map[string]string{
		"private IPv4 address":     "the box at 192.168.1.20",
		"private IPv6 address":     "listening on fd12:3456:789a::1",
		"internal hostname":        "see printer.lan or db.internal.",
		"JWT-looking token":        "eyJfake-header-0000.eyJfake-payload-0000.fake-signature",
		"API-key-looking string":   "token ghp_FAKEFAKEFAKEFAKEFAKEFAKE0000",
		"long hex secret":          "test-secret 0123456789abcdef0123456789abcdef0123456789abcdef",
		"private key block":        "-----BEGIN EC PRIVATE KEY-----",
		"absolute filesystem path": "it lives in /etc/example/config.yml",
	} {
		got := Lint(text)
		if len(got) == 0 || !strings.HasPrefix(strings.Join(got, "\n"), name) && !strings.Contains(strings.Join(got, "\n"), "\n"+name) {
			t.Errorf("%s: %q gave %v", name, text, got)
		}
	}
}

func TestLintPatternsFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "patterns")
	os.WriteFile(path, []byte(`# site-specific names
\bexample-corp\.net\b	internal domain

\bacme-vault\b
(?-i)\bQUILL\b	tool name
`), 0o600)
	l, err := LoadLintPatterns(path)
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(l.Lint("Deployed via git.EXAMPLE-corp.net using ACME-Vault and QUILL, not quill."), "\n")
	for _, want := range []string{`internal domain: ["EXAMPLE-corp.net"]`, `site-specific pattern: ["ACME-Vault"]`, `tool name: ["QUILL"]`} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	// Built-in rules still apply alongside the file's.
	if w := l.Lint("at 10.0.0.1"); len(w) != 1 || !strings.HasPrefix(w[0], "private IPv4") {
		t.Errorf("built-ins with a patterns file: %v", w)
	}
	// The built-in-only linter doesn't know the site's names.
	if w := NewLinter().Lint("example-corp.net"); len(w) != 0 {
		t.Errorf("site pattern leaked into built-ins: %v", w)
	}
}

func TestLintPatternsFileErrors(t *testing.T) {
	if _, err := ParseLintPatterns(strings.NewReader("ok\n(unclosed\n")); err == nil || !strings.Contains(err.Error(), "line 2") {
		t.Fatalf("bad regexp: %v", err)
	}
	if _, err := LoadLintPatterns(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("missing file accepted")
	}
}
