package auth

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func readCode(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

func TestSetupCodeFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "setup-code.txt")
	os.WriteFile(path, []byte("OLD-CODE\n"), 0o644) // a stale, too-open file is replaced
	s, err := NewSetup(path)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v err %v", fi.Mode(), err)
	}
	code := readCode(t, path)
	if !regexp.MustCompile(`^[A-Z2-7]{4}(-[A-Z2-7]{4}){5}$`).MatchString(code) { // 24 base32 chars = 120 bits
		t.Fatalf("code %q", code)
	}
	if !s.Active() {
		t.Fatal("new setup inactive")
	}
	// Any case and separators work.
	if _, err := s.Redeem(strings.ToLower(strings.ReplaceAll(code, "-", " "))); err != nil {
		t.Fatalf("normalized code: %v", err)
	}
	if err := s.Done(); err != nil || s.Active() {
		t.Fatalf("done: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("code file left behind")
	}
	if _, err := s.Redeem(code); !errors.Is(err, ErrSetupClosed) {
		t.Fatalf("used code redeemed: %v", err)
	}
}

// Five wrong codes from anyone lock everyone out, even with the right code,
// until they age out of the window.
func TestSetupWrongCodeLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "setup-code.txt")
	s, err := NewSetup(path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	s.now = func() time.Time { return now }
	for i := 0; i < maxFails; i++ {
		if _, err := s.Redeem("AAAA-AAAA-AAAA-AAAA-AAAA-AAAA"); !errors.Is(err, ErrWrongCode) {
			t.Fatalf("try %d: %v", i, err)
		}
	}
	code := readCode(t, path)
	if _, err := s.Redeem(code); !errors.Is(err, ErrTooManyTries) {
		t.Fatalf("right code while locked: %v", err)
	}
	now = now.Add(failWindow + time.Second)
	if _, err := s.Redeem(code); err != nil {
		t.Fatalf("after the window: %v", err)
	}
}

func TestClaimTicketExpires(t *testing.T) {
	path := filepath.Join(t.TempDir(), "setup-code.txt")
	s, _ := NewSetup(path)
	now := time.Now()
	s.now = func() time.Time { return now }
	ticket, err := s.Redeem(readCode(t, path))
	if err != nil || !s.Claiming(ticket) {
		t.Fatalf("fresh ticket: %v", err)
	}
	if s.Claiming("forged") || s.Claiming("") {
		t.Fatal("unknown ticket accepted")
	}
	now = now.Add(claimTTL + time.Second)
	if s.Claiming(ticket) {
		t.Fatal("expired ticket accepted")
	}
}
