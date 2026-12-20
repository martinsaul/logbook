package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base32"
	"errors"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	SetupCookie = "__Host-logbook-setup"
	claimTTL    = 10 * time.Minute
	failWindow  = 10 * time.Minute
	maxFails    = 5
)

var (
	ErrWrongCode    = errors.New("wrong setup code")
	ErrTooManyTries = errors.New("too many wrong setup codes")
	ErrSetupClosed  = errors.New("setup is closed")
)

// Setup is the first-run onboarding: a one-time code, written to a file only
// the operator can read, that lets whoever enters it bind the site's first
// admin identity within a short claim window.
type Setup struct {
	path    string
	now     func() time.Time
	mu      sync.Mutex
	code    string               // normalized; "" once used
	fails   []time.Time          // wrong codes in the last failWindow, from anyone
	tickets map[string]time.Time // claim ticket -> expiry
}

// NewSetup generates a code and writes it to path (mode 0600), replacing any
// older one.
func NewSetup(path string) (*Setup, error) {
	b := make([]byte, 15) // 120 bits: exactly 24 base32 characters
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	code := base32.StdEncoding.EncodeToString(b)
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	_, err = f.WriteString(groupCode(code) + "\n")
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return nil, err
	}
	return &Setup{path: path, now: time.Now, code: code, tickets: map[string]time.Time{}}, nil
}

// groupCode formats a code as XXXX-XXXX-... for typing.
func groupCode(code string) string {
	var parts []string
	for i := 0; i < len(code); i += 4 {
		parts = append(parts, code[i:min(i+4, len(code))])
	}
	return strings.Join(parts, "-")
}

// normalizeCode accepts any case and separators, and the digits people type
// for the letters they resemble (base32 has no 0, 1 or 8).
func normalizeCode(s string) string {
	return strings.NewReplacer("-", "", " ", "", "0", "O", "1", "I", "8", "B").Replace(strings.ToUpper(strings.TrimSpace(s)))
}

// Path is the file the code was written to.
func (s *Setup) Path() string { return s.path }

// Active reports whether the code is still unused.
func (s *Setup) Active() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.code != ""
}

// Redeem checks a code and returns a claim ticket. After maxFails wrong codes
// in failWindow, from anyone, it refuses everything until they age out.
func (s *Setup) Redeem(code string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.code == "" {
		return "", ErrSetupClosed
	}
	now := s.now()
	recent := s.fails[:0]
	for _, t := range s.fails {
		if now.Sub(t) < failWindow {
			recent = append(recent, t)
		}
	}
	s.fails = recent
	if len(s.fails) >= maxFails {
		return "", ErrTooManyTries
	}
	if subtle.ConstantTimeCompare([]byte(normalizeCode(code)), []byte(s.code)) != 1 {
		s.fails = append(s.fails, now)
		return "", ErrWrongCode
	}
	for k, exp := range s.tickets {
		if now.After(exp) {
			delete(s.tickets, k)
		}
	}
	ticket := randB64(32)
	s.tickets[ticket] = now.Add(claimTTL)
	return ticket, nil
}

// Claiming reports whether ticket is a live claim.
func (s *Setup) Claiming(ticket string) bool {
	if ticket == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	exp, ok := s.tickets[ticket]
	return ok && s.code != "" && !s.now().After(exp)
}

// Done invalidates the code and every claim, and deletes the code file.
func (s *Setup) Done() error {
	s.mu.Lock()
	s.code = ""
	s.tickets = map[string]time.Time{}
	s.mu.Unlock()
	if err := os.Remove(s.path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
