package auth

import (
	"crypto/subtle"
	"net/http"
	"sync"
	"time"
)

const (
	SessionCookie = "__Host-logbook"
	StateCookie   = "__Host-logbook-state"
	sessionTTL    = 12 * time.Hour
)

type session struct {
	sub     string
	csrf    string
	expires time.Time
}

// Sessions is an in-memory store; a restart signs the owner out, which is fine.
type Sessions struct {
	mu sync.Mutex
	m  map[string]session
}

func NewSessions() *Sessions { return &Sessions{m: map[string]session{}} }

// Create issues a session cookie for sub.
func (s *Sessions) Create(w http.ResponseWriter, sub string) {
	id := randB64(32)
	s.mu.Lock()
	now := time.Now()
	for k, v := range s.m {
		if now.After(v.expires) {
			delete(s.m, k)
		}
	}
	s.m[id] = session{sub: sub, csrf: randB64(24), expires: now.Add(sessionTTL)}
	s.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: SessionCookie, Value: id, Path: "/", HttpOnly: true, Secure: true,
		SameSite: http.SameSiteStrictMode, MaxAge: int(sessionTTL.Seconds())})
}

// Get returns the session's sub and CSRF token.
func (s *Sessions) Get(r *http.Request) (sub, csrf string, ok bool) {
	c, err := r.Cookie(SessionCookie)
	if err != nil {
		return "", "", false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.m[c.Value]
	if !ok || time.Now().After(v.expires) {
		delete(s.m, c.Value)
		return "", "", false
	}
	return v.sub, v.csrf, true
}

func (s *Sessions) Destroy(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(SessionCookie); err == nil {
		s.mu.Lock()
		delete(s.m, c.Value)
		s.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: SessionCookie, Value: "", Path: "/", HttpOnly: true, Secure: true,
		SameSite: http.SameSiteStrictMode, MaxAge: -1})
}

// CSRFOK compares a submitted token to the session's.
func CSRFOK(sessionToken, submitted string) bool {
	return sessionToken != "" && subtle.ConstantTimeCompare([]byte(sessionToken), []byte(submitted)) == 1
}
