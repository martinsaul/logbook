// Package mail sends plain-text email through an SMTP relay (plain SMTP, no
// auth, no TLS: the relay is expected on a private network next to the app).
package mail

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type Message struct {
	To      string // a bare, already validated address
	Subject string
	Text    string
	Headers map[string]string // extra headers, e.g. List-Unsubscribe
}

// Sender delivers messages. Available reports whether sending is expected to
// work right now (the relay answered its last probe).
type Sender interface {
	Send(ctx context.Context, m Message) error
	Available() bool
}

// SMTP talks to a relay without auth or TLS (it's on a private network).
type SMTP struct {
	Addr string // host:port
	From string // e.g. "Logbook <logbook@example.com>"
	up   atomic.Bool
}

func NewSMTP(addr, from string) (*SMTP, error) {
	if _, err := mail.ParseAddress(from); err != nil {
		return nil, fmt.Errorf("mail from %q: %w", from, err)
	}
	if _, _, err := net.SplitHostPort(addr); err != nil {
		return nil, fmt.Errorf("smtp addr %q: %w", addr, err)
	}
	return &SMTP{Addr: addr, From: from}, nil
}

func (s *SMTP) Available() bool { return s.up.Load() }

// Probe checks the relay greets us, and records the result.
func (s *SMTP) Probe(ctx context.Context) bool {
	c, err := s.dial(ctx)
	if err == nil {
		c.Quit()
	}
	ok := err == nil
	if was := s.up.Swap(ok); was != ok {
		if ok {
			slog.Info("smtp relay reachable; email comments and subscriptions enabled", "addr", s.Addr)
		} else {
			slog.Warn("smtp relay unreachable; email comments and subscriptions paused", "addr", s.Addr, "err", err)
		}
	}
	return ok
}

// Watch re-probes the relay every interval until ctx ends.
func (s *SMTP) Watch(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.Probe(ctx)
		}
	}
}

func (s *SMTP) dial(ctx context.Context) (*smtp.Client, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", s.Addr)
	if err != nil {
		return nil, err
	}
	conn.SetDeadline(time.Now().Add(30 * time.Second))
	host, _, _ := net.SplitHostPort(s.Addr)
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		conn.Close()
		return nil, err
	}
	if err := c.Hello("logbook"); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

func (s *SMTP) Send(ctx context.Context, m Message) error {
	from, _ := mail.ParseAddress(s.From)
	data, err := Build(s.From, m)
	if err != nil {
		return err
	}
	c, err := s.dial(ctx)
	if err != nil {
		s.up.Store(false)
		return err
	}
	defer c.Close()
	if err := c.Mail(from.Address); err != nil {
		return err
	}
	if err := c.Rcpt(m.To); err != nil {
		return err
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(data); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	s.up.Store(true)
	return c.Quit()
}

func noCRLF(s string) bool { return !strings.ContainsAny(s, "\r\n") }

// Build renders an RFC 5322 message with a quoted-printable UTF-8 body.
func Build(from string, m Message) ([]byte, error) {
	if !noCRLF(m.To) || !noCRLF(from) || strings.ContainsAny(m.To, "<>,") {
		return nil, errors.New("bad address")
	}
	if _, err := mail.ParseAddress(m.To); err != nil {
		return nil, fmt.Errorf("to: %w", err)
	}
	subject := strings.Join(strings.Fields(m.Subject), " ") // folds any CR/LF away
	var b bytes.Buffer
	hdr := func(k, v string) { b.WriteString(k + ": " + v + "\r\n") }
	hdr("From", from)
	hdr("To", m.To)
	hdr("Subject", mime.QEncoding.Encode("utf-8", subject))
	hdr("Date", time.Now().Format(time.RFC1123Z))
	hdr("Message-ID", "<"+randHex(16)+"@logbook>")
	hdr("MIME-Version", "1.0")
	hdr("Content-Type", "text/plain; charset=utf-8")
	hdr("Content-Transfer-Encoding", "quoted-printable")
	hdr("Auto-Submitted", "auto-generated")
	keys := make([]string, 0, len(m.Headers))
	for k := range m.Headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if !noCRLF(k) || !noCRLF(m.Headers[k]) || strings.ContainsAny(k, ": ") {
			return nil, fmt.Errorf("bad header %q", k)
		}
		hdr(k, m.Headers[k])
	}
	b.WriteString("\r\n")
	qp := quotedprintable.NewWriter(&b)
	qp.Write([]byte(strings.ReplaceAll(strings.ReplaceAll(m.Text, "\r\n", "\n"), "\n", "\r\n")))
	qp.Close()
	return b.Bytes(), nil
}

func randHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// Fake records messages instead of sending them (tests, dev).
type Fake struct {
	mu   sync.Mutex
	Sent []Message
	Err  error // returned by Send when set
	Down bool  // Available() reports false
}

func (f *Fake) Send(_ context.Context, m Message) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.Err != nil {
		return f.Err
	}
	if _, err := Build("Logbook <logbook@example.com>", m); err != nil {
		return err
	}
	f.Sent = append(f.Sent, m)
	return nil
}

func (f *Fake) Available() bool { f.mu.Lock(); defer f.mu.Unlock(); return !f.Down }

// Messages returns a copy of what was sent so far.
func (f *Fake) Messages() []Message {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]Message(nil), f.Sent...)
}

// Last returns the most recent message (zero Message if none).
func (f *Fake) Last() Message {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.Sent) == 0 {
		return Message{}
	}
	return f.Sent[len(f.Sent)-1]
}
