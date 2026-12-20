// Package ident holds the privacy primitives behind comments and
// subscriptions: keyed email hashes, generated commenter names, custom
// username rules, subscriber encryption and one-time tokens.
//
// Commenters are identified by HMAC-SHA256(commenter key, normalized email).
// The address itself is never stored once verified, and a plain hash would be
// reversible with a dictionary of addresses, so the key matters.
package ident

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net/mail"
	"os"
	"strconv"
	"strings"
)

// MinKeyBytes is the shortest accepted key-file secret.
const MinKeyBytes = 32

// LoadKeyFile reads a key file holding lowercase hex (64 chars = 32 bytes),
// optionally followed by a newline. Anything shorter than 32 bytes is refused.
func LoadKeyFile(path string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	k, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		return nil, fmt.Errorf("%s: not hex: %w", path, err)
	}
	if len(k) < MinKeyBytes {
		return nil, fmt.Errorf("%s: key is %d bytes, need at least %d", path, len(k), MinKeyBytes)
	}
	return k, nil
}

func derive(key []byte, label string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(label))
	return m.Sum(nil)
}

func mac(key []byte, parts ...string) []byte {
	m := hmac.New(sha256.New, key)
	for _, p := range parts {
		m.Write([]byte(p))
		m.Write([]byte{0})
	}
	return m.Sum(nil)
}

// NormalizeEmail trims and lowercases. Gmail dots and +tags are left alone on
// purpose: simple and predictable beats clever.
func NormalizeEmail(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

// ValidEmail accepts a bare addr-spec (no display name) of sane length made of
// printable ASCII. Callers normalize first.
func ValidEmail(s string) bool {
	if len(s) < 3 || len(s) > 254 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= ' ' || s[i] >= 0x7f || s[i] == '<' || s[i] == '>' || s[i] == '"' || s[i] == ',' {
			return false
		}
	}
	a, err := mail.ParseAddress(s)
	if err != nil || a.Address != s || a.Name != "" {
		return false
	}
	at := strings.LastIndexByte(s, '@')
	return at > 0 && strings.Contains(s[at+1:], ".") && !strings.HasSuffix(s, ".")
}

// CommenterKey derives the commenter identity hash and the OTP code hash.
type CommenterKey struct{ email, code, limit []byte }

func NewCommenterKey(k []byte) (*CommenterKey, error) {
	if len(k) < MinKeyBytes {
		return nil, errors.New("commenter key too short")
	}
	return &CommenterKey{
		email: derive(k, "logbook-commenter-email"),
		code:  derive(k, "logbook-commenter-otp"),
		limit: derive(k, "logbook-commenter-ratelimit"),
	}, nil
}

// EmailHash is the commenter identity: hex HMAC-SHA256 of the normalized address.
func (c *CommenterKey) EmailHash(normalized string) string {
	return hex.EncodeToString(mac(c.email, normalized))
}

// CodeHash binds a one-time code to its verification id.
func (c *CommenterKey) CodeHash(verificationID, code string) string {
	return hex.EncodeToString(mac(c.code, verificationID, code))
}

// LimitKey is the short-lived per-address rate-limit bucket. It uses its own
// key so the rate-limit table never holds the identity hash of an unverified address.
func (c *CommenterKey) LimitKey(normalized string) string {
	return hex.EncodeToString(mac(c.limit, normalized)[:16])
}

// SubscriberKeys encrypts subscriber addresses (AES-256-GCM) and derives the
// dedupe HMAC and unsubscribe tokens, all from the one subscriber key file.
type SubscriberKeys struct {
	aead          cipher.AEAD
	dedupe, unsub []byte
}

const subscriberAAD = "logbook-subscriber-email-v1"

func NewSubscriberKeys(k []byte) (*SubscriberKeys, error) {
	if len(k) < MinKeyBytes {
		return nil, errors.New("subscriber key too short")
	}
	block, err := aes.NewCipher(derive(k, "logbook-subscriber-encrypt")) // 32 bytes: AES-256
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &SubscriberKeys{aead: aead, dedupe: derive(k, "logbook-subscriber-dedupe"),
		unsub: derive(k, "logbook-subscriber-unsubscribe")}, nil
}

// Seal encrypts an address: nonce || ciphertext.
func (s *SubscriberKeys) Seal(email string) []byte {
	nonce := make([]byte, s.aead.NonceSize())
	rand.Read(nonce)
	return s.aead.Seal(nonce, nonce, []byte(email), []byte(subscriberAAD))
}

func (s *SubscriberKeys) Open(b []byte) (string, error) {
	n := s.aead.NonceSize()
	if len(b) < n {
		return "", errors.New("ciphertext too short")
	}
	pt, err := s.aead.Open(nil, b[:n], b[n:], []byte(subscriberAAD))
	return string(pt), err
}

// Dedupe is the keyed lookup hash of a normalized subscriber address.
func (s *SubscriberKeys) Dedupe(normalized string) string {
	return hex.EncodeToString(mac(s.dedupe, normalized))
}

// UnsubToken is derived, not stored: it can be rebuilt for every email.
func (s *SubscriberKeys) UnsubToken(id int64) string {
	return base64.RawURLEncoding.EncodeToString(mac(s.unsub, strconv.FormatInt(id, 10))[:18])
}

func (s *SubscriberKeys) CheckUnsub(id int64, tok string) bool {
	return hmac.Equal([]byte(tok), []byte(s.UnsubToken(id)))
}

// UnsubURL is the one-click unsubscribe link for a subscriber.
func (s *SubscriberKeys) UnsubURL(base string, id int64) string {
	return strings.TrimRight(base, "/") + "/unsubscribe?s=" + strconv.FormatInt(id, 10) + "&t=" + s.UnsubToken(id)
}

// RandomToken is 32 random bytes, URL-safe.
func RandomToken() string {
	b := make([]byte, 32)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// RandomID is a shorter public identifier (verification ids).
func RandomID() string {
	b := make([]byte, 16)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// TokenHash stores high-entropy tokens; a plain hash is enough for those.
func TokenHash(tok string) string {
	h := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(h[:])
}

// SixDigits is a uniformly random one-time code.
func SixDigits() string {
	n, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
	if err != nil {
		panic(err)
	}
	return fmt.Sprintf("%06d", n.Int64())
}

// GeneratedName turns a commenter hash (hex) into "adjective animal#NNNN".
// It is deterministic, so the same address always gets the same name, and it
// always contains a space and '#', which custom usernames can't.
func GeneratedName(hashHex string) (base, tag string) {
	h, err := hex.DecodeString(hashHex)
	if err != nil || len(h) < 12 {
		sum := sha256.Sum256([]byte(hashHex))
		h = sum[:]
	}
	adj := adjectives[binary.BigEndian.Uint32(h[0:4])%uint32(len(adjectives))]
	ani := animals[binary.BigEndian.Uint32(h[4:8])%uint32(len(animals))]
	return adj + " " + ani, fmt.Sprintf("#%04d", binary.BigEndian.Uint32(h[8:12])%10000)
}
