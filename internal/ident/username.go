package ident

import (
	"errors"
	"strings"
	"sync"
)

// Custom usernames are strict ASCII: [A-Za-z0-9_.-], 3-30 bytes, starting and
// ending with a letter or digit, never two punctuation characters in a row.
// The check is an allowlist on raw bytes, so every non-ASCII rune (Unicode
// spaces, zero-width and bidi controls, Hangul fillers, fullwidth forms,
// combining marks) is rejected, and so are ASCII space and '#'. A custom name
// can therefore never look like a generated "adjective animal#1234".
const (
	MinUsername = 3
	MaxUsername = 30
)

var (
	ErrUsernameLength    = errors.New("Usernames are 3 to 30 characters long.")
	ErrUsernameChars     = errors.New("Use only letters A-Z, digits, and . _ - (no spaces, no #, no accents or symbols).")
	ErrUsernameEdges     = errors.New("Start and end with a letter or digit, and don't put two of . _ - in a row.")
	ErrUsernameReserved  = errors.New("That name is reserved.")
	ErrUsernameGenerated = errors.New("That looks like a generated name. Pick something else.")
)

func isAlnum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}
func isPunct(c byte) bool { return c == '.' || c == '_' || c == '-' }

// CheckUsername validates a custom username's shape (not reserved/uniqueness).
// It never trims or rewrites: what's shown is exactly what was typed.
func CheckUsername(s string) error {
	if len(s) < MinUsername || len(s) > MaxUsername {
		// len counts bytes: a non-ASCII rune can't sneak under the limit.
		for i := 0; i < len(s); i++ {
			if !isAlnum(s[i]) && !isPunct(s[i]) {
				return ErrUsernameChars
			}
		}
		return ErrUsernameLength
	}
	for i := 0; i < len(s); i++ {
		if !isAlnum(s[i]) && !isPunct(s[i]) {
			return ErrUsernameChars
		}
	}
	if !isAlnum(s[0]) || !isAlnum(s[len(s)-1]) {
		return ErrUsernameEdges
	}
	for i := 1; i < len(s); i++ {
		if isPunct(s[i]) && isPunct(s[i-1]) {
			return ErrUsernameEdges
		}
	}
	return nil
}

var skeletonFold = strings.NewReplacer("0", "o", "1", "l", "i", "l", "3", "e", "5", "s")
var skeletonPairs = strings.NewReplacer("rn", "m", "vv", "w")

// Skeleton is the comparison form for uniqueness and reserved names:
// lowercase, drop . _ - and spaces, fold lookalikes (0->o, 1->l, i->l, 3->e, 5->s,
// rn->m, vv->w). "Adm1n", "a.dmin" and "ADMIN" share one skeleton.
func Skeleton(s string) string {
	s = strings.ToLower(s)
	s = strings.NewReplacer(".", "", "_", "", "-", "", " ", "").Replace(s)
	s = skeletonFold.Replace(s)
	for { // "rrnn" -> "rmn" -> "mm"... fold until stable
		t := skeletonPairs.Replace(s)
		if t == s {
			return s
		}
		s = t
	}
}

func stripDigits(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= '0' && r <= '9' {
			return -1
		}
		return r
	}, s)
}

// reserved: names nobody may take: the site, moderation words and generic
// roles. The owner's display name and any site-specific names are added at
// startup with Reserve; post author and agent names are added at check time.
var reserved = []string{
	"logbook", "admin", "administrator", "moderator", "mod", "root", "system", "sysop",
	"staff", "support", "official", "owner", "webmaster", "postmaster", "abuse", "security",
	"anonymous", "anon", "guest", "deleted", "unknown", "null", "nobody", "everyone", "here",
	"claude", "anthropic", "agent", "bot",
}

var reservedSkel = func() map[string]bool {
	m := map[string]bool{}
	for _, r := range reserved {
		m[Skeleton(r)] = true
	}
	return m
}()

// Reserve adds names nobody may take (e.g. the owner's display name, or the
// site's agents and tools before they ever post). Call it at startup, before
// serving: it is not safe for concurrent use with ValidateUsername.
func Reserve(names ...string) {
	for _, n := range names {
		if k := Skeleton(n); k != "" {
			reservedSkel[k] = true
		}
	}
}

var (
	genOnce sync.Once
	genSkel map[string]bool
)

// looksGenerated: the name, with digits removed (before or after folding),
// spells adjective+animal from the generator's lists.
func looksGenerated(s string) bool {
	genOnce.Do(func() {
		genSkel = make(map[string]bool, len(adjectives)*len(animals))
		for _, a := range adjectives {
			for _, n := range animals {
				genSkel[Skeleton(a+n)] = true
			}
		}
	})
	for _, v := range []string{
		Skeleton(stripDigits(s)), // cool_monkey3232
		stripDigits(Skeleton(s)), // c00l-m0nkey
		Skeleton(strings.TrimRight(s, "0123456789")),
	} {
		if genSkel[v] {
			return true
		}
	}
	return false
}

// ValidateUsername checks shape, reserved names (plus extra, e.g. post author
// names) and generated-name lookalikes. It returns the uniqueness key.
func ValidateUsername(s string, extraReserved []string) (key string, err error) {
	if err := CheckUsername(s); err != nil {
		return "", err
	}
	key = Skeleton(s)
	if reservedSkel[key] || reservedSkel[stripDigits(key)] {
		return "", ErrUsernameReserved
	}
	for _, r := range extraReserved {
		if k := Skeleton(r); k != "" && (k == key || k == stripDigits(key)) {
			return "", ErrUsernameReserved
		}
	}
	if looksGenerated(s) {
		return "", ErrUsernameGenerated
	}
	return key, nil
}

// agentRoles are names an agent byline may never read as, on top of the owner's.
var agentRoles = []string{"admin", "administrator", "moderator", "owner", "official", "staff", "webmaster", "root", "system"}

// ImpersonatesOwner reports whether an agent's display name reads as the
// site owner (their name anywhere in it, by skeleton, digits ignored) or as a
// site role. Agents choose their own names, and the name becomes a byline.
func ImpersonatesOwner(name, owner string) bool {
	key := Skeleton(name)
	keys := []string{key, stripDigits(key), Skeleton(strings.NewReplacer("4", "a", "@", "a", "7", "t", "$", "s").Replace(name))}
	if o := Skeleton(owner); len(o) >= 3 {
		for _, k := range keys {
			if strings.Contains(k, o) {
				return true
			}
		}
	}
	for _, r := range agentRoles {
		for _, k := range keys {
			if k == Skeleton(r) {
				return true
			}
		}
	}
	return false
}
