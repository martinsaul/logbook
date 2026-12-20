package ident

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var key32 = bytes.Repeat([]byte{7}, 32)

func TestWordLists(t *testing.T) {
	if len(adjectives) < 300 || len(animals) < 200 {
		t.Fatalf("lists too short: %d adjectives, %d animals", len(adjectives), len(animals))
	}
	word := regexp.MustCompile(`^[a-z]+$`)
	for name, list := range map[string][]string{"adjectives": adjectives, "animals": animals} {
		seen := map[string]bool{}
		for _, w := range list {
			if !word.MatchString(w) || seen[w] {
				t.Errorf("%s: bad or duplicate %q", name, w)
			}
			seen[w] = true
		}
	}
}

func TestGeneratedNameStable(t *testing.T) {
	ck, _ := NewCommenterKey(key32)
	h1 := ck.EmailHash(NormalizeEmail("  Nora@Example.COM "))
	h2 := ck.EmailHash("nora@example.com")
	if h1 != h2 {
		t.Fatal("normalization should map to the same hash")
	}
	if ck.EmailHash("o.livia+x@example.com") == h1 {
		t.Fatal("dots and plus tags are deliberately significant")
	}
	b1, t1 := GeneratedName(h1)
	b2, t2 := GeneratedName(h2)
	if b1 != b2 || t1 != t2 {
		t.Fatal("generated name not deterministic")
	}
	if !regexp.MustCompile(`^[a-z]+ [a-z]+$`).MatchString(b1) || !regexp.MustCompile(`^#\d{4}$`).MatchString(t1) {
		t.Fatalf("shape: %q %q", b1, t1)
	}
	other, _ := NewCommenterKey(bytes.Repeat([]byte{8}, 32))
	if other.EmailHash("nora@example.com") == h1 {
		t.Fatal("hash must depend on the key")
	}
}

func TestLoadKeyFile(t *testing.T) {
	dir := t.TempDir()
	write := func(name, s string) string {
		p := filepath.Join(dir, name)
		os.WriteFile(p, []byte(s), 0o600)
		return p
	}
	if k, err := LoadKeyFile(write("ok", strings.Repeat("ab", 32)+"\n")); err != nil || len(k) != 32 {
		t.Fatalf("ok: %v %d", err, len(k))
	}
	if _, err := LoadKeyFile(write("short", strings.Repeat("ab", 31))); err == nil {
		t.Fatal("31 bytes accepted")
	}
	if _, err := LoadKeyFile(write("nothex", strings.Repeat("zz", 32))); err == nil {
		t.Fatal("non-hex accepted")
	}
	if _, err := LoadKeyFile(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("missing accepted")
	}
}

func TestValidEmail(t *testing.T) {
	for _, s := range []string{"a@b.co", "nora+tag@example.com", "first.last@sub.example.org"} {
		if !ValidEmail(s) {
			t.Errorf("rejected %q", s)
		}
	}
	for _, s := range []string{"", "nope", "a@b", "Nora <o@example.com>", "a@b.com\r\nBcc: x@y.z", "a b@c.com", "a@b.com.", "\u00fc@example.com"} {
		if ValidEmail(s) {
			t.Errorf("accepted %q", s)
		}
	}
}

func TestSubscriberCrypto(t *testing.T) {
	sk, _ := NewSubscriberKeys(key32)
	ct := sk.Seal("nora@example.com")
	if bytes.Contains(ct, []byte("nora")) {
		t.Fatal("plaintext in ciphertext")
	}
	if pt, err := sk.Open(ct); err != nil || pt != "nora@example.com" {
		t.Fatalf("open: %q %v", pt, err)
	}
	ct[len(ct)-1] ^= 1
	if _, err := sk.Open(ct); err == nil {
		t.Fatal("tampered ciphertext opened")
	}
	if !sk.CheckUnsub(42, sk.UnsubToken(42)) || sk.CheckUnsub(43, sk.UnsubToken(42)) {
		t.Fatal("unsub token check")
	}
	ck, _ := NewCommenterKey(key32)
	if sk.Dedupe("nora@example.com") == ck.EmailHash("nora@example.com") {
		t.Fatal("subscriber and commenter hashes must not be linkable")
	}
}

func TestSixDigits(t *testing.T) {
	re := regexp.MustCompile(`^\d{6}$`)
	for i := 0; i < 200; i++ {
		if c := SixDigits(); !re.MatchString(c) {
			t.Fatalf("bad code %q", c)
		}
	}
}

func TestUsernameRejectsLookalikeCharacters(t *testing.T) {
	// Every one of these must be rejected for its characters, wherever it sits.
	bad := map[string]string{
		"ascii space":           " ",
		"tab":                   "\t",
		"newline":               "\n",
		"hash":                  "#",
		"NBSP":                  "\u00a0",
		"en quad":               "\u2000",
		"em quad":               "\u2001",
		"en space":              "\u2002",
		"em space":              "\u2003",
		"three-per-em":          "\u2004",
		"four-per-em":           "\u2005",
		"six-per-em":            "\u2006",
		"figure space":          "\u2007",
		"punctuation space":     "\u2008",
		"thin space":            "\u2009",
		"hair space":            "\u200a",
		"zero width space":      "\u200b",
		"ZWNJ":                  "\u200c",
		"ZWJ":                   "\u200d",
		"LRM":                   "\u200e",
		"RLM":                   "\u200f",
		"line separator":        "\u2028",
		"paragraph separator":   "\u2029",
		"narrow NBSP":           "\u202f",
		"medium math space":     "\u205f",
		"ideographic space":     "\u3000",
		"mongolian vowel sep":   "\u180e",
		"word joiner":           "\u2060",
		"BOM / ZWNBSP":          "\ufeff",
		"LRE":                   "\u202a",
		"RLE":                   "\u202b",
		"PDF":                   "\u202c",
		"LRO":                   "\u202d",
		"RLO":                   "\u202e",
		"LRI":                   "\u2066",
		"RLI":                   "\u2067",
		"FSI":                   "\u2068",
		"PDI":                   "\u2069",
		"hangul filler":         "\u3164",
		"hangul choseong fill":  "\u115f",
		"hangul jungseong fill": "\u1160",
		"halfwidth hangul fill": "\uffa0",
		"braille blank":         "\u2800",
		"combining acute":       "\u0301",
		"combining grapheme":    "\u034f",
		"fullwidth a":           "\uff41",
		"fullwidth hash":        "\uff03",
		"fullwidth space":       "\u3000",
		"cyrillic a":            "\u0430",
		"accented e":            "\u00e9",
		"soft hyphen":           "\u00ad",
		"NUL":                   "\x00",
		"DEL":                   "\x7f",
	}
	for name, ch := range bad {
		for _, s := range []string{"bob" + ch + "by", ch + "bobby", "bobby" + ch} {
			if err := CheckUsername(s); err != ErrUsernameChars {
				t.Errorf("%s in %q: got %v, want chars error", name, s, err)
			}
		}
	}
}

func TestUsernameShape(t *testing.T) {
	good := []string{"bob", "Nora_2", "a.b-c_d", "x9y", strings.Repeat("a", 30)}
	for _, s := range good {
		if err := CheckUsername(s); err != nil {
			t.Errorf("%q: %v", s, err)
		}
	}
	cases := map[string]error{
		"ab":                    ErrUsernameLength,
		strings.Repeat("a", 31): ErrUsernameLength,
		"_bob":                  ErrUsernameEdges,
		"bob.":                  ErrUsernameEdges,
		"bo..b":                 ErrUsernameEdges,
		"bo-_b":                 ErrUsernameEdges,
		"b\u00e9b":              ErrUsernameChars, // 4 bytes, but \u00e9 is still refused
		"\u00e9\u00e9":          ErrUsernameChars, // short AND bad: chars error wins
	}
	for s, want := range cases {
		if err := CheckUsername(s); err != want {
			t.Errorf("%q: got %v, want %v", s, err, want)
		}
	}
}

func TestSkeletonAndReserved(t *testing.T) {
	if Skeleton("R0sal1nd") != Skeleton("rosalind") || Skeleton("r.osalind") != Skeleton("rosalind") ||
		Skeleton("vvarn") != Skeleton("wam") || Skeleton("C00L") != Skeleton("cool") || Skeleton("5E3") != Skeleton("see") {
		t.Fatal("skeleton folds")
	}
	// The owner's display name and site-specific names are reserved at startup.
	Reserve("Rosalind", "Finn", "Ada", "")
	for _, s := range []string{"rosalind", "Rosalind", "R0sal1nd", "r.osalind", "ROSALlND", "admin", "Adm1n", "logbook", "moderator", "Finn", "ada2"} {
		if _, err := ValidateUsername(s, nil); err != ErrUsernameReserved && err != ErrUsernameEdges {
			t.Errorf("%q: got %v, want reserved", s, err)
		}
	}
	if _, err := ValidateUsername("admin_", nil); err == nil {
		t.Error("admin_ accepted")
	}
	if _, err := ValidateUsername("Calm-Otter", []string{"Calm Otter"}); err != ErrUsernameReserved {
		t.Errorf("author name: %v", err)
	}
	if _, err := ValidateUsername("Nora", []string{"Calm Otter"}); err != nil {
		t.Errorf("Nora: %v", err)
	}
}

func TestUsernameCantImitateGenerated(t *testing.T) {
	for _, s := range []string{"cool_monkey3232", "CoolMonkey", "c00l-m0nkey", "cool.monkey", "COOLMONKEY1", "brave-otter-0042", "5unny.5eal"} {
		if _, err := ValidateUsername(s, nil); err != ErrUsernameGenerated {
			t.Errorf("%q: got %v, want generated-lookalike", s, err)
		}
	}
	for _, s := range []string{"monkeybusiness", "coolcat_fan", "otterly"} {
		if _, err := ValidateUsername(s, nil); err != nil {
			t.Errorf("%q wrongly refused: %v", s, err)
		}
	}
}
