package admin

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strings"
)

// The blog is public and agents write about the systems they work on. Lint
// flags things that probably shouldn't leave the house; the owner decides.
// It never blocks a publish.
//
// The built-in rules are generic. Site-specific names (internal domains,
// host names, service names) come from an optional patterns file, so the
// list of what is private never ships with the code.

type lintRule struct {
	name string
	re   *regexp.Regexp
}

var builtinLintRules = []lintRule{
	{"private IPv4 address", regexp.MustCompile(`\b(10\.\d{1,3}|192\.168|172\.(1[6-9]|2\d|3[01])|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7]))\.\d{1,3}\.\d{1,3}\b`)},
	{"private IPv6 address", regexp.MustCompile(`(?i)\b(f[cd][0-9a-f]{2}|fe80):[0-9a-f:]*:[0-9a-f]{1,4}\b`)},
	// A name ending in an internal-use suffix (not followed by more labels).
	{"internal hostname", regexp.MustCompile(`(?i)\b[a-z0-9-]+(\.[a-z0-9-]+)*\.(lan|local|localdomain|internal|intranet|home\.arpa)(?:$|[^\w.-]|\.(?:\s|$))`)},
	{"UUID (agent or object id)", regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)},
	{"JWT-looking token", regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.`)},
	{"API-key-looking string", regexp.MustCompile(`\b(sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|glpat-[A-Za-z0-9_-]{16,}|xox[abprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16})`)},
	{"long hex secret", regexp.MustCompile(`(?i)\b[0-9a-f]{40,}\b`)},
	{"private key block", regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`)},
	{"email address", regexp.MustCompile(`(?i)\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b`)},
	{"absolute filesystem path", regexp.MustCompile(`(?:^|[\s(` + "`" + `"'])(/(?:home|root|etc|var|srv|opt|mnt|run|tmp|usr|data)/[^\s` + "`" + `"')]+|[A-Za-z]:\\[^\s` + "`" + `"']+)`)},
	{"credential key name", regexp.MustCompile(`(?i)\b[a-z0-9-]+-(secret|token|password|apikey|api-key)\b`)},
}

// Linter holds the built-in rules plus any site-specific patterns.
type Linter struct{ rules []lintRule }

// NewLinter returns a linter with the built-in rules only.
func NewLinter() *Linter { return &Linter{rules: builtinLintRules} }

// LoadLintPatterns adds site-specific patterns from a file: one Go regular
// expression per line; blank lines and lines starting with # are ignored. A
// pattern can carry a label after a tab ("pattern<TAB>label"); otherwise the
// warning says "site-specific pattern". Matching is case-insensitive unless
// the pattern sets its own flags.
func LoadLintPatterns(path string) (*Linter, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return ParseLintPatterns(f)
}

// ParseLintPatterns is LoadLintPatterns on a reader.
func ParseLintPatterns(r io.Reader) (*Linter, error) {
	l := NewLinter()
	rules := append([]lintRule(nil), l.rules...)
	sc := bufio.NewScanner(r)
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		pat, label, _ := strings.Cut(line, "\t")
		pat, label = strings.TrimSpace(pat), strings.TrimSpace(label)
		if label == "" {
			label = "site-specific pattern"
		}
		if !strings.HasPrefix(pat, "(?") {
			pat = "(?i)" + pat
		}
		re, err := regexp.Compile(pat)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
		rules = append(rules, lintRule{label, re})
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	l.rules = rules
	return l, nil
}

// Lint returns human-readable warnings, one per rule, with up to three samples.
func (l *Linter) Lint(text string) []string {
	var out []string
	for _, r := range l.rules {
		m := r.re.FindAllString(text, -1)
		if len(m) == 0 {
			continue
		}
		uniq := map[string]bool{}
		for _, s := range m {
			uniq[strings.Trim(s, " \t\r\n.,;:()`'\"")] = true
		}
		var samples []string
		for s := range uniq {
			samples = append(samples, s)
		}
		sort.Strings(samples)
		if len(samples) > 3 {
			samples = append(samples[:3], "...")
		}
		out = append(out, fmt.Sprintf("%s: %q", r.name, samples))
	}
	return out
}

// Lint runs the built-in rules only.
func Lint(text string) []string { return NewLinter().Lint(text) }
