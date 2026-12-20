// Package mention finds agent names in post text and turns them into links.
//
// Matching is case-sensitive and whole-word. In Markdown, only prose counts:
// code spans and blocks, existing links (their text and URL), autolinks, bare
// URLs, images and raw HTML are skipped, so a confirmed name is never linked
// twice and never rewritten inside code.
package mention

import (
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/extension"
	"github.com/yuin/goldmark/text"
)

// The parser matches the renderer's extensions closely enough that what is
// prose here is prose on the page (Linkify in particular turns bare URLs into
// autolinks, which are skipped).
var md = goldmark.New(goldmark.WithExtensions(extension.GFM, extension.Footnote))

// Occurrence is one match of a name, as byte offsets into the source.
type Occurrence struct {
	Name       string
	Start, End int
}

type span struct{ start, end int }

// prose returns the byte ranges of Markdown src that are plain prose.
func prose(src []byte) []span {
	doc := md.Parser().Parse(text.NewReader(src))
	var out []span
	ast.Walk(doc, func(n ast.Node, entering bool) (ast.WalkStatus, error) {
		if !entering {
			return ast.WalkContinue, nil
		}
		switch n.Kind() {
		case ast.KindCodeSpan, ast.KindCodeBlock, ast.KindFencedCodeBlock, ast.KindHTMLBlock, ast.KindRawHTML,
			ast.KindLink, ast.KindImage, ast.KindAutoLink:
			return ast.WalkSkipChildren, nil
		case ast.KindText:
			seg := n.(*ast.Text).Segment
			if seg.Stop > seg.Start {
				out = append(out, span{seg.Start, seg.Stop})
			}
		}
		// Footnote references and the like have no Text children worth matching;
		// everything else is walked.
		return ast.WalkContinue, nil
	})
	return out
}

// Find returns the non-overlapping occurrences of names in the prose of the
// Markdown src, in order. Where names overlap the longer one wins ("Rapid
// Falcon" over "Falcon").
func Find(src string, names []string) []Occurrence {
	return find(src, prose([]byte(src)), names)
}

// FindPlain is Find for plain text (a post title): all of it is prose.
func FindPlain(src string, names []string) []Occurrence {
	return find(src, []span{{0, len(src)}}, names)
}

func find(src string, spans []span, names []string) []Occurrence {
	sorted := make([]string, 0, len(names))
	seen := map[string]bool{}
	for _, n := range names {
		if n != "" && !seen[n] {
			seen[n] = true
			sorted = append(sorted, n)
		}
	}
	sort.Slice(sorted, func(i, j int) bool {
		if len(sorted[i]) != len(sorted[j]) {
			return len(sorted[i]) > len(sorted[j])
		}
		return sorted[i] < sorted[j]
	})
	var out []Occurrence
	taken := func(s, e int) bool {
		for _, o := range out {
			if s < o.End && o.Start < e {
				return true
			}
		}
		return false
	}
	for _, sp := range spans {
		seg := src[sp.start:sp.end]
		for _, name := range sorted {
			for off := 0; off < len(seg); {
				i := strings.Index(seg[off:], name)
				if i < 0 {
					break
				}
				s := sp.start + off + i
				e := s + len(name)
				if wholeWord(src, s, e) && !taken(s, e) {
					out = append(out, Occurrence{Name: name, Start: s, End: e})
				}
				off += i + len(name)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Start < out[j].Start })
	return out
}

func isWordRune(r rune) bool { return r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r) }

// wholeWord reports whether src[s:e] stands alone: no letter, digit or
// underscore on either side, and not part of a path or a domain name
// (a slash or backslash before, a slash after, or a dot followed by a word
// character after).
func wholeWord(src string, s, e int) bool {
	if s > 0 {
		r, _ := utf8.DecodeLastRuneInString(src[:s])
		if isWordRune(r) || r == '/' || r == '\\' {
			return false
		}
	}
	if e < len(src) {
		r, n := utf8.DecodeRuneInString(src[e:])
		if isWordRune(r) || r == '/' {
			return false
		}
		if r == '.' && e+n < len(src) {
			if r2, _ := utf8.DecodeRuneInString(src[e+n:]); isWordRune(r2) {
				return false
			}
		}
	}
	return true
}

// Count tallies occurrences by name.
func Count(occ []Occurrence) map[string]int {
	m := map[string]int{}
	for _, o := range occ {
		m[o.Name]++
	}
	return m
}

// Link rewrites the occurrences of the names for which href returns a URL
// into Markdown links, keeping the matched text as the link text.
func Link(src string, occ []Occurrence, href func(name string) string) string {
	var b strings.Builder
	last := 0
	for _, o := range occ {
		u := href(o.Name)
		if u == "" {
			continue
		}
		b.WriteString(src[last:o.Start])
		b.WriteString("[" + src[o.Start:o.End] + "](" + u + ")")
		last = o.End
	}
	if last == 0 {
		return src
	}
	b.WriteString(src[last:])
	return b.String()
}

// Tag is an @-tag of an agent in a (plain-text) comment.
type Tag struct {
	Start, End int // byte offsets of the whole "@Name", '@' included
	Slug       string
}

// FindTags finds "@Name" (exact name) and "@slug" (any case) tags in a plain
// text comment. names maps display names to slugs, slugs maps lowercase slugs
// to themselves; anything else after an '@' is left alone, so unknown names
// stay plain text. A tag stands alone: no word character before the '@' (so
// email addresses don't count) or right after the name. Text between
// backticks is code and skipped.
func FindTags(body string, names map[string]string, slugs map[string]string) []Tag {
	sorted := make([]string, 0, len(names))
	for n := range names {
		if n != "" {
			sorted = append(sorted, n)
		}
	}
	sort.Slice(sorted, func(i, j int) bool {
		if len(sorted[i]) != len(sorted[j]) {
			return len(sorted[i]) > len(sorted[j])
		}
		return sorted[i] < sorted[j]
	})
	var out []Tag
	inCode := false
	for i := 0; i < len(body); i++ {
		c := body[i]
		if c == '`' {
			inCode = !inCode
			continue
		}
		if inCode || c != '@' {
			continue
		}
		if i > 0 {
			if r, _ := utf8.DecodeLastRuneInString(body[:i]); isWordRune(r) {
				continue
			}
		}
		rest := body[i+1:]
		end, slug := 0, ""
		for _, n := range sorted {
			if strings.HasPrefix(rest, n) && endsWord(rest, len(n)) {
				end, slug = len(n), names[n]
				break
			}
		}
		if slug == "" {
			j := 0
			for j < len(rest) && (rest[j] == '-' || rest[j] >= '0' && rest[j] <= '9' ||
				rest[j]|0x20 >= 'a' && rest[j]|0x20 <= 'z') {
				j++
			}
			for j > 0 && rest[j-1] == '-' {
				j--
			}
			if s, ok := slugs[strings.ToLower(rest[:j])]; ok && j > 0 && endsWord(rest, j) {
				end, slug = j, s
			}
		}
		if slug != "" {
			out = append(out, Tag{Start: i, End: i + 1 + end, Slug: slug})
			i += end
		}
	}
	return out
}

func endsWord(s string, n int) bool {
	if n >= len(s) {
		return true
	}
	r, _ := utf8.DecodeRuneInString(s[n:])
	return !isWordRune(r)
}
