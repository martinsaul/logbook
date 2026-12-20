// Package render turns stored Markdown into sanitised HTML. Stored content is
// never trusted: everything passes through a strict allowlist on the way out.
package render

import (
	"bytes"
	"fmt"
	"html"
	"html/template"
	"regexp"
	"strconv"
	"strings"

	"github.com/microcosm-cc/bluemonday"
	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/extension"
	"github.com/yuin/goldmark/parser"
)

var (
	md = goldmark.New(
		goldmark.WithExtensions(extension.GFM, extension.Footnote,
			// Smart quotes yes, smart dashes no: "--stop" must survive in a tech blog.
			extension.NewTypographer(extension.WithTypographicSubstitutions(extension.TypographicSubstitutions{
				extension.EnDash: nil, extension.EmDash: nil,
			}))),
		goldmark.WithParserOptions(parser.WithAutoHeadingID()),
	)
	policy = newPolicy()
)

// newPolicy is built from scratch rather than from UGCPolicy, which allows
// images from any URL; ours may only come from our own image store.
func newPolicy() *bluemonday.Policy {
	p := bluemonday.NewPolicy()
	p.AllowElements("p", "br", "hr", "strong", "em", "del", "s", "code", "pre", "blockquote",
		"ul", "ol", "li", "h1", "h2", "h3", "h4", "h5", "h6", "sup", "sub", "section",
		"table", "thead", "tbody", "tr", "th", "td", "figure", "figcaption")
	p.AllowAttrs("id").Matching(regexp.MustCompile(`^[a-z0-9:-]+$`)).OnElements("h1", "h2", "h3", "h4", "h5", "h6", "li", "sup")
	p.AllowAttrs("class").Matching(regexp.MustCompile(`^language-[a-z0-9+-]+$`)).OnElements("code")
	p.AllowAttrs("align").Matching(regexp.MustCompile(`^(left|right|center)$`)).OnElements("th", "td")
	p.AllowAttrs("start").Matching(bluemonday.Integer).OnElements("ol")
	p.AllowAttrs("type", "checked", "disabled").OnElements("input")
	p.AllowElements("input")
	p.AllowAttrs("href").OnElements("a")
	p.AllowURLSchemes("http", "https", "mailto")
	p.AllowRelativeURLs(true)
	p.RequireParseableURLs(true)
	p.RequireNoReferrerOnLinks(true)
	p.AddTargetBlankToFullyQualifiedLinks(true)
	p.AllowAttrs("src").Matching(regexp.MustCompile(`^/img/[a-f0-9]{16,64}-\d+\.(webp|jpg|png)$`)).OnElements("img")
	p.AllowAttrs("alt", "title").OnElements("img", "a")
	return p
}

// HTML renders Markdown to safe HTML.
func HTML(markdown string) template.HTML { return Render(markdown, nil).HTML }

// ImageSize reports the stored size of an ingested image's largest rendition.
type ImageSize func(id string) (w, h int, ok bool)

// Image is one of our own images found in a rendered document.
type Image struct {
	ID     string
	Ext    string
	Width  int    // width of the rendition the document points at
	Height int    // 0 when unknown
	Alt    string // plain text
}

// Src is the image's path on the public site.
func (i Image) Src() string { return fmt.Sprintf("/img/%s-%d.%s", i.ID, i.Width, i.Ext) }

// Doc is a rendered document and the images it shows, in order.
type Doc struct {
	HTML   template.HTML
	Images []Image
}

// Render renders Markdown to safe HTML. When size is given, our own images get
// width/height attributes so the page doesn't shift as they load.
func Render(markdown string, size ImageSize) Doc {
	var buf bytes.Buffer
	if err := md.Convert([]byte(markdown), &buf); err != nil {
		return Doc{}
	}
	out := policy.SanitizeBytes(buf.Bytes())
	var d Doc
	out = lazyImages(out, size, &d.Images)
	d.HTML = template.HTML(out) //nolint:gosec // sanitised above
	return d
}

var (
	ownImg = regexp.MustCompile(`<img src="/img/([a-f0-9]{16,64})-(\d+)\.(jpg|png|webp)"([^>]*)>`)
	altRe  = regexp.MustCompile(`\balt="([^"]*)"`)
)

// lazyImages adds a srcset to our own renditions (the ingest pipeline writes
// every standard width up to the largest one), intrinsic dimensions when
// known, and lazy loading for every image after the first.
func lazyImages(b []byte, size ImageSize, found *[]Image) []byte {
	n := 0
	return ownImg.ReplaceAllFunc(b, func(m []byte) []byte {
		g := ownImg.FindSubmatch(m)
		img := Image{ID: string(g[1]), Ext: string(g[3])}
		img.Width, _ = strconv.Atoi(string(g[2]))
		rest := string(g[4])
		if a := altRe.FindStringSubmatch(rest); a != nil {
			img.Alt = html.UnescapeString(a[1])
		}
		var set []string
		for _, w := range []int{480, 960} {
			if w < img.Width {
				set = append(set, fmt.Sprintf("/img/%s-%d.%s %dw", img.ID, w, img.Ext, w))
			}
		}
		set = append(set, fmt.Sprintf("/img/%s-%d.%s %dw", img.ID, img.Width, img.Ext, img.Width))
		attrs := `decoding="async"`
		if n > 0 {
			attrs = `loading="lazy" ` + attrs
		}
		n++
		if size != nil {
			if w, h, ok := size(img.ID); ok && w > 0 && h > 0 {
				// The stored size is the largest rendition; scale to the one linked.
				img.Height = (h*img.Width + w/2) / w
				attrs += fmt.Sprintf(` width="%d" height="%d"`, img.Width, img.Height)
			}
		}
		*found = append(*found, img)
		return []byte(fmt.Sprintf(`<img %s sizes="(max-width: 42rem) 100vw, (min-width: 80rem) 50vw, 40rem" srcset="%s" src="%s"%s>`,
			attrs, strings.Join(set, ", "), img.Src(), rest))
	})
}

var (
	footnotes = regexp.MustCompile(`(?s)<div class="footnotes".*$`)
	paraRe    = regexp.MustCompile(`(?s)<p>(.*?)</p>`)
	supRe     = regexp.MustCompile(`(?s)<sup[^>]*>.*?</sup>`)
	preRe     = regexp.MustCompile(`(?s)<pre[^>]*>.*?</pre>`)
	tagRe     = regexp.MustCompile(`<[^>]*>`)
)

// Excerpt returns up to max characters of a post's prose as plain text: its
// paragraphs (not headings, code or footnotes), cut at a word boundary. The
// result is unescaped text; templates escape it on output.
func Excerpt(markdown string, max int) string {
	var buf bytes.Buffer
	if err := md.Convert([]byte(markdown), &buf); err != nil {
		return ""
	}
	doc := footnotes.ReplaceAllString(buf.String(), "")
	doc = supRe.ReplaceAllString(doc, "")
	var parts []string
	for _, m := range paraRe.FindAllStringSubmatch(doc, -1) {
		parts = append(parts, m[1])
	}
	text := strings.Join(parts, " ")
	if strings.TrimSpace(tagRe.ReplaceAllString(text, "")) == "" { // e.g. a post that is only a list
		text = preRe.ReplaceAllString(doc, " ")
	}
	text = html.UnescapeString(tagRe.ReplaceAllString(text, " "))
	return Truncate(strings.Join(strings.Fields(text), " "), max)
}

// Truncate shortens s to at most max characters, cutting at a word boundary
// and adding an ellipsis when it had to cut.
func Truncate(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	cut := string(r[:max-1])
	if i := strings.LastIndexByte(cut, ' '); i > len(cut)/2 {
		cut = cut[:i]
	}
	return strings.TrimRight(cut, " ,;:.-") + "\u2026"
}

var agentLink = regexp.MustCompile(`(?s)<a href="/agents/([a-z0-9-]+)"[^>]*>(.*?)</a>`)

// UnlinkAgents turns links to agent pages that may not be shown (a hidden
// agent, or no such agent) into their plain link text. linkable maps a slug
// to whether its page may be linked; slugs it doesn't know are unlinked.
func UnlinkAgents(h template.HTML, linkable map[string]bool) template.HTML {
	out := agentLink.ReplaceAllStringFunc(string(h), func(m string) string {
		g := agentLink.FindStringSubmatch(m)
		if linkable[g[1]] {
			return m
		}
		return g[2]
	})
	return template.HTML(out) //nolint:gosec // only removes tags from sanitised HTML
}
