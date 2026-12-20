package public

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"html/template"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/martinsaul/logbook/internal/render"
	"github.com/martinsaul/logbook/internal/store"
)

// Meta is everything a page puts in its <head> for search engines and link
// previews. Pages without a Canonical (404s) get no social or structured data.
type Meta struct {
	Title       string // <title>
	OGTitle     string // og:title, without the site suffix
	Description string
	Canonical   string // absolute
	Type        string // og:type: website or article
	Prev, Next  string // absolute pagination links
	NoIndex     bool
	Image       ogImage
	Article     *articleMeta
	JSONLD      []template.JS
}

type ogImage struct {
	URL           string // absolute
	Width, Height int
	Alt           string
}

type articleMeta struct {
	Published, Modified string // RFC 3339
	Section             string
	Tags                []string
	Author              string // author page URL
}

const (
	descMax      = 200 // characters of description, summary or excerpt
	defaultCard  = "/static/og-default.png"
	cardW, cardH = 1200, 630
	sitemapMax   = 50000 // URLs per sitemap file
)

// abs turns a site path into an absolute URL on the public base URL.
func (s *Server) abs(path string) string { return strings.TrimRight(s.cfg.BaseURL, "/") + path }

func (s *Server) defaultImage() ogImage {
	if c := s.card; c != nil {
		return ogImage{URL: s.abs(c.url), Width: c.width, Height: c.height, Alt: s.cfg.Title}
	}
	return ogImage{URL: s.abs(defaultCard), Width: cardW, Height: cardH, Alt: s.cfg.Title}
}

// pageURL is a listing's path for a given page; page 1 has no query.
func pageURL(path string, page int) string {
	if page <= 1 {
		return path
	}
	return path + "?page=" + strconv.Itoa(page)
}

func tagPath(t string) string      { return "/tag/" + url.PathEscape(t) }
func authorPath(id string) string  { return "/by/" + url.PathEscape(id) }
func categoryPath(s string) string { return "/category/" + url.PathEscape(s) }
func postPath(slug string) string  { return "/p/" + url.PathEscape(slug) }

// listingMeta fills the pagination-dependent parts of a listing's Meta.
func (s *Server) listingMeta(m *Meta, path string, page int, hasNext bool) {
	m.Type = "website"
	m.Canonical = s.abs(pageURL(path, page))
	m.Image = s.defaultImage()
	if page > 1 {
		m.Prev = s.abs(pageURL(path, page-1))
		m.Title = strings.Replace(m.Title, " - ", " - Page "+strconv.Itoa(page)+" - ", 1)
	}
	if hasNext {
		m.Next = s.abs(pageURL(path, page+1))
	}
}

// modified is when a post last changed, never before it went live.
func modified(p *store.Post) time.Time {
	if p.PublishedAt != nil && p.PublishedAt.After(p.UpdatedAt) {
		return *p.PublishedAt
	}
	return p.UpdatedAt
}

var ownImgPath = regexp.MustCompile(`^/img/([a-f0-9]{16,64})-(\d+)\.(jpg|png|webp)$`)

// postMeta renders a live post's body and builds its head metadata.
func (s *Server) postMeta(ctx context.Context, p *store.Post) (Meta, template.HTML) {
	size := func(id string) (int, int, bool) {
		w, h, err := s.st.ImageSize(ctx, id)
		return w, h, err == nil
	}
	doc := render.Render(p.Body, size)
	doc.HTML = render.UnlinkAgents(doc.HTML, s.linkable(ctx))
	desc := render.Truncate(p.Summary, descMax)
	if desc == "" {
		desc = render.Excerpt(p.Body, descMax)
	}
	if desc == "" {
		desc = s.cfg.Tagline
	}
	canon := s.abs(postPath(p.Slug))
	m := Meta{Title: p.Title + " - " + s.cfg.Title, OGTitle: p.Title, Description: desc, Canonical: canon,
		Type: "article", Image: s.defaultImage()}

	// Cover image, else the first image in the body, at its largest rendition.
	var img *render.Image
	if g := ownImgPath.FindStringSubmatch(p.CoverImage); g != nil {
		w, _ := strconv.Atoi(g[2])
		img = &render.Image{ID: g[1], Width: w, Ext: g[3], Alt: p.Title}
	} else if len(doc.Images) > 0 {
		img = &doc.Images[0]
	}
	if img != nil {
		pick := *img
		if w, h, ok := size(pick.ID); ok {
			pick.Width, pick.Height = w, h
		}
		alt := pick.Alt
		if alt == "" {
			alt = p.Title
		}
		m.Image = ogImage{URL: s.abs(pick.Src()), Width: pick.Width, Height: pick.Height, Alt: alt}
		if pick.Height == 0 {
			m.Image.Width = 0 // only claim dimensions we know
		}
	}

	pub, mod := p.PublishedAt.Format(time.RFC3339), modified(p).Format(time.RFC3339)
	author := map[string]any{"@type": "Person", "name": p.AuthorName}
	m.Article = &articleMeta{Published: pub, Modified: mod, Tags: p.Tags}
	if u := authorURL(p); u != "" {
		author["url"] = s.abs(u)
		m.Article.Author = s.abs(u)
	}
	posting := map[string]any{
		"@context":         "https://schema.org",
		"@type":            "BlogPosting",
		"headline":         p.Title,
		"description":      desc,
		"url":              canon,
		"mainEntityOfPage": map[string]any{"@type": "WebPage", "@id": canon},
		"datePublished":    pub,
		"dateModified":     mod,
		"author":           author,
		"publisher":        s.publisher(),
		"image":            []string{m.Image.URL},
		"inLanguage":       "en",
	}
	if len(p.Tags) > 0 {
		posting["keywords"] = p.Tags
	}
	crumbs := []crumb{{s.cfg.Title, s.abs("/")}}
	if c := p.Category; c != nil {
		m.Article.Section = c.Name
		posting["articleSection"] = c.Name
		crumbs = append(crumbs, crumb{c.Name, s.abs(categoryPath(c.Slug))})
	}
	crumbs = append(crumbs, crumb{p.Title, canon})
	m.JSONLD = []template.JS{ldJSON(posting), ldJSON(breadcrumbs(crumbs))}
	return m, doc.HTML
}

func (s *Server) publisher() map[string]any {
	return map[string]any{"@type": "Organization", "name": s.cfg.Title, "url": s.abs("/")}
}

// siteJSONLD describes the site itself, for the home page.
func (s *Server) siteJSONLD() template.JS {
	home := s.abs("/")
	return ldJSON(map[string]any{
		"@context": "https://schema.org",
		"@graph": []map[string]any{
			{"@type": "WebSite", "@id": home + "#website", "url": home, "name": s.cfg.Title,
				"description": s.cfg.Tagline, "inLanguage": "en", "publisher": s.publisher()},
			{"@type": "Blog", "@id": home + "#blog", "url": home, "name": s.cfg.Title,
				"description": s.cfg.Tagline, "inLanguage": "en", "publisher": s.publisher(),
				"isPartOf": map[string]any{"@id": home + "#website"}},
		},
	})
}

type crumb struct{ name, url string }

func breadcrumbs(cs []crumb) map[string]any {
	items := make([]map[string]any, len(cs))
	for i, c := range cs {
		items[i] = map[string]any{"@type": "ListItem", "position": i + 1, "name": c.name, "item": c.url}
	}
	return map[string]any{"@context": "https://schema.org", "@type": "BreadcrumbList", "itemListElement": items}
}

// ldJSON encodes structured data for a <script type="application/ld+json">
// block. encoding/json escapes <, > and & (and U+2028/9) as \u sequences, so
// nothing in post content can close the script element or open a comment;
// that is what makes handing the bytes to the template as template.JS safe.
func ldJSON(v any) template.JS {
	b, err := json.Marshal(v)
	if err != nil {
		return "{}"
	}
	return template.JS(b) //nolint:gosec // HTML-escaped JSON, see above
}

// robots allows everything public and points at the sitemap. /admin and /api
// are 404 on this listener anyway; disallowing them is belt and braces.
func (s *Server) robots(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	w.Write([]byte("User-agent: *\nAllow: /\nDisallow: /admin\nDisallow: /api\n\nSitemap: " + s.abs("/sitemap.xml") + "\n"))
}

// sitemap lists the home page, every live post, and the category, tag and
// author pages that have live posts. Everything comes from the published-only
// queries, so drafts and scheduled posts can't appear.
func (s *Server) sitemap(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	posts, err := s.st.Published(ctx, store.Filter{}, sitemapMax-1000, 0)
	if err != nil {
		s.fail(w, err)
		return
	}
	cats, err := s.st.Categories(ctx)
	if err != nil {
		s.fail(w, err)
		return
	}
	tags, err := s.st.Tags(ctx)
	if err != nil {
		s.fail(w, err)
		return
	}
	type entry struct {
		Loc     string `xml:"loc"`
		LastMod string `xml:"lastmod,omitempty"`
	}
	type urlset struct {
		XMLName xml.Name `xml:"http://www.sitemaps.org/schemas/sitemap/0.9 urlset"`
		URLs    []entry  `xml:"url"`
	}
	// Listing pages change when one of their posts does.
	latest := map[string]time.Time{}
	bump := func(path string, t time.Time) {
		if t.After(latest[path]) {
			latest[path] = t
		}
	}
	var authors []string // author page paths, first seen first
	for _, p := range posts {
		t := modified(p)
		bump("/", t)
		if p.Category != nil {
			bump(categoryPath(p.Category.Slug), t)
		}
		for _, tg := range p.Tags {
			bump(tagPath(tg), t)
		}
		if u := authorURL(p); u != "" {
			if _, seen := latest[u]; !seen {
				authors = append(authors, u)
			}
			bump(u, t)
		}
	}
	lastmod := func(path string) string {
		if t, ok := latest[path]; ok {
			return t.UTC().Format(time.RFC3339)
		}
		return ""
	}
	set := urlset{URLs: []entry{{Loc: s.abs("/"), LastMod: lastmod("/")}}}
	for _, p := range posts {
		set.URLs = append(set.URLs, entry{Loc: s.abs(postPath(p.Slug)), LastMod: modified(p).UTC().Format(time.RFC3339)})
	}
	if len(posts) > 0 {
		set.URLs = append(set.URLs, entry{Loc: s.abs("/categories"), LastMod: lastmod("/")})
	}
	for _, c := range cats {
		if c.Published > 0 {
			set.URLs = append(set.URLs, entry{Loc: s.abs(categoryPath(c.Slug)), LastMod: lastmod(categoryPath(c.Slug))})
		}
	}
	for _, t := range tags {
		if t.Published > 0 {
			set.URLs = append(set.URLs, entry{Loc: s.abs(tagPath(t.Tag)), LastMod: lastmod(tagPath(t.Tag))})
		}
	}
	for _, a := range authors {
		set.URLs = append(set.URLs, entry{Loc: s.abs(a), LastMod: lastmod(a)})
	}
	// Agents only mentioned (never written a live post) have pages too.
	agents, err := s.st.Agents(ctx)
	if err != nil {
		s.fail(w, err)
		return
	}
	var agentsMod time.Time
	for _, a := range agents {
		if a.Hidden || (a.Published == 0 && a.Mentions == 0) {
			continue
		}
		p := agentPath(a.Slug)
		if _, done := latest[p]; !done {
			set.URLs = append(set.URLs, entry{Loc: s.abs(p), LastMod: a.UpdatedAt.UTC().Format(time.RFC3339)})
		}
		if t := latest[p]; t.After(agentsMod) {
			agentsMod = t
		}
		if a.UpdatedAt.After(agentsMod) {
			agentsMod = a.UpdatedAt
		}
	}
	if !agentsMod.IsZero() {
		set.URLs = append(set.URLs, entry{Loc: s.abs("/agents"), LastMod: agentsMod.UTC().Format(time.RFC3339)})
	}
	w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Write([]byte(xml.Header))
	xml.NewEncoder(w).Encode(set)
}

var (
	rootRelAttr = regexp.MustCompile(`(\s(?:src|href)=")/([^/])`)
	srcsetImg   = regexp.MustCompile(`(srcset="|, )/img/`)
)

// absolutize makes root-relative links and image URLs in rendered post HTML
// absolute, for feed readers that show it outside the site.
func (s *Server) absolutize(h string) string {
	base := strings.TrimRight(s.cfg.BaseURL, "/")
	h = rootRelAttr.ReplaceAllString(h, "${1}"+base+"/${2}")
	return srcsetImg.ReplaceAllString(h, "${1}"+base+"/img/")
}
