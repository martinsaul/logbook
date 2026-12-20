// Package public serves the internet-facing site. Pages are read-only; the
// only writes are email-verified comments and newsletter subscriptions (see
// comments.go and subscribe.go), and every POST passes cross-origin checks.
package public

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/martinsaul/logbook/internal/ident"
	"github.com/martinsaul/logbook/internal/mail"
	"github.com/martinsaul/logbook/internal/render"
	"github.com/martinsaul/logbook/internal/store"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static
var staticFS embed.FS

const pageSize = 10

type Config struct {
	TrustedProxies []netip.Prefix // peers whose client-IP header is believed
	Title          string
	Tagline        string
	OwnerName      string // display name for "edited by" and moderation notes; default "Owner"
	SourceURL      string // footer link to the source code (AGPL-3.0 section 13); "" hides it
	CardFile       string // optional PNG to use as the default social card instead of the built-in one
	BaseURL        string // e.g. https://blog.example.com
	ImgDir         string // published image renditions
	Secret         []byte // HMAC key for comment form tokens and IP hashes

	// Email features. A nil key or Mail disables the matching feature: the
	// site still serves, and shows "temporarily unavailable" instead.
	CommenterKey   *ident.CommenterKey
	SubscriberKeys *ident.SubscriberKeys
	Mail           mail.Sender
}

type Server struct {
	cfg    Config
	st     *store.Store
	pages  map[string]*template.Template
	limit  *limiter
	assets map[string]string // static path -> versioned URL
	card   *customCard       // nil = the built-in default social card
	now    func() time.Time
}

// ownerName is the owner's display name.
func (s *Server) ownerName() string {
	if s.cfg.OwnerName != "" {
		return s.cfg.OwnerName
	}
	return "Owner"
}

func New(cfg Config, st *store.Store) *Server {
	srv := &Server{cfg: cfg, st: st, limit: &limiter{buckets: map[string]*bucket{}}, assets: map[string]string{}, now: time.Now,
		card: loadCard(cfg.CardFile)}
	// Static assets are cached for a year, so their URLs carry a content hash.
	fs.WalkDir(staticFS, "static", func(path string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			b, _ := staticFS.ReadFile(path)
			sum := sha256.Sum256(b)
			srv.assets[path] = "/" + path + "?v=" + hex.EncodeToString(sum[:4])
		}
		return nil
	})
	funcs := template.FuncMap{
		"date":      func(t *time.Time) string { return t.Format("2 Jan 2006") },
		"iso":       func(t *time.Time) string { return t.Format(time.RFC3339) },
		"day":       func(t time.Time) string { return t.Format("2 Jan 2006") },
		"isoT":      func(t time.Time) string { return t.Format(time.RFC3339) },
		"asset":     func(name string) string { return srv.assets["static/"+name] },
		"page":      pageURL,
		"authorURL": authorURL,
		"owner":     srv.ownerName,
	}
	srv.pages = map[string]*template.Template{}
	for _, name := range []string{"index", "post", "notfound", "categories", "comment_email", "verify", "me", "message", "agents", "agent"} {
		srv.pages[name] = template.Must(template.New("").Funcs(funcs).ParseFS(templateFS, "templates/layout.html",
			"templates/forms.html", "templates/"+name+".html"))
	}
	return srv
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.index)
	mux.HandleFunc("GET /p/{slug}", s.post)
	mux.HandleFunc("POST /p/{slug}/comments", s.postComment)
	mux.HandleFunc("GET /comments/verify/{id}", s.verifyPage)
	mux.HandleFunc("POST /comments/verify/{id}", s.verify)
	mux.HandleFunc("GET /me", s.mePage)
	mux.HandleFunc("POST /me/username", s.setUsername)
	mux.HandleFunc("POST /me/forget", s.forget)
	mux.HandleFunc("POST /subscribe", s.subscribe)
	mux.HandleFunc("GET /subscribe/confirm", s.confirmPage)
	mux.HandleFunc("POST /subscribe/confirm", s.confirm)
	mux.HandleFunc("GET /unsubscribe", s.unsubscribePage)
	mux.HandleFunc("POST /unsubscribe", s.unsubscribe)
	mux.HandleFunc("GET /tag/{tag}", s.index)
	mux.HandleFunc("GET /tag/{tag}/rss.xml", s.rss)
	mux.HandleFunc("GET /category/{category}", s.index)
	mux.HandleFunc("GET /category/{category}/rss.xml", s.rss)
	mux.HandleFunc("GET /categories", s.categories)
	mux.HandleFunc("GET /by/{author}", s.byAuthor)
	mux.HandleFunc("GET /agents", s.agentsIndex)
	mux.HandleFunc("GET /agents/{slug}", s.agentPage)
	mux.HandleFunc("GET /feed.xml", s.feed)
	mux.HandleFunc("GET /rss.xml", s.rss)
	mux.HandleFunc("GET /feed", s.rss)
	mux.HandleFunc("GET /sitemap.xml", s.sitemap)
	mux.HandleFunc("GET /robots.txt", s.robots)
	// One URL per page: a trailing slash redirects to the bare path.
	for _, p := range []string{"/p/{slug}/{$}", "/tag/{tag}/{$}", "/category/{category}/{$}", "/by/{author}/{$}", "/categories/{$}", "/agents/{$}", "/agents/{slug}/{$}"} {
		mux.HandleFunc("GET "+p, func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, strings.TrimSuffix(r.URL.EscapedPath(), "/"), http.StatusMovedPermanently)
		})
	}
	if s.card != nil {
		mux.Handle("GET /og-card.png", s.card)
	}
	mux.Handle("GET /static/", cacheFor(365*24*time.Hour, http.FileServerFS(staticFS)))
	mux.Handle("GET /img/", cacheFor(365*24*time.Hour, http.StripPrefix("/img/", http.FileServer(noDirs{http.Dir(s.cfg.ImgDir)}))))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok")) })
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		s.notFound(w)
	})
	// CSRF: refuse cross-origin browser POSTs (Sec-Fetch-Site / Origin). Mail
	// clients' RFC 8058 one-click unsubscribe POSTs send neither and pass.
	return securityHeaders(http.NewCrossOriginProtection().Handler(mux))
}

type pageData struct {
	Site     Config
	Meta     Meta
	Heading  string
	BrandH1  bool       // the home page's only h1 is the site name
	Feeds    []feedLink // extra feeds for this listing
	Posts    []*store.Post
	Entries  []entry // a post listing, bodies rendered (listing.go)
	Post     *store.Post
	Body     template.HTML // the post, rendered
	NextPage int
	PrevPage int
	BasePath string
	Comments []store.Comment
	Threads  []commentView
	ReplyTo  *store.Comment // the comment the form answers (?reply=id)
	ReplyID  int64          // carried through email verification
	FormTok  string
	Notice   string
	Category *store.Category // the category being listed
	Projects []store.Category
	Personal []store.Category

	// Agent pages.
	Agent       *store.Agent
	Agents      []store.Agent
	Bio         template.HTML
	Mentioned   []*store.Post
	ProjectCats []store.Category

	// Comments, identity and subscriptions.
	Me          *store.Commenter // the commenter this device is signed in as
	CommentsOff bool             // new visitors can't verify right now
	SubscribeOn bool
	SubTok      string
	Draft       string // comment text carried through verification
	Email       string // echoed back into a form after an error
	Error       string
	VerifyID    string
	LinkTok     string // magic-link token, posted back by the confirm button
	Expired     bool
	Text        string // message page
	Back        string // link back (a post, or /)
	Action      string // message page: single-button form
	Fields      map[string]string
	Button      string
}

type feedLink struct{ Title, Href string }

func (s *Server) index(w http.ResponseWriter, r *http.Request) {
	f := store.Filter{Tag: r.PathValue("tag"), Author: r.PathValue("author"), Category: r.PathValue("category")}
	tag, author := f.Tag, f.Author
	if tag != "" {
		if canon := store.TagSlug(tag); canon != tag && canon != "" {
			http.Redirect(w, r, tagPath(canon), http.StatusMovedPermanently)
			return
		}
	}
	page := 1
	if v, ok := r.URL.Query()["page"]; ok {
		// ?page=1, ?page=junk and friends all mean the bare listing.
		if n, err := strconv.Atoi(v[0]); err == nil && n > 1 && strconv.Itoa(n) == v[0] {
			page = n
		} else {
			http.Redirect(w, r, r.URL.EscapedPath(), http.StatusMovedPermanently)
			return
		}
	}
	posts, err := s.st.Published(r.Context(), f, pageSize+1, (page-1)*pageSize)
	if err != nil {
		s.fail(w, err)
		return
	}
	// Empty filtered listings are 404s, so an unused category or tag isn't a
	// page; so is any page past the last.
	if len(posts) == 0 && (page > 1 || tag != "" || author != "" || f.Category != "") {
		s.notFound(w)
		return
	}
	path := r.URL.EscapedPath()
	d := pageData{Site: s.cfg, BasePath: path}
	m := &d.Meta
	switch {
	case f.Category != "":
		c, err := s.st.CategoryBySlug(r.Context(), f.Category)
		if errors.Is(err, store.ErrNotFound) {
			s.notFound(w)
			return
		}
		if err != nil {
			s.fail(w, err)
			return
		}
		d.Category, d.Heading = c, c.Name
		m.Title, m.OGTitle = c.Name+" - "+s.cfg.Title, c.Name
		m.Description = c.Description
		if m.Description == "" {
			m.Description = "Posts filed under " + c.Name + " on " + s.cfg.Title + "."
		}
		d.Feeds = []feedLink{{c.Name + " - " + s.cfg.Title + " (RSS)", s.abs(categoryPath(c.Slug) + "/rss.xml")}}
		m.JSONLD = []template.JS{ldJSON(breadcrumbs([]crumb{{s.cfg.Title, s.abs("/")}, {"Categories", s.abs("/categories")}, {c.Name, s.abs(categoryPath(c.Slug))}}))}
	case tag != "":
		d.Heading = "Tagged " + tag
		m.Title, m.OGTitle = "Posts tagged "+tag+" - "+s.cfg.Title, "Posts tagged "+tag
		m.Description = "Posts tagged \u201c" + tag + "\u201d on " + s.cfg.Title + ": " + lowerFirst(s.cfg.Tagline)
		d.Feeds = []feedLink{{"#" + tag + " - " + s.cfg.Title + " (RSS)", s.abs(tagPath(tag) + "/rss.xml")}}
	case author != "":
		name := posts[0].AuthorName
		d.Heading = "Written by " + name
		m.Title, m.OGTitle = "Posts by "+name+" - "+s.cfg.Title, "Posts by "+name
		m.Description = "Field notes written by " + name + " on " + s.cfg.Title + "."
	default:
		m.Title, m.OGTitle, m.Description = s.cfg.Title, s.cfg.Title, s.cfg.Tagline
		if s.cfg.Tagline != "" {
			m.Title += " - " + s.cfg.Tagline
		}
		d.BrandH1 = true
		if page == 1 {
			m.JSONLD = []template.JS{s.siteJSONLD()}
		}
	}
	if len(posts) > pageSize {
		posts, d.NextPage = posts[:pageSize], page+1
	}
	if page > 1 {
		d.PrevPage = page - 1
	}
	s.listingMeta(m, path, page, d.NextPage > 0)
	d.Posts = posts
	if d.Entries, err = s.entries(r.Context(), posts, page == 1); err != nil {
		s.fail(w, err)
		return
	}
	s.withSubscribe(w, &d)
	s.render(w, r, http.StatusOK, "index", d)
}

func lowerFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToLower(s[:1]) + s[1:]
}

// categories lists categories with live posts: Projects (One-pagers last), then Personal.
func (s *Server) categories(w http.ResponseWriter, r *http.Request) {
	cats, err := s.st.Categories(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	d := pageData{Site: s.cfg, Heading: "Categories", Meta: Meta{Title: "Categories - " + s.cfg.Title, OGTitle: "Categories",
		Description: "Every project and personal category on " + s.cfg.Title + "."}}
	for _, c := range cats {
		switch {
		case c.Published == 0:
		case c.Kind == store.KindPersonal:
			d.Personal = append(d.Personal, c)
		default:
			d.Projects = append(d.Projects, c)
		}
	}
	s.listingMeta(&d.Meta, "/categories", 1, false)
	d.Meta.NoIndex = d.Projects == nil && d.Personal == nil
	s.render(w, r, http.StatusOK, "categories", d)
}

func (s *Server) post(w http.ResponseWriter, r *http.Request) {
	p, err := s.st.PublishedBySlug(r.Context(), r.PathValue("slug"))
	if errors.Is(err, store.ErrNotFound) {
		s.notFound(w)
		return
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	comments, err := s.st.Comments(r.Context(), p.ID, false)
	if err != nil {
		s.fail(w, err)
		return
	}
	meta, body := s.postMeta(r.Context(), p)
	d := pageData{Site: s.cfg, Meta: meta, Post: p, Body: body, Comments: comments, Threads: s.threads(r.Context(), comments),
		FormTok: s.formToken(p.ID, s.now()), Notice: commentNotices[r.URL.Query().Get("comment")]}
	if v := r.URL.Query().Get("reply"); v != "" {
		// The reply form is the post page again; keep it out of the index.
		d.Meta.NoIndex = true
		if id, err := strconv.ParseInt(v, 10, 64); err == nil {
			for i := range comments {
				if comments[i].ID == id {
					d.ReplyTo = &comments[i]
				}
			}
		}
	}
	w.Header().Set("Vary", "Cookie")
	if _, err := r.Cookie(commenterCookie); err == nil {
		// Personalised ("commenting as"): never cache in a shared cache. With
		// Cache-Control set, render skips the ETag and conditional handling.
		w.Header().Set("Cache-Control", "private, no-store")
		d.Me, _ = s.identify(r)
	}
	d.CommentsOff = d.Me == nil && !s.commentsOn() || s.cfg.CommenterKey == nil
	// withSubscribe -> allowForms opens form-action 'self' for the comment
	// form and the subscribe box.
	s.withSubscribe(w, &d)
	s.render(w, r, http.StatusOK, "post", d)
}

// withSubscribe adds the subscribe box and lets the page submit forms.
func (s *Server) withSubscribe(w http.ResponseWriter, d *pageData) {
	allowForms(w)
	d.SubscribeOn = s.subscribeOn()
	d.SubTok = s.formToken(subscribeFormID, s.now())
}

// allowForms relaxes the CSP's form-action for pages with forms (comment,
// subscribe, verification). Still no scripts.
func allowForms(w http.ResponseWriter) {
	w.Header().Set("Content-Security-Policy", strings.Replace(publicCSP, "form-action 'none'", "form-action 'self'", 1))
}

func (s *Server) notFound(w http.ResponseWriter) {
	s.render(w, nil, http.StatusNotFound, "notfound", pageData{Site: s.cfg,
		Meta: Meta{Title: "Not found - " + s.cfg.Title, Description: s.cfg.Tagline, NoIndex: true}})
}

// renderPrivate serves a per-visitor page (forms with tokens, identity): no
// caching, no ETag, never indexed.
func (s *Server) renderPrivate(w http.ResponseWriter, status int, name string, d pageData) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer") // magic-link tokens stay out of Referer
	allowForms(w)
	d.Meta.NoIndex = true
	if d.Meta.Description == "" {
		d.Meta.Description = s.cfg.Tagline
	}
	s.render(w, nil, status, name, d)
}

// render writes a page. Successful pages get a short shared cache lifetime
// (a CDN may front the site) and an ETag, so revalidation is a cheap 304.
// A handler that already set Cache-Control (private, no-store) keeps it, and
// such responses get no ETag and no conditional handling; nor do non-200
// responses or a nil r.
func (s *Server) render(w http.ResponseWriter, r *http.Request, status int, name string, d pageData) {
	var buf bytes.Buffer
	if err := s.pages[name].ExecuteTemplate(&buf, "layout", d); err != nil {
		slog.Error("render", "page", name, "err", err)
		http.Error(w, "something broke", http.StatusInternalServerError)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	if cc := h.Get("Cache-Control"); cc != "" || status != http.StatusOK || r == nil {
		if cc == "" {
			h.Set("Cache-Control", "public, max-age=60")
		}
		w.WriteHeader(status)
		w.Write(buf.Bytes())
		return
	}
	sum := sha256.Sum256(buf.Bytes())
	h.Set("Cache-Control", "public, max-age=60, must-revalidate")
	h.Set("ETag", `"`+hex.EncodeToString(sum[:12])+`"`)
	http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(buf.Bytes()))
}

func (s *Server) fail(w http.ResponseWriter, err error) {
	slog.Error("public", "err", err)
	http.Error(w, "something broke", http.StatusInternalServerError)
}

// feedPosts returns the latest live posts for a feed, optionally narrowed to
// a category or tag. ok is false when the filter names nothing with posts.
func (s *Server) feedPosts(w http.ResponseWriter, r *http.Request) (posts []*store.Post, title, link string, ok bool) {
	f := store.Filter{Tag: r.PathValue("tag"), Category: r.PathValue("category")}
	title, link = s.cfg.Title, "/"
	if f.Tag != "" {
		if canon := store.TagSlug(f.Tag); canon != f.Tag && canon != "" {
			http.Redirect(w, r, tagPath(canon)+"/rss.xml", http.StatusMovedPermanently)
			return nil, "", "", false
		}
		title, link = "#"+f.Tag+" - "+s.cfg.Title, tagPath(f.Tag)
	}
	posts, err := s.st.Published(r.Context(), f, 20, 0)
	if err != nil {
		s.fail(w, err)
		return nil, "", "", false
	}
	if f.Category != "" {
		if len(posts) == 0 {
			s.notFound(w)
			return nil, "", "", false
		}
		title, link = posts[0].Category.Name+" - "+s.cfg.Title, categoryPath(f.Category)
	}
	if f.Tag != "" && len(posts) == 0 {
		s.notFound(w)
		return nil, "", "", false
	}
	return posts, title, link, true
}

// lastUpdate is the newest change among posts, or now for an empty feed.
func lastUpdate(posts []*store.Post) time.Time {
	var t time.Time
	for _, p := range posts {
		if m := modified(p); m.After(t) {
			t = m
		}
	}
	if t.IsZero() {
		return time.Now().UTC()
	}
	return t
}

// Atom feed of the latest posts, with full rendered content.
func (s *Server) feed(w http.ResponseWriter, r *http.Request) {
	posts, _, _, ok := s.feedPosts(w, r)
	if !ok {
		return
	}
	type link struct {
		Href string `xml:"href,attr"`
		Rel  string `xml:"rel,attr,omitempty"`
		Type string `xml:"type,attr,omitempty"`
	}
	type category struct {
		Term  string `xml:"term,attr"`
		Label string `xml:"label,attr,omitempty"`
	}
	type content struct {
		Type string `xml:"type,attr"`
		Body string `xml:",chardata"`
	}
	type entry struct {
		Title      string     `xml:"title"`
		ID         string     `xml:"id"`
		Link       link       `xml:"link"`
		Published  string     `xml:"published"`
		Updated    string     `xml:"updated"`
		Author     string     `xml:"author>name"`
		Summary    string     `xml:"summary,omitempty"`
		Categories []category `xml:"category"`
		Content    content    `xml:"content"`
	}
	type atom struct {
		XMLName  xml.Name `xml:"http://www.w3.org/2005/Atom feed"`
		Title    string   `xml:"title"`
		Subtitle string   `xml:"subtitle,omitempty"`
		ID       string   `xml:"id"`
		Updated  string   `xml:"updated"`
		Links    []link   `xml:"link"`
		Entries  []entry  `xml:"entry"`
	}
	links := s.linkable(r.Context())
	f := atom{Title: s.cfg.Title, Subtitle: s.cfg.Tagline, ID: s.abs("/"), Updated: lastUpdate(posts).Format(time.RFC3339),
		Links: []link{{Href: s.abs("/"), Rel: "alternate", Type: "text/html"}, {Href: s.abs("/feed.xml"), Rel: "self"}}}
	for _, p := range posts {
		url := s.abs(postPath(p.Slug))
		var cats []category
		if p.Category != nil {
			cats = append(cats, category{Term: p.Category.Slug, Label: p.Category.Name})
		}
		for _, t := range p.Tags {
			cats = append(cats, category{Term: t})
		}
		f.Entries = append(f.Entries, entry{
			Title: p.Title, ID: url, Link: link{Href: url},
			Published: p.PublishedAt.Format(time.RFC3339), Updated: modified(p).Format(time.RFC3339),
			Author: p.AuthorName, Summary: p.Summary, Categories: cats,
			Content: content{Type: "html", Body: s.absolutize(string(render.UnlinkAgents(render.HTML(p.Body), links)))},
		})
	}
	w.Header().Set("Content-Type", "application/atom+xml; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.Write([]byte(xml.Header))
	xml.NewEncoder(w).Encode(f)
}

// RSS 2.0 feed of the latest posts (site-wide, or one category or tag), with
// the summary as the description and the full post in content:encoded.
func (s *Server) rss(w http.ResponseWriter, r *http.Request) {
	posts, title, link, ok := s.feedPosts(w, r)
	if !ok {
		return
	}
	type atomLink struct {
		XMLName xml.Name `xml:"atom:link"`
		Href    string   `xml:"href,attr"`
		Rel     string   `xml:"rel,attr"`
		Type    string   `xml:"type,attr"`
	}
	type guid struct {
		PermaLink string `xml:"isPermaLink,attr"`
		Value     string `xml:",chardata"`
	}
	type cdata struct {
		Value string `xml:",cdata"`
	}
	type item struct {
		Title       string   `xml:"title"`
		Link        string   `xml:"link"`
		GUID        guid     `xml:"guid"`
		PubDate     string   `xml:"pubDate"`
		Creator     string   `xml:"dc:creator"`
		Categories  []string `xml:"category"`
		Description string   `xml:"description,omitempty"`
		Content     cdata    `xml:"content:encoded"`
	}
	type channel struct {
		Title         string   `xml:"title"`
		Link          string   `xml:"link"`
		Description   string   `xml:"description"`
		Language      string   `xml:"language"`
		LastBuildDate string   `xml:"lastBuildDate"`
		Self          atomLink `xml:"atom:link"`
		Items         []item   `xml:"item"`
	}
	type rss struct {
		XMLName xml.Name `xml:"rss"`
		Version string   `xml:"version,attr"`
		Atom    string   `xml:"xmlns:atom,attr"`
		Content string   `xml:"xmlns:content,attr"`
		DC      string   `xml:"xmlns:dc,attr"`
		Channel channel  `xml:"channel"`
	}
	links := s.linkable(r.Context())
	self := s.abs(r.URL.EscapedPath())
	if r.URL.Path == "/feed" {
		self = s.abs("/rss.xml")
	}
	doc := rss{Version: "2.0", Atom: "http://www.w3.org/2005/Atom", Content: "http://purl.org/rss/1.0/modules/content/",
		DC: "http://purl.org/dc/elements/1.1/", Channel: channel{
			Title: title, Link: s.abs(link), Description: cmp.Or(s.cfg.Tagline, s.cfg.Title), Language: "en",
			LastBuildDate: lastUpdate(posts).Format(time.RFC1123Z),
			Self:          atomLink{Href: self, Rel: "self", Type: "application/rss+xml"},
		}}
	for _, p := range posts {
		url := s.abs(postPath(p.Slug))
		var cats []string
		if p.Category != nil {
			cats = append(cats, p.Category.Name)
		}
		cats = append(cats, p.Tags...)
		doc.Channel.Items = append(doc.Channel.Items, item{
			Title: p.Title, Link: url, GUID: guid{PermaLink: "true", Value: url},
			PubDate: p.PublishedAt.Format(time.RFC1123Z), Creator: p.AuthorName, Categories: cats,
			Description: cmp.Or(p.Summary, render.Excerpt(p.Body, descMax)), Content: cdata{s.absolutize(string(render.UnlinkAgents(render.HTML(p.Body), links)))},
		})
	}
	w.Header().Set("Content-Type", "application/rss+xml; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.Write([]byte(xml.Header))
	xml.NewEncoder(w).Encode(doc)
}

// No scripts at all on the public site.
const publicCSP = "default-src 'none'; img-src 'self'; style-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", publicCSP)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), interest-cohort=()")
		next.ServeHTTP(w, r)
	})
}

func cacheFor(d time.Duration, next http.Handler) http.Handler {
	v := "public, max-age=" + strconv.Itoa(int(d.Seconds())) + ", immutable"
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", v)
		next.ServeHTTP(w, r)
	})
}

// noDirs refuses directory listings.
type noDirs struct{ fs http.FileSystem }

func (n noDirs) Open(name string) (http.File, error) {
	f, err := n.fs.Open(name)
	if err != nil {
		return nil, err
	}
	if st, err := f.Stat(); err != nil || st.IsDir() {
		f.Close()
		return nil, fs.ErrNotExist
	}
	return f, nil
}
