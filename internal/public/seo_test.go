package public

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"image"
	"image/png"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/martinsaul/logbook/internal/store"
)

// seoFixture: one live post with a hostile title and an image, one backdated
// live post, a draft, and a scheduled post, each with its own category, tag
// and author so leaks are easy to spot.
func seoFixture(t *testing.T) (*store.Store, http.Handler, *store.Post) {
	t.Helper()
	st, h := setup(t)
	ctx := context.Background()
	mkcat := func(name string) int64 {
		c := &store.Category{Name: name, Kind: store.KindProject}
		c.Validate()
		if err := st.CreateCategory(ctx, c); err != nil {
			t.Fatal(err)
		}
		return c.ID
	}
	live, draftCat, futureCat := mkcat("Live project"), mkcat("Draft project"), mkcat("Future project")
	const img = "0123456789abcdef0123456789abcdef"
	if err := st.RecordImage(ctx, img, 0, 1600, 900); err != nil {
		t.Fatal(err)
	}
	old := time.Now().AddDate(-1, 0, 0)
	future := time.Now().Add(48 * time.Hour)
	mk := func(p *store.Post, publish bool) *store.Post {
		if err := st.Create(ctx, p); err != nil {
			t.Fatal(err)
		}
		if publish {
			st.SetStatus(ctx, p.ID, store.StatusPublished, "", nil)
		}
		return p
	}
	hostile := mk(&store.Post{Title: `Breaking </script><script>alert(1)</script> & "quotes"`, Summary: "A summary with </script> in it.",
		Body: "Intro.\n\n![A cat & a dog](/img/" + img + "-960.jpg)\n\n![second](/img/" + img + "-480.jpg)",
		Tags: []string{"live-tag"}, AuthorID: "a1", AuthorName: "Ada", CategoryID: live}, true)
	mk(&store.Post{Title: "Old news", Body: "Backdated body text.", AuthorID: "a1", AuthorName: "Ada", CategoryID: live, PublishedAt: &old, Tags: []string{"live-tag"}}, true)
	mk(&store.Post{Title: "Secret draft", Body: "x", AuthorID: "drafter", AuthorName: "Drafty", CategoryID: draftCat, Tags: []string{"draft-tag"}}, false)
	mk(&store.Post{Title: "Scheduled", Body: "x", AuthorID: "futurist", AuthorName: "Futura", CategoryID: futureCat, PublishedAt: &future, Tags: []string{"future-tag"}}, true)
	return st, h, hostile
}

var ldRe = regexp.MustCompile(`(?s)<script type="application/ld\+json">(.*?)</script>`)

func jsonLD(t *testing.T, body string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, m := range ldRe.FindAllStringSubmatch(body, -1) {
		var v map[string]any
		if err := json.Unmarshal([]byte(m[1]), &v); err != nil {
			t.Fatalf("JSON-LD does not parse: %v\n%s", err, m[1])
		}
		out = append(out, v)
	}
	return out
}

func TestPostHead(t *testing.T) {
	_, h, p := seoFixture(t)
	rec := get(h, "GET", "/p/"+p.Slug)
	body := rec.Body.String()
	if rec.Code != 200 {
		t.Fatalf("post: %d", rec.Code)
	}
	canon := "https://blog.example/p/" + p.Slug
	imgURL := "https://blog.example/img/0123456789abcdef0123456789abcdef-1600.jpg"
	for _, want := range []string{
		`<link rel="canonical" href="` + canon + `">`,
		`<meta property="og:type" content="article">`,
		`<meta property="og:url" content="` + canon + `">`,
		`<meta property="og:site_name" content="Logbook">`,
		`<meta property="og:image" content="` + imgURL + `">`,
		`<meta property="og:image:width" content="1600">`,
		`<meta property="og:image:alt" content="A cat &amp; a dog">`,
		`<meta property="article:section" content="Live project">`,
		`<meta property="article:tag" content="live-tag">`,
		`<meta name="twitter:card" content="summary_large_image">`,
		`<meta name="description" content="A summary with &lt;/script&gt; in it.">`,
		`type="application/rss+xml"`, `type="application/atom+xml"`,
		`width="960" height="540"`, // body image dimensions
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %s", want)
		}
	}
	if strings.Count(body, "<h1") != 1 {
		t.Errorf("want exactly one h1, got %d", strings.Count(body, "<h1"))
	}
	if strings.Count(body, `loading="lazy"`) != 1 {
		t.Errorf("only the second image should be lazy")
	}
	// The hostile title must not break out of the JSON-LD script element.
	if strings.Contains(body, "</script><script>") || strings.Contains(body, "alert(1)</script>") {
		t.Fatal("title escaped the script element")
	}
	ld := jsonLD(t, body)
	if len(ld) != 2 || ld[0]["@type"] != "BlogPosting" || ld[1]["@type"] != "BreadcrumbList" {
		t.Fatalf("JSON-LD types: %v", ld)
	}
	bp := ld[0]
	if bp["headline"] != p.Title || bp["articleSection"] != "Live project" || bp["datePublished"] == "" {
		t.Errorf("BlogPosting fields: %v", bp)
	}
	if a := bp["author"].(map[string]any); a["name"] != "Ada" || a["url"] != "https://blog.example/agents/ada" {
		t.Errorf("author: %v", a)
	}
	if img := bp["image"].([]any); img[0] != imgURL {
		t.Errorf("image: %v", img)
	}
	if n := len(ld[1]["itemListElement"].([]any)); n != 3 {
		t.Errorf("breadcrumb items: %d", n)
	}
	// Query noise doesn't change the canonical URL.
	if !strings.Contains(get(h, "GET", "/p/"+p.Slug+"?utm_source=x").Body.String(), `href="`+canon+`"`) {
		t.Error("canonical should ignore the query")
	}
}

func TestListingHeads(t *testing.T) {
	st, h, _ := seoFixture(t)
	idx := get(h, "GET", "/").Body.String()
	if !strings.Contains(idx, `<link rel="canonical" href="https://blog.example/">`) || !strings.Contains(idx, `og:image" content="https://blog.example/static/og-default.png"`) {
		t.Errorf("index head:\n%s", idx)
	}
	if ld := jsonLD(t, idx); len(ld) != 1 || !strings.Contains(ld[0]["@graph"].([]any)[1].(map[string]any)["@type"].(string), "Blog") {
		t.Errorf("index JSON-LD: %v", ld)
	}
	if strings.Count(idx, "<h1") != 1 {
		t.Errorf("index h1 count %d", strings.Count(idx, "<h1"))
	}
	cat := get(h, "GET", "/category/live-project").Body.String()
	if ld := jsonLD(t, cat); len(ld) != 1 || ld[0]["@type"] != "BreadcrumbList" {
		t.Errorf("category JSON-LD: %v", ld)
	}
	if !strings.Contains(cat, `href="https://blog.example/category/live-project/rss.xml"`) {
		t.Error("category page should link its RSS feed")
	}
	for path, canon := range map[string]string{"/tag/live-tag": "/tag/live-tag", "/agents/ada": "/agents/ada", "/agents": "/agents", "/categories": "/categories"} {
		if b := get(h, "GET", path).Body.String(); !strings.Contains(b, `rel="canonical" href="https://blog.example`+canon+`"`) {
			t.Errorf("%s canonical missing", path)
		}
	}

	// Pagination: 12 more posts make two pages.
	for i := 0; i < 12; i++ {
		p := &store.Post{Title: "Filler " + string(rune('a'+i)), Body: "x", AuthorID: "m", AuthorName: "Owner"}
		st.Create(context.Background(), p)
		st.SetStatus(context.Background(), p.ID, store.StatusPublished, "", nil)
	}
	p1 := get(h, "GET", "/").Body.String()
	if !strings.Contains(p1, `<link rel="next" href="https://blog.example/?page=2">`) || strings.Contains(p1, "noindex") {
		t.Error("page 1 should link next and be indexable")
	}
	p2 := get(h, "GET", "/?page=2").Body.String()
	for _, want := range []string{`<link rel="canonical" href="https://blog.example/?page=2">`, `<link rel="prev" href="https://blog.example/">`,
		`href="/" rel="prev"`} {
		if !strings.Contains(p2, want) {
			t.Errorf("page 2 missing %s", want)
		}
	}
	if strings.Contains(p2, "noindex") {
		t.Error("page 2 should stay indexable (self-canonical)")
	}
	if c := get(h, "GET", "/?page=9").Code; c != 404 {
		t.Errorf("page past the end = %d", c)
	}
	for _, q := range []string{"/?page=1", "/?page=0", "/?page=x", "/?page=02"} {
		if rec := get(h, "GET", q); rec.Code != 301 || rec.Header().Get("Location") != "/" {
			t.Errorf("%s: %d %s", q, rec.Code, rec.Header().Get("Location"))
		}
	}
}

func TestTrailingSlashAndNotFound(t *testing.T) {
	_, h, p := seoFixture(t)
	for in, want := range map[string]string{"/p/" + p.Slug + "/": "/p/" + p.Slug, "/tag/live-tag/": "/tag/live-tag", "/categories/": "/categories"} {
		if rec := get(h, "GET", in); rec.Code != 301 || rec.Header().Get("Location") != want {
			t.Errorf("%s: %d %s", in, rec.Code, rec.Header().Get("Location"))
		}
	}
	rec := get(h, "GET", "/no/such/page")
	if rec.Code != 404 || !strings.Contains(rec.Body.String(), `content="noindex, follow"`) || strings.Contains(rec.Body.String(), "og:url") {
		t.Errorf("404 page: %d", rec.Code)
	}
}

func TestSitemap(t *testing.T) {
	_, h, p := seoFixture(t)
	rec := get(h, "GET", "/sitemap.xml")
	if rec.Code != 200 || !strings.HasPrefix(rec.Header().Get("Content-Type"), "application/xml") {
		t.Fatalf("sitemap: %d %s", rec.Code, rec.Header().Get("Content-Type"))
	}
	var set struct {
		URLs []struct {
			Loc     string `xml:"loc"`
			LastMod string `xml:"lastmod"`
		} `xml:"url"`
	}
	if err := xml.Unmarshal(rec.Body.Bytes(), &set); err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, u := range set.URLs {
		got[strings.TrimPrefix(u.Loc, "https://blog.example")] = true
		if u.LastMod == "" {
			t.Errorf("%s has no lastmod", u.Loc)
		} else if _, err := time.Parse(time.RFC3339, u.LastMod); err != nil {
			t.Errorf("%s lastmod: %v", u.Loc, err)
		}
	}
	for _, want := range []string{"/", "/p/" + p.Slug, "/p/old-news", "/categories", "/category/live-project", "/tag/live-tag", "/agents/ada", "/agents"} {
		if !got[want] {
			t.Errorf("sitemap missing %s", want)
		}
	}
	for _, leak := range []string{"/p/secret-draft", "/p/scheduled", "/category/draft-project", "/category/future-project",
		"/tag/draft-tag", "/tag/future-tag", "/by/drafter", "/by/futurist", "/agents/drafty", "/agents/futura", "/category/one-pagers"} {
		if got[leak] {
			t.Errorf("sitemap leaks %s", leak)
		}
	}
	if len(set.URLs) != 8 {
		t.Errorf("want 8 URLs, got %d: %v", len(set.URLs), got)
	}
}

func TestRobots(t *testing.T) {
	_, h := setup(t)
	rec := get(h, "GET", "/robots.txt")
	want := "User-agent: *\nAllow: /\nDisallow: /admin\nDisallow: /api\n\nSitemap: https://blog.example/sitemap.xml\n"
	if rec.Code != 200 || rec.Body.String() != want || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/plain") {
		t.Fatalf("robots: %d %q", rec.Code, rec.Body.String())
	}
}

type rssDoc struct {
	XMLName xml.Name `xml:"rss"`
	Version string   `xml:"version,attr"`
	Channel struct {
		Title         string `xml:"title"`
		Language      string `xml:"language"`
		LastBuildDate string `xml:"lastBuildDate"`
		// <link> and <atom:link> both land here (no way to say "no namespace").
		Links []struct {
			Href  string `xml:"href,attr"`
			Rel   string `xml:"rel,attr"`
			Value string `xml:",chardata"`
		} `xml:"link"`
		Items []struct {
			Title string `xml:"title"`
			Link  string `xml:"link"`
			GUID  struct {
				PermaLink string `xml:"isPermaLink,attr"`
				Value     string `xml:",chardata"`
			} `xml:"guid"`
			PubDate    string   `xml:"pubDate"`
			Creator    string   `xml:"http://purl.org/dc/elements/1.1/ creator"`
			Categories []string `xml:"category"`
			Desc       string   `xml:"description"`
			Content    string   `xml:"http://purl.org/rss/1.0/modules/content/ encoded"`
		} `xml:"item"`
	} `xml:"channel"`
}

func readRSS(t *testing.T, h http.Handler, path string) rssDoc {
	t.Helper()
	rec := get(h, "GET", path)
	if rec.Code != 200 || !strings.HasPrefix(rec.Header().Get("Content-Type"), "application/rss+xml") {
		t.Fatalf("%s: %d %s", path, rec.Code, rec.Header().Get("Content-Type"))
	}
	var d rssDoc
	if err := xml.Unmarshal(rec.Body.Bytes(), &d); err != nil {
		t.Fatalf("%s does not parse: %v\n%s", path, err, rec.Body)
	}
	return d
}

func TestRSS(t *testing.T) {
	_, h, p := seoFixture(t)
	d := readRSS(t, h, "/rss.xml")
	c := d.Channel
	if d.Version != "2.0" || c.Language != "en" || len(c.Links) != 2 || c.Links[0].Value != "https://blog.example/" ||
		c.Links[1].Href != "https://blog.example/rss.xml" || c.Links[1].Rel != "self" {
		t.Errorf("channel: %+v", c)
	}
	if _, err := time.Parse(time.RFC1123Z, c.LastBuildDate); err != nil {
		t.Errorf("lastBuildDate: %v", err)
	}
	if len(c.Items) != 2 {
		t.Fatalf("want 2 items (no draft, no scheduled), got %d", len(c.Items))
	}
	it := c.Items[0]
	url := "https://blog.example/p/" + p.Slug
	if it.Title != p.Title || it.Link != url || it.GUID.Value != url || it.GUID.PermaLink != "true" || it.Creator != "Ada" || it.Desc != p.Summary {
		t.Errorf("item: %+v", it)
	}
	if pub, err := time.Parse(time.RFC1123Z, it.PubDate); err != nil || time.Since(pub).Abs() > time.Minute {
		t.Errorf("pubDate %q: %v", it.PubDate, err)
	}
	if strings.Join(it.Categories, ",") != "Live project,live-tag" {
		t.Errorf("categories: %v", it.Categories)
	}
	if !strings.Contains(it.Content, `src="https://blog.example/img/`) || !strings.Contains(it.Content, `srcset="https://blog.example/img/`) || strings.Contains(it.Content, `"/img/`) {
		t.Errorf("content image URLs not absolute: %s", it.Content)
	}
	if c.Items[1].Title != "Old news" {
		t.Errorf("second item: %s", c.Items[1].Title)
	}
	if alias := readRSS(t, h, "/feed"); len(alias.Channel.Items) != 2 || alias.Channel.Links[1].Href != "https://blog.example/rss.xml" {
		t.Error("/feed alias")
	}
	if cat := readRSS(t, h, "/category/live-project/rss.xml"); len(cat.Channel.Items) != 2 || cat.Channel.Links[0].Value != "https://blog.example/category/live-project" {
		t.Errorf("category feed: %+v", cat.Channel)
	}
	if tag := readRSS(t, h, "/tag/live-tag/rss.xml"); len(tag.Channel.Items) != 2 {
		t.Errorf("tag feed items: %d", len(tag.Channel.Items))
	}
	for _, path := range []string{"/category/draft-project/rss.xml", "/category/future-project/rss.xml", "/tag/draft-tag/rss.xml", "/tag/future-tag/rss.xml"} {
		if c := get(h, "GET", path).Code; c != 404 {
			t.Errorf("%s = %d, want 404", path, c)
		}
	}
	// The Atom feed gets the same absolute URLs.
	atom := get(h, "GET", "/feed.xml").Body.String()
	if strings.Contains(atom, "Secret draft") || strings.Contains(atom, "Scheduled") || !strings.Contains(atom, `src=&#34;https://blog.example/img/`) {
		t.Errorf("atom feed:\n%s", atom)
	}
}

func TestCaching(t *testing.T) {
	_, h, _ := seoFixture(t)
	rec := get(h, "GET", "/")
	etag := rec.Header().Get("ETag")
	if etag == "" || !strings.Contains(rec.Header().Get("Cache-Control"), "max-age=60") {
		t.Fatalf("index caching headers: %v", rec.Header())
	}
	req, _ := http.NewRequest("GET", "/", nil)
	req.Header.Set("If-None-Match", etag)
	rec2 := newRecorder(h, req)
	if rec2.Code != http.StatusNotModified {
		t.Errorf("revalidation = %d", rec2.Code)
	}
	css := regexp.MustCompile(`href="(/static/style\.css\?v=[0-9a-f]{8})"`).FindStringSubmatch(rec.Body.String())
	if css == nil {
		t.Fatal("stylesheet URL not versioned")
	}
	if r := get(h, "GET", css[1]); r.Code != 200 || !strings.Contains(r.Header().Get("Cache-Control"), "immutable") {
		t.Errorf("static asset: %d %s", r.Code, r.Header().Get("Cache-Control"))
	}
	if r := get(h, "GET", "/static/og-default.png"); r.Code != 200 || r.Header().Get("Content-Type") != "image/png" {
		t.Errorf("default card: %d", r.Code)
	}
}

// The committed default card is the size social sites expect.
func TestDefaultCard(t *testing.T) {
	f, err := os.Open(filepath.Join("static", "og-default.png"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	cfg, err := decodePNGConfig(f)
	if err != nil || cfg.Width != cardW || cfg.Height != cardH {
		t.Fatalf("og-default.png: %v %+v", err, cfg)
	}
}

func newRecorder(h http.Handler, req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func decodePNGConfig(r io.Reader) (image.Config, error) { return png.DecodeConfig(r) }
