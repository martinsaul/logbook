package public

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/martinsaul/logbook/internal/store"
)

func setup(t *testing.T) (*store.Store, http.Handler) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st, New(Config{Title: "Logbook", BaseURL: "https://blog.example", ImgDir: dir, TrustedProxies: testProxies, Secret: []byte("0123456789abcdef0123456789abcdef")}, st).Handler()
}

func get(h http.Handler, method, path string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(method, path, nil))
	return rec
}

func TestDraftsAreInvisible(t *testing.T) {
	st, h := setup(t)
	ctx := context.Background()
	draft := &store.Post{Title: "Secret draft", Body: "nope", AuthorID: "a1", AuthorName: "Ada"}
	live := &store.Post{Title: "The Great Gradle Incident", Body: "It was *fine*.\n\n<script>alert(1)</script>",
		Tags: []string{"Fleet", "gradle"}, AuthorID: "a2", AuthorName: "Finn"}
	for _, p := range []*store.Post{draft, live} {
		if err := st.Create(ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.SetStatus(ctx, live.ID, store.StatusPublished, "", nil); err != nil {
		t.Fatal(err)
	}

	idx := get(h, "GET", "/")
	if idx.Code != 200 || !strings.Contains(idx.Body.String(), "Great Gradle") || strings.Contains(idx.Body.String(), "Secret draft") {
		t.Fatalf("index wrong: %d\n%s", idx.Code, idx.Body)
	}
	if c := get(h, "GET", "/p/"+draft.Slug).Code; c != 404 {
		t.Fatalf("draft reachable: %d", c)
	}
	post := get(h, "GET", "/p/"+live.Slug)
	body := post.Body.String()
	if post.Code != 200 || !strings.Contains(body, "<em>fine</em>") {
		t.Fatalf("post wrong: %d\n%s", post.Code, body)
	}
	// The only script elements allowed are inert JSON-LD blocks.
	if strings.Count(body, "<script") != strings.Count(body, `<script type="application/ld+json">`) || strings.Contains(body, "alert(1)") {
		t.Fatal("script not sanitised")
	}
	if !strings.Contains(post.Header().Get("Content-Security-Policy"), "default-src 'none'") {
		t.Fatal("missing CSP")
	}
	if c := get(h, "GET", "/tag/gradle").Code; c != 200 {
		t.Fatalf("tag page: %d", c)
	}
	if rec := get(h, "GET", "/by/a2"); rec.Code != 301 || rec.Header().Get("Location") != "/agents/finn" {
		t.Fatalf("old author page: %d %s", rec.Code, rec.Header().Get("Location"))
	}
	if c := get(h, "GET", "/agents/finn").Code; c != 200 {
		t.Fatalf("agent page: %d", c)
	}
	if c := get(h, "GET", "/agents/ada").Code; c != 404 {
		t.Fatalf("a draft-only agent has no page: %d", c)
	}
	if feed := get(h, "GET", "/feed.xml"); feed.Code != 200 || !strings.Contains(feed.Body.String(), "Great Gradle") {
		t.Fatalf("feed: %d", feed.Code)
	}
}

func TestReadOnly(t *testing.T) {
	_, h := setup(t)
	for _, m := range []string{"POST", "PUT", "DELETE", "PATCH"} {
		if c := get(h, m, "/").Code; c != http.StatusMethodNotAllowed {
			t.Errorf("%s / = %d", m, c)
		}
	}
	if c := get(h, "GET", "/img/").Code; c != 404 {
		t.Errorf("image dir listing = %d", c)
	}
}

// testProxies trusts httptest's default peer (192.0.2.1), so tests can set the
// client address through the proxy header.
var testProxies = []netip.Prefix{netip.MustParsePrefix("192.0.2.1/32")}

func post(h http.Handler, path string, form url.Values, ip string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("POST", path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("CF-Connecting-IP", ip)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestTaxonomyAndBackdating(t *testing.T) {
	st, h := setup(t)
	ctx := context.Background()
	one, _ := st.CategoryBySlug(ctx, store.CategoryOnePagers)
	personal, _ := st.CategoryBySlug(ctx, store.CategoryPersonal)
	powerwatch := &store.Category{Name: "Powerwatch", Kind: store.KindProject, Description: "UPS monitoring."}
	powerwatch.Validate()
	st.CreateCategory(ctx, powerwatch)
	empty := &store.Category{Name: "Empty project", Kind: store.KindProject}
	empty.Validate()
	st.CreateCategory(ctx, empty)

	old := time.Now().AddDate(-3, 0, 0)
	future := time.Now().Add(72 * time.Hour)
	mk := func(title string, cat int64, at *time.Time, tags ...string) {
		p := &store.Post{Title: title, Body: "x", AuthorID: "m", AuthorName: "Owner", CategoryID: cat, PublishedAt: at, Tags: tags}
		if err := st.Create(ctx, p); err != nil {
			t.Fatal(err)
		}
		st.SetStatus(ctx, p.ID, store.StatusPublished, "", nil)
	}
	mk("Fresh UPS notes", powerwatch.ID, nil, "ups")
	mk("Ancient one pager", one.ID, &old, "ups", "retro")
	mk("Not yet", personal.ID, &future, "secret-plans")

	idx := get(h, "GET", "/").Body.String()
	fresh, ancient := strings.Index(idx, "Fresh UPS notes"), strings.Index(idx, "Ancient one pager")
	if fresh < 0 || ancient < 0 || fresh > ancient {
		t.Fatalf("backdated post should sort after the fresh one: %d %d", fresh, ancient)
	}
	if strings.Contains(idx, "Not yet") {
		t.Fatal("future-dated post visible on index")
	}
	if !strings.Contains(idx, `href="/category/powerwatch"`) || !strings.Contains(idx, `href="/tag/retro"`) {
		t.Fatal("index should show category and tags")
	}
	if !strings.Contains(idx, old.UTC().Format("2 Jan 2006")) {
		t.Fatal("index should show the backdated date")
	}
	if c := get(h, "GET", "/p/not-yet").Code; c != 404 {
		t.Fatalf("future post reachable: %d", c)
	}
	cat := get(h, "GET", "/category/one-pagers")
	if body := cat.Body.String(); cat.Code != 200 || !strings.Contains(body, "Ancient one pager") || strings.Contains(body, "Fresh UPS") ||
		!strings.Contains(body, "Projects that fit in a single post.") {
		t.Fatalf("category page: %d", cat.Code)
	}
	for _, p := range []string{"/category/nope", "/category/empty-project", "/category/personal", "/tag/secret-plans"} {
		if c := get(h, "GET", p).Code; c != 404 {
			t.Errorf("%s = %d, want 404", p, c)
		}
	}
	if tag := get(h, "GET", "/tag/ups").Body.String(); !strings.Contains(tag, "Fresh UPS") || !strings.Contains(tag, "Ancient one pager") {
		t.Fatal("tag page")
	}
	if rec := get(h, "GET", "/tag/UPS"); rec.Code != 301 || rec.Header().Get("Location") != "/tag/ups" {
		t.Fatalf("tag canonical redirect: %d %s", rec.Code, rec.Header().Get("Location"))
	}
	cats := get(h, "GET", "/categories").Body.String()
	proj, onep, pers := strings.Index(cats, "Projects"), strings.Index(cats, "One-pagers"), strings.Index(cats, "Powerwatch")
	if proj < 0 || onep < proj || pers < proj || onep < pers {
		t.Fatalf("categories index should list Powerwatch then One-pagers under Projects:\n%s", cats)
	}
	if strings.Contains(cats, "Empty project") || strings.Contains(cats, ">Personal<") {
		t.Fatal("categories without live posts should be hidden")
	}
	post := get(h, "GET", "/p/ancient-one-pager").Body.String()
	if !strings.Contains(post, `href="/category/one-pagers"`) || !strings.Contains(post, `href="/tag/retro"`) {
		t.Fatal("post page should show category and tags")
	}
	feed := get(h, "GET", "/feed.xml").Body.String()
	if !strings.Contains(feed, old.UTC().Format("2006-01-02T15:04")) || !strings.Contains(feed, `term="one-pagers"`) || strings.Contains(feed, "Not yet") {
		t.Fatalf("feed:\n%s", feed)
	}
}

// The public listener must never answer admin or agent API routes.
func TestNoAdminOrAPIOnPublic(t *testing.T) {
	_, h := setup(t)
	for _, p := range []string{"/admin/", "/admin/categories", "/admin/tags", "/admin/posts/1", "/api/drafts", "/api/categories", "/api/tags"} {
		if c := get(h, "GET", p).Code; c != 404 {
			t.Errorf("GET %s = %d", p, c)
		}
	}
	for _, p := range []string{"/admin/categories", "/admin/tags", "/api/categories", "/api/drafts"} {
		if c := get(h, "POST", p).Code; c != http.StatusMethodNotAllowed {
			t.Errorf("POST %s = %d", p, c)
		}
	}
}

func TestClientIPIgnoresUntrustedHeader(t *testing.T) {
	s := &Server{cfg: Config{TrustedProxies: testProxies}}
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("CF-Connecting-IP", "203.0.113.9")
	if got := s.clientIP(r); got != "203.0.113.9" {
		t.Fatalf("trusted peer: %s", got)
	}
	r.RemoteAddr = "198.51.100.7:4000"
	r.Header.Set("X-Real-Ip", "203.0.113.10")
	if got := s.clientIP(r); got != "198.51.100.7" {
		t.Fatalf("untrusted peer must not pick a header: %s", got)
	}
}
