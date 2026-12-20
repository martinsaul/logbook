package analytics

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/martinsaul/logbook/internal/public"
	"github.com/martinsaul/logbook/internal/store"
)

const browserUA = "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"

func openStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

// clock is a settable time source.
type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func newCollector(t *testing.T, st *store.Store, cfg Config) (*Collector, *clock) {
	t.Helper()
	if cfg.BaseURL == "" {
		cfg.BaseURL = "https://blog.example"
	}
	c := New(cfg, st)
	clk := &clock{time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)}
	c.now = clk.now
	return c, clk
}

func req(method, path, ip, ua string) *http.Request {
	r := httptest.NewRequest(method, path, nil)
	r.RemoteAddr = ip + ":40000"
	r.Header.Set("User-Agent", ua)
	return r
}

func day(t *testing.T, st *store.Store, d string) store.AnalyticsDay {
	t.Helper()
	rows, err := st.AnalyticsDays(context.Background(), d, d)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) == 0 {
		return store.AnalyticsDay{Day: d}
	}
	return rows[0]
}

func flush(t *testing.T, c *Collector) {
	t.Helper()
	if err := c.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestMiddlewareCountsOnlyPublicSuccessfulPageGets(t *testing.T) {
	st := openStore(t)
	ctx := context.Background()
	p := &store.Post{Title: "Counting things", Body: "x", AuthorID: "a", AuthorName: "Ada"}
	if err := st.Create(ctx, p); err != nil {
		t.Fatal(err)
	}
	if err := st.SetStatus(ctx, p.ID, store.StatusPublished, "", nil); err != nil {
		t.Fatal(err)
	}
	c, _ := newCollector(t, st, Config{})
	h := c.Middleware(public.New(public.Config{Title: "Logbook", BaseURL: "https://blog.example", ImgDir: t.TempDir(),
		Secret: bytes.Repeat([]byte("k"), 32)}, st).Handler())

	hit := func(method, path string, want int) *httptest.ResponseRecorder {
		t.Helper()
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req(method, path, "203.0.113.7", browserUA))
		if rec.Code != want {
			t.Fatalf("%s %s: got %d, want %d", method, path, rec.Code, want)
		}
		return rec
	}
	hit("GET", "/", 200)
	post := hit("GET", "/p/"+p.Slug, 200)
	// A conditional revalidation (304) is a view too.
	r := req("GET", "/p/"+p.Slug, "203.0.113.7", browserUA)
	r.Header.Set("If-None-Match", post.Header().Get("ETag"))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	if rec.Code != 304 {
		t.Fatalf("revalidation: %d", rec.Code)
	}
	// None of these count.
	hit("GET", "/static/style.css", 200)
	hit("GET", "/healthz", 200)
	hit("GET", "/robots.txt", 200)
	hit("GET", "/sitemap.xml", 200)
	hit("GET", "/p/no-such-post", 404)
	hit("GET", "/p/"+p.Slug+"/", 301)
	hit("HEAD", "/", 200)
	hit("GET", "/admin/", 404)
	hit("GET", "/api/posts", 404)
	h.ServeHTTP(httptest.NewRecorder(), req("POST", "/subscribe", "203.0.113.7", browserUA)) // not a GET

	flush(t, c)
	d := day(t, st, "2026-03-10")
	if d.Views != 3 || d.Uniques != 1 || d.BotHits != 0 || d.FeedFetches != 0 {
		t.Fatalf("totals: %+v", d)
	}
	top, err := st.AnalyticsTopPaths(ctx, "2026-03-10", "2026-03-10", store.PathFilter{Kind: "page"}, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(top) != 2 || top[0].Path != "/p/"+p.Slug || top[0].Views != 2 || top[0].Uniques != 1 || top[1].Path != "/" {
		t.Fatalf("paths: %+v", top)
	}
}

func TestRecordSkipsAdminAndStatic(t *testing.T) {
	st := openStore(t)
	c, _ := newCollector(t, st, Config{})
	for _, p := range []string{"/admin/", "/admin/analytics", "/api/posts", "/static/style.css", "/img/abc.webp", "/healthz",
		"/me", "/subscribe/confirm", "/comments/verify/x", "/unsubscribe"} {
		c.Record(req("GET", p, "203.0.113.7", browserUA), 200)
	}
	c.Record(req("GET", "/", "203.0.113.7", browserUA), 500)
	c.Record(req("GET", "/", "203.0.113.7", browserUA), 404)
	c.Record(req("POST", "/", "203.0.113.7", browserUA), 200)
	flush(t, c)
	if d := day(t, st, "2026-03-10"); d != (store.AnalyticsDay{Day: "2026-03-10"}) {
		t.Fatalf("counted something: %+v", d)
	}
}

func TestBotClassification(t *testing.T) {
	bots := []string{"", "Googlebot/2.1 (+http://www.google.com/bot.html)", "Mozilla/5.0 (compatible; bingbot/2.0)",
		"curl/8.5.0", "Wget/1.21", "python-requests/2.31", "Go-http-client/2.0", "Mozilla/5.0 HeadlessChrome/120.0",
		"Mozilla/5.0 (compatible; Yahoo! Slurp)", "UptimeRobot/2.0", "Uptime-Kuma/1.23", "Pingdom.com_bot", "ia_archiver crawler",
		"Mozilla/5.0 (compatible; Baiduspider/2.0)", "Index health monitor/1.0"}
	for _, ua := range bots {
		if !IsBot(ua) {
			t.Errorf("%q should be a bot", ua)
		}
	}
	humans := []string{browserUA, "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 Version/18.0 Mobile/15E148 Safari/604.1",
		"NetNewsWire (RSS Reader; https://netnewswire.com/)"}
	for _, ua := range humans {
		if IsBot(ua) {
			t.Errorf("%q should not be a bot", ua)
		}
	}

	st := openStore(t)
	c, _ := newCollector(t, st, Config{})
	c.Record(req("GET", "/", "198.51.100.1", "Googlebot/2.1"), 200)
	c.Record(req("GET", "/feed.xml", "198.51.100.1", "curl/8"), 200)
	c.Record(req("GET", "/", "203.0.113.7", browserUA), 200)
	flush(t, c)
	if d := day(t, st, "2026-03-10"); d.Views != 1 || d.Uniques != 1 || d.BotHits != 2 || d.FeedFetches != 0 {
		t.Fatalf("bots leaked into stats: %+v", d)
	}
}

func TestSameVisitorOncePerDayAndNewAfterSaltRotation(t *testing.T) {
	st := openStore(t)
	c, clk := newCollector(t, st, Config{})
	for range 3 {
		c.Record(req("GET", "/", "203.0.113.7", browserUA), 200)
	}
	c.Record(req("GET", "/", "203.0.113.7", "Mozilla/5.0 other browser"), 200) // same IP, other UA: another visitor
	c.Record(req("GET", "/", "203.0.113.8", browserUA), 200)
	c.mu.Lock()
	before, salt := c.visitorHash("203.0.113.7", browserUA), c.salt
	c.mu.Unlock()
	flush(t, c)
	if d := day(t, st, "2026-03-10"); d.Views != 5 || d.Uniques != 3 {
		t.Fatalf("day 1: %+v", d)
	}
	// More visits after a flush the same day still dedupe against the day's set.
	c.Record(req("GET", "/", "203.0.113.7", browserUA), 200)
	flush(t, c)
	if d := day(t, st, "2026-03-10"); d.Views != 6 || d.Uniques != 3 {
		t.Fatalf("day 1 after second flush: %+v", d)
	}

	clk.t = time.Date(2026, 3, 11, 0, 0, 1, 0, time.UTC) // past UTC midnight
	flush(t, c)                                          // rotates even with no traffic
	c.mu.Lock()
	after := c.visitorHash("203.0.113.7", browserUA)
	rotated := !bytes.Equal(salt, c.salt)
	c.mu.Unlock()
	if !rotated || before == after {
		t.Fatal("salt did not rotate at midnight")
	}
	c.Record(req("GET", "/", "203.0.113.7", browserUA), 200)
	flush(t, c)
	if d := day(t, st, "2026-03-11"); d.Views != 1 || d.Uniques != 1 {
		t.Fatalf("day 2: %+v", d)
	}
	if d := day(t, st, "2026-03-10"); d.Views != 6 || d.Uniques != 3 {
		t.Fatalf("day 1 changed: %+v", d)
	}
}

func TestReferrers(t *testing.T) {
	cases := map[string]string{
		"":                                  "",
		"https://news.ycombinator.com/item": "news.ycombinator.com",
		"https://www.Reddit.com/r/golang/":  "reddit.com",
		"http://lobste.rs:443/s/abc":        "lobste.rs",
		"https://blog.example/p/x":          "", // self
		"https://www.blog.example/":         "", // self, www
		"android-app://com.slack":           "",
		"not a url":                         "",
		"https://exa mple.com/":             "",
	}
	for ref, want := range cases {
		if got := ReferrerDomain(ref, HostOf("blog.example")); got != want {
			t.Errorf("ReferrerDomain(%q) = %q, want %q", ref, got, want)
		}
	}

	st := openStore(t)
	c, _ := newCollector(t, st, Config{BaseURL: "https://www.blog.example"})
	for _, ref := range []string{"https://www.reddit.com/r/x", "https://reddit.com/", "https://blog.example/", ""} {
		r := req("GET", "/?utm_source=Newsletter", "203.0.113.7", browserUA)
		if ref != "" {
			r.Header.Set("Referer", ref)
		}
		c.Record(r, 200)
	}
	flush(t, c)
	ctx := context.Background()
	refs, _ := st.AnalyticsTopSources(ctx, "2026-03-10", "2026-03-10", "referrer", 10)
	if len(refs) != 1 || refs[0].Source != "reddit.com" || refs[0].Count != 2 {
		t.Fatalf("referrers: %+v", refs)
	}
	utm, _ := st.AnalyticsTopSources(ctx, "2026-03-10", "2026-03-10", "utm", 10)
	if len(utm) != 1 || utm[0].Source != "newsletter" || utm[0].Count != 4 {
		t.Fatalf("utm: %+v", utm)
	}
}

func TestTrustedProxyClientIP(t *testing.T) {
	trusted, err := ParseTrustedProxies("172.18.0.0/16, 10.0.0.5")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseTrustedProxies("nonsense"); err == nil {
		t.Fatal("bad CIDR accepted")
	}
	if p, _ := ParseTrustedProxies(""); p != nil {
		t.Fatal("empty should trust nobody")
	}
	cases := []struct {
		peer, cf string
		trusted  []netip.Prefix
		want     string
	}{
		{"172.18.0.3", "198.51.100.9", trusted, "198.51.100.9"}, // trusted proxy: believe CF
		{"10.0.0.5", "2001:db8::1", trusted, "2001:db8::1"},
		{"203.0.113.50", "198.51.100.9", trusted, "203.0.113.50"}, // untrusted peer: header ignored
		{"172.18.0.3", "198.51.100.9", nil, "172.18.0.3"},         // default: trust nobody
		{"172.18.0.3", "garbage", trusted, "172.18.0.3"},          // unparseable header
		{"172.18.0.3", "", trusted, "172.18.0.3"},
	}
	for _, tc := range cases {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = netip.AddrPortFrom(netip.MustParseAddr(tc.peer), 1234).String()
		if tc.cf != "" {
			r.Header.Set("CF-Connecting-IP", tc.cf)
		}
		r.Header.Set("X-Real-Ip", "192.0.2.99") // never used here
		if got := ClientIP(r, tc.trusted); got != tc.want {
			t.Errorf("peer %s cf %q: got %s, want %s", tc.peer, tc.cf, got, tc.want)
		}
	}

	// An untrusted client rotating CF-Connecting-IP is still one visitor.
	st := openStore(t)
	c, _ := newCollector(t, st, Config{TrustedProxies: trusted})
	for _, fake := range []string{"1.1.1.1", "2.2.2.2", "3.3.3.3"} {
		r := req("GET", "/", "203.0.113.50", browserUA)
		r.Header.Set("CF-Connecting-IP", fake)
		c.Record(r, 200)
	}
	flush(t, c)
	if d := day(t, st, "2026-03-10"); d.Uniques != 1 {
		t.Fatalf("spoofed header inflated uniques: %+v", d)
	}
}

func TestFeeds(t *testing.T) {
	st := openStore(t)
	c, _ := newCollector(t, st, Config{})
	c.Record(req("GET", "/feed.xml", "203.0.113.7", "NetNewsWire (RSS Reader)"), 200)
	c.Record(req("GET", "/rss.xml", "203.0.113.7", "NetNewsWire (RSS Reader)"), 304)
	c.Record(req("GET", "/tag/gradle/rss.xml", "203.0.113.8", "Miniflux/2.1"), 200)
	c.Record(req("GET", "/category/fleet/rss.xml", "203.0.113.9", "Thunderbird"), 200)
	c.Record(req("GET", "/feed.xml", "52.0.0.1", "Feedly/1.0 (+http://www.feedly.com/fetcher.html; 42 subscribers; )"), 200)
	c.Record(req("GET", "/feed.xml", "52.0.0.2", "Feedly/1.0 (+http://www.feedly.com/fetcher.html; 40 subscribers; )"), 200)
	c.Record(req("GET", "/rss.xml", "52.0.0.3", "Inoreader/1.0 (+http://www.inoreader.com/feed-fetcher; 7 subscribers; )"), 200)
	c.Record(req("GET", "/rss.xml", "52.0.0.4", "NewsBlur Feed Fetcher - 3 subscribers - https://www.newsblur.com/site/1/bot"), 200)
	flush(t, c)
	// A later flush on the same day keeps the max, not the sum.
	c.Record(req("GET", "/feed.xml", "52.0.0.1", "Feedly/1.0 (+http://www.feedly.com/fetcher.html; 41 subscribers; )"), 200)
	flush(t, c)

	d := day(t, st, "2026-03-10")
	if d.FeedFetches != 9 || d.FeedUniques != 3 || d.Views != 0 || d.BotHits != 0 {
		t.Fatalf("feed totals: %+v", d)
	}
	ctx := context.Background()
	aggs, _ := st.AnalyticsAggregators(ctx, "2026-03-10", "2026-03-10")
	want := []store.AnalyticsAggregator{{Name: "Feedly", Subscribers: 42}, {Name: "Inoreader", Subscribers: 7}, {Name: "NewsBlur", Subscribers: 3}}
	if len(aggs) != len(want) {
		t.Fatalf("aggregators: %+v", aggs)
	}
	for i := range want {
		if aggs[i].Name != want[i].Name || aggs[i].Subscribers != want[i].Subscribers {
			t.Fatalf("aggregators: %+v", aggs)
		}
	}
	feeds, _ := st.AnalyticsTopPaths(ctx, "2026-03-10", "2026-03-10", store.PathFilter{Kind: "feed"}, 10)
	got := map[string]int{}
	for _, f := range feeds {
		got[f.Path] = f.Views
	}
	if got["/feed.xml"] != 4 || got["/rss.xml"] != 3 || got["/tag/gradle/rss.xml"] != 1 || got["/category/fleet/rss.xml"] != 1 {
		t.Fatalf("per-feed counts: %v", got)
	}
}

type failingSink struct {
	*store.Store
	fail bool
}

func (f *failingSink) AddAnalytics(ctx context.Context, b store.AnalyticsBatch) error {
	if f.fail {
		return errors.New("disk full")
	}
	return f.Store.AddAnalytics(ctx, b)
}

func TestFlushAggregatesAndRetriesOnFailure(t *testing.T) {
	st := openStore(t)
	sink := &failingSink{Store: st, fail: true}
	c := New(Config{BaseURL: "https://blog.example"}, sink)
	clk := &clock{time.Date(2026, 3, 10, 23, 59, 0, 0, time.UTC)}
	c.now = clk.now
	c.Record(req("GET", "/", "203.0.113.7", browserUA), 200)
	c.Record(req("GET", "/categories", "203.0.113.7", browserUA), 200)
	if err := c.Flush(context.Background()); err == nil {
		t.Fatal("expected flush error")
	}
	if d := day(t, st, "2026-03-10"); d.Views != 0 {
		t.Fatal("failed flush wrote rows")
	}
	c.Record(req("GET", "/", "203.0.113.8", browserUA), 200)
	clk.t = clk.t.Add(2 * time.Minute) // next day
	c.Record(req("GET", "/", "203.0.113.8", browserUA), 200)
	sink.fail = false
	flush(t, c)
	if d := day(t, st, "2026-03-10"); d.Views != 3 || d.Uniques != 2 {
		t.Fatalf("day 1 after retry: %+v", d)
	}
	if d := day(t, st, "2026-03-11"); d.Views != 1 || d.Uniques != 1 {
		t.Fatalf("day 2: %+v", d)
	}
	flush(t, c) // nothing pending: no double counting
	if d := day(t, st, "2026-03-10"); d.Views != 3 {
		t.Fatalf("double counted: %+v", d)
	}
}

func TestRetentionPurge(t *testing.T) {
	st := openStore(t)
	ctx := context.Background()
	b := store.AnalyticsBatch{}
	for _, d := range []string{"2024-12-31", "2025-01-19", "2025-01-20", "2026-01-20"} {
		b.Days = append(b.Days, store.AnalyticsDay{Day: d, Views: 1})
		b.Paths = append(b.Paths, store.AnalyticsPath{Day: d, Path: "/", Kind: "page", Views: 1})
		b.Sources = append(b.Sources, store.AnalyticsSource{Day: d, Kind: "referrer", Source: "a.example", Count: 1})
		b.Aggregators = append(b.Aggregators, store.AnalyticsAggregator{Day: d, Name: "Feedly", Subscribers: 1})
	}
	if err := st.AddAnalytics(ctx, b); err != nil {
		t.Fatal(err)
	}
	c := New(Config{}, st)
	c.now = func() time.Time { return time.Date(2026, 2, 20, 3, 0, 0, 0, time.UTC) }
	c.tick(ctx) // one pass of Run: flush + daily purge
	days, _ := st.AnalyticsDays(ctx, "2000-01-01", "2100-01-01")
	if len(days) != 2 || days[0].Day != "2025-01-20" {
		t.Fatalf("after purge: %+v", days)
	}
	paths, _ := st.AnalyticsTopPaths(ctx, "2000-01-01", "2025-01-19", store.PathFilter{Kind: "page"}, 10)
	refs, _ := st.AnalyticsTopSources(ctx, "2000-01-01", "2025-01-19", "referrer", 10)
	aggs, _ := st.AnalyticsAggregators(ctx, "2000-01-01", "2025-01-19")
	if len(paths)+len(refs)+len(aggs) != 0 {
		t.Fatalf("old rows survived: %v %v %v", paths, refs, aggs)
	}
	if c.purged != "2026-02-20" {
		t.Fatal("purge day not recorded")
	}
}

func TestSourceCardinalityCap(t *testing.T) {
	st := openStore(t)
	c, _ := newCollector(t, st, Config{})
	for i := range maxSourcesPerDay + 5 {
		r := req("GET", "/", "203.0.113.7", browserUA)
		r.Header.Set("Referer", "https://spam"+strconv.Itoa(i)+".example/")
		c.Record(r, 200)
	}
	flush(t, c)
	refs, _ := st.AnalyticsTopSources(context.Background(), "2026-03-10", "2026-03-10", "referrer", 1)
	if len(refs) != 1 || refs[0].Source != otherSource || refs[0].Count != 5 {
		t.Fatalf("cap: %+v", refs)
	}
}
