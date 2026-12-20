package analytics

import (
	"bytes"
	"context"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/martinsaul/logbook/internal/public"
	"github.com/martinsaul/logbook/internal/store"
)

var testKey = bytes.Repeat([]byte{0x5a}, 32)

// pageHandler stands in for the public site: cacheable 200s for pages and
// feeds, 404 for /p/missing.
var pageHandler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/p/missing" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "public, max-age=60, must-revalidate")
	w.Write([]byte("ok"))
})

// browser is a client with its own address and, unless it drops cookies, a
// cookie jar for the visitor cookie.
type browser struct {
	ip, ua     string
	dropCookie bool
	cookie     string // lb_vid value
	headers    map[string]string
}

func (b *browser) get(t *testing.T, h http.Handler, path string) *httptest.ResponseRecorder {
	t.Helper()
	r := req("GET", path, b.ip, b.ua)
	if b.ua == "" {
		r.Header.Del("User-Agent")
	}
	for k, v := range b.headers {
		r.Header.Set(k, v)
	}
	if b.cookie != "" {
		r.AddCookie(&http.Cookie{Name: CookieName, Value: b.cookie})
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	if ck := visitorSetCookie(rec); ck != nil && !b.dropCookie {
		if ck.MaxAge < 0 {
			b.cookie = ""
		} else {
			b.cookie = ck.Value
		}
	}
	return rec
}

func visitorSetCookie(rec *httptest.ResponseRecorder) *http.Cookie {
	for _, ck := range rec.Result().Cookies() {
		if ck.Name == CookieName {
			return ck
		}
	}
	return nil
}

func human(ip string) *browser { return &browser{ip: ip, ua: browserUA} }

func TestVisitorCookieOnlyForHumanPageViews(t *testing.T) {
	st := openStore(t)
	c, clk := newCollector(t, st, Config{Key: testKey})
	h := c.Middleware(pageHandler)

	b := human("203.0.113.7")
	rec := b.get(t, h, "/")
	ck := visitorSetCookie(rec)
	if ck == nil {
		t.Fatal("no visitor cookie on a human page view")
	}
	if !ck.Secure || !ck.HttpOnly || ck.SameSite != http.SameSiteLaxMode || ck.Path != "/" || ck.MaxAge != 365*24*3600 {
		t.Fatalf("cookie attributes: %+v", ck)
	}
	if id, _, ok := parseCookie(ck.Value); !ok || len(id) != 16 {
		t.Fatalf("cookie value %q", ck.Value)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "private, max-age=60, must-revalidate" {
		t.Fatalf("a response setting a cookie must not be shared-cacheable: %q", cc)
	}
	// A fresh cookie is not re-sent.
	first := b.cookie
	if rec := b.get(t, h, "/p/hello"); visitorSetCookie(rec) != nil || rec.Header().Get("Cache-Control") != "public, max-age=60, must-revalidate" {
		t.Fatalf("fresh cookie re-sent: %v", rec.Header())
	}
	// An old one is refreshed with the same id.
	clk.t = clk.t.AddDate(0, 0, cookieRefresh)
	if ck := visitorSetCookie(b.get(t, h, "/")); ck == nil || ck.Value[:32] != first[:32] || ck.Value == first {
		t.Fatalf("refresh: %v (was %q)", ck, first)
	}

	none := []struct {
		name string
		b    *browser
		path string
	}{
		{"bot", &browser{ip: "198.51.100.1", ua: "Googlebot/2.1 (+http://www.google.com/bot.html)"}, "/"},
		{"empty UA", &browser{ip: "198.51.100.1"}, "/"},
		{"DNT", &browser{ip: "198.51.100.2", ua: browserUA, headers: map[string]string{"DNT": "1"}}, "/"},
		{"GPC", &browser{ip: "198.51.100.3", ua: browserUA, headers: map[string]string{"Sec-GPC": "1"}}, "/"},
		{"feed", human("198.51.100.4"), "/feed.xml"},
		{"static", human("198.51.100.4"), "/static/style.css"},
		{"not found", human("198.51.100.4"), "/p/missing"},
	}
	for _, tc := range none {
		if ck := visitorSetCookie(tc.b.get(t, h, tc.path)); ck != nil {
			t.Errorf("%s: got a cookie %v", tc.name, ck)
		}
	}
	// Opting out later deletes the cookie.
	b.headers = map[string]string{"Sec-GPC": "1"}
	if ck := visitorSetCookie(b.get(t, h, "/")); ck == nil || ck.MaxAge >= 0 {
		t.Fatalf("opt-out should delete the cookie: %v", ck)
	}

	flush(t, c)
	// Bots, feeds and opt-outs are no visitors; only b (one visitor) is.
	tot, err := st.VisitorTotals(context.Background(), "2000-01-01", "2100-01-01")
	if err != nil {
		t.Fatal(err)
	}
	days, _ := st.VisitorDays(context.Background(), "2000-01-01", "2100-01-01")
	if len(days) != 2 || days[0].Unique != 1 || days[0].Returning != 1 || days[1].Unique != 1 {
		t.Fatalf("visitor days: %+v", days)
	}
	if tot.Unique != 1 || tot.Returning != 1 {
		t.Fatalf("one returning visitor expected: %+v", tot)
	}
	// Opted-out and bot views are still in the aggregates.
	if d := day(t, st, clk.t.Format(store.DayFormat)); d.Views != 4 || d.BotHits != 2 {
		t.Fatalf("aggregates on day 31: %+v", d)
	}
}

func TestRawIdentifiersNeverReachTheDatabase(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	p := &store.Post{Title: "Counting people", Body: "x", AuthorID: "a", AuthorName: "Ada"}
	if err := st.Create(ctx, p); err != nil {
		t.Fatal(err)
	}
	if err := st.SetStatus(ctx, p.ID, store.StatusPublished, "", nil); err != nil {
		t.Fatal(err)
	}
	trusted, _ := ParseTrustedProxies("192.0.2.1")
	c, _ := newCollector(t, st, Config{Key: testKey, TrustedProxies: trusted})
	h := c.Middleware(public.New(public.Config{Title: "Logbook", BaseURL: "https://blog.example", ImgDir: t.TempDir(),
		Secret: bytes.Repeat([]byte("k"), 32)}, st).Handler())

	keeper := human("203.0.113.7")
	dropper := &browser{ip: "198.51.100.23", ua: browserUA, dropCookie: true}
	behindProxy := &browser{ip: "192.0.2.1", ua: browserUA, headers: map[string]string{"CF-Connecting-IP": "203.0.113.99"}}
	for _, b := range []*browser{keeper, dropper, behindProxy} {
		for _, path := range []string{"/", "/p/" + p.Slug, "/p/" + p.Slug} {
			if rec := b.get(t, h, path); rec.Code != 200 {
				t.Fatalf("%s: %d", path, rec.Code)
			}
		}
	}
	if keeper.cookie == "" || behindProxy.cookie == "" {
		t.Fatal("cookies not kept")
	}
	flush(t, c)
	tot, err := st.VisitorTotals(ctx, "2000-01-01", "2100-01-01")
	if err != nil || tot.Unique != 3 {
		t.Fatalf("visitors: %+v %v", tot, err)
	}
	st.Close()

	var db []byte
	files, _ := filepath.Glob(filepath.Join(dir, "t.db*"))
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		db = append(db, b...)
	}
	secrets := map[string][]byte{}
	for _, ip := range []string{"203.0.113.7", "198.51.100.23", "203.0.113.99", "192.0.2.1"} {
		a := netip.MustParseAddr(ip).As4()
		secrets[ip] = []byte(ip)
		secrets[ip+" (binary)"] = a[:]
	}
	for _, v := range []string{keeper.cookie, behindProxy.cookie} {
		id, _, _ := parseCookie(v)
		secrets["cookie "+v] = []byte(v)
		secrets["cookie id hex "+v] = []byte(hex.EncodeToString(id))
		secrets["cookie id bytes "+v] = id
		secrets["cookie id HEX "+v] = []byte(strings.ToUpper(hex.EncodeToString(id)))
	}
	secrets["user agent"] = []byte(browserUA)
	for name, s := range secrets {
		if bytes.Contains(db, s) {
			t.Errorf("database contains %s", name)
		}
	}
}

func TestUniqueAndReturningAcrossDays(t *testing.T) {
	st := openStore(t)
	ctx := context.Background()
	c, clk := newCollector(t, st, Config{Key: testKey})
	h := c.Middleware(pageHandler)
	day1, day2, day3 := "2026-03-10", "2026-03-11", "2026-03-12"

	a := human("203.0.113.7")                                                                 // keeps cookies
	b := &browser{ip: "203.0.113.8", ua: browserUA, dropCookie: true}                         // never sends it back
	dnt := &browser{ip: "203.0.113.9", ua: browserUA, headers: map[string]string{"DNT": "1"}} // never identified

	// Day 1: a's first view is counted under its IP hash, then merged into its
	// cookie once that comes back; b is its IP hash throughout.
	a.get(t, h, "/")
	flush(t, c) // the merge works across flushes
	a.get(t, h, "/")
	a.get(t, h, "/categories")
	for range 3 {
		b.get(t, h, "/")
	}
	dnt.get(t, h, "/")
	flush(t, c)
	want := func(when string, from, to string, unique, returning int) {
		t.Helper()
		got, err := st.VisitorTotals(ctx, from, to)
		if err != nil {
			t.Fatal(err)
		}
		if got.Unique != unique || got.Returning != returning {
			t.Fatalf("%s %s..%s: got %d unique, %d returning; want %d, %d", when, from, to, got.Unique, got.Returning, unique, returning)
		}
	}
	want("day 1", day1, day1, 2, 0)

	// Day 2: both come back (a from another address); c is new; d arrives
	// just before midnight and gets its cookie.
	clk.t = time.Date(2026, 3, 11, 9, 0, 0, 0, time.UTC)
	a.ip = "198.51.100.40"
	a.get(t, h, "/")
	b.get(t, h, "/")
	cc := human("203.0.113.10")
	cc.get(t, h, "/")
	d := human("203.0.113.11")
	clk.t = time.Date(2026, 3, 11, 23, 59, 0, 0, time.UTC)
	d.get(t, h, "/")
	flush(t, c)
	want("day 2", day2, day2, 4, 2)
	want("days 1-2", day1, day2, 4, 2)

	// Day 3: d's cookie first comes back after midnight: still one visitor,
	// now returning (seen on day 2 and day 3).
	clk.t = time.Date(2026, 3, 12, 0, 1, 0, 0, time.UTC)
	d.get(t, h, "/")
	flush(t, c)
	want("day 3", day3, day3, 1, 1)
	want("days 1-3", day1, day3, 4, 3) // a, b, d returning; c once

	days, err := st.VisitorDays(ctx, day1, day3)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string][2]int{}
	for _, x := range days {
		got[x.Day] = [2]int{x.Unique, x.Returning}
	}
	if got[day1] != [2]int{2, 0} || got[day2] != [2]int{4, 2} || got[day3] != [2]int{1, 1} || days[0].Day != day3 {
		t.Fatalf("per day: %+v", days)
	}
	// The aggregates still count everyone, opted out or not.
	if d := day(t, st, day1); d.Views != 7 {
		t.Fatalf("day 1 views: %+v", d)
	}
}

func TestPostVisitorCounts(t *testing.T) {
	st := openStore(t)
	ctx := context.Background()
	mk := func(title string) *store.Post {
		p := &store.Post{Title: title, Body: "x", AuthorID: "a", AuthorName: "Ada"}
		if err := st.Create(ctx, p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	p, q := mk("First post"), mk("Second post")
	c, clk := newCollector(t, st, Config{Key: testKey})
	h := c.Middleware(pageHandler)

	a, b := human("203.0.113.7"), human("203.0.113.8")
	a.get(t, h, "/p/"+p.Slug)
	a.get(t, h, "/p/"+p.Slug)
	b.get(t, h, "/p/"+p.Slug)
	b.get(t, h, "/p/"+q.Slug)
	a.get(t, h, "/p/gone") // no such post: skipped
	flush(t, c)
	clk.t = clk.t.AddDate(0, 0, 1)
	a.get(t, h, "/p/"+p.Slug)
	b.get(t, h, "/p/"+q.Slug)
	b.get(t, h, "/p/"+q.Slug)
	flush(t, c)
	clk.t = clk.t.AddDate(0, 0, 1)
	b.get(t, h, "/") // not a post
	flush(t, c)

	got, err := st.PostVisitorTotals(ctx, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Unique != 2 || got.Returning != 1 || got.Views != 4 {
		t.Fatalf("post p: %+v", got)
	}
	all, err := st.AllPostVisitors(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 2 || all[p.ID] != got || all[q.ID] != (store.PostVisitors{PostID: q.ID, Unique: 1, Returning: 1, Views: 3}) {
		t.Fatalf("all posts: %+v", all)
	}
}

func TestNoKeyMeansNoCookieAndNoHashes(t *testing.T) {
	st := openStore(t)
	c, _ := newCollector(t, st, Config{})
	if c.Identifies() {
		t.Fatal("identifies without a key")
	}
	h := c.Middleware(pageHandler)
	b := human("203.0.113.7")
	for range 2 {
		if rec := b.get(t, h, "/p/hello"); visitorSetCookie(rec) != nil || rec.Header().Get("Cache-Control") != "public, max-age=60, must-revalidate" {
			t.Fatalf("keyless mode touched the response: %v", rec.Header())
		}
	}
	// A cookie left over from a keyed run is ignored too.
	b.cookie = strings.Repeat("ab", 16) + "." + strconv.Itoa(epochDay(time.Now()))
	b.get(t, h, "/")
	flush(t, c)
	ctx := context.Background()
	if tot, _ := st.VisitorTotals(ctx, "2000-01-01", "2100-01-01"); tot.Unique != 0 {
		t.Fatalf("hashes stored without a key: %+v", tot)
	}
	if d := day(t, st, "2026-03-10"); d.Views != 3 || d.Uniques != 1 {
		t.Fatalf("aggregates: %+v", d)
	}
}

func TestVisitorRetention(t *testing.T) {
	st := openStore(t)
	ctx := context.Background()
	p := &store.Post{Title: "Old news", Body: "x", AuthorID: "a", AuthorName: "Ada"}
	if err := st.Create(ctx, p); err != nil {
		t.Fatal(err)
	}
	v := func(n byte) []byte { return bytes.Repeat([]byte{n}, 16) }
	b := store.AnalyticsBatch{
		Visitors: []store.VisitorDay{{Day: "2025-01-01", Visitor: v(1)}, {Day: "2025-01-01", Visitor: v(2)},
			{Day: "2026-02-01", Visitor: v(2)}, {Day: "2026-02-19", Visitor: v(3)}},
		PostVisits: []store.PostVisit{{Day: "2025-01-01", Slug: p.Slug, Visitor: v(1), Views: 1},
			{Day: "2025-01-01", Slug: p.Slug, Visitor: v(2), Views: 1}, {Day: "2026-02-19", Slug: p.Slug, Visitor: v(3), Views: 1}},
	}
	if err := st.AddAnalytics(ctx, b); err != nil {
		t.Fatal(err)
	}
	c := New(Config{RetentionDays: 30}, st)
	c.now = func() time.Time { return time.Date(2026, 2, 20, 3, 0, 0, 0, time.UTC) }
	c.tick(ctx)

	// v1 (last seen 2025) is gone; v2 stays (seen 2026-02-01, its old day
	// row is gone); v3 stays.
	tot, _ := st.VisitorTotals(ctx, "2000-01-01", "2100-01-01")
	if tot.Unique != 2 || tot.Returning != 1 {
		t.Fatalf("after purge: %+v", tot)
	}
	if old, _ := st.VisitorTotals(ctx, "2000-01-01", "2025-12-31"); old.Unique != 0 {
		t.Fatalf("old day rows survived: %+v", old)
	}
	if pv, _ := st.PostVisitorTotals(ctx, p.ID); pv.Unique != 1 {
		t.Fatalf("post rows: %+v", pv)
	}

	// The default window is 400 days.
	if New(Config{}, st).keep != store.DefaultVisitorRetentionDays || store.DefaultVisitorRetentionDays != 400 {
		t.Fatal("default retention")
	}
}
