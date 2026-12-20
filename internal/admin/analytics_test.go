package admin

import (
	"context"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/martinsaul/logbook/internal/store"
)

func TestAnalyticsPageRequiresSession(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	rec := httptest.NewRecorder()
	New(st, nil, dir, nil).Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/admin/analytics", nil))
	if rec.Code != 302 || rec.Header().Get("Location") != "/admin/login" {
		t.Fatalf("unauthenticated: %d %s", rec.Code, rec.Header().Get("Location"))
	}
}

func TestAnalyticsPageRenders(t *testing.T) {
	st, c := setup(t)
	ctx := context.Background()

	empty := c.do("GET", "/admin/analytics", nil)
	if empty.Code != 200 || !strings.Contains(empty.Body.String(), "No views in this range yet") {
		t.Fatalf("empty page: %d\n%s", empty.Code, empty.Body)
	}

	p := &store.Post{Title: "Gradle & friends", Body: "x", AuthorID: "a", AuthorName: "Ada"}
	if err := st.Create(ctx, p); err != nil {
		t.Fatal(err)
	}
	if err := st.SetStatus(ctx, p.ID, store.StatusPublished, "", nil); err != nil {
		t.Fatal(err)
	}
	today := time.Now().UTC().Format(store.DayFormat)
	old := time.Now().UTC().AddDate(0, 0, -40).Format(store.DayFormat)
	b := store.AnalyticsBatch{
		Days: []store.AnalyticsDay{{Day: today, Views: 1234, Uniques: 77, BotHits: 999, FeedFetches: 12, FeedUniques: 5},
			{Day: old, Views: 100000, Uniques: 1}},
		Paths: []store.AnalyticsPath{
			{Day: today, Path: "/p/" + p.Slug, Kind: "page", Views: 1200, Uniques: 70},
			{Day: today, Path: "/p/deleted-post", Kind: "page", Views: 4, Uniques: 4},
			{Day: today, Path: "/tag/gradle", Kind: "page", Views: 30, Uniques: 3},
			{Day: today, Path: "/feed.xml", Kind: "feed", Views: 12, Uniques: 5},
			{Day: old, Path: "/p/" + p.Slug, Kind: "page", Views: 100000, Uniques: 1},
		},
		Sources:     []store.AnalyticsSource{{Day: today, Kind: "referrer", Source: "news.ycombinator.com", Count: 900}, {Day: today, Kind: "utm", Source: "newsletter", Count: 3}},
		Aggregators: []store.AnalyticsAggregator{{Day: today, Name: "Feedly", Subscribers: 42}},
	}
	if err := st.AddAnalytics(ctx, b); err != nil {
		t.Fatal(err)
	}

	rec := c.do("GET", "/admin/analytics?range=7d", nil)
	body := rec.Body.String()
	if rec.Code != 200 {
		t.Fatalf("status %d", rec.Code)
	}
	for _, want := range []string{
		"1,234", ">77<", ">999<", // totals; the 40-day-old row is outside 7d
		">47<",                                                    // feed subscribers: 5 direct + 42 Feedly
		`<svg viewBox="0 0 720.00 160.00"`, `class="chart-views"`, // server-side chart
		`href="/p/` + p.Slug + `"`, "Gradle &amp; friends", `href="/admin/posts/` + strconv.FormatInt(p.ID, 10) + `"`,
		"/p/deleted-post", "/tag/gradle", "news.ycombinator.com", "newsletter", "Feedly", "/feed.xml",
		`class="on" aria-current="page">7d<`, `href="/admin/analytics">Analytics</a>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(body, "100,000") {
		t.Error("row outside the range counted")
	}
	if strings.Contains(body, "<script") {
		t.Error("analytics page should need no JavaScript")
	}
	if !strings.Contains(c.do("GET", "/admin/analytics?range=90d", nil).Body.String(), "101,234") {
		t.Error("90d range should include the older day")
	}

	edit := c.do("GET", "/admin/posts/"+strconv.FormatInt(p.ID, 10), nil).Body.String()
	if !strings.Contains(edit, "Last 30 days: <strong>1200</strong> views, <strong>70</strong> unique") {
		t.Error("edit page lacks per-post stats")
	}
}

func TestBuildChart(t *testing.T) {
	now := time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)
	c := buildChart(map[string]store.AnalyticsDay{"2026-03-10": {Views: 10, Uniques: 5}, "2026-03-08": {Views: 5, Uniques: 5}}, now, 7)
	if len(c.Bars) != 7 || c.First != "2026-03-04" || c.Last != "2026-03-10" || c.Max != 10 || !c.HasData {
		t.Fatalf("chart: %+v", c)
	}
	last := c.Bars[6]
	if last.H != chartH || last.Y != 0 || last.UH != chartH/2 {
		t.Fatalf("scaling: %+v", last)
	}
	if c.Bars[0].H != 0 {
		t.Fatal("empty day should have no bar")
	}
}
