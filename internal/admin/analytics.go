package admin

import (
	"context"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/martinsaul/logbook/internal/store"
)

// The analytics page has its own template set so its helpers stay local.
var analyticsTmpl = template.Must(template.New("").Funcs(template.FuncMap{
	"f":   func(v float64) string { return fmt.Sprintf("%.2f", v) },
	"num": thousands,
}).ParseFS(templateFS, "templates/layout.html", "templates/analytics.html"))

var analyticsRanges = []struct {
	Key  string
	Days int
}{{"7d", 7}, {"30d", 30}, {"90d", 90}, {"12m", 365}}

type analyticsPage struct {
	page
	Range       string
	Ranges      []string
	From, To    string
	Views       int
	Uniques     int // daily uniques (in-memory hash), summed over the range
	Visitors    int // distinct identified visitors in the range
	Returning   int // of those, seen on an earlier day before their last visit in the range
	Identifies  bool
	BotHits     int
	FeedFetches int
	FeedDirect  int // average distinct direct feed readers per day
	FeedAggs    []store.AnalyticsAggregator
	FeedSubs    int // FeedDirect + the aggregators' reported subscribers
	Chart       chart
	TopPosts    []postRow
	VisitorDays []visitorDayRow
	AllPosts    []postRow // all time: views, unique and returning visitors
	TopPages    []store.AnalyticsPath
	TopFeeds    []store.AnalyticsPath
	Referrers   []store.AnalyticsSource
	UTM         []store.AnalyticsSource
}

type postRow struct {
	Title, Path string
	ID          int64
	Views       int
	Uniques     int
	Returning   int
}

type visitorDayRow struct {
	Day                      string
	Views, Unique, Returning int
}

type chart struct {
	W, H     float64
	Bars     []bar
	Max      int
	First    string
	Last     string
	HasData  bool
	BarWidth float64
}

type bar struct {
	X, Y, H, UY, UH float64
	Day             string
	Views, Uniques  int
}

const chartW, chartH = 720.0, 160.0

func (s *Server) analytics(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	key, days := "30d", 30
	for _, rg := range analyticsRanges {
		if rg.Key == r.URL.Query().Get("range") {
			key, days = rg.Key, rg.Days
		}
	}
	now := time.Now().UTC()
	to := now.Format(store.DayFormat)
	from := now.AddDate(0, 0, -(days - 1)).Format(store.DayFormat)
	d := analyticsPage{page: page{Title: "Analytics"}, Range: key, From: from, To: to}
	for _, rg := range analyticsRanges {
		d.Ranges = append(d.Ranges, rg.Key)
	}
	if err := s.fillAnalytics(ctx, &d, now, days); err != nil {
		s.fail(w, err)
		return
	}
	d.CSRF = current(r).csrf
	d.SourceURL = s.opts.SourceURL
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if err := analyticsTmpl.ExecuteTemplate(w, "layout", d); err != nil {
		slog.Error("admin render", "page", "analytics", "err", err)
	}
}

func (s *Server) fillAnalytics(ctx context.Context, d *analyticsPage, now time.Time, days int) error {
	rows, err := s.st.AnalyticsDays(ctx, d.From, d.To)
	if err != nil {
		return err
	}
	byDay := map[string]store.AnalyticsDay{}
	feedDays, feedSum := 0, 0
	for _, x := range rows {
		byDay[x.Day] = x
		d.Views += x.Views
		d.Uniques += x.Uniques
		d.BotHits += x.BotHits
		d.FeedFetches += x.FeedFetches
		if x.FeedFetches > 0 {
			feedDays++
			feedSum += x.FeedUniques
		}
	}
	if feedDays > 0 {
		d.FeedDirect = (feedSum + feedDays/2) / feedDays
	}
	if d.FeedAggs, err = s.st.AnalyticsAggregators(ctx, d.From, d.To); err != nil {
		return err
	}
	d.FeedSubs = d.FeedDirect
	for _, a := range d.FeedAggs {
		d.FeedSubs += a.Subscribers
	}
	d.Chart = buildChart(byDay, now, days)
	d.Identifies = s.opts.Analytics
	if err := s.fillVisitors(ctx, d, byDay); err != nil {
		return err
	}

	posts, err := s.st.AnalyticsTopPaths(ctx, d.From, d.To, store.PathFilter{Kind: "page", Posts: true}, 20)
	if err != nil {
		return err
	}
	if len(posts) > 0 {
		all, err := s.st.All(ctx)
		if err != nil {
			return err
		}
		bySlug := map[string]*store.Post{}
		for _, p := range all {
			bySlug[p.Slug] = p
		}
		for _, p := range posts {
			row := postRow{Title: p.Path, Path: p.Path, Views: p.Views, Uniques: p.Uniques}
			if post := bySlug[strings.TrimPrefix(p.Path, "/p/")]; post != nil {
				row.Title, row.ID = post.Title, post.ID
			}
			d.TopPosts = append(d.TopPosts, row)
		}
	}
	if d.TopPages, err = s.st.AnalyticsTopPaths(ctx, d.From, d.To, store.PathFilter{Kind: "page", NotPosts: true}, 15); err != nil {
		return err
	}
	if d.TopFeeds, err = s.st.AnalyticsTopPaths(ctx, d.From, d.To, store.PathFilter{Kind: "feed"}, 15); err != nil {
		return err
	}
	if d.Referrers, err = s.st.AnalyticsTopSources(ctx, d.From, d.To, "referrer", 20); err != nil {
		return err
	}
	d.UTM, err = s.st.AnalyticsTopSources(ctx, d.From, d.To, "utm", 10)
	return err
}

// fillVisitors adds unique and returning visitors for the range and per day,
// and the all-time per-post table.
func (s *Server) fillVisitors(ctx context.Context, d *analyticsPage, byDay map[string]store.AnalyticsDay) error {
	tot, err := s.st.VisitorTotals(ctx, d.From, d.To)
	if err != nil {
		return err
	}
	d.Visitors, d.Returning = tot.Unique, tot.Returning
	vdays, err := s.st.VisitorDays(ctx, d.From, d.To)
	if err != nil {
		return err
	}
	for _, v := range vdays {
		d.VisitorDays = append(d.VisitorDays, visitorDayRow{Day: v.Day, Views: byDay[v.Day].Views, Unique: v.Unique, Returning: v.Returning})
	}
	pv, err := s.st.AllPostVisitors(ctx)
	if err != nil {
		return err
	}
	views, err := s.st.AnalyticsTopPaths(ctx, "0000-01-01", d.To, store.PathFilter{Kind: "page", Posts: true}, 100000)
	if err != nil {
		return err
	}
	if len(pv) == 0 && len(views) == 0 {
		return nil
	}
	byPath := map[string]int{}
	for _, p := range views {
		byPath[p.Path] = p.Views
	}
	all, err := s.st.All(ctx)
	if err != nil {
		return err
	}
	for _, p := range all {
		path := "/p/" + p.Slug
		v := pv[p.ID]
		if byPath[path] == 0 && v.Unique == 0 {
			continue
		}
		d.AllPosts = append(d.AllPosts, postRow{Title: p.Title, Path: path, ID: p.ID, Views: byPath[path], Uniques: v.Unique, Returning: v.Returning})
	}
	sort.SliceStable(d.AllPosts, func(i, j int) bool {
		a, b := d.AllPosts[i], d.AllPosts[j]
		if a.Views != b.Views {
			return a.Views > b.Views
		}
		return a.Uniques > b.Uniques
	})
	return nil
}

// buildChart lays out one bar per day (views, with uniques inside it),
// oldest on the left, as SVG coordinates.
func buildChart(byDay map[string]store.AnalyticsDay, now time.Time, days int) chart {
	c := chart{W: chartW, H: chartH}
	for i := days - 1; i >= 0; i-- {
		day := now.AddDate(0, 0, -i).Format(store.DayFormat)
		x := byDay[day]
		c.Bars = append(c.Bars, bar{Day: day, Views: x.Views, Uniques: x.Uniques})
		c.Max = max(c.Max, x.Views)
	}
	c.First, c.Last = c.Bars[0].Day, c.Bars[len(c.Bars)-1].Day
	slot := chartW / float64(days)
	c.BarWidth = max(slot*0.8, slot-2)
	if days > 60 {
		c.BarWidth = slot // no gaps when bars are a couple of pixels wide
	}
	scale := 0.0
	if c.Max > 0 {
		c.HasData = true
		scale = chartH / float64(c.Max)
	}
	for i := range c.Bars {
		b := &c.Bars[i]
		b.X = float64(i) * slot
		b.H = float64(b.Views) * scale
		b.Y = chartH - b.H
		b.UH = float64(b.Uniques) * scale
		b.UY = chartH - b.UH
	}
	return c
}

func thousands(n int) string {
	s := fmt.Sprint(n)
	if n < 0 {
		return "-" + thousands(-n)
	}
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

// postStats are a post's numbers for its edit page: last-30-day views and
// daily uniques, and all-time unique and returning visitors.
type postStats struct {
	Views, Uniques int
	Visitors       int
	Returning      int
	ShowVisitors   bool
}

func (s *Server) postStats(ctx context.Context, p *store.Post) *postStats {
	if p == nil || p.ID == 0 || p.Status != store.StatusPublished {
		return nil
	}
	now := time.Now().UTC()
	v, u, err := s.st.AnalyticsPathTotals(ctx, "/p/"+p.Slug, now.AddDate(0, 0, -29).Format(store.DayFormat), now.Format(store.DayFormat))
	if err != nil {
		slog.Error("post stats", "err", err)
		return nil
	}
	ps := &postStats{Views: v, Uniques: u}
	pv, err := s.st.PostVisitorTotals(ctx, p.ID)
	if err != nil {
		slog.Error("post stats", "err", err)
		return ps
	}
	ps.Visitors, ps.Returning = pv.Unique, pv.Returning
	ps.ShowVisitors = s.opts.Analytics || pv.Unique > 0
	return ps
}
