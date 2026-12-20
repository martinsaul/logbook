// Package analytics counts page views on the public site without cookies,
// scripts or stored identifiers.
//
// Each request that counts is folded into in-memory counters for the current
// UTC day; a background loop writes the deltas to daily aggregate rows once a
// minute (and on shutdown), so counting never touches the database on the
// request path. A visitor is HMAC-SHA256(daily salt, ip|user-agent),
// truncated, and lives only in memory: the salt is random, never written
// anywhere, and replaced at UTC midnight, after which yesterday's visitors
// can't be linked to today's. Raw IPs and user agents are never stored.
package analytics

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"sync"
	"time"

	"github.com/martinsaul/logbook/internal/store"
)

// Sink is where aggregates go (the store).
type Sink interface {
	AddAnalytics(ctx context.Context, b store.AnalyticsBatch) error
	PurgeAnalytics(ctx context.Context, now time.Time) error
}

// Bounds on per-day cardinality that a visitor controls (Referer, utm_source,
// user agent); anything past them is lumped together.
const (
	maxSourcesPerDay     = 500
	maxAggregatorsPerDay = 50
	otherSource          = "(other)"
)

type Config struct {
	BaseURL        string         // the public site; its host is excluded from referrers
	TrustedProxies []netip.Prefix // peers whose CF-Connecting-IP is believed
}

type visitor [16]byte

type dayAgg struct {
	totals  store.AnalyticsDay
	paths   map[string]*store.AnalyticsPath
	sources map[[2]string]int // {kind, source} -> count
	aggs    map[string]int    // aggregator -> max subscribers
}

func newDayAgg(day string) *dayAgg {
	return &dayAgg{totals: store.AnalyticsDay{Day: day}, paths: map[string]*store.AnalyticsPath{},
		sources: map[[2]string]int{}, aggs: map[string]int{}}
}

func (a *dayAgg) path(p, kind string) *store.AnalyticsPath {
	x := a.paths[p]
	if x == nil {
		x = &store.AnalyticsPath{Day: a.totals.Day, Path: p, Kind: kind}
		a.paths[p] = x
	}
	return x
}

// merge adds b's deltas into a (used to retry a failed flush).
func (a *dayAgg) merge(b *dayAgg) {
	t := &a.totals
	t.Views += b.totals.Views
	t.Uniques += b.totals.Uniques
	t.BotHits += b.totals.BotHits
	t.FeedFetches += b.totals.FeedFetches
	t.FeedUniques += b.totals.FeedUniques
	for p, x := range b.paths {
		y := a.path(p, x.Kind)
		y.Views += x.Views
		y.Uniques += x.Uniques
	}
	for k, n := range b.sources {
		a.sources[k] += n
	}
	for k, n := range b.aggs {
		a.aggs[k] = max(a.aggs[k], n)
	}
}

type Collector struct {
	sink    Sink
	self    string
	trusted []netip.Prefix
	now     func() time.Time
	rand    io.Reader

	mu      sync.Mutex
	day     string // the UTC day the salt and visitor sets belong to
	salt    []byte
	pageVis map[visitor]struct{}
	feedVis map[visitor]struct{}
	pathVis map[string]map[visitor]struct{}
	srcSeen map[[2]string]struct{}
	aggSeen map[string]struct{}
	pending map[string]*dayAgg // day -> deltas not yet written

	purged string // day of the last retention purge
}

func New(cfg Config, sink Sink) *Collector {
	self := ""
	if u, err := url.Parse(cfg.BaseURL); err == nil {
		self = HostOf(u.Host)
	}
	return &Collector{sink: sink, self: self, trusted: cfg.TrustedProxies, now: time.Now, rand: rand.Reader,
		pending: map[string]*dayAgg{}}
}

// rotate starts a new day: fresh salt, empty visitor sets. Caller holds mu.
func (c *Collector) rotate(now time.Time) {
	day := now.UTC().Format(store.DayFormat)
	if day == c.day {
		return
	}
	salt := make([]byte, 32)
	if _, err := io.ReadFull(c.rand, salt); err != nil {
		panic("analytics: no randomness: " + err.Error())
	}
	c.day, c.salt = day, salt
	c.pageVis = map[visitor]struct{}{}
	c.feedVis = map[visitor]struct{}{}
	c.pathVis = map[string]map[visitor]struct{}{}
	c.srcSeen = map[[2]string]struct{}{}
	c.aggSeen = map[string]struct{}{}
}

// visitorHash is the day's pseudonym for ip|ua. Caller holds mu.
func (c *Collector) visitorHash(ip, ua string) visitor {
	m := hmac.New(sha256.New, c.salt)
	io.WriteString(m, ip+"|"+ua)
	var v visitor
	copy(v[:], m.Sum(nil))
	return v
}

func addTo(set map[visitor]struct{}, v visitor) bool {
	if _, ok := set[v]; ok {
		return false
	}
	set[v] = struct{}{}
	return true
}

// Middleware counts successful GETs of pages and feeds served by next. Wrap
// only the public listener's handler.
func (c *Collector) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			next.ServeHTTP(w, r)
			return
		}
		if _, ok := classifyPath(r.URL.Path); !ok {
			next.ServeHTTP(w, r)
			return
		}
		sw := &statusWriter{ResponseWriter: w}
		next.ServeHTTP(sw, r)
		c.Record(r, sw.code())
	})
}

// Record counts one finished request with the given status.
func (c *Collector) Record(r *http.Request, status int) {
	if r.Method != http.MethodGet || (status != http.StatusOK && status != http.StatusNotModified) {
		return
	}
	kind, ok := classifyPath(r.URL.Path)
	if !ok {
		return
	}
	ua := r.UserAgent()
	aggName, subs, isAgg := "", 0, false
	if kind == KindFeed {
		aggName, subs, isAgg = FeedAggregator(ua)
	}
	bot := !isAgg && IsBot(ua)
	var ip, ref, utm string
	if !bot {
		ip = ClientIP(r, c.trusted)
		if kind == KindPage {
			ref = ReferrerDomain(r.Referer(), c.self)
			utm = UTMSource(r.URL.Query().Get("utm_source"))
		}
	}

	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.rotate(now)
	a := c.pending[c.day]
	if a == nil {
		a = newDayAgg(c.day)
		c.pending[c.day] = a
	}
	if bot {
		a.totals.BotHits++
		return
	}
	v := c.visitorHash(ip, ua)
	p := a.path(r.URL.Path, kind)
	p.Views++
	pv := c.pathVis[r.URL.Path]
	if pv == nil {
		pv = map[visitor]struct{}{}
		c.pathVis[r.URL.Path] = pv
	}
	if addTo(pv, v) {
		p.Uniques++
	}
	switch kind {
	case KindPage:
		a.totals.Views++
		if addTo(c.pageVis, v) {
			a.totals.Uniques++
		}
		if ref != "" {
			c.countSource(a, "referrer", ref)
		}
		if utm != "" {
			c.countSource(a, "utm", utm)
		}
	case KindFeed:
		a.totals.FeedFetches++
		if isAgg {
			if _, seen := c.aggSeen[aggName]; !seen {
				if len(c.aggSeen) >= maxAggregatorsPerDay {
					return
				}
				c.aggSeen[aggName] = struct{}{}
			}
			a.aggs[aggName] = max(a.aggs[aggName], subs)
		} else if addTo(c.feedVis, v) {
			// Aggregators report their own subscriber counts; a direct
			// reader is one subscriber per distinct visitor.
			a.totals.FeedUniques++
		}
	}
}

func (c *Collector) countSource(a *dayAgg, kind, src string) {
	k := [2]string{kind, src}
	if _, seen := c.srcSeen[k]; !seen {
		if len(c.srcSeen) >= maxSourcesPerDay {
			k[1] = otherSource
		} else {
			c.srcSeen[k] = struct{}{}
		}
	}
	a.sources[k]++
}

// Flush writes pending deltas to the sink. On failure they are kept and
// retried on the next flush.
func (c *Collector) Flush(ctx context.Context) error {
	c.mu.Lock()
	c.rotate(c.now()) // also drops the salt promptly after midnight on a quiet site
	taken := c.pending
	c.pending = map[string]*dayAgg{}
	c.mu.Unlock()
	if len(taken) == 0 {
		return nil
	}
	var b store.AnalyticsBatch
	for _, a := range taken {
		b.Days = append(b.Days, a.totals)
		for _, p := range a.paths {
			b.Paths = append(b.Paths, *p)
		}
		for k, n := range a.sources {
			b.Sources = append(b.Sources, store.AnalyticsSource{Day: a.totals.Day, Kind: k[0], Source: k[1], Count: n})
		}
		for name, n := range a.aggs {
			b.Aggregators = append(b.Aggregators, store.AnalyticsAggregator{Day: a.totals.Day, Name: name, Subscribers: n})
		}
	}
	if err := c.sink.AddAnalytics(ctx, b); err != nil {
		c.mu.Lock()
		for day, a := range taken {
			if cur := c.pending[day]; cur != nil {
				a.merge(cur)
			}
			c.pending[day] = a
		}
		c.mu.Unlock()
		return err
	}
	return nil
}

// Run flushes every interval and enforces retention once a day, until ctx
// is done. Call Flush once more after the public server has shut down.
func (c *Collector) Run(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		c.tick(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// tick is one pass of Run: flush, and purge if not done yet today.
func (c *Collector) tick(ctx context.Context) {
	if err := c.Flush(ctx); err != nil {
		slog.Error("analytics flush", "err", err)
	}
	if today := c.now().UTC().Format(store.DayFormat); today != c.purged {
		if err := c.sink.PurgeAnalytics(ctx, c.now()); err != nil {
			slog.Error("analytics purge", "err", err)
		} else {
			c.purged = today
		}
	}
}

// statusWriter remembers the status code the handler sent.
type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *statusWriter) code() int {
	if w.status == 0 {
		return http.StatusOK
	}
	return w.status
}
