// Package analytics counts page views on the public site, server-side and
// without scripts.
//
// Each request that counts is folded into in-memory counters for the current
// UTC day; a background loop writes the deltas to daily aggregate rows once a
// minute (and on shutdown), so counting never touches the database on the
// request path. The daily unique count uses HMAC-SHA256(daily salt,
// ip|user-agent), truncated, which lives only in memory: the salt is random,
// never written anywhere, and replaced at UTC midnight.
//
// With an analytics key configured, human page views also identify a visitor
// across days, to count unique and returning visitors: a first-party cookie
// (CookieName) holding a random 128-bit id, or for clients that don't send it
// back, the client IP. Only HMAC-SHA256(key, id or IP), truncated to 16
// bytes, is stored. Bots, feeds, and requests with "DNT: 1" or "Sec-GPC: 1"
// get no cookie and no stored hash; their views still count in the
// aggregates. Without a key, no cookie is set and no hash is stored. Raw IPs,
// cookie values and user agents are never stored.
package analytics

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/martinsaul/logbook/internal/store"
)

// Sink is where aggregates go (the store).
type Sink interface {
	AddAnalytics(ctx context.Context, b store.AnalyticsBatch) error
	PurgeAnalytics(ctx context.Context, now time.Time) error
	PurgeVisitors(ctx context.Context, cutoff string) error
}

// Bounds on per-day cardinality that a visitor controls (Referer, utm_source,
// user agent); anything past them is lumped together.
const (
	maxSourcesPerDay     = 500
	maxAggregatorsPerDay = 50
	otherSource          = "(other)"
	maxMintedPerDay      = 50000 // cookies issued and awaiting their first return
)

// The visitor cookie: "<32 hex chars of random id>.<issue day, days since
// 1970-01-01>". It is re-sent with a fresh Max-Age once it is cookieRefresh
// old, so an active visitor keeps the same id.
const (
	CookieName    = "lb_vid"
	cookieMaxAge  = 365 * 24 * time.Hour
	cookieRefresh = 30 // days
)

type Config struct {
	BaseURL        string         // the public site; its host is excluded from referrers
	TrustedProxies []netip.Prefix // peers whose CF-Connecting-IP is believed
	// Key (32 bytes) enables the visitor cookie and stored visitor hashes.
	// nil = aggregates only: no cookie, nothing identifying stored.
	Key []byte
	// RetentionDays deletes visitors not seen for this long; 0 = the default
	// (store.DefaultVisitorRetentionDays).
	RetentionDays int
}

type visitor [16]byte

// postVisitKey is a visitor's views of one post (by slug).
type postVisitKey struct {
	slug string
	v    visitor
}

// minted is a cookie issued on a request counted under the IP hash from.
type minted struct {
	from visitor
	day  string
}

type dayAgg struct {
	totals  store.AnalyticsDay
	paths   map[string]*store.AnalyticsPath
	sources map[[2]string]int // {kind, source} -> count
	aggs    map[string]int    // aggregator -> max subscribers

	visitors map[visitor]struct{} // keyed visitor hashes seen
	postVis  map[postVisitKey]int // views per post and visitor
	aliases  map[visitor]minted   // cookie hash -> IP hash it was first counted under
}

func newDayAgg(day string) *dayAgg {
	return &dayAgg{totals: store.AnalyticsDay{Day: day}, paths: map[string]*store.AnalyticsPath{},
		sources: map[[2]string]int{}, aggs: map[string]int{},
		visitors: map[visitor]struct{}{}, postVis: map[postVisitKey]int{}, aliases: map[visitor]minted{}}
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
	for v := range b.visitors {
		a.visitors[v] = struct{}{}
	}
	for k, n := range b.postVis {
		a.postVis[k] += n
	}
	for k, m := range b.aliases {
		a.aliases[k] = m
	}
}

type Collector struct {
	sink    Sink
	self    string
	trusted []netip.Prefix
	now     func() time.Time
	rand    io.Reader
	key     []byte // nil = no visitor identity
	keep    int    // visitor retention, days

	mu      sync.Mutex
	day     string // the UTC day the salt and visitor sets belong to
	salt    []byte
	pageVis map[visitor]struct{}
	feedVis map[visitor]struct{}
	pathVis map[string]map[visitor]struct{}
	srcSeen map[[2]string]struct{}
	aggSeen map[string]struct{}
	pending map[string]*dayAgg // day -> deltas not yet written
	minted  map[visitor]minted // cookie hashes issued today, not yet seen back
	minted1 map[visitor]minted // the same for yesterday

	purged string // day of the last retention purge
}

func New(cfg Config, sink Sink) *Collector {
	self := ""
	if u, err := url.Parse(cfg.BaseURL); err == nil {
		self = HostOf(u.Host)
	}
	keep := cfg.RetentionDays
	if keep <= 0 {
		keep = store.DefaultVisitorRetentionDays
	}
	var key []byte
	if len(cfg.Key) > 0 {
		key = append([]byte(nil), cfg.Key...)
	}
	return &Collector{sink: sink, self: self, trusted: cfg.TrustedProxies, now: time.Now, rand: rand.Reader,
		key: key, keep: keep, pending: map[string]*dayAgg{}, minted: map[visitor]minted{}}
}

// Identifies says whether visitor identity (cookie and stored hashes) is on.
func (c *Collector) Identifies() bool { return c.key != nil }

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
	c.minted1, c.minted = c.minted, map[visitor]minted{}
}

// visitorHash is the day's pseudonym for ip|ua. Caller holds mu.
func (c *Collector) visitorHash(ip, ua string) visitor {
	m := hmac.New(sha256.New, c.salt)
	io.WriteString(m, ip+"|"+ua)
	var v visitor
	copy(v[:], m.Sum(nil))
	return v
}

// keyed is the stored pseudonym for a cookie id or an IP: HMAC-SHA256 under
// the analytics key, domain-separated, truncated to 16 bytes.
func (c *Collector) keyed(kind string, b []byte) visitor {
	m := hmac.New(sha256.New, c.key)
	io.WriteString(m, "logbook-analytics-"+kind+"\x00")
	m.Write(b)
	var v visitor
	copy(v[:], m.Sum(nil))
	return v
}

// OptedOut is true for requests that ask not to be tracked (Do Not Track or
// Global Privacy Control).
func OptedOut(r *http.Request) bool {
	return strings.TrimSpace(r.Header.Get("DNT")) == "1" || strings.TrimSpace(r.Header.Get("Sec-GPC")) == "1"
}

// identity is what Record knows about a request's visitor cookie.
type identity struct {
	id     []byte // the id the request's valid cookie carries
	minted []byte // an id issued on this response (the request had none)
}

// parseCookie returns the id in a cookie value and the day it was issued.
func parseCookie(val string) (id []byte, issued int, ok bool) {
	hexID, day, found := strings.Cut(val, ".")
	if !found || len(hexID) != 32 || strings.ToLower(hexID) != hexID {
		return nil, 0, false
	}
	id, err := hex.DecodeString(hexID)
	if err != nil {
		return nil, 0, false
	}
	issued, err = strconv.Atoi(day)
	if err != nil || issued < 0 || len(day) > 7 {
		return nil, 0, false
	}
	return id, issued, true
}

func epochDay(t time.Time) int { return int(t.Unix() / 86400) }

func (c *Collector) cookie(id []byte, now time.Time) *http.Cookie {
	return &http.Cookie{Name: CookieName, Value: hex.EncodeToString(id) + "." + strconv.Itoa(epochDay(now)),
		Path: "/", MaxAge: int(cookieMaxAge.Seconds()), Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode}
}

// readIdentity returns the id of a valid visitor cookie on r, if any.
func readIdentity(r *http.Request) identity {
	if ck, err := r.Cookie(CookieName); err == nil {
		if id, _, ok := parseCookie(ck.Value); ok {
			return identity{id: id}
		}
	}
	return identity{}
}

// visitorCookie works out r's identity and the cookie to send, if any: a new
// id when r has none, the same id with a fresh lifetime when it is getting
// old, or a deletion when r opted out but still carries one.
func (c *Collector) visitorCookie(r *http.Request, now time.Time) (identity, *http.Cookie) {
	ck, err := r.Cookie(CookieName)
	if OptedOut(r) {
		if err == nil {
			return identity{}, &http.Cookie{Name: CookieName, Value: "", Path: "/", MaxAge: -1, Secure: true,
				HttpOnly: true, SameSite: http.SameSiteLaxMode}
		}
		return identity{}, nil
	}
	if err == nil {
		if id, issued, ok := parseCookie(ck.Value); ok {
			if age := epochDay(now) - issued; age >= cookieRefresh || age < -1 {
				return identity{id: id}, c.cookie(id, now)
			}
			return identity{id: id}, nil
		}
	}
	id := make([]byte, 16)
	if _, err := io.ReadFull(c.rand, id); err != nil {
		slog.Error("analytics: no randomness for a visitor id", "err", err)
		return identity{}, nil
	}
	return identity{minted: id}, c.cookie(id, now)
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
		var id identity
		if kind, _ := classifyPath(r.URL.Path); c.key != nil && kind == KindPage && !IsBot(r.UserAgent()) {
			var ck *http.Cookie
			id, ck = c.visitorCookie(r, c.now())
			if ck != nil {
				sw.onSuccess = func(h http.Header) {
					h.Add("Set-Cookie", ck.String())
					// A response setting a cookie is this visitor's alone.
					if cc := h.Get("Cache-Control"); strings.HasPrefix(cc, "public") {
						h.Set("Cache-Control", "private"+strings.TrimPrefix(cc, "public"))
					}
				}
			}
		}
		next.ServeHTTP(sw, r)
		c.record(r, sw.code(), id)
	})
}

// Record counts one finished request with the given status. A valid visitor
// cookie on r identifies the visitor; Record never issues one (Middleware does).
func (c *Collector) Record(r *http.Request, status int) {
	c.record(r, status, readIdentity(r))
}

func (c *Collector) record(r *http.Request, status int, id identity) {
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
		if c.key != nil && !OptedOut(r) {
			c.identify(a, r.URL.Path, ip, id)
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

// identify records a human page view under the visitor's keyed hash: the
// cookie's when the request carried one, else the IP's. A cookie issued on
// this response is remembered, so that when it first comes back the IP-hash
// visitor this view was counted under is merged into it. Caller holds mu.
func (c *Collector) identify(a *dayAgg, path, ip string, id identity) {
	var v visitor
	if id.id != nil {
		v = c.keyed("vid", id.id)
		m, ok := c.minted[v]
		if !ok {
			m, ok = c.minted1[v]
		}
		if ok {
			a.aliases[v] = m
			delete(c.minted, v)
			delete(c.minted1, v)
		}
	} else {
		v = c.keyed("ip", []byte(ip))
		if id.minted != nil && len(c.minted) < maxMintedPerDay {
			c.minted[c.keyed("vid", id.minted)] = minted{from: v, day: c.day}
		}
	}
	a.visitors[v] = struct{}{}
	if slug, ok := strings.CutPrefix(path, "/p/"); ok && slug != "" {
		a.postVis[postVisitKey{slug, v}]++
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
		for v := range a.visitors {
			b.Visitors = append(b.Visitors, store.VisitorDay{Day: a.totals.Day, Visitor: v[:]})
		}
		for k, n := range a.postVis {
			b.PostVisits = append(b.PostVisits, store.PostVisit{Day: a.totals.Day, Slug: k.slug, Visitor: k.v[:], Views: n})
		}
		for to, m := range a.aliases {
			b.Aliases = append(b.Aliases, store.VisitorAlias{Day: m.day, From: m.from[:], To: to[:]})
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
	now := c.now().UTC()
	if today := now.Format(store.DayFormat); today != c.purged {
		err := c.sink.PurgeAnalytics(ctx, now)
		if err == nil {
			err = c.sink.PurgeVisitors(ctx, now.AddDate(0, 0, -c.keep).Format(store.DayFormat))
		}
		if err != nil {
			slog.Error("analytics purge", "err", err)
		} else {
			c.purged = today
		}
	}
}

// statusWriter remembers the status code the handler sent.
// onSuccess, if set, may add headers to a 200 or 304 response.
type statusWriter struct {
	http.ResponseWriter
	status    int
	onSuccess func(http.Header)
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
		if w.onSuccess != nil && (code == http.StatusOK || code == http.StatusNotModified) {
			w.onSuccess(w.Header())
		}
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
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
