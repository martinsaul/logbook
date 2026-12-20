package analytics

import (
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/martinsaul/logbook/internal/clientip"
)

// ParseTrustedProxies parses a comma- or space-separated list of CIDRs or
// bare addresses. An empty string means no proxy is trusted.
func ParseTrustedProxies(s string) ([]netip.Prefix, error) { return clientip.ParseTrustedProxies(s) }

// ClientIP is the visitor's address behind trusted proxies; see package clientip.
func ClientIP(r *http.Request, trusted []netip.Prefix) string { return clientip.ClientIP(r, trusted) }

// botMarkers are lowercase user-agent substrings of crawlers, scripts and
// monitors. Anything matching is counted only as a bot hit.
var botMarkers = []string{
	"bot", "crawl", "spider", "slurp", "curl", "wget", "python-requests", "python-urllib", "go-http-client",
	"headless", "monitor", "uptime", "pingdom", "statuscake", "httpclient", "okhttp", "java/", "libwww",
	"scrapy", "phantomjs", "lighthouse", "facebookexternalhit", "embedly", "validator",
}

// IsBot classifies a user agent. An empty user agent is a bot: browsers and
// feed readers always send one.
func IsBot(ua string) bool {
	ua = strings.ToLower(strings.TrimSpace(ua))
	if ua == "" {
		return true
	}
	for _, m := range botMarkers {
		if strings.Contains(ua, m) {
			return true
		}
	}
	return false
}

var subscribersRE = regexp.MustCompile(`(?i)\b(\d{1,9})\s+(?:subscribers?|readers?)\b`)

// FeedAggregator recognises hosted feed readers (Feedly, Inoreader, NewsBlur,
// Feedbin, ...) that report how many of their users follow the feed, e.g.
// "Feedly/1.0 (+http://www.feedly.com/fetcher.html; 42 subscribers; )".
// name is the product token before the first "/" or space.
func FeedAggregator(ua string) (name string, subscribers int, ok bool) {
	m := subscribersRE.FindStringSubmatch(ua)
	if m == nil {
		return "", 0, false
	}
	n, err := strconv.Atoi(m[1])
	if err != nil {
		return "", 0, false
	}
	name = strings.TrimSpace(ua)
	if i := strings.IndexAny(name, "/ ("); i > 0 {
		name = name[:i]
	}
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 40 {
		return "", 0, false
	}
	return name, n, true
}

// Kind of a countable public path.
const (
	KindPage = "page"
	KindFeed = "feed"
)

// classifyPath says whether a public path is a page or a feed worth
// counting. Everything else (static assets, images, health checks, sitemap,
// robots, comment/subscription flows, admin or API) is skipped.
func classifyPath(p string) (kind string, ok bool) {
	switch p {
	case "/feed.xml", "/rss.xml", "/feed":
		return KindFeed, true
	case "/", "/categories":
		return KindPage, true
	}
	seg := strings.Split(strings.TrimPrefix(p, "/"), "/")
	switch {
	case len(seg) == 3 && (seg[0] == "tag" || seg[0] == "category") && seg[1] != "" && seg[2] == "rss.xml":
		return KindFeed, true
	case len(seg) == 2 && seg[1] != "" && (seg[0] == "p" || seg[0] == "tag" || seg[0] == "category" || seg[0] == "by"):
		return KindPage, true
	}
	return "", false
}

// HostOf normalises a host for comparison: lowercase, no port, no "www.".
func HostOf(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	h = strings.TrimSuffix(h, ".")
	return strings.TrimPrefix(h, "www.")
}

var domainRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$`)

// ReferrerDomain reduces a Referer header to its domain, or "" for none,
// self-referrals (self is the site's own normalised host) and junk.
func ReferrerDomain(ref, self string) string {
	if ref == "" {
		return ""
	}
	u, err := url.Parse(ref)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return ""
	}
	h := HostOf(u.Host)
	if h == "" || h == self || len(h) > 253 || !domainRE.MatchString(h) {
		return ""
	}
	return h
}

// UTMSource normalises a utm_source value: lowercase, trimmed, bounded.
func UTMSource(v string) string {
	v = strings.ToLower(strings.TrimSpace(v))
	if len(v) > 64 {
		v = strings.ToValidUTF8(v[:64], "")
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, v)
}
