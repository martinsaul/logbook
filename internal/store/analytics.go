package store

import (
	"context"
	"database/sql"
	"time"
)

// Analytics are per-day counters, never per-request rows. No IP address or
// user agent is ever written; daily uniques arrive already counted (see
// internal/analytics). The only identifiers stored are the keyed visitor
// hashes in visitors.go. Days are UTC "2006-01-02" strings.

// AnalyticsRetentionMonths is how long daily aggregates are kept.
const AnalyticsRetentionMonths = 13

// DayFormat is the layout of the day column.
const DayFormat = "2006-01-02"

func migrateAnalytics(ctx context.Context, tx *sql.Tx) error {
	for _, q := range []string{
		`CREATE TABLE analytics_days (
		  day          TEXT PRIMARY KEY,
		  views        INTEGER NOT NULL DEFAULT 0,
		  uniques      INTEGER NOT NULL DEFAULT 0,
		  bot_hits     INTEGER NOT NULL DEFAULT 0,
		  feed_fetches INTEGER NOT NULL DEFAULT 0,
		  feed_uniques INTEGER NOT NULL DEFAULT 0
		)`,
		`CREATE TABLE analytics_paths (
		  day     TEXT NOT NULL,
		  path    TEXT NOT NULL,
		  kind    TEXT NOT NULL CHECK (kind IN ('page', 'feed')),
		  views   INTEGER NOT NULL DEFAULT 0,
		  uniques INTEGER NOT NULL DEFAULT 0,
		  PRIMARY KEY (day, path)
		)`,
		`CREATE INDEX analytics_paths_path ON analytics_paths(path, day)`,
		`CREATE TABLE analytics_sources (
		  day    TEXT NOT NULL,
		  kind   TEXT NOT NULL CHECK (kind IN ('referrer', 'utm')),
		  source TEXT NOT NULL,
		  count  INTEGER NOT NULL DEFAULT 0,
		  PRIMARY KEY (day, kind, source)
		)`,
		`CREATE TABLE analytics_aggregators (
		  day         TEXT NOT NULL,
		  name        TEXT NOT NULL,
		  subscribers INTEGER NOT NULL DEFAULT 0,
		  PRIMARY KEY (day, name)
		)`,
	} {
		if _, err := tx.ExecContext(ctx, q); err != nil {
			return err
		}
	}
	return nil
}

// AnalyticsDay is one day's site totals. Views and Uniques cover pages only;
// feeds and bots are counted separately.
type AnalyticsDay struct {
	Day         string
	Views       int
	Uniques     int
	BotHits     int
	FeedFetches int
	FeedUniques int // distinct visitors fetching any feed: the subscriber estimate
}

// AnalyticsPath is one path's counters (summed over a range when read back;
// Uniques is then the sum of daily uniques).
type AnalyticsPath struct {
	Day     string
	Path    string
	Kind    string // "page" or "feed"
	Views   int
	Uniques int
}

// AnalyticsSource is a referrer domain or utm_source value.
type AnalyticsSource struct {
	Day    string
	Kind   string // "referrer" or "utm"
	Source string
	Count  int
}

// AnalyticsAggregator is the subscriber count a feed aggregator reported in
// its user agent (the maximum seen that day, or over a range).
type AnalyticsAggregator struct {
	Day         string
	Name        string
	Subscribers int
}

// AnalyticsBatch holds counter deltas to add. Aggregator subscriber counts
// are maxima, not deltas.
type AnalyticsBatch struct {
	Days        []AnalyticsDay
	Paths       []AnalyticsPath
	Sources     []AnalyticsSource
	Aggregators []AnalyticsAggregator
	Visitors    []VisitorDay   // keyed visitor hashes seen, one per visitor and day
	PostVisits  []PostVisit    // views of a post per visitor and day
	Aliases     []VisitorAlias // applied after the rows above
}

func (b AnalyticsBatch) Empty() bool {
	return len(b.Days) == 0 && len(b.Paths) == 0 && len(b.Sources) == 0 && len(b.Aggregators) == 0 &&
		len(b.Visitors) == 0 && len(b.PostVisits) == 0 && len(b.Aliases) == 0
}

// AddAnalytics folds a batch into the daily rows in one transaction.
func (s *Store) AddAnalytics(ctx context.Context, b AnalyticsBatch) error {
	if b.Empty() {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, d := range b.Days {
		if _, err := tx.ExecContext(ctx, `INSERT INTO analytics_days (day, views, uniques, bot_hits, feed_fetches, feed_uniques)
			VALUES (?, ?, ?, ?, ?, ?)
			ON CONFLICT (day) DO UPDATE SET views = views + excluded.views, uniques = uniques + excluded.uniques,
			  bot_hits = bot_hits + excluded.bot_hits, feed_fetches = feed_fetches + excluded.feed_fetches,
			  feed_uniques = feed_uniques + excluded.feed_uniques`,
			d.Day, d.Views, d.Uniques, d.BotHits, d.FeedFetches, d.FeedUniques); err != nil {
			return err
		}
	}
	for _, p := range b.Paths {
		if _, err := tx.ExecContext(ctx, `INSERT INTO analytics_paths (day, path, kind, views, uniques) VALUES (?, ?, ?, ?, ?)
			ON CONFLICT (day, path) DO UPDATE SET views = views + excluded.views, uniques = uniques + excluded.uniques`,
			p.Day, p.Path, p.Kind, p.Views, p.Uniques); err != nil {
			return err
		}
	}
	for _, r := range b.Sources {
		if _, err := tx.ExecContext(ctx, `INSERT INTO analytics_sources (day, kind, source, count) VALUES (?, ?, ?, ?)
			ON CONFLICT (day, kind, source) DO UPDATE SET count = count + excluded.count`,
			r.Day, r.Kind, r.Source, r.Count); err != nil {
			return err
		}
	}
	for _, a := range b.Aggregators {
		if _, err := tx.ExecContext(ctx, `INSERT INTO analytics_aggregators (day, name, subscribers) VALUES (?, ?, ?)
			ON CONFLICT (day, name) DO UPDATE SET subscribers = MAX(subscribers, excluded.subscribers)`,
			a.Day, a.Name, a.Subscribers); err != nil {
			return err
		}
	}
	if err := s.addVisitors(ctx, tx, b); err != nil {
		return err
	}
	return tx.Commit()
}

// PurgeAnalytics deletes daily rows older than the retention window.
func (s *Store) PurgeAnalytics(ctx context.Context, now time.Time) error {
	cutoff := now.UTC().AddDate(0, -AnalyticsRetentionMonths, 0).Format(DayFormat)
	for _, t := range []string{"analytics_days", "analytics_paths", "analytics_sources", "analytics_aggregators"} {
		// Table names are our own constants.
		if _, err := s.db.ExecContext(ctx, `DELETE FROM `+t+` WHERE day < ?`, cutoff); err != nil {
			return err
		}
	}
	return nil
}

// AnalyticsDays returns the daily totals for from..to inclusive, oldest first.
// Days with no traffic are absent.
func (s *Store) AnalyticsDays(ctx context.Context, from, to string) ([]AnalyticsDay, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT day, views, uniques, bot_hits, feed_fetches, feed_uniques
		FROM analytics_days WHERE day >= ? AND day <= ? ORDER BY day`, from, to)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AnalyticsDay
	for rows.Next() {
		var d AnalyticsDay
		if err := rows.Scan(&d.Day, &d.Views, &d.Uniques, &d.BotHits, &d.FeedFetches, &d.FeedUniques); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// PathFilter narrows AnalyticsTopPaths.
type PathFilter struct {
	Kind     string // "page" or "feed"
	Posts    bool   // only /p/... paths
	NotPosts bool   // exclude /p/... paths
}

// AnalyticsTopPaths sums views and daily uniques per path over from..to.
func (s *Store) AnalyticsTopPaths(ctx context.Context, from, to string, f PathFilter, limit int) ([]AnalyticsPath, error) {
	q := `SELECT path, kind, SUM(views), SUM(uniques) FROM analytics_paths WHERE day >= ? AND day <= ? AND kind = ?`
	switch {
	case f.Posts:
		q += ` AND path LIKE '/p/%'`
	case f.NotPosts:
		q += ` AND path NOT LIKE '/p/%'`
	}
	q += ` GROUP BY path ORDER BY SUM(views) DESC, path LIMIT ?`
	rows, err := s.db.QueryContext(ctx, q, from, to, f.Kind, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AnalyticsPath
	for rows.Next() {
		var p AnalyticsPath
		if err := rows.Scan(&p.Path, &p.Kind, &p.Views, &p.Uniques); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// AnalyticsPathTotals sums one path's views and daily uniques over from..to.
func (s *Store) AnalyticsPathTotals(ctx context.Context, path, from, to string) (views, uniques int, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT COALESCE(SUM(views), 0), COALESCE(SUM(uniques), 0) FROM analytics_paths
		WHERE path = ? AND day >= ? AND day <= ?`, path, from, to).Scan(&views, &uniques)
	return views, uniques, err
}

// AnalyticsTopSources sums referrer domains (kind "referrer") or utm_source
// values (kind "utm") over from..to.
func (s *Store) AnalyticsTopSources(ctx context.Context, from, to, kind string, limit int) ([]AnalyticsSource, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT source, SUM(count) FROM analytics_sources
		WHERE day >= ? AND day <= ? AND kind = ? GROUP BY source ORDER BY SUM(count) DESC, source LIMIT ?`, from, to, kind, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AnalyticsSource
	for rows.Next() {
		r := AnalyticsSource{Kind: kind}
		if err := rows.Scan(&r.Source, &r.Count); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// AnalyticsAggregators returns the highest subscriber count each aggregator
// reported over from..to, largest first.
func (s *Store) AnalyticsAggregators(ctx context.Context, from, to string) ([]AnalyticsAggregator, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT name, MAX(subscribers) FROM analytics_aggregators
		WHERE day >= ? AND day <= ? GROUP BY name ORDER BY MAX(subscribers) DESC, name`, from, to)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AnalyticsAggregator
	for rows.Next() {
		var a AnalyticsAggregator
		if err := rows.Scan(&a.Name, &a.Subscribers); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}
