package store

import (
	"context"
	"database/sql"
	"errors"
	"sort"
)

// Visitor tracking (migration 6) tells unique and returning visitors apart.
// A visitor is a 16-byte keyed hash (HMAC-SHA256 under the analytics key) of
// either a first-party cookie id or, for clients without the cookie, the
// client IP; see internal/analytics. Neither the cookie value nor the IP is
// ever written. Rows not seen within the retention window are deleted.
//
// A visitor is "returning" once seen on two or more distinct UTC days: on a
// given day, if first seen on an earlier day; over a period, if first seen
// before the last day they visited in it. For a post, a returning visitor is
// one who viewed that post on two or more distinct UTC days.

// DefaultVisitorRetentionDays is how long a visitor not seen again is kept.
const DefaultVisitorRetentionDays = 400

func migrateVisitors(ctx context.Context, tx *sql.Tx) error {
	for _, q := range []string{
		`CREATE TABLE analytics_visitors (
		  visitor    BLOB PRIMARY KEY,
		  first_seen TEXT NOT NULL,
		  last_seen  TEXT NOT NULL,
		  days_seen  INTEGER NOT NULL DEFAULT 1
		) WITHOUT ROWID`,
		`CREATE INDEX analytics_visitors_last ON analytics_visitors(last_seen)`,
		`CREATE TABLE analytics_visitor_days (
		  day     TEXT NOT NULL,
		  visitor BLOB NOT NULL,
		  PRIMARY KEY (day, visitor)
		) WITHOUT ROWID`,
		`CREATE INDEX analytics_visitor_days_visitor ON analytics_visitor_days(visitor, day)`,
		`CREATE TABLE analytics_post_visitors (
		  post_id    INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
		  visitor    BLOB NOT NULL,
		  first_seen TEXT NOT NULL,
		  last_seen  TEXT NOT NULL,
		  views      INTEGER NOT NULL DEFAULT 0,
		  days_seen  INTEGER NOT NULL DEFAULT 1,
		  PRIMARY KEY (post_id, visitor)
		) WITHOUT ROWID`,
		`CREATE INDEX analytics_post_visitors_visitor ON analytics_post_visitors(visitor)`,
		`CREATE INDEX analytics_post_visitors_last ON analytics_post_visitors(last_seen)`,
	} {
		if _, err := tx.ExecContext(ctx, q); err != nil {
			return err
		}
	}
	return nil
}

// VisitorDay says a visitor viewed at least one page on Day.
type VisitorDay struct {
	Day     string
	Visitor []byte
}

// PostVisit is a visitor's views of one post (by slug) on Day.
type PostVisit struct {
	Day     string
	Slug    string
	Visitor []byte
	Views   int
}

// VisitorAlias merges visitor From into To: the IP-hash identity a new
// visitor was counted under on Day, before its cookie came back. The merge
// only happens if From was first seen on Day and on no other day, so an
// established IP identity (shared by a household, say) is left alone.
type VisitorAlias struct {
	Day      string
	From, To []byte
}

func (s *Store) addVisitors(ctx context.Context, tx *sql.Tx, b AnalyticsBatch) error {
	vs := append([]VisitorDay(nil), b.Visitors...)
	sort.SliceStable(vs, func(i, j int) bool { return vs[i].Day < vs[j].Day })
	for _, v := range vs {
		if err := visitorDay(ctx, tx, v.Day, v.Visitor); err != nil {
			return err
		}
	}
	postIDs := map[string]int64{}
	for _, p := range b.PostVisits {
		id, ok := postIDs[p.Slug]
		if !ok {
			err := tx.QueryRowContext(ctx, `SELECT id FROM posts WHERE slug = ?`, p.Slug).Scan(&id)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			postIDs[p.Slug] = id // 0: no such post (renamed or deleted since); skipped
		}
		if id == 0 {
			continue
		}
		if err := postVisit(ctx, tx, id, p.Visitor, p.Day, p.Day, p.Views, 1); err != nil {
			return err
		}
	}
	for _, a := range b.Aliases {
		if err := mergeVisitor(ctx, tx, a); err != nil {
			return err
		}
	}
	return nil
}

// visitorDay records that v was seen on day, once.
func visitorDay(ctx context.Context, tx *sql.Tx, day string, v []byte) error {
	res, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO analytics_visitor_days (day, visitor) VALUES (?, ?)`, day, v)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil // already counted that day
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO analytics_visitors (visitor, first_seen, last_seen, days_seen) VALUES (?, ?, ?, 1)
		ON CONFLICT (visitor) DO UPDATE SET first_seen = MIN(first_seen, excluded.first_seen),
		  last_seen = MAX(last_seen, excluded.last_seen), days_seen = days_seen + 1`, v, day, day)
	return err
}

// postVisit adds views of a post by v between first and last. A day outside
// the row's known range counts as another day seen.
func postVisit(ctx context.Context, tx *sql.Tx, postID int64, v []byte, first, last string, views, days int) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO analytics_post_visitors (post_id, visitor, first_seen, last_seen, views, days_seen)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT (post_id, visitor) DO UPDATE SET views = views + excluded.views,
		  days_seen = days_seen + (excluded.last_seen > last_seen OR excluded.first_seen < first_seen),
		  first_seen = MIN(first_seen, excluded.first_seen), last_seen = MAX(last_seen, excluded.last_seen)`,
		postID, v, first, last, views, days)
	return err
}

func mergeVisitor(ctx context.Context, tx *sql.Tx, a VisitorAlias) error {
	var first string
	var days int
	err := tx.QueryRowContext(ctx, `SELECT first_seen, days_seen FROM analytics_visitors WHERE visitor = ?`, a.From).Scan(&first, &days)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if first != a.Day || days != 1 {
		return nil // an established identity: not this visitor's alone
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM analytics_visitor_days WHERE visitor = ?`, a.From); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM analytics_visitors WHERE visitor = ?`, a.From); err != nil {
		return err
	}
	if err := visitorDay(ctx, tx, a.Day, a.To); err != nil {
		return err
	}
	type row struct {
		post        int64
		first, last string
		views, days int
	}
	rows, err := tx.QueryContext(ctx, `SELECT post_id, first_seen, last_seen, views, days_seen FROM analytics_post_visitors WHERE visitor = ?`, a.From)
	if err != nil {
		return err
	}
	var moved []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.post, &r.first, &r.last, &r.views, &r.days); err != nil {
			rows.Close()
			return err
		}
		moved = append(moved, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM analytics_post_visitors WHERE visitor = ?`, a.From); err != nil {
		return err
	}
	for _, r := range moved {
		if err := postVisit(ctx, tx, r.post, a.To, r.first, r.last, r.views, r.days); err != nil {
			return err
		}
	}
	return nil
}

// PurgeVisitors deletes visitors, their days and their per-post rows not seen
// on or after cutoff (a day).
func (s *Store) PurgeVisitors(ctx context.Context, cutoff string) error {
	for _, q := range []string{
		`DELETE FROM analytics_visitor_days WHERE day < ?`,
		`DELETE FROM analytics_visitors WHERE last_seen < ?`,
		`DELETE FROM analytics_post_visitors WHERE last_seen < ?`,
	} {
		if _, err := s.db.ExecContext(ctx, q, cutoff); err != nil {
			return err
		}
	}
	return nil
}

// VisitorCount is the unique and returning visitors of a day or a period.
type VisitorCount struct {
	Day       string // "" for a period
	Unique    int
	Returning int
}

// VisitorDays returns unique and returning visitors per day for from..to,
// newest first. Days without identified visitors are absent.
func (s *Store) VisitorDays(ctx context.Context, from, to string) ([]VisitorCount, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT d.day, COUNT(*), COALESCE(SUM(v.first_seen < d.day), 0)
		FROM analytics_visitor_days d JOIN analytics_visitors v ON v.visitor = d.visitor
		WHERE d.day >= ? AND d.day <= ? GROUP BY d.day ORDER BY d.day DESC`, from, to)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []VisitorCount
	for rows.Next() {
		var c VisitorCount
		if err := rows.Scan(&c.Day, &c.Unique, &c.Returning); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// VisitorTotals counts distinct visitors over from..to, and those of them
// first seen before the last day they visited in the range.
func (s *Store) VisitorTotals(ctx context.Context, from, to string) (VisitorCount, error) {
	var c VisitorCount
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(v.first_seen < x.last), 0)
		FROM (SELECT visitor, MAX(day) AS last FROM analytics_visitor_days WHERE day >= ? AND day <= ? GROUP BY visitor) x
		JOIN analytics_visitors v ON v.visitor = x.visitor`, from, to).Scan(&c.Unique, &c.Returning)
	return c, err
}

// PostVisitors is a post's visitor counts over the retention window.
type PostVisitors struct {
	PostID    int64
	Unique    int
	Returning int // viewed the post on two or more distinct days
	Views     int // views by identified visitors only
}

// AllPostVisitors returns visitor counts for every post that has any.
func (s *Store) AllPostVisitors(ctx context.Context) (map[int64]PostVisitors, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT post_id, COUNT(*), SUM(days_seen >= 2), SUM(views)
		FROM analytics_post_visitors GROUP BY post_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]PostVisitors{}
	for rows.Next() {
		var p PostVisitors
		if err := rows.Scan(&p.PostID, &p.Unique, &p.Returning, &p.Views); err != nil {
			return nil, err
		}
		out[p.PostID] = p
	}
	return out, rows.Err()
}

// PostVisitorTotals returns one post's visitor counts.
func (s *Store) PostVisitorTotals(ctx context.Context, postID int64) (PostVisitors, error) {
	p := PostVisitors{PostID: postID}
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(days_seen >= 2), 0), COALESCE(SUM(views), 0)
		FROM analytics_post_visitors WHERE post_id = ?`, postID).Scan(&p.Unique, &p.Returning, &p.Views)
	return p, err
}
