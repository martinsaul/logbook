package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/martinsaul/logbook/internal/ident"
)

// migrateCommenters (2) adds email-verified commenters, their sessions, the
// pending-verification table, a send log for rate limits, subscribers and the
// new-post newsletter queue. Everything is additive: the version-1 binary
// still starts and still reads and writes comments (commenter_id stays NULL).
//
// Commenters and subscribers are separate on purpose and never joined: a
// commenter is a keyed hash of an address, a subscriber is an encrypted
// address with its own, differently keyed, dedupe hash.
func migrateCommenters(ctx context.Context, tx *sql.Tx) error {
	for _, q := range []string{
		`CREATE TABLE commenters (
		  id           INTEGER PRIMARY KEY,
		  email_hmac   TEXT NOT NULL UNIQUE,  -- HMAC-SHA256(commenter key, normalized email), hex
		  username     TEXT,                  -- custom name, NULL = generated from email_hmac
		  username_key TEXT UNIQUE,           -- ident.Skeleton(username), for uniqueness
		  trusted      INTEGER NOT NULL DEFAULT 0,
		  blocked      INTEGER NOT NULL DEFAULT 0,
		  created_at   INTEGER NOT NULL,
		  updated_at   INTEGER NOT NULL
		)`,
		`CREATE TABLE commenter_sessions (
		  token_hash   TEXT PRIMARY KEY,      -- sha256 of the cookie value
		  commenter_id INTEGER NOT NULL REFERENCES commenters(id) ON DELETE CASCADE,
		  created_at   INTEGER NOT NULL,
		  expires_at   INTEGER NOT NULL
		)`,
		`CREATE INDEX commenter_sessions_commenter ON commenter_sessions(commenter_id)`,
		`CREATE TABLE comment_verifications (
		  id         TEXT PRIMARY KEY,        -- random, appears in the magic link
		  email      TEXT,                    -- plain address: NULLed when used or expired; row deleted after 15 min
		  post_id    INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
		  body       TEXT NOT NULL,
		  code_hash  TEXT NOT NULL,           -- HMAC of (id, 6-digit code)
		  link_hash  TEXT NOT NULL,           -- sha256 of the magic-link token
		  attempts   INTEGER NOT NULL DEFAULT 0,
		  ip_hash    TEXT NOT NULL,
		  created_at INTEGER NOT NULL,
		  expires_at INTEGER NOT NULL,
		  used_at    INTEGER
		)`,
		`CREATE TABLE send_log (
		  bucket TEXT NOT NULL,               -- "ip:<hash>", "email:<keyed hash>", ...
		  at     INTEGER NOT NULL
		)`,
		`CREATE INDEX send_log_bucket ON send_log(bucket, at)`,
		`ALTER TABLE comments ADD COLUMN commenter_id INTEGER REFERENCES commenters(id) ON DELETE SET NULL`,
		`CREATE INDEX comments_commenter ON comments(commenter_id)`,
		`CREATE TABLE subscribers (
		  id           INTEGER PRIMARY KEY,
		  email_enc    BLOB NOT NULL,         -- AES-256-GCM(nonce || ciphertext)
		  email_hmac   TEXT NOT NULL UNIQUE,  -- dedupe, keyed separately from commenters
		  confirmed    INTEGER NOT NULL DEFAULT 0,
		  confirm_hash TEXT,
		  created_at   INTEGER NOT NULL,
		  confirmed_at INTEGER
		)`,
		`CREATE TABLE newsletter_issues (
		  post_id    INTEGER PRIMARY KEY REFERENCES posts(id) ON DELETE CASCADE,
		  created_at INTEGER NOT NULL,
		  send_after INTEGER NOT NULL,
		  done_at    INTEGER
		)`,
		`CREATE TABLE newsletter_deliveries (
		  post_id       INTEGER NOT NULL REFERENCES newsletter_issues(post_id) ON DELETE CASCADE,
		  subscriber_id INTEGER NOT NULL,     -- no FK: the record outlives an unsubscribe
		  state         TEXT NOT NULL,        -- sending | sent | failed
		  attempts      INTEGER NOT NULL DEFAULT 0,
		  updated_at    INTEGER NOT NULL,
		  PRIMARY KEY (post_id, subscriber_id)
		)`,
	} {
		if _, err := tx.ExecContext(ctx, q); err != nil {
			return err
		}
	}
	return nil
}

var (
	ErrBlocked = errors.New("commenter blocked")
	ErrExpired = errors.New("expired or already used")
)

type Commenter struct {
	ID        int64
	EmailHMAC string
	Username  string // "" = generated
	Trusted   bool
	Blocked   bool
	CreatedAt time.Time
	Comments  int // set by Commenters
}

// DisplayName returns the name shown on comments. Generated names come in two
// parts so templates can style the "#1234" tag; custom names have no tag.
func (c *Commenter) DisplayName() (name, tag string) {
	if c.Username != "" {
		return c.Username, ""
	}
	return ident.GeneratedName(c.EmailHMAC)
}

// Base and Tag are DisplayName's parts, for templates.
func (c *Commenter) Base() string { n, _ := c.DisplayName(); return n }
func (c *Commenter) Tag() string  { _, t := c.DisplayName(); return t }

// Name is the display name as one string.
func (c *Commenter) Name() string { n, t := c.DisplayName(); return n + t }

// HashPrefix is a short, non-reversible handle for the admin.
func (c *Commenter) HashPrefix() string {
	if len(c.EmailHMAC) < 10 {
		return c.EmailHMAC
	}
	return c.EmailHMAC[:10]
}

const commenterCols = `id, email_hmac, COALESCE(username, ''), trusted, blocked, created_at`

func scanCommenter(row interface{ Scan(...any) error }, extra ...any) (*Commenter, error) {
	var c Commenter
	var at int64
	err := row.Scan(append([]any{&c.ID, &c.EmailHMAC, &c.Username, &c.Trusted, &c.Blocked, &at}, extra...)...)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	c.CreatedAt = time.Unix(at, 0).UTC()
	return &c, nil
}

func (s *Store) Commenter(ctx context.Context, id int64) (*Commenter, error) {
	return scanCommenter(s.db.QueryRowContext(ctx, `SELECT `+commenterCols+` FROM commenters WHERE id = ?`, id))
}

// CommenterBySession resolves a cookie (by its hash) to a commenter.
func (s *Store) CommenterBySession(ctx context.Context, tokenHash string, now time.Time) (*Commenter, error) {
	return scanCommenter(s.db.QueryRowContext(ctx, `SELECT c.id, c.email_hmac, COALESCE(c.username, ''),
	  c.trusted, c.blocked, c.created_at FROM commenter_sessions s JOIN commenters c ON c.id = s.commenter_id
	  WHERE s.token_hash = ? AND s.expires_at > ?`, tokenHash, now.Unix()))
}

func (s *Store) DeleteSession(ctx context.Context, tokenHash string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM commenter_sessions WHERE token_hash = ?`, tokenHash)
	return err
}

// Commenters lists everyone who has verified, with comment counts, newest first.
func (s *Store) Commenters(ctx context.Context) ([]Commenter, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT c.id, c.email_hmac, COALESCE(c.username, ''), c.trusted,
	  c.blocked, c.created_at, (SELECT COUNT(*) FROM comments m WHERE m.commenter_id = c.id)
	  FROM commenters c ORDER BY c.id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Commenter
	for rows.Next() {
		var n int
		c, err := scanCommenter(rows, &n)
		if err != nil {
			return nil, err
		}
		c.Comments = n
		out = append(out, *c)
	}
	return out, rows.Err()
}

func (s *Store) SetCommenterTrusted(ctx context.Context, id int64, v bool) error {
	return s.setCommenterFlag(ctx, id, "trusted", v)
}

func (s *Store) SetCommenterBlocked(ctx context.Context, id int64, v bool) error {
	return s.setCommenterFlag(ctx, id, "blocked", v)
}

func (s *Store) setCommenterFlag(ctx context.Context, id int64, col string, v bool) error {
	// col is one of two constants above, never user input.
	res, err := s.db.ExecContext(ctx, `UPDATE commenters SET `+col+` = ?, updated_at = ? WHERE id = ?`, v, time.Now().Unix(), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// SetUsername sets (or with name "" clears) a custom username. key is the
// ident.Skeleton; a clash with anyone else's key is ErrConflict.
func (s *Store) SetUsername(ctx context.Context, id int64, name, key string) error {
	var n, k any
	if name != "" {
		n, k = name, key
	}
	_, err := s.db.ExecContext(ctx, `UPDATE commenters SET username = ?, username_key = ?, updated_at = ? WHERE id = ?`,
		n, k, time.Now().Unix(), id)
	if err != nil && strings.Contains(err.Error(), "UNIQUE") {
		return ErrConflict
	}
	return err
}

// AuthorNames lists post author names, reserved against custom usernames.
func (s *Store) AuthorNames(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT author_name FROM posts`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// Verification is a pending "is this your email?" check carrying the comment.
type Verification struct {
	ID        string
	Email     string // plain; only until used or expired
	PostID    int64
	PostSlug  string
	PostTitle string
	Body      string
	ReplyTo   int64 // the comment being answered, 0 = a new thread
	CodeHash  string
	LinkHash  string
	Attempts  int
	IPHash    string
	CreatedAt time.Time
	ExpiresAt time.Time
}

// Pending verifications keep the plain address at most this long.
const VerificationRetention = 15 * time.Minute

func (s *Store) CreateVerification(ctx context.Context, v *Verification) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO comment_verifications (id, email, post_id, body, code_hash,
	  link_hash, ip_hash, created_at, expires_at, parent_id) VALUES (?,?,?,?,?,?,?,?,?,?)`, v.ID, v.Email, v.PostID, v.Body,
		v.CodeHash, v.LinkHash, v.IPHash, v.CreatedAt.Unix(), v.ExpiresAt.Unix(), nullID(v.ReplyTo))
	return err
}

// Verification returns a usable (unused, unexpired) verification.
func (s *Store) Verification(ctx context.Context, id string, now time.Time) (*Verification, error) {
	var v Verification
	var created, expires int64
	err := s.db.QueryRowContext(ctx, `SELECT v.id, v.email, v.post_id, p.slug, p.title, v.body, v.code_hash,
	  v.link_hash, v.attempts, v.ip_hash, v.created_at, v.expires_at FROM comment_verifications v
	  JOIN posts p ON p.id = v.post_id
	  WHERE v.id = ? AND v.used_at IS NULL AND v.email IS NOT NULL AND v.expires_at > ?`, id, now.Unix()).Scan(
		&v.ID, &v.Email, &v.PostID, &v.PostSlug, &v.PostTitle, &v.Body, &v.CodeHash, &v.LinkHash, &v.Attempts,
		&v.IPHash, &created, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrExpired
	}
	if err != nil {
		return nil, err
	}
	v.CreatedAt, v.ExpiresAt = time.Unix(created, 0).UTC(), time.Unix(expires, 0).UTC()
	return &v, nil
}

// BumpAttempt counts a code guess before it is checked and returns the new count.
func (s *Store) BumpAttempt(ctx context.Context, id string) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `UPDATE comment_verifications SET attempts = attempts + 1
	  WHERE id = ? RETURNING attempts`, id).Scan(&n)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrExpired
	}
	return n, err
}

// Verified is the outcome of a successful verification.
type Verified struct {
	Commenter *Commenter
	Comment   *Comment
	PostSlug  string
}

// CompleteVerification consumes a verification: it discards the plain
// address, maps its keyed hash to a commenter (creating one on first use),
// and, unless that commenter is blocked, files the comment (live straight away
// for trusted commenters) and opens a cookie session.
func (s *Store) CompleteVerification(ctx context.Context, id string, now time.Time, hashEmail func(string) string,
	sessionHash string, sessionTTL time.Duration, maxAttempts int) (*Verified, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var email sql.NullString
	var postID int64
	var body, ipHash, slug string
	var replyTo int64
	err = tx.QueryRowContext(ctx, `SELECT v.email, v.post_id, v.body, v.ip_hash, p.slug, COALESCE(v.parent_id, 0) FROM comment_verifications v
	  JOIN posts p ON p.id = v.post_id
	  WHERE v.id = ? AND v.used_at IS NULL AND v.expires_at > ? AND v.attempts <= ?`, id, now.Unix(), maxAttempts).Scan(
		&email, &postID, &body, &ipHash, &slug, &replyTo)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && !email.Valid) {
		return nil, ErrExpired
	}
	if err != nil {
		return nil, err
	}
	// Single use, and the address is gone from here on.
	if _, err := tx.ExecContext(ctx, `UPDATE comment_verifications SET used_at = ?, email = NULL, body = ''
	  WHERE id = ?`, now.Unix(), id); err != nil {
		return nil, err
	}
	h := hashEmail(email.String)
	if _, err := tx.ExecContext(ctx, `INSERT INTO commenters (email_hmac, created_at, updated_at) VALUES (?,?,?)
	  ON CONFLICT(email_hmac) DO NOTHING`, h, now.Unix(), now.Unix()); err != nil {
		return nil, err
	}
	c, err := scanCommenter(tx.QueryRowContext(ctx, `SELECT `+commenterCols+` FROM commenters WHERE email_hmac = ?`, h))
	if err != nil {
		return nil, err
	}
	if c.Blocked {
		if err := tx.Commit(); err != nil {
			return nil, err
		}
		return nil, ErrBlocked
	}
	cm := &Comment{PostID: postID, Body: body, CommenterID: c.ID, Approved: c.Trusted}
	if replyTo != 0 {
		// The answered comment may have gone meanwhile; then this starts a thread.
		var parent int64
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(parent_id, id) FROM comments WHERE id = ? AND post_id = ? AND approved = 1`,
			replyTo, postID).Scan(&parent); err == nil {
			cm.ParentID, cm.ReplyTo = parent, replyTo
		}
	}
	if err := addComment(ctx, tx, cm, c.Name(), ipHash, now); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO commenter_sessions (token_hash, commenter_id, created_at, expires_at)
	  VALUES (?,?,?,?)`, sessionHash, c.ID, now.Unix(), now.Add(sessionTTL).Unix()); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &Verified{Commenter: c, Comment: cm, PostSlug: slug}, nil
}

// SendCount counts send_log entries for a bucket since a time.
func (s *Store) SendCount(ctx context.Context, bucket string, since time.Time) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM send_log WHERE bucket = ? AND at > ?`, bucket, since.Unix()).Scan(&n)
	return n, err
}

// LogSend records one email sent for each bucket.
func (s *Store) LogSend(ctx context.Context, now time.Time, buckets ...string) error {
	for _, b := range buckets {
		if _, err := s.db.ExecContext(ctx, `INSERT INTO send_log (bucket, at) VALUES (?, ?)`, b, now.Unix()); err != nil {
			return err
		}
	}
	return nil
}

// Retention for unconfirmed subscriptions and confirmation links.
const SubscribeConfirmTTL = 48 * time.Hour

// Purge enforces retention (run every minute, and before each new verification): plain addresses leave pending verifications when
// they expire and the rows go after 15 minutes; expired sessions, old send-log
// rows and never-confirmed subscriptions are deleted.
func (s *Store) Purge(ctx context.Context, now time.Time) error {
	for _, q := range []struct {
		sql string
		arg int64
	}{
		{`UPDATE comment_verifications SET email = NULL, body = '' WHERE email IS NOT NULL AND expires_at <= ?`, now.Unix()},
		{`DELETE FROM comment_verifications WHERE created_at <= ?`, now.Add(-VerificationRetention).Unix()},
		{`DELETE FROM commenter_sessions WHERE expires_at <= ?`, now.Unix()},
		{`DELETE FROM send_log WHERE at <= ?`, now.Add(-24 * time.Hour).Unix()},
		{`DELETE FROM subscribers WHERE confirmed = 0 AND created_at <= ?`, now.Add(-SubscribeConfirmTTL).Unix()},
		{`DELETE FROM notifications WHERE created_at <= ?`, now.Add(-NotificationRetention).Unix()},
	} {
		if _, err := s.db.ExecContext(ctx, q.sql, q.arg); err != nil {
			return err
		}
	}
	// Fold the WAL into the main file and truncate it, so old page images
	// holding purged addresses don't linger there. Best effort.
	s.db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`)
	return nil
}
