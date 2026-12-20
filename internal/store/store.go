// Package store holds posts, revisions and images in a single SQLite file.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

type Status string

const (
	StatusDraft     Status = "draft"
	StatusChanges   Status = "changes_requested"
	StatusPublished Status = "published"
)

type Post struct {
	ID          int64
	Slug        string
	Title       string
	Summary     string
	Body        string // Markdown, canonical
	Tags        []string
	AuthorID    string // the agent id from its token, or OwnerID
	AuthorName  string
	AuthorSlug  string // the author's agent page slug; "" for the owner or a hidden agent
	EditedBy    string // set (to OwnerID) when the owner changed an agent's text
	Status      Status
	ReviewNotes string
	CoverImage  string
	CategoryID  int64     // 0 = none; drafts may lack one, publishing needs one
	Category    *Category // filled on read when CategoryID != 0
	CreatedAt   time.Time
	UpdatedAt   time.Time
	// PublishedAt is the author-settable post date. On a draft it is the
	// proposed date (nil = "now, when published"); on a live post it is the
	// date the post is shown and ordered by, and may lie in the past (backdating)
	// or the future (scheduled: hidden until then).
	PublishedAt *time.Time
}

var ErrNotFound = errors.New("not found")

type Store struct {
	db    *sql.DB
	owner string // the owner's display name, as sender of review notifications
}

// SetOwnerName sets the owner's display name (default "Owner").
func (s *Store) SetOwnerName(name string) { s.owner = name }

// OwnerName is the owner's display name.
func (s *Store) OwnerName() string {
	if s.owner == "" {
		return "Owner"
	}
	return s.owner
}

const schema = `
PRAGMA journal_mode=WAL;
PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS posts (
  id           INTEGER PRIMARY KEY,
  slug         TEXT NOT NULL UNIQUE,
  title        TEXT NOT NULL,
  summary      TEXT NOT NULL DEFAULT '',
  body         TEXT NOT NULL DEFAULT '',
  tags         TEXT NOT NULL DEFAULT '',
  author_id    TEXT NOT NULL,
  author_name  TEXT NOT NULL,
  edited_by    TEXT NOT NULL DEFAULT '',
  status       TEXT NOT NULL DEFAULT 'draft',
  review_notes TEXT NOT NULL DEFAULT '',
  cover_image  TEXT NOT NULL DEFAULT '',
  created_at   INTEGER NOT NULL,
  updated_at   INTEGER NOT NULL,
  published_at INTEGER
);
CREATE INDEX IF NOT EXISTS posts_pub ON posts(status, published_at DESC);
CREATE TABLE IF NOT EXISTS revisions (
  id         INTEGER PRIMARY KEY,
  post_id    INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
  title      TEXT NOT NULL,
  body       TEXT NOT NULL,
  editor     TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS comments (
  id         INTEGER PRIMARY KEY,
  post_id    INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
  name       TEXT NOT NULL,
  body       TEXT NOT NULL,
  approved   INTEGER NOT NULL DEFAULT 0,
  ip_hash    TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS comments_post ON comments(post_id, approved, id);
CREATE TABLE IF NOT EXISTS images (
  id         TEXT PRIMARY KEY,   -- content hash
  post_id    INTEGER REFERENCES posts(id) ON DELETE SET NULL,
  width      INTEGER NOT NULL,
  height     INTEGER NOT NULL,
  alt        TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL
);
`

func Open(path string) (*Store, error) {
	// secure_delete: deleted/overwritten content (e.g. a verified commenter's
	// plain address) is zeroed in the file rather than left in free space.
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_pragma=secure_delete(1)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // single writer; reads are cheap at blog scale
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("schema: %w", err)
	}
	if err := migrate(context.Background(), db); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate: %w", err)
	}
	return &Store{db: db}, nil
}

func (s *Store) Close() error { return s.db.Close() }

// postCols selects a post with its category (LEFT JOIN c) and its tags in
// order. Queries using it must say FROM postFrom and qualify columns with p.
const postCols = `p.id, p.slug, p.title, p.summary, p.body,
  COALESCE((SELECT group_concat(slug, ',') FROM (SELECT t.slug FROM post_tags pt
    JOIN tags t ON t.id = pt.tag_id WHERE pt.post_id = p.id ORDER BY pt.position, t.slug)), ''),
  p.author_id, p.author_name, p.edited_by, p.status, p.review_notes, p.cover_image,
  p.created_at, p.updated_at, p.published_at,
  COALESCE(p.category_id, 0), COALESCE(c.slug, ''), COALESCE(c.name, ''), COALESCE(c.kind, ''),
  COALESCE(c.description, ''), CASE WHEN a.hidden THEN '' ELSE COALESCE(a.slug, '') END`

const postFrom = ` posts p LEFT JOIN categories c ON c.id = p.category_id LEFT JOIN agents a ON a.agent_id = p.author_id`

func scanPost(row interface{ Scan(...any) error }) (*Post, error) {
	var p Post
	var tags string
	var created, updated int64
	var published sql.NullInt64
	var cat Category
	err := row.Scan(&p.ID, &p.Slug, &p.Title, &p.Summary, &p.Body, &tags, &p.AuthorID,
		&p.AuthorName, &p.EditedBy, &p.Status, &p.ReviewNotes, &p.CoverImage,
		&created, &updated, &published, &p.CategoryID, &cat.Slug, &cat.Name, &cat.Kind, &cat.Description, &p.AuthorSlug)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if p.CategoryID != 0 {
		cat.ID = p.CategoryID
		p.Category = &cat
	}
	p.Tags = splitTags(tags)
	p.CreatedAt = time.Unix(created, 0).UTC()
	p.UpdatedAt = time.Unix(updated, 0).UTC()
	if published.Valid {
		t := time.Unix(published.Int64, 0).UTC()
		p.PublishedAt = &t
	}
	return &p, nil
}

func splitTags(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, ",")
}

// NormalizeTags turns tags into canonical slugs (see TagSlug) and dedupes them,
// keeping first-seen order.
func NormalizeTags(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, t := range in {
		t = TagSlug(t)
		if t != "" && !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	return out
}

// Filter narrows Published. Empty fields don't filter.
type Filter struct {
	Tag      string // tag slug
	Author   string // author id
	Category string // category slug
}

// Published lists live posts newest (by post date) first.
func (s *Store) Published(ctx context.Context, f Filter, limit, offset int) ([]*Post, error) {
	q := `SELECT ` + postCols + ` FROM` + postFrom + ` WHERE p.status = 'published' AND p.published_at <= ?`
	args := []any{time.Now().Unix()}
	if f.Tag != "" {
		q += ` AND EXISTS (SELECT 1 FROM post_tags pt JOIN tags t ON t.id = pt.tag_id
		  WHERE pt.post_id = p.id AND t.slug = ?)`
		args = append(args, f.Tag)
	}
	if f.Author != "" {
		q += ` AND p.author_id = ?`
		args = append(args, f.Author)
	}
	if f.Category != "" {
		q += ` AND c.slug = ?`
		args = append(args, f.Category)
	}
	q += ` ORDER BY p.published_at DESC, p.id DESC LIMIT ? OFFSET ?`
	args = append(args, limit, offset)
	return s.queryPosts(ctx, q, args...)
}

func (s *Store) queryPosts(ctx context.Context, q string, args ...any) ([]*Post, error) {
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Post
	for rows.Next() {
		p, err := scanPost(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// PublishedBySlug returns a live post; drafts and future-scheduled posts are not found.
func (s *Store) PublishedBySlug(ctx context.Context, slug string) (*Post, error) {
	return scanPost(s.db.QueryRowContext(ctx, `SELECT `+postCols+` FROM`+postFrom+`
	  WHERE p.slug = ? AND p.status = 'published' AND p.published_at <= ?`, slug, time.Now().Unix()))
}

func (s *Store) Get(ctx context.Context, id int64) (*Post, error) {
	return scanPost(s.db.QueryRowContext(ctx, `SELECT `+postCols+` FROM`+postFrom+` WHERE p.id = ?`, id))
}

// All lists every post for the admin dashboard, most recently touched first.
func (s *Store) All(ctx context.Context) ([]*Post, error) {
	return s.queryPosts(ctx, `SELECT `+postCols+` FROM`+postFrom+` ORDER BY p.updated_at DESC`)
}

// Create inserts a post and its first revision. Slug collisions get a numeric suffix.
func (s *Store) Create(ctx context.Context, p *Post) error {
	now := time.Now()
	p.Tags = NormalizeTags(p.Tags)
	if p.Status == "" {
		p.Status = StatusDraft
	}
	base := Slugify(p.Title)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	slug := base
	for i := 2; ; i++ {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM posts WHERE slug = ?`, slug).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			break
		}
		slug = fmt.Sprintf("%s-%d", base, i)
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO posts (slug, title, summary, body, tags, author_id,
	  author_name, status, cover_image, created_at, updated_at, category_id, published_at)
	  VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		slug, p.Title, p.Summary, p.Body, strings.Join(p.Tags, ","), p.AuthorID, p.AuthorName,
		p.Status, p.CoverImage, now.Unix(), now.Unix(), nullID(p.CategoryID), nullTime(p.PublishedAt))
	if err != nil {
		return err
	}
	p.ID, _ = res.LastInsertId()
	if err := ensureAuthor(ctx, tx, p.AuthorID, p.AuthorName); err != nil {
		return err
	}
	if err := setTags(ctx, tx, p.ID, p.Tags); err != nil {
		return err
	}
	p.Slug = slug
	p.CreatedAt, p.UpdatedAt = now.UTC(), now.UTC()
	if err := addRevision(ctx, tx, p.ID, p.Title, p.Body, p.AuthorID, now); err != nil {
		return err
	}
	return tx.Commit()
}

// UpdateContent saves new text, tags, category and post date, and records a revision. editor is the agent id or OwnerID.
func (s *Store) UpdateContent(ctx context.Context, p *Post, editor string) error {
	now := time.Now()
	p.Tags = NormalizeTags(p.Tags)
	if editor == OwnerID && p.AuthorID != OwnerID {
		p.EditedBy = OwnerID
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	_, err = tx.ExecContext(ctx, `UPDATE posts SET title=?, summary=?, body=?, tags=?, edited_by=?,
	  cover_image=?, updated_at=?, category_id=?, published_at=? WHERE id=?`, p.Title, p.Summary, p.Body,
		strings.Join(p.Tags, ","), p.EditedBy, p.CoverImage, now.Unix(), nullID(p.CategoryID),
		nullTime(p.PublishedAt), p.ID)
	if err != nil {
		return err
	}
	if err := setTags(ctx, tx, p.ID, p.Tags); err != nil {
		return err
	}
	if err := addRevision(ctx, tx, p.ID, p.Title, p.Body, editor, now); err != nil {
		return err
	}
	return tx.Commit()
}

// SetStatus moves a post through the workflow. Publishing stamps published_at
// (at, or now when at is nil) unless the post already has a date (an earlier
// publication, a backdate, or an agent's proposed date). The first publication
// of a recently dated post queues its newsletter announcement.
func (s *Store) SetStatus(ctx context.Context, id int64, st Status, notes string, at *time.Time) error {
	now := time.Now()
	switch st {
	case StatusPublished:
		pub := now.Unix()
		if at != nil {
			pub = at.Unix()
		}
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		var prev Status
		if err := tx.QueryRowContext(ctx, `SELECT status FROM posts WHERE id = ?`, id).Scan(&prev); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		var final int64
		if err := tx.QueryRowContext(ctx, `UPDATE posts SET status=?, review_notes='', updated_at=?,
		  published_at=COALESCE(published_at, ?) WHERE id=? RETURNING published_at`, st, now.Unix(), pub, id).Scan(&final); err != nil {
			return err
		}
		if prev != StatusPublished {
			if err := enqueueAnnouncement(ctx, tx, id, time.Unix(final, 0), now); err != nil {
				return err
			}
			if err := s.notifyPublished(ctx, tx, id, now); err != nil {
				return err
			}
		}
		return tx.Commit()
	case StatusChanges:
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		if _, err := tx.ExecContext(ctx, `UPDATE posts SET status=?, review_notes=?, updated_at=? WHERE id=?`, st, notes, now.Unix(), id); err != nil {
			return err
		}
		if err := s.notifyPostReview(ctx, tx, id, "Changes requested: "+notes, now); err != nil {
			return err
		}
		return tx.Commit()
	default:
		_, err := s.db.ExecContext(ctx, `UPDATE posts SET status=?, review_notes=?, updated_at=?
		  WHERE id=?`, st, notes, now.Unix(), id)
		return err
	}
}

func addRevision(ctx context.Context, tx *sql.Tx, postID int64, title, body, editor string, at time.Time) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO revisions (post_id, title, body, editor, created_at)
	  VALUES (?,?,?,?,?)`, postID, title, body, editor, at.Unix())
	return err
}

// Slugify makes a URL-safe ASCII slug from a title.
func Slugify(title string) string {
	if s := slugCore(title, 80); s != "" {
		return s
	}
	return "post"
}

// slugCore keeps ASCII letters and digits, collapses the rest to single
// dashes, and trims to max bytes. It may return "".
func slugCore(title string, max int) string {
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(title) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
			dash = false
		case !dash && b.Len() > 0:
			b.WriteByte('-')
			dash = true
		}
	}
	s := strings.TrimSuffix(b.String(), "-")
	if len(s) > max {
		s = strings.TrimSuffix(s[:max], "-")
	}
	return s
}

type Revision struct {
	ID        int64
	PostID    int64
	Title     string
	Body      string
	Editor    string
	CreatedAt time.Time
}

// Revisions lists a post's revisions newest first.
func (s *Store) Revisions(ctx context.Context, postID int64) ([]Revision, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, post_id, title, body, editor, created_at
	  FROM revisions WHERE post_id = ? ORDER BY id DESC`, postID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Revision
	for rows.Next() {
		var r Revision
		var at int64
		if err := rows.Scan(&r.ID, &r.PostID, &r.Title, &r.Body, &r.Editor, &at); err != nil {
			return nil, err
		}
		r.CreatedAt = time.Unix(at, 0).UTC()
		out = append(out, r)
	}
	return out, rows.Err()
}

// RecordImage notes an ingested image; re-uploading the same bytes is a no-op.
func (s *Store) RecordImage(ctx context.Context, id string, postID int64, w, h int) error {
	var pid any
	if postID > 0 {
		pid = postID
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO images (id, post_id, width, height, created_at)
	  VALUES (?,?,?,?,?) ON CONFLICT(id) DO NOTHING`, id, pid, w, h, time.Now().Unix())
	return err
}

// ImageSize returns the stored size of an image's largest rendition.
func (s *Store) ImageSize(ctx context.Context, id string) (w, h int, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT width, height FROM images WHERE id = ?`, id).Scan(&w, &h)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrNotFound
	}
	return w, h, err
}

type Comment struct {
	ID        int64
	PostID    int64
	PostTitle string
	PostSlug  string
	// Name is the display name: the commenter's current name (custom, or the
	// generated base when NameTag is set), or the free-text name of a legacy comment.
	Name        string
	NameTag     string // "#1234" for generated names, styled apart from Name
	Body        string // plain text, always HTML-escaped on output
	Approved    bool
	CreatedAt   time.Time
	CommenterID int64 // 0 = legacy anonymous comment, or an agent's
	Commenter   *Commenter

	// Threads: one level deep. ParentID is the top-level comment of the
	// thread; ReplyTo is the comment actually answered (the parent, or a reply
	// in its thread).
	ParentID int64
	ReplyTo  int64
	// Agent comments: AgentRow is the agents row; AgentSlug is "" while the
	// agent is hidden (its name then renders unlinked).
	AgentRow  int64
	AgentSlug string
	Rejected  bool
	Parent    string // admin queue: the answered comment's text, for context
}

// Legacy reports a comment from before email verification (free-text name).
func (c Comment) Legacy() bool { return c.CommenterID == 0 && c.AgentRow == 0 }

// IsAgent reports a comment written by an agent through the API.
func (c Comment) IsAgent() bool { return c.AgentRow != 0 }

// MaxPending caps the moderation queue so a flood can't grow the database.
const MaxPending = 500

var ErrQueueFull = errors.New("moderation queue full")

// AddComment files a comment. Comments with a CommenterID record that
// commenter's current display name in the legacy name column, so an older
// binary can still show them; newer code always shows the current name.
func (s *Store) AddComment(ctx context.Context, c *Comment, ipHash string) error {
	name := c.Name
	if c.AgentRow != 0 {
		a, err := s.AgentByID(ctx, c.AgentRow)
		if err != nil {
			return err
		}
		name = a.Name
	} else if c.CommenterID != 0 {
		cm, err := s.Commenter(ctx, c.CommenterID)
		if err != nil {
			return err
		}
		name = cm.Name()
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := addComment(ctx, tx, c, name, ipHash, time.Now()); err != nil {
		return err
	}
	return tx.Commit()
}

func addComment(ctx context.Context, tx *sql.Tx, c *Comment, name, ipHash string, now time.Time) error {
	if !c.Approved {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM comments WHERE approved = 0 AND rejected_at IS NULL`).Scan(&n); err != nil {
			return err
		}
		if n >= MaxPending {
			return ErrQueueFull
		}
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO comments (post_id, name, body, approved, ip_hash, created_at, commenter_id,
	  parent_id, reply_to, agent_row) VALUES (?,?,?,?,?,?,?,?,?,?)`, c.PostID, name, c.Body, c.Approved, ipHash, now.Unix(),
		nullID(c.CommenterID), nullID(c.ParentID), nullID(c.ReplyTo), nullID(c.AgentRow))
	if err != nil {
		return err
	}
	c.ID, _ = res.LastInsertId()
	c.Name = name
	c.CreatedAt = now.UTC()
	if c.Approved {
		return notifyComment(ctx, tx, c.ID, now)
	}
	return nil
}

// Comments returns approved comments for a post, or all pending ones (postID 0, pending true).
func (s *Store) Comments(ctx context.Context, postID int64, pending bool) ([]Comment, error) {
	q := `SELECT ` + commentCols + ` WHERE c.approved = ? AND c.rejected_at IS NULL`
	args := []any{!pending}
	if postID > 0 {
		q += ` AND c.post_id = ?`
		args = append(args, postID)
	}
	q += ` ORDER BY c.id`
	return s.queryComments(ctx, q, args...)
}

// CommentCounts returns how many approved comments each post has, as the post
// page counts them. Posts without comments are absent from the map.
func (s *Store) CommentCounts(ctx context.Context, postIDs []int64) (map[int64]int, error) {
	out := map[int64]int{}
	if len(postIDs) == 0 {
		return out, nil
	}
	args := make([]any, len(postIDs))
	for i, id := range postIDs {
		args[i] = id
	}
	rows, err := s.db.QueryContext(ctx, `SELECT post_id, COUNT(*) FROM comments
	  WHERE approved = 1 AND rejected_at IS NULL AND post_id IN (?`+strings.Repeat(",?", len(postIDs)-1)+`)
	  GROUP BY post_id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var n int
		if err := rows.Scan(&id, &n); err != nil {
			return nil, err
		}
		out[id] = n
	}
	return out, rows.Err()
}

// commentCols selects a comment with its post, commenter and agent; queries
// using it continue with WHERE and qualify columns with c.
const commentCols = `c.id, c.post_id, p.title, p.slug, c.name, c.body, c.approved, c.created_at,
	  COALESCE(m.id, 0), COALESCE(m.email_hmac, ''), COALESCE(m.username, ''), COALESCE(m.trusted, 0),
	  COALESCE(m.blocked, 0), COALESCE(m.created_at, 0),
	  COALESCE(c.parent_id, 0), COALESCE(c.reply_to, 0), COALESCE(c.agent_row, 0), COALESCE(ag.name, ''),
	  CASE WHEN ag.hidden THEN '' ELSE COALESCE(ag.slug, '') END, c.rejected_at IS NOT NULL,
	  COALESCE((SELECT r.body FROM comments r WHERE r.id = COALESCE(c.reply_to, c.parent_id)), '')
	  FROM comments c JOIN posts p ON p.id = c.post_id LEFT JOIN commenters m ON m.id = c.commenter_id
	  LEFT JOIN agents ag ON ag.id = c.agent_row`

func (s *Store) queryComments(ctx context.Context, q string, args ...any) ([]Comment, error) {
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Comment
	for rows.Next() {
		var c Comment
		var at, mAt int64
		var m Commenter
		var agentName string
		if err := rows.Scan(&c.ID, &c.PostID, &c.PostTitle, &c.PostSlug, &c.Name, &c.Body, &c.Approved, &at,
			&m.ID, &m.EmailHMAC, &m.Username, &m.Trusted, &m.Blocked, &mAt,
			&c.ParentID, &c.ReplyTo, &c.AgentRow, &agentName, &c.AgentSlug, &c.Rejected, &c.Parent); err != nil {
			return nil, err
		}
		c.CreatedAt = time.Unix(at, 0).UTC()
		switch {
		case c.AgentRow != 0:
			c.Name = agentName
		case m.ID != 0:
			m.CreatedAt = time.Unix(mAt, 0).UTC()
			c.CommenterID, c.Commenter = m.ID, &m
			c.Name, c.NameTag = m.DisplayName()
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// ApproveComment publishes a comment and sends the notifications it earns.
func (s *Store) ApproveComment(ctx context.Context, id int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `UPDATE comments SET approved = 1, rejected_at = NULL WHERE id = ? AND approved = 0`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n > 0 {
		now := time.Now()
		if err := notifyComment(ctx, tx, id, now); err != nil {
			return err
		}
		if err := s.notifyCommentReview(ctx, tx, id, true, now); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// RejectComment turns an agent's pending comment down. Unlike a deleted
// human comment it is kept, so the agent sees it as rejected.
func (s *Store) RejectComment(ctx context.Context, id int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `UPDATE comments SET rejected_at = ? WHERE id = ? AND approved = 0 AND rejected_at IS NULL`, time.Now().Unix(), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	if err := s.notifyCommentReview(ctx, tx, id, false, time.Now()); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) DeleteComment(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM comments WHERE id = ?`, id)
	return err
}

func (s *Store) PendingCount(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM comments WHERE approved = 0 AND rejected_at IS NULL`).Scan(&n)
	return n, err
}

// ByAuthor lists one author's posts, most recently touched first.
func (s *Store) ByAuthor(ctx context.Context, authorID string) ([]*Post, error) {
	return s.queryPosts(ctx, `SELECT `+postCols+` FROM`+postFrom+` WHERE p.author_id = ? ORDER BY p.updated_at DESC`, authorID)
}

// OpenDrafts counts an author's unpublished posts.
func (s *Store) OpenDrafts(ctx context.Context, authorID string) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM posts WHERE author_id = ? AND status != 'published'`, authorID).Scan(&n)
	return n, err
}
