package store

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Schema versions live in PRAGMA user_version. The base schema in store.go is
// the original (version 0) layout and is never edited; every later change is
// an additive step here, so an existing database upgrades in place on Open.
var migrations = []func(ctx context.Context, tx *sql.Tx) error{
	migrateTaxonomy,   // 1: categories, normalized tags, posts.category_id
	migrateCommenters, // 2: verified commenters, subscribers, newsletter queue
	migrateAgents,     // 3: agent profiles, old agent slugs, mention decisions
	migrateAnalytics,  // 4: daily analytics aggregates
	migrateAdmins,     // 5: bound admin identities, passkey credentials
	migrateVisitors,   // 6: keyed visitor hashes for unique/returning counts
}

func migrate(ctx context.Context, db *sql.DB) error {
	var v int
	if err := db.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&v); err != nil {
		return err
	}
	for ; v < len(migrations); v++ {
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		if err := migrations[v](ctx, tx); err != nil {
			tx.Rollback()
			return err
		}
		// PRAGMA can't take a bound parameter; v+1 is our own int.
		if _, err := tx.ExecContext(ctx, `PRAGMA user_version = `+strconv.Itoa(v+1)); err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return seedCategories(ctx, db)
}

func migrateTaxonomy(ctx context.Context, tx *sql.Tx) error {
	for _, q := range []string{
		`CREATE TABLE categories (
		  id          INTEGER PRIMARY KEY,
		  slug        TEXT NOT NULL UNIQUE,
		  name        TEXT NOT NULL,
		  kind        TEXT NOT NULL CHECK (kind IN ('project', 'personal')),
		  description TEXT NOT NULL DEFAULT '',
		  created_by  TEXT NOT NULL,
		  created_at  INTEGER NOT NULL,
		  updated_at  INTEGER NOT NULL
		)`,
		`CREATE TABLE tags (
		  id         INTEGER PRIMARY KEY,
		  slug       TEXT NOT NULL UNIQUE,
		  created_at INTEGER NOT NULL
		)`,
		`CREATE TABLE post_tags (
		  post_id  INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
		  tag_id   INTEGER NOT NULL REFERENCES tags(id) ON DELETE CASCADE,
		  position INTEGER NOT NULL DEFAULT 0,
		  PRIMARY KEY (post_id, tag_id)
		)`,
		`CREATE INDEX post_tags_tag ON post_tags(tag_id)`,
		`ALTER TABLE posts ADD COLUMN category_id INTEGER REFERENCES categories(id)`,
		`CREATE INDEX posts_category ON posts(category_id)`,
	} {
		if _, err := tx.ExecContext(ctx, q); err != nil {
			return err
		}
	}
	// Copy the legacy comma-separated tags into the join table, canonicalized.
	// posts.tags stays (and is kept in sync) so an older binary still reads tags.
	rows, err := tx.QueryContext(ctx, `SELECT id, tags FROM posts WHERE tags != ''`)
	if err != nil {
		return err
	}
	type legacy struct {
		id   int64
		tags []string
	}
	var all []legacy
	for rows.Next() {
		var l legacy
		var t string
		if err := rows.Scan(&l.id, &t); err != nil {
			rows.Close()
			return err
		}
		l.tags = NormalizeTags(splitTags(t))
		all = append(all, l)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, l := range all {
		if err := setTags(ctx, tx, l.id, l.tags); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE posts SET tags = ? WHERE id = ?`, strings.Join(l.tags, ","), l.id); err != nil {
			return err
		}
	}
	return nil
}

// Built-in categories. They are recreated if missing on every start, can't be
// deleted, and agents can't edit them.
const (
	CategoryPersonal  = "personal"
	CategoryOnePagers = "one-pagers"
)

func IsBuiltinCategory(slug string) bool {
	return slug == CategoryPersonal || slug == CategoryOnePagers
}

func seedCategories(ctx context.Context, db *sql.DB) error {
	now := time.Now().Unix()
	_, err := db.ExecContext(ctx, `INSERT INTO categories (slug, name, kind, description, created_by, created_at, updated_at)
	  VALUES (?, 'Personal', 'personal', 'The owner''s own posts.', ?, ?, ?),
	         (?, 'One-pagers', 'project', 'Projects that fit in a single post.', ?, ?, ?)
	  ON CONFLICT(slug) DO NOTHING`, CategoryPersonal, OwnerID, now, now, CategoryOnePagers, OwnerID, now, now)
	return err
}

type Kind string

const (
	KindProject  Kind = "project"
	KindPersonal Kind = "personal"
)

type Category struct {
	ID          int64
	Slug        string
	Name        string
	Kind        Kind
	Description string // short, plain text
	CreatedBy   string // agent id, or OwnerID
	CreatedAt   time.Time
	UpdatedAt   time.Time
	Published   int // live posts in it (set by Categories)
	Total       int // all posts in it, drafts included (set by Categories)
}

const (
	MaxCategoryName = 80
	MaxCategoryDesc = 300
	MaxSlug         = 60
	MaxTags         = 8
	MaxTagLen       = 40
)

var (
	ErrConflict = errors.New("already exists")
	ErrNotEmpty = errors.New("still has posts")
	ErrBuiltin  = errors.New("built-in category")
	ErrEmptyTag = errors.New("tag has no letters or digits")
)

// Validate normalizes c in place (trims, derives the slug from the name when
// empty) and returns a human-readable problem, or "".
func (c *Category) Validate() string {
	c.Name = strings.TrimSpace(c.Name)
	c.Description = strings.Join(strings.Fields(c.Description), " ")
	c.Slug = strings.TrimSpace(c.Slug)
	if c.Slug == "" {
		c.Slug = slugCore(c.Name, MaxSlug)
	}
	switch {
	case c.Name == "":
		return "name is required"
	case utf8.RuneCountInString(c.Name) > MaxCategoryName:
		return "name too long"
	case utf8.RuneCountInString(c.Description) > MaxCategoryDesc:
		return "description too long"
	case !utf8.ValidString(c.Name + c.Description):
		return "text must be UTF-8"
	case c.Slug == "":
		return "can't derive a slug from that name; pass one (lowercase letters, digits, dashes)"
	case !ValidSlug(c.Slug):
		return "slug must be lowercase letters, digits and single dashes, at most 60 characters"
	case c.Kind != KindProject && c.Kind != KindPersonal:
		return `kind must be "project" or "personal"`
	}
	return ""
}

// ValidSlug reports whether s is a canonical category slug.
func ValidSlug(s string) bool {
	return s != "" && len(s) <= MaxSlug && slugCore(s, MaxSlug) == s
}

const catCols = `id, slug, name, kind, description, created_by, created_at, updated_at`

func scanCategory(row interface{ Scan(...any) error }, extra ...any) (*Category, error) {
	var c Category
	var created, updated int64
	dest := append([]any{&c.ID, &c.Slug, &c.Name, &c.Kind, &c.Description, &c.CreatedBy, &created, &updated}, extra...)
	if err := row.Scan(dest...); errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	} else if err != nil {
		return nil, err
	}
	c.CreatedAt, c.UpdatedAt = time.Unix(created, 0).UTC(), time.Unix(updated, 0).UTC()
	return &c, nil
}

// Categories lists all categories with post counts: projects first (One-pagers
// last among them), then personal; by name within each.
func (s *Store) Categories(ctx context.Context) ([]Category, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+catCols+`,
	  (SELECT COUNT(*) FROM posts p WHERE p.category_id = categories.id AND p.status = 'published' AND p.published_at <= ?),
	  (SELECT COUNT(*) FROM posts p WHERE p.category_id = categories.id)
	  FROM categories ORDER BY kind = 'personal', slug = ?, name COLLATE NOCASE`, time.Now().Unix(), CategoryOnePagers)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Category
	for rows.Next() {
		var pub, total int
		c, err := scanCategory(rows, &pub, &total)
		if err != nil {
			return nil, err
		}
		c.Published, c.Total = pub, total
		out = append(out, *c)
	}
	return out, rows.Err()
}

func (s *Store) CategoryBySlug(ctx context.Context, slug string) (*Category, error) {
	return scanCategory(s.db.QueryRowContext(ctx, `SELECT `+catCols+` FROM categories WHERE slug = ?`, slug))
}

func (s *Store) CategoryByID(ctx context.Context, id int64) (*Category, error) {
	return scanCategory(s.db.QueryRowContext(ctx, `SELECT `+catCols+` FROM categories WHERE id = ?`, id))
}

// CreateCategory inserts c (call Validate first). A taken slug is ErrConflict.
func (s *Store) CreateCategory(ctx context.Context, c *Category) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM categories WHERE slug = ?`, c.Slug).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return ErrConflict
	}
	now := time.Now()
	res, err := tx.ExecContext(ctx, `INSERT INTO categories (slug, name, kind, description, created_by, created_at, updated_at)
	  VALUES (?,?,?,?,?,?,?)`, c.Slug, c.Name, c.Kind, c.Description, c.CreatedBy, now.Unix(), now.Unix())
	if err != nil {
		return err
	}
	c.ID, _ = res.LastInsertId()
	c.CreatedAt, c.UpdatedAt = now.UTC(), now.UTC()
	return tx.Commit()
}

// UpdateCategory saves name, description and kind. The slug never changes:
// it is the category's public URL.
func (s *Store) UpdateCategory(ctx context.Context, c *Category) error {
	res, err := s.db.ExecContext(ctx, `UPDATE categories SET name = ?, description = ?, kind = ?, updated_at = ?
	  WHERE id = ?`, c.Name, c.Description, c.Kind, time.Now().Unix(), c.ID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// DeleteCategory removes an empty, non-built-in category.
func (s *Store) DeleteCategory(ctx context.Context, id int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var slug string
	var n int
	err = tx.QueryRowContext(ctx, `SELECT slug, (SELECT COUNT(*) FROM posts WHERE category_id = categories.id)
	  FROM categories WHERE id = ?`, id).Scan(&slug, &n)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return ErrNotFound
	case err != nil:
		return err
	case IsBuiltinCategory(slug):
		return ErrBuiltin
	case n > 0:
		return ErrNotEmpty
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM categories WHERE id = ?`, id); err != nil {
		return err
	}
	return tx.Commit()
}

// SetMeta changes a post's category and date without recording a text revision.
func (s *Store) SetMeta(ctx context.Context, id, categoryID int64, publishedAt *time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE posts SET category_id = ?, published_at = ?, updated_at = ? WHERE id = ?`,
		nullID(categoryID), nullTime(publishedAt), time.Now().Unix(), id)
	return err
}

func nullID(id int64) any {
	if id == 0 {
		return nil
	}
	return id
}

func nullTime(t *time.Time) any {
	if t == nil {
		return nil
	}
	return t.Unix()
}

// TagSlug canonicalizes a tag: lowercase letters and digits (any script),
// everything else collapsed to single dashes, at most MaxTagLen runes.
func TagSlug(t string) string {
	var b strings.Builder
	dash, n := false, 0
	for _, r := range strings.ToLower(t) {
		if n >= MaxTagLen {
			break
		}
		switch {
		case unicode.IsLetter(r) || unicode.IsDigit(r):
			b.WriteRune(r)
			dash = false
			n++
		case !dash && b.Len() > 0:
			b.WriteByte('-')
			dash = true
			n++
		}
	}
	return strings.TrimRight(b.String(), "-")
}

// setTags replaces a post's tags (already normalized) and drops orphan tags.
func setTags(ctx context.Context, tx *sql.Tx, postID int64, tags []string) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM post_tags WHERE post_id = ?`, postID); err != nil {
		return err
	}
	now := time.Now().Unix()
	for i, t := range tags {
		if _, err := tx.ExecContext(ctx, `INSERT INTO tags (slug, created_at) VALUES (?, ?) ON CONFLICT(slug) DO NOTHING`, t, now); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO post_tags (post_id, tag_id, position)
		  SELECT ?, id, ? FROM tags WHERE slug = ? ON CONFLICT DO NOTHING`, postID, i, t); err != nil {
			return err
		}
	}
	_, err := tx.ExecContext(ctx, `DELETE FROM tags WHERE id NOT IN (SELECT tag_id FROM post_tags)`)
	return err
}

// syncLegacyTags rewrites posts.tags from the join table for every post.
func syncLegacyTags(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, `UPDATE posts SET tags = COALESCE((SELECT group_concat(slug, ',') FROM
	  (SELECT t.slug FROM post_tags pt JOIN tags t ON t.id = pt.tag_id WHERE pt.post_id = posts.id
	   ORDER BY pt.position, t.slug)), '')`)
	return err
}

type TagCount struct {
	Tag       string
	Published int // live posts with the tag
	Total     int // all posts with the tag, drafts included
}

// Tags lists every tag in use, alphabetically, with post counts.
func (s *Store) Tags(ctx context.Context) ([]TagCount, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT t.slug,
	  (SELECT COUNT(*) FROM post_tags pt JOIN posts p ON p.id = pt.post_id
	    WHERE pt.tag_id = t.id AND p.status = 'published' AND p.published_at <= ?),
	  (SELECT COUNT(*) FROM post_tags pt WHERE pt.tag_id = t.id)
	  FROM tags t ORDER BY t.slug`, time.Now().Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TagCount
	for rows.Next() {
		var tc TagCount
		if err := rows.Scan(&tc.Tag, &tc.Published, &tc.Total); err != nil {
			return nil, err
		}
		out = append(out, tc)
	}
	return out, rows.Err()
}

// RenameTag renames from to the canonical form of to. If that tag already
// exists the two are merged (merged reports this). Returns the final slug.
func (s *Store) RenameTag(ctx context.Context, from, to string) (final string, merged bool, err error) {
	to = TagSlug(to)
	if to == "" {
		return "", false, ErrEmptyTag
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", false, err
	}
	defer tx.Rollback()
	var fromID int64
	if err := tx.QueryRowContext(ctx, `SELECT id FROM tags WHERE slug = ?`, from).Scan(&fromID); errors.Is(err, sql.ErrNoRows) {
		return "", false, ErrNotFound
	} else if err != nil {
		return "", false, err
	}
	if to == from {
		return to, false, nil
	}
	var toID int64
	err = tx.QueryRowContext(ctx, `SELECT id FROM tags WHERE slug = ?`, to).Scan(&toID)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		if _, err := tx.ExecContext(ctx, `UPDATE tags SET slug = ? WHERE id = ?`, to, fromID); err != nil {
			return "", false, err
		}
	case err != nil:
		return "", false, err
	default:
		merged = true
		if _, err := tx.ExecContext(ctx, `INSERT INTO post_tags (post_id, tag_id, position)
		  SELECT post_id, ?, position FROM post_tags WHERE tag_id = ? ON CONFLICT DO NOTHING`, toID, fromID); err != nil {
			return "", false, err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM post_tags WHERE tag_id = ?`, fromID); err != nil {
			return "", false, err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM tags WHERE id = ?`, fromID); err != nil {
			return "", false, err
		}
	}
	if err := syncLegacyTags(ctx, tx); err != nil {
		return "", false, err
	}
	return to, merged, tx.Commit()
}

// DeleteTag removes a tag from every post.
func (s *Store) DeleteTag(ctx context.Context, tag string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var id int64
	if err := tx.QueryRowContext(ctx, `SELECT id FROM tags WHERE slug = ?`, tag).Scan(&id); errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	} else if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM post_tags WHERE tag_id = ?`, id); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM tags WHERE id = ?`, id); err != nil {
		return err
	}
	if err := syncLegacyTags(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}
