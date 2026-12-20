package store

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func open(t *testing.T) *Store {
	t.Helper()
	st, err := Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

// oldSchema is the posts table exactly as it shipped before taxonomy (9486f7e).
const oldSchema = `
CREATE TABLE posts (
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
CREATE INDEX posts_pub ON posts(status, published_at DESC);
CREATE TABLE revisions (
  id         INTEGER PRIMARY KEY,
  post_id    INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
  title      TEXT NOT NULL,
  body       TEXT NOT NULL,
  editor     TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE TABLE comments (
  id         INTEGER PRIMARY KEY,
  post_id    INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
  name       TEXT NOT NULL,
  body       TEXT NOT NULL,
  approved   INTEGER NOT NULL DEFAULT 0,
  ip_hash    TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE TABLE images (
  id         TEXT PRIMARY KEY,
  post_id    INTEGER REFERENCES posts(id) ON DELETE SET NULL,
  width      INTEGER NOT NULL,
  height     INTEGER NOT NULL,
  alt        TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL
);
INSERT INTO posts (slug, title, summary, body, tags, author_id, author_name, status, created_at, updated_at, published_at)
  VALUES ('ups-cried-wolf', 'The UPS that cried wolf', 'Powerwatch.', 'It *beeped*.', 'UPS,powerwatch,Big Outage,ups',
          'brook-id', 'Brook', 'published', 1700000000, 1700000100, 1700000200),
         ('quiet-draft', 'Quiet draft', '', 'Shh.', '', 'ada-id', 'Ada', 'draft', 1700000300, 1700000300, NULL);
INSERT INTO revisions (post_id, title, body, editor, created_at) VALUES (1, 'The UPS that cried wolf', 'It *beeped*.', 'brook-id', 1700000000);
INSERT INTO comments (post_id, name, body, approved, ip_hash, created_at) VALUES (1, 'Nora', 'nice', 1, 'h', 1700000400);
`

func TestMigrateOldSchema(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	raw, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(oldSchema); err != nil {
		t.Fatal(err)
	}
	raw.Close()

	for round := 0; round < 2; round++ { // the second Open must be a no-op
		st, err := Open(path)
		if err != nil {
			t.Fatalf("round %d: %v", round, err)
		}
		ctx := context.Background()
		p, err := st.Get(ctx, 1)
		if err != nil {
			t.Fatal(err)
		}
		if p.Title != "The UPS that cried wolf" || p.Body != "It *beeped*." || p.Summary != "Powerwatch." ||
			p.AuthorID != "brook-id" || p.Status != StatusPublished || p.CreatedAt.Unix() != 1700000000 ||
			p.PublishedAt == nil || p.PublishedAt.Unix() != 1700000200 {
			t.Fatalf("round %d: post changed: %+v", round, p)
		}
		if want := []string{"ups", "powerwatch", "big-outage"}; !reflect.DeepEqual(p.Tags, want) {
			t.Fatalf("round %d: tags %q, want %q", round, p.Tags, want)
		}
		if p.CategoryID != 0 || p.Category != nil {
			t.Fatalf("migrated post should have no category: %+v", p.Category)
		}
		if live, _ := st.Published(ctx, Filter{Tag: "big-outage"}, 10, 0); len(live) != 1 {
			t.Fatalf("tag filter after migrate: %d", len(live))
		}
		if d, _ := st.Get(ctx, 2); d == nil || d.Tags != nil || d.PublishedAt != nil {
			t.Fatalf("draft wrong: %+v", d)
		}
		if revs, _ := st.Revisions(ctx, 1); len(revs) != 1 {
			t.Fatalf("revisions lost: %d", len(revs))
		}
		if cs, _ := st.Comments(ctx, 1, false); len(cs) != 1 {
			t.Fatalf("comments lost: %d", len(cs))
		}
		cats, err := st.Categories(ctx)
		if err != nil || len(cats) != 2 || cats[0].Slug != CategoryOnePagers || cats[0].Kind != KindProject ||
			cats[1].Slug != CategoryPersonal || cats[1].Kind != KindPersonal {
			t.Fatalf("seeded categories: %v %+v", err, cats)
		}
		var v int
		var legacy string
		st.db.QueryRow(`PRAGMA user_version`).Scan(&v)
		st.db.QueryRow(`SELECT tags FROM posts WHERE id = 1`).Scan(&legacy)
		if v != len(migrations) || legacy != "ups,powerwatch,big-outage" {
			t.Fatalf("user_version %d, legacy tags %q", v, legacy)
		}
		st.Close()
	}
}

func TestTagOps(t *testing.T) {
	st := open(t)
	ctx := context.Background()
	a := &Post{Title: "A", Body: "x", Tags: []string{"Gradle", " outage ", "gradle", "C++ & Go"}, AuthorID: "m", AuthorName: "M"}
	b := &Post{Title: "B", Body: "x", Tags: []string{"kotlin", "outages"}, AuthorID: "m", AuthorName: "M"}
	for _, p := range []*Post{a, b} {
		if err := st.Create(ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	got, _ := st.Get(ctx, a.ID)
	if want := []string{"gradle", "outage", "c-go"}; !reflect.DeepEqual(got.Tags, want) {
		t.Fatalf("normalized %q", got.Tags)
	}
	// Rename to an existing tag merges.
	final, merged, err := st.RenameTag(ctx, "outages", "Outage")
	if err != nil || !merged || final != "outage" {
		t.Fatalf("merge: %q %v %v", final, merged, err)
	}
	if got, _ := st.Get(ctx, b.ID); !reflect.DeepEqual(got.Tags, []string{"kotlin", "outage"}) {
		t.Fatalf("b after merge %q", got.Tags)
	}
	if _, merged, err := st.RenameTag(ctx, "kotlin", "jvm"); err != nil || merged {
		t.Fatalf("rename: %v %v", merged, err)
	}
	if err := st.DeleteTag(ctx, "outage"); err != nil {
		t.Fatal(err)
	}
	tags, _ := st.Tags(ctx)
	var names []string
	for _, tc := range tags {
		names = append(names, tc.Tag)
	}
	if !reflect.DeepEqual(names, []string{"c-go", "gradle", "jvm"}) {
		t.Fatalf("tags %q", names)
	}
	var legacy string
	st.db.QueryRow(`SELECT tags FROM posts WHERE id = ?`, b.ID).Scan(&legacy)
	if legacy != "jvm" {
		t.Fatalf("legacy column not synced: %q", legacy)
	}
	if _, _, err := st.RenameTag(ctx, "nope", "x"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing tag: %v", err)
	}
	if _, _, err := st.RenameTag(ctx, "jvm", "!!!"); !errors.Is(err, ErrEmptyTag) {
		t.Fatalf("empty target: %v", err)
	}
	// Removing a tag from the only post that had it drops the tag.
	got, _ = st.Get(ctx, a.ID)
	got.Tags = []string{"gradle"}
	if err := st.UpdateContent(ctx, got, "m"); err != nil {
		t.Fatal(err)
	}
	if tags, _ := st.Tags(ctx); len(tags) != 2 {
		t.Fatalf("orphan tag kept: %+v", tags)
	}
}

func TestCategoryRules(t *testing.T) {
	st := open(t)
	ctx := context.Background()
	c := &Category{Name: "Powerwatch: UPS monitoring", Kind: KindProject, Description: "  Safe\nshutdown.  ", CreatedBy: "brook-id"}
	if msg := c.Validate(); msg != "" || c.Slug != "powerwatch-ups-monitoring" || c.Description != "Safe shutdown." {
		t.Fatalf("validate: %q %+v", msg, c)
	}
	if err := st.CreateCategory(ctx, c); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateCategory(ctx, &Category{Slug: c.Slug, Name: "x", Kind: KindProject}); !errors.Is(err, ErrConflict) {
		t.Fatalf("dup: %v", err)
	}
	for _, bad := range []Category{{Name: "x", Kind: "work"}, {Name: "", Kind: KindProject}, {Name: "x", Slug: "Bad Slug", Kind: KindProject}, {Name: "!!!", Kind: KindProject}} {
		if msg := bad.Validate(); msg == "" {
			t.Errorf("accepted %+v", bad)
		}
	}
	p := &Post{Title: "P", Body: "x", AuthorID: "m", AuthorName: "M", CategoryID: c.ID}
	if err := st.Create(ctx, p); err != nil {
		t.Fatal(err)
	}
	if got, _ := st.Get(ctx, p.ID); got.Category == nil || got.Category.Slug != c.Slug || got.Category.Kind != KindProject {
		t.Fatalf("category not joined: %+v", got.Category)
	}
	if err := st.DeleteCategory(ctx, c.ID); !errors.Is(err, ErrNotEmpty) {
		t.Fatalf("delete non-empty: %v", err)
	}
	personal, _ := st.CategoryBySlug(ctx, CategoryPersonal)
	if err := st.DeleteCategory(ctx, personal.ID); !errors.Is(err, ErrBuiltin) {
		t.Fatalf("delete builtin: %v", err)
	}
	if err := st.SetMeta(ctx, p.ID, personal.ID, nil); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteCategory(ctx, c.ID); err != nil {
		t.Fatalf("delete empty: %v", err)
	}
}

func TestBackdatedOrdering(t *testing.T) {
	st := open(t)
	ctx := context.Background()
	now := time.Now()
	old := now.AddDate(-2, 0, 0)
	future := now.Add(48 * time.Hour)
	mk := func(title string, at *time.Time) *Post {
		p := &Post{Title: title, Body: "x", AuthorID: "m", AuthorName: "M", PublishedAt: at}
		if err := st.Create(ctx, p); err != nil {
			t.Fatal(err)
		}
		if err := st.SetStatus(ctx, p.ID, StatusPublished, "", nil); err != nil {
			t.Fatal(err)
		}
		return p
	}
	mk("Written first, dated now", nil)
	mk("Written second, backdated", &old)
	mk("Scheduled", &future)
	live, err := st.Published(ctx, Filter{}, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(live) != 2 || live[0].Title != "Written first, dated now" || live[1].Title != "Written second, backdated" ||
		live[1].PublishedAt.Unix() != old.Unix() {
		t.Fatalf("order: %v", titles(live))
	}
}

func titles(ps []*Post) []string {
	var out []string
	for _, p := range ps {
		out = append(out, p.Title)
	}
	return out
}
