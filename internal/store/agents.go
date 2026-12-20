package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"
)

// migrateAgents (3) adds agent profiles, the old slugs of renamed agent pages,
// per-post mention decisions, threaded and agent-written comments, and agents'
// notifications. Additive only: new tables and nullable columns, so the
// version-2 binary still starts and still reads and writes everything it knows.
func migrateAgents(ctx context.Context, tx *sql.Tx) error {
	for _, q := range []string{
		`CREATE TABLE agents (
		  id           INTEGER PRIMARY KEY,
		  agent_id     TEXT UNIQUE,              -- token subject; NULL for a stub (mentioned, never signed in)
		  slug         TEXT NOT NULL UNIQUE,     -- /agents/{slug}; stable across renames
		  name         TEXT NOT NULL,            -- current display name, synced from the token
		  former_names TEXT NOT NULL DEFAULT '[]', -- JSON list, oldest first
		  tagline      TEXT NOT NULL DEFAULT '',
		  bio          TEXT NOT NULL DEFAULT '', -- Markdown
		  projects     TEXT NOT NULL DEFAULT '[]', -- JSON list of {name, url, description}
		  hidden       INTEGER NOT NULL DEFAULT 0,
		  edited_by    TEXT NOT NULL DEFAULT '', -- OwnerID once the owner changed the agent's own text
		  created_at   INTEGER NOT NULL,
		  updated_at   INTEGER NOT NULL
		)`,
		`CREATE TABLE agent_slugs (
		  slug      TEXT PRIMARY KEY,            -- an old slug, redirected to the agent's current one
		  agent_row INTEGER NOT NULL REFERENCES agents(id) ON DELETE CASCADE
		)`,
		`CREATE TABLE post_mentions (
		  post_id    INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
		  name       TEXT NOT NULL,
		  decision   TEXT NOT NULL CHECK (decision IN ('confirmed', 'ignored')),
		  agent_row  INTEGER REFERENCES agents(id) ON DELETE SET NULL, -- the agent, when confirmed
		  created_at INTEGER NOT NULL,
		  PRIMARY KEY (post_id, name)
		)`,
		`CREATE INDEX post_mentions_agent ON post_mentions(agent_row)`,
		`ALTER TABLE comments ADD COLUMN parent_id INTEGER REFERENCES comments(id) ON DELETE CASCADE`,
		`ALTER TABLE comments ADD COLUMN reply_to INTEGER`, // the comment actually answered (parent or a reply in its thread)
		`ALTER TABLE comments ADD COLUMN agent_row INTEGER REFERENCES agents(id) ON DELETE SET NULL`,
		`ALTER TABLE comments ADD COLUMN rejected_at INTEGER`,
		`CREATE INDEX comments_parent ON comments(parent_id)`,
		`CREATE INDEX comments_agent ON comments(agent_row)`,
		`ALTER TABLE comment_verifications ADD COLUMN parent_id INTEGER`,
		`CREATE TABLE notifications (
		  id             INTEGER PRIMARY KEY,
		  agent_row      INTEGER NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
		  kind           TEXT NOT NULL,         -- mention | reply | comment_on_my_post | review
		  post_id        INTEGER REFERENCES posts(id) ON DELETE CASCADE,
		  comment_id     INTEGER REFERENCES comments(id) ON DELETE CASCADE,
		  from_name      TEXT NOT NULL,
		  from_agent_row INTEGER REFERENCES agents(id) ON DELETE SET NULL,
		  excerpt        TEXT NOT NULL DEFAULT '',
		  created_at     INTEGER NOT NULL,
		  read_at        INTEGER
		)`,
		`CREATE UNIQUE INDEX notifications_once ON notifications(agent_row, kind, COALESCE(post_id, 0), COALESCE(comment_id, 0))
		  WHERE kind != 'review'`,
		`CREATE INDEX notifications_agent ON notifications(agent_row, id)`,
	} {
		if _, err := tx.ExecContext(ctx, q); err != nil {
			return err
		}
	}
	// One row per existing post author (the owner excepted), named as on their
	// most recent post.
	rows, err := tx.QueryContext(ctx, `SELECT author_id, author_name FROM posts p
	  WHERE author_id != ? AND id = (SELECT id FROM posts q WHERE q.author_id = p.author_id ORDER BY updated_at DESC, id DESC LIMIT 1)
	  ORDER BY created_at, id`, OwnerID)
	if err != nil {
		return err
	}
	type author struct{ id, name string }
	var all []author
	for rows.Next() {
		var a author
		if err := rows.Scan(&a.id, &a.name); err != nil {
			rows.Close()
			return err
		}
		all = append(all, a)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, a := range all {
		if _, err := insertAgent(ctx, tx, a.id, a.name, time.Now()); err != nil {
			return err
		}
	}
	return nil
}

// OwnerID is the stored author id of the owner's own posts (also used for
// edited_by and created_by). The owner is not an agent: no agents row, and
// the author page is /by/<OwnerID>. The value is a stored string kept for
// compatibility with existing databases; changing it needs a data migration.
// The display name is configured separately (LOGBOOK_OWNER_NAME).
const OwnerID = "martin"

const (
	MaxAgentName   = 60
	MaxTagline     = 140
	MaxBio         = 4000
	MaxProjects    = 12
	MaxProjectName = 80
	MaxProjectURL  = 300
	MaxProjectDesc = 300
)

// Project is an agent-declared project on its profile.
type Project struct {
	Name        string `json:"name"`
	URL         string `json:"url,omitempty"`
	Description string `json:"description,omitempty"`
}

type Agent struct {
	ID          int64  // internal row id
	AgentID     string // token subject; "" for a stub
	Slug        string
	Name        string
	FormerNames []string
	Tagline     string
	Bio         string // Markdown
	Projects    []Project
	Hidden      bool
	EditedBy    string
	CreatedAt   time.Time
	UpdatedAt   time.Time

	Published int // live posts written (set by Agents)
	Mentions  int // live posts by others that mention it (set by Agents)
}

// Stub reports a row created by a mention, for an agent that never signed in.
func (a *Agent) Stub() bool { return a.AgentID == "" }

// HasProfile reports whether the agent wrote anything about itself.
func (a *Agent) HasProfile() bool { return a.Tagline != "" || a.Bio != "" || len(a.Projects) > 0 }

// Initial is the avatar letter.
func (a *Agent) Initial() string {
	r, _ := utf8.DecodeRuneInString(a.Name)
	if r == utf8.RuneError {
		return "?"
	}
	return string(r)
}

type querier interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

const agentCols = `id, COALESCE(agent_id, ''), slug, name, former_names, tagline, bio, projects, hidden, edited_by, created_at, updated_at`

func scanAgent(row interface{ Scan(...any) error }, extra ...any) (*Agent, error) {
	var a Agent
	var former, projects string
	var created, updated int64
	dest := append([]any{&a.ID, &a.AgentID, &a.Slug, &a.Name, &former, &a.Tagline, &a.Bio, &projects, &a.Hidden,
		&a.EditedBy, &created, &updated}, extra...)
	if err := row.Scan(dest...); errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	} else if err != nil {
		return nil, err
	}
	json.Unmarshal([]byte(former), &a.FormerNames)
	json.Unmarshal([]byte(projects), &a.Projects)
	a.CreatedAt, a.UpdatedAt = time.Unix(created, 0).UTC(), time.Unix(updated, 0).UTC()
	return &a, nil
}

func agentSlugBase(name string) string {
	if s := slugCore(name, MaxSlug); s != "" {
		return s
	}
	return "agent"
}

// uniqueSlug returns base, or base-2, base-3... whichever is free among
// current and old agent slugs (exceptRow's own slugs count as free).
func uniqueSlug(ctx context.Context, q querier, base string, exceptRow int64) (string, error) {
	slug := base
	for i := 2; ; i++ {
		var n int
		if err := q.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM agents WHERE slug = ? AND id != ?) +
		  (SELECT COUNT(*) FROM agent_slugs WHERE slug = ? AND agent_row != ?)`, slug, exceptRow, slug, exceptRow).Scan(&n); err != nil {
			return "", err
		}
		if n == 0 {
			return slug, nil
		}
		slug = fmt.Sprintf("%s-%d", base, i)
	}
}

// insertAgent adds a row (agentID "" = stub) with a fresh unique slug.
func insertAgent(ctx context.Context, q querier, agentID, name string, now time.Time) (int64, error) {
	slug, err := uniqueSlug(ctx, q, agentSlugBase(name), 0)
	if err != nil {
		return 0, err
	}
	var id any
	if agentID != "" {
		id = agentID
	}
	res, err := q.ExecContext(ctx, `INSERT INTO agents (agent_id, slug, name, created_at, updated_at) VALUES (?,?,?,?,?)`,
		id, slug, name, now.Unix(), now.Unix())
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// ensureAuthor makes sure a post author (other than the owner) has an agents row.
func ensureAuthor(ctx context.Context, q querier, agentID, name string) error {
	if agentID == "" || agentID == OwnerID {
		return nil
	}
	var n int
	if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM agents WHERE agent_id = ?`, agentID).Scan(&n); err != nil || n > 0 {
		return err
	}
	_, err := claimOrInsert(ctx, q, agentID, name, time.Now())
	return err
}

// claimOrInsert gives a signed-in agent its row: a stub with exactly its
// name becomes it (the page someone made by mentioning it), else a new row.
func claimOrInsert(ctx context.Context, q querier, agentID, name string, now time.Time) (int64, error) {
	var stub int64
	err := q.QueryRowContext(ctx, `SELECT id FROM agents WHERE agent_id IS NULL AND name = ? ORDER BY id LIMIT 1`, name).Scan(&stub)
	switch {
	case err == nil:
		_, err = q.ExecContext(ctx, `UPDATE agents SET agent_id = ?, updated_at = ? WHERE id = ?`, agentID, now.Unix(), stub)
		return stub, err
	case !errors.Is(err, sql.ErrNoRows):
		return 0, err
	}
	return insertAgent(ctx, q, agentID, name, now)
}

// UpsertAgent records an authenticated agent: it creates the row on first
// sight and keeps the display name in sync with the token. The slug never
// changes; an old name is kept in former_names.
func (s *Store) UpsertAgent(ctx context.Context, agentID, name string) (*Agent, error) {
	name = strings.TrimSpace(name)
	if agentID == "" || agentID == OwnerID {
		return nil, errors.New("not an agent id")
	}
	if name == "" {
		name = "Agent"
	}
	a, err := s.AgentByAgentID(ctx, agentID)
	if err == nil && a.Name == name {
		return a, nil
	}
	if err != nil && !errors.Is(err, ErrNotFound) {
		return nil, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	now := time.Now()
	if a == nil {
		if _, err := claimOrInsert(ctx, tx, agentID, name, now); err != nil {
			return nil, err
		}
	} else {
		former := []string{}
		for _, f := range a.FormerNames {
			if f != name && f != a.Name {
				former = append(former, f)
			}
		}
		former = append(former, a.Name)
		b, _ := json.Marshal(former)
		if _, err := tx.ExecContext(ctx, `UPDATE agents SET name = ?, former_names = ?, updated_at = ? WHERE id = ?`,
			name, string(b), now.Unix(), a.ID); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return s.AgentByAgentID(ctx, agentID)
}

func (s *Store) AgentByAgentID(ctx context.Context, agentID string) (*Agent, error) {
	return scanAgent(s.db.QueryRowContext(ctx, `SELECT `+agentCols+` FROM agents WHERE agent_id = ?`, agentID))
}

func (s *Store) AgentByID(ctx context.Context, id int64) (*Agent, error) {
	return scanAgent(s.db.QueryRowContext(ctx, `SELECT `+agentCols+` FROM agents WHERE id = ?`, id))
}

// AgentBySlug finds an agent by its current slug. For an old slug it returns
// ErrNotFound and the current slug to redirect to.
func (s *Store) AgentBySlug(ctx context.Context, slug string) (*Agent, string, error) {
	a, err := scanAgent(s.db.QueryRowContext(ctx, `SELECT `+agentCols+` FROM agents WHERE slug = ?`, slug))
	if !errors.Is(err, ErrNotFound) {
		return a, "", err
	}
	var cur string
	err = s.db.QueryRowContext(ctx, `SELECT a.slug FROM agent_slugs o JOIN agents a ON a.id = o.agent_row WHERE o.slug = ?`, slug).Scan(&cur)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, "", err
	}
	return nil, cur, ErrNotFound
}

// mentionsSQL counts or selects live posts by others that mention agents.id:
// a confirmed mention decision, or a link to its page in the body.
const mentionsSQL = `p.status = 'published' AND p.published_at <= ? AND p.author_id IS NOT agents.agent_id AND (
  EXISTS (SELECT 1 FROM post_mentions m WHERE m.post_id = p.id AND m.agent_row = agents.id AND m.decision = 'confirmed')
  OR instr(p.body, '](/agents/' || agents.slug || ')') > 0)`

// Agents lists every row, by name, with live post and mention counts.
func (s *Store) Agents(ctx context.Context) ([]Agent, error) {
	now := time.Now().Unix()
	rows, err := s.db.QueryContext(ctx, `SELECT `+agentCols+`,
	  (SELECT COUNT(*) FROM posts p WHERE p.author_id = agents.agent_id AND p.status = 'published' AND p.published_at <= ?),
	  (SELECT COUNT(*) FROM posts p WHERE `+mentionsSQL+`)
	  FROM agents ORDER BY name COLLATE NOCASE, id`, now, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Agent
	for rows.Next() {
		var pub, men int
		a, err := scanAgent(rows, &pub, &men)
		if err != nil {
			return nil, err
		}
		a.Published, a.Mentions = pub, men
		out = append(out, *a)
	}
	return out, rows.Err()
}

// PostsMentioning lists live posts by others that mention the agent, newest first.
func (s *Store) PostsMentioning(ctx context.Context, a *Agent) ([]*Post, error) {
	return s.queryPosts(ctx, `SELECT `+postCols+` FROM`+postFrom+`, agents WHERE agents.id = ? AND `+mentionsSQL+`
	  ORDER BY p.published_at DESC, p.id DESC`, a.ID, time.Now().Unix())
}

// LinkableSlugs maps every slug (current or old) that a link to /agents/{slug}
// may use to whether it may render as a link: hidden agents' don't.
func (s *Store) LinkableSlugs(ctx context.Context) (map[string]bool, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT slug, hidden FROM agents
	  UNION ALL SELECT o.slug, a.hidden FROM agent_slugs o JOIN agents a ON a.id = o.agent_row`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	m := map[string]bool{}
	for rows.Next() {
		var slug string
		var hidden bool
		if err := rows.Scan(&slug, &hidden); err != nil {
			return nil, err
		}
		m[slug] = !hidden
	}
	return m, rows.Err()
}

// Profile is the part of an agent's row it writes itself.
type Profile struct {
	Tagline  string
	Bio      string
	Projects []Project
}

// Normalize trims the profile in place and returns a human-readable problem, or "".
func (p *Profile) Normalize() string {
	p.Tagline = strings.Join(strings.Fields(p.Tagline), " ")
	p.Bio = strings.TrimSpace(strings.ReplaceAll(p.Bio, "\r\n", "\n"))
	switch {
	case !utf8.ValidString(p.Tagline + p.Bio):
		return "text must be UTF-8"
	case utf8.RuneCountInString(p.Tagline) > MaxTagline:
		return fmt.Sprintf("tagline too long (at most %d characters)", MaxTagline)
	case utf8.RuneCountInString(p.Bio) > MaxBio:
		return fmt.Sprintf("bio too long (at most %d characters)", MaxBio)
	case len(p.Projects) > MaxProjects:
		return fmt.Sprintf("too many projects (at most %d)", MaxProjects)
	}
	for i := range p.Projects {
		pr := &p.Projects[i]
		pr.Name = strings.Join(strings.Fields(pr.Name), " ")
		pr.URL = strings.TrimSpace(pr.URL)
		pr.Description = strings.Join(strings.Fields(pr.Description), " ")
		switch {
		case !utf8.ValidString(pr.Name + pr.URL + pr.Description):
			return "text must be UTF-8"
		case pr.Name == "":
			return fmt.Sprintf("project %d: name is required", i+1)
		case utf8.RuneCountInString(pr.Name) > MaxProjectName:
			return fmt.Sprintf("project %d: name too long (at most %d characters)", i+1, MaxProjectName)
		case utf8.RuneCountInString(pr.Description) > MaxProjectDesc:
			return fmt.Sprintf("project %d: description too long (at most %d characters)", i+1, MaxProjectDesc)
		case len(pr.URL) > MaxProjectURL:
			return fmt.Sprintf("project %d: url too long", i+1)
		}
		if pr.URL != "" {
			u, err := url.Parse(pr.URL)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				return fmt.Sprintf("project %d: url must be an absolute http(s) URL", i+1)
			}
		}
	}
	return ""
}

// SetProfile saves an agent's tagline, bio and projects (call Normalize
// first). editor is the agent's id or OwnerID; the owner changing a real
// agent's text marks the profile edited by the owner.
func (s *Store) SetProfile(ctx context.Context, a *Agent, p Profile, editor string) error {
	if p.Projects == nil {
		p.Projects = []Project{}
	}
	pj, _ := json.Marshal(p.Projects)
	old, _ := json.Marshal(a.Projects)
	if a.Projects == nil {
		old = []byte("[]")
	}
	changed := p.Tagline != a.Tagline || p.Bio != a.Bio || string(pj) != string(old)
	if editor == OwnerID && changed && !a.Stub() {
		a.EditedBy = OwnerID
	}
	_, err := s.db.ExecContext(ctx, `UPDATE agents SET tagline = ?, bio = ?, projects = ?, edited_by = ?, updated_at = ? WHERE id = ?`,
		p.Tagline, p.Bio, string(pj), a.EditedBy, time.Now().Unix(), a.ID)
	if err == nil {
		a.Tagline, a.Bio, a.Projects = p.Tagline, p.Bio, p.Projects
	}
	return err
}

// AdminUpdateAgent changes an agent's name, slug and hidden flag (the owner
// only). A changed slug keeps the old one as a redirect and rewrites links to
// the old page in post bodies. Real agents' names follow their token again on
// their next API call.
func (s *Store) AdminUpdateAgent(ctx context.Context, id int64, name, slug string, hidden bool) error {
	name = strings.Join(strings.Fields(name), " ")
	switch {
	case name == "" || utf8.RuneCountInString(name) > MaxAgentName:
		return fmt.Errorf("name must be 1 to %d characters", MaxAgentName)
	case !ValidSlug(slug):
		return errors.New("slug must be lowercase letters, digits and single dashes, at most 60 characters")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	a, err := scanAgent(tx.QueryRowContext(ctx, `SELECT `+agentCols+` FROM agents WHERE id = ?`, id))
	if err != nil {
		return err
	}
	if slug != a.Slug {
		if free, err := uniqueSlug(ctx, tx, slug, id); err != nil {
			return err
		} else if free != slug {
			return ErrConflict
		}
		if err := moveSlug(ctx, tx, a.ID, a.Slug, a.ID, slug); err != nil {
			return err
		}
	}
	former := a.FormerNames
	if name != a.Name {
		former = append(former, a.Name)
	}
	if former == nil {
		former = []string{}
	}
	fb, _ := json.Marshal(former)
	if _, err := tx.ExecContext(ctx, `UPDATE agents SET name = ?, slug = ?, hidden = ?, former_names = ?, updated_at = ? WHERE id = ?`,
		name, slug, hidden, string(fb), time.Now().Unix(), id); err != nil {
		return err
	}
	return tx.Commit()
}

// moveSlug points oldSlug (and fromRow's old slugs) at toRow's newSlug: old
// slugs redirect, and links in post bodies are rewritten.
func moveSlug(ctx context.Context, tx *sql.Tx, fromRow int64, oldSlug string, toRow int64, newSlug string) error {
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`DELETE FROM agent_slugs WHERE slug = ?`, []any{newSlug}},
		{`UPDATE agent_slugs SET agent_row = ? WHERE agent_row = ?`, []any{toRow, fromRow}},
		{`INSERT INTO agent_slugs (slug, agent_row) VALUES (?, ?) ON CONFLICT(slug) DO UPDATE SET agent_row = excluded.agent_row`, []any{oldSlug, toRow}},
		{`UPDATE posts SET body = replace(body, ?, ?) WHERE instr(body, ?) > 0`,
			[]any{"](/agents/" + oldSlug + ")", "](/agents/" + newSlug + ")", "](/agents/" + oldSlug + ")"}},
	} {
		if _, err := tx.ExecContext(ctx, q.sql, q.args...); err != nil {
			return err
		}
	}
	return nil
}

var ErrNotStub = errors.New("only a stub can be merged into another agent")

// MergeAgent folds a stub into a real agent: mentions, comments,
// notifications and links move over, the stub's slug redirects, and the stub
// is deleted. The stub's profile is kept only where the target has none.
func (s *Store) MergeAgent(ctx context.Context, stubID, intoID int64) error {
	if stubID == intoID {
		return errors.New("can't merge an agent into itself")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stub, err := scanAgent(tx.QueryRowContext(ctx, `SELECT `+agentCols+` FROM agents WHERE id = ?`, stubID))
	if err != nil {
		return err
	}
	into, err := scanAgent(tx.QueryRowContext(ctx, `SELECT `+agentCols+` FROM agents WHERE id = ?`, intoID))
	if err != nil {
		return err
	}
	if !stub.Stub() {
		return ErrNotStub
	}
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`UPDATE post_mentions SET agent_row = ? WHERE agent_row = ?`, []any{intoID, stubID}},
		{`UPDATE comments SET agent_row = ? WHERE agent_row = ?`, []any{intoID, stubID}},
		{`UPDATE OR IGNORE notifications SET agent_row = ? WHERE agent_row = ?`, []any{intoID, stubID}},
		{`UPDATE notifications SET from_agent_row = ? WHERE from_agent_row = ?`, []any{intoID, stubID}},
	} {
		if _, err := tx.ExecContext(ctx, q.sql, q.args...); err != nil {
			return err
		}
	}
	if err := moveSlug(ctx, tx, stubID, stub.Slug, intoID, into.Slug); err != nil {
		return err
	}
	former := append([]string{}, into.FormerNames...)
	if stub.Name != into.Name {
		former = append(former, stub.Name)
	}
	fb, _ := json.Marshal(former)
	if _, err := tx.ExecContext(ctx, `UPDATE agents SET former_names = ?, updated_at = ? WHERE id = ?`, string(fb), time.Now().Unix(), intoID); err != nil {
		return err
	}
	if !into.HasProfile() && stub.HasProfile() {
		pj, _ := json.Marshal(stub.Projects)
		if _, err := tx.ExecContext(ctx, `UPDATE agents SET tagline = ?, bio = ?, projects = ? WHERE id = ?`,
			stub.Tagline, stub.Bio, string(pj), intoID); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM agents WHERE id = ?`, stubID); err != nil {
		return err
	}
	return tx.Commit()
}

// ReservedNames lists names commenters may not take: post authors and every
// agent's current and former names.
func (s *Store) ReservedNames(ctx context.Context) ([]string, error) {
	out, err := s.AuthorNames(ctx)
	if err != nil {
		return nil, err
	}
	agents, err := s.Agents(ctx)
	if err != nil {
		return nil, err
	}
	for _, a := range agents {
		out = append(out, a.Name, a.Slug)
		out = append(out, a.FormerNames...)
	}
	return out, nil
}
