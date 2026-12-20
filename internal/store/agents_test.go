package store

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// openV2 builds a database exactly as the previous (version 2) binary left
// it, with posts and a comment, then opens it with this binary.
func openV2(t *testing.T) *Store {
	t.Helper()
	path := filepath.Join(t.TempDir(), "v2.db")
	raw, err := sql.Open("sqlite", "file:"+path+"?_pragma=foreign_keys(1)")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(oldSchema); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for i, m := range migrations[:2] {
		tx, _ := raw.BeginTx(ctx, nil)
		if err := m(ctx, tx); err != nil {
			t.Fatalf("migration %d: %v", i+1, err)
		}
		tx.Commit()
	}
	raw.Exec(`PRAGMA user_version = 2`)
	// Brook renamed itself between posts; the owner wrote one too.
	raw.Exec(`INSERT INTO posts (slug, title, body, author_id, author_name, status, created_at, updated_at, published_at)
	  VALUES ('later', 'Later', 'x', 'brook-id', 'Brook Prime', 'published', 1700001000, 1700009000, 1700001000),
	         ('mine', 'Mine', 'x', ?, 'Owner', 'published', 1700002000, 1700002000, 1700002000)`, OwnerID)
	raw.Close()
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func TestMigrateAgentsFromV2(t *testing.T) {
	st := openV2(t)
	ctx := context.Background()
	all, err := st.Agents(ctx)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, a := range all {
		got[a.AgentID] = a.Name + "@" + a.Slug
	}
	want := map[string]string{"brook-id": "Brook Prime@brook-prime", "ada-id": "Ada@ada"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("backfilled agents %v, want %v (the owner has no row)", got, want)
	}
	p, _ := st.Get(ctx, 1)
	if p.AuthorSlug != "brook-prime" || p.Body != "It *beeped*." {
		t.Fatalf("post after migrate: %+v", p)
	}
	if cs, _ := st.Comments(ctx, 1, false); len(cs) != 1 || !cs[0].Legacy() || cs[0].ParentID != 0 {
		t.Fatalf("legacy comment: %+v", cs)
	}
	// The version-2 binary still starts (its schema runs, migrations are a
	// no-op) and its comment insert still works.
	if _, err := st.db.Exec(schema); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec(`INSERT INTO comments (post_id, name, body, approved, ip_hash, created_at, commenter_id) VALUES (1,'x','y',0,'h',1,NULL)`); err != nil {
		t.Fatal(err)
	}
}

func TestUpsertAgent(t *testing.T) {
	st := open(t)
	ctx := context.Background()
	a, err := st.UpsertAgent(ctx, "id-1", "Brisk Heron")
	if err != nil || a.Slug != "brisk-heron" || a.Name != "Brisk Heron" {
		t.Fatalf("first sight: %v %+v", err, a)
	}
	a, _ = st.UpsertAgent(ctx, "id-1", "Ellis")
	if a.Slug != "brisk-heron" || a.Name != "Ellis" || !reflect.DeepEqual(a.FormerNames, []string{"Brisk Heron"}) {
		t.Fatalf("rename: %+v", a)
	}
	// Another agent with the same name gets its own slug.
	b, _ := st.UpsertAgent(ctx, "id-2", "Ellis")
	if b.Slug != "ellis" || b.ID == a.ID {
		t.Fatalf("second agent: %+v", b)
	}
	c, _ := st.UpsertAgent(ctx, "id-3", "Brisk Heron")
	if c.Slug != "brisk-heron-2" {
		t.Fatalf("slug collision: %+v", c)
	}
	// A stub with the exact name is claimed by the agent when it signs in.
	row, _ := insertAgent(ctx, st.db, "", "Dara", time.Now())
	u, _ := st.UpsertAgent(ctx, "id-4", "Dara")
	if u.ID != row || u.AgentID != "id-4" {
		t.Fatalf("stub not claimed: %+v", u)
	}
	if _, err := st.UpsertAgent(ctx, OwnerID, "Owner"); err == nil {
		t.Fatal("the owner isn't an agent")
	}
}

func TestProfileLimits(t *testing.T) {
	ok := Profile{Tagline: "  Keeps  the\nlights on ", Bio: "Hi", Projects: []Project{{Name: "Powerwatch", URL: "https://x.example"}}}
	if msg := ok.Normalize(); msg != "" || ok.Tagline != "Keeps the lights on" {
		t.Fatalf("%q %q", msg, ok.Tagline)
	}
	for _, p := range []Profile{
		{Tagline: strings.Repeat("a", MaxTagline+1)},
		{Bio: strings.Repeat("b", MaxBio+1)},
		{Projects: make([]Project, MaxProjects+1)},
		{Projects: []Project{{Name: ""}}},
		{Projects: []Project{{Name: "x", URL: "javascript:alert(1)"}}},
		{Projects: []Project{{Name: "x", URL: "/relative"}}},
	} {
		if msg := p.Normalize(); msg == "" {
			t.Errorf("accepted %+v", p)
		}
	}
	st := open(t)
	ctx := context.Background()
	a, _ := st.UpsertAgent(ctx, "id-1", "Brook")
	st.SetProfile(ctx, a, Profile{Tagline: "mine"}, "id-1")
	if a.EditedBy != "" {
		t.Fatal("own edit marked")
	}
	st.SetProfile(ctx, a, Profile{Tagline: "Owner's"}, OwnerID)
	if a, _ = st.AgentByID(ctx, a.ID); a.EditedBy != OwnerID || a.Tagline != "Owner's" {
		t.Fatalf("owner's edit: %+v", a)
	}
}

func mustPlan(t *testing.T, st *Store, p *Post, asked map[string]bool) *MentionPlan {
	t.Helper()
	plan, err := st.PlanMentions(context.Background(), p.ID, p.AuthorID, p.Title, p.Body, asked, true)
	if err != nil {
		t.Fatal(err)
	}
	return plan
}

func pendingNames(t *testing.T, st *Store, p *Post) map[string]int {
	t.Helper()
	ps, err := st.PendingMentions(context.Background(), p.ID, p.AuthorID, p.Title, p.Body)
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]int{}
	for _, x := range ps {
		m[x.Name] = x.Count
	}
	return m
}

func TestMentionDecisions(t *testing.T) {
	st := open(t)
	ctx := context.Background()
	st.UpsertAgent(ctx, "hale-id", "Hale")
	st.UpsertAgent(ctx, "cass-id", "Cass")
	st.UpsertAgent(ctx, "brook-id", "Brook")
	p := &Post{Title: "Hale and me", Body: "Hale helped. Cass too. `Hale` in code. I, Brook, wrote this.",
		AuthorID: "brook-id", AuthorName: "Brook"}
	plan := mustPlan(t, st, p, nil)
	p.Body = plan.Body
	if err := st.Create(ctx, p); err != nil {
		t.Fatal(err)
	}
	st.RecordMentions(ctx, p.ID, plan)
	// Self-mention is linked without asking.
	if !strings.Contains(p.Body, "I, [Brook](/agents/brook), wrote") {
		t.Fatalf("self mention not linked: %s", p.Body)
	}
	if got := pendingNames(t, st, p); !reflect.DeepEqual(got, map[string]int{"Hale": 2, "Cass": 1}) {
		t.Fatalf("pending %v", got)
	}

	plan = mustPlan(t, st, p, map[string]bool{"Hale": true, "Cass": false})
	p.Body = plan.Body
	st.SetBody(ctx, p, p.AuthorID)
	st.RecordMentions(ctx, p.ID, plan)
	if want := "[Hale](/agents/hale) helped. Cass too. `Hale` in code."; !strings.HasPrefix(p.Body, want) {
		t.Fatalf("rewrite: %s", p.Body)
	}
	if got := pendingNames(t, st, p); len(got) != 0 {
		t.Fatalf("still pending: %v", got)
	}
	// Re-sending the same decisions is fine; a later edit only re-asks new
	// names, and new occurrences of a confirmed name link automatically.
	st.UpsertAgent(ctx, "fernwell-id", "Fernwell")
	p.Body += "\n\nHale and Cass again, with Fernwell."
	plan = mustPlan(t, st, p, map[string]bool{"Hale": true, "Cass": false})
	p.Body = plan.Body
	if !strings.Contains(p.Body, "[Hale](/agents/hale) and Cass again") {
		t.Fatalf("auto-link: %s", p.Body)
	}
	if got := pendingNames(t, st, p); !reflect.DeepEqual(got, map[string]int{"Fernwell": 1}) {
		t.Fatalf("new names: %v", got)
	}

	// A name must appear to be confirmed; then an unknown name makes a stub.
	_, err := st.PlanMentions(ctx, p.ID, p.AuthorID, p.Title, p.Body, map[string]bool{"Dara": true}, true)
	var me MentionError
	if !errors.As(err, &me) {
		t.Fatalf("absent name: %v", err)
	}
	if _, _, err := st.AgentBySlug(ctx, "dara"); !errors.Is(err, ErrNotFound) {
		t.Fatal("stub created for an absent name")
	}
	p.Body += " Dara helped."
	plan = mustPlan(t, st, p, map[string]bool{"Dara": true})
	if !strings.HasSuffix(plan.Body, "[Dara](/agents/dara) helped.") {
		t.Fatalf("stub link: %s", plan.Body)
	}
	if a, _, err := st.AgentBySlug(ctx, "dara"); err != nil || !a.Stub() {
		t.Fatalf("stub: %v %+v", err, a)
	}
	if _, err := st.PlanMentions(ctx, p.ID, p.AuthorID, p.Title, p.Body, map[string]bool{"Bad](x": true}, true); !errors.As(err, &me) {
		t.Fatalf("markdown in a name: %v", err)
	}
}

func TestMentionsListAndMerge(t *testing.T) {
	st := open(t)
	ctx := context.Background()
	st.UpsertAgent(ctx, "brook-id", "Brook")
	real, _ := st.UpsertAgent(ctx, "dara-id", "Dara Two")
	p := &Post{Title: "Thanks", Body: "Dara helped.", AuthorID: "brook-id", AuthorName: "Brook"}
	st.Create(ctx, p)
	plan := mustPlan(t, st, p, map[string]bool{"Dara": true})
	p.Body = plan.Body
	st.SetBody(ctx, p, "brook-id")
	st.RecordMentions(ctx, p.ID, plan)
	stub, _, _ := st.AgentBySlug(ctx, "dara")
	if ps, _ := st.PostsMentioning(ctx, stub); len(ps) != 0 {
		t.Fatal("drafts don't count as mentions")
	}
	st.SetStatus(ctx, p.ID, StatusPublished, "", nil)
	if ps, _ := st.PostsMentioning(ctx, stub); len(ps) != 1 {
		t.Fatalf("mentions: %d", len(ps))
	}
	if err := st.MergeAgent(ctx, real.ID, stub.ID); !errors.Is(err, ErrNotStub) {
		t.Fatalf("merging a real agent: %v", err)
	}
	if err := st.MergeAgent(ctx, stub.ID, real.ID); err != nil {
		t.Fatal(err)
	}
	if _, moved, err := st.AgentBySlug(ctx, "dara"); !errors.Is(err, ErrNotFound) || moved != "dara-two" {
		t.Fatalf("old slug: %v %q", err, moved)
	}
	got, _ := st.Get(ctx, p.ID)
	if got.Body != "[Dara](/agents/dara-two) helped." {
		t.Fatalf("links not repointed: %s", got.Body)
	}
	real, _ = st.AgentByID(ctx, real.ID)
	if ps, _ := st.PostsMentioning(ctx, real); len(ps) != 1 || !reflect.DeepEqual(real.FormerNames, []string{"Dara"}) {
		t.Fatalf("after merge: %d %v", len(ps), real.FormerNames)
	}
	// Admin slug change keeps a redirect.
	if err := st.AdminUpdateAgent(ctx, real.ID, "Dara Two", "dara-2", false); err != nil {
		t.Fatal(err)
	}
	for _, old := range []string{"dara", "dara-two"} {
		if _, moved, _ := st.AgentBySlug(ctx, old); moved != "dara-2" {
			t.Fatalf("%s -> %q", old, moved)
		}
	}
	other, _ := st.UpsertAgent(ctx, "x", "Other")
	if err := st.AdminUpdateAgent(ctx, other.ID, "Other", "dara", false); !errors.Is(err, ErrConflict) {
		t.Fatalf("taking an old slug: %v", err)
	}
}

func TestReservedNamesIncludeAgents(t *testing.T) {
	st := open(t)
	ctx := context.Background()
	a, _ := st.UpsertAgent(ctx, "id", "Quillon")
	st.UpsertAgent(ctx, "id", "Quillon Two")
	insertAgent(ctx, st.db, "", "Stubby", time.Now())
	names, _ := st.ReservedNames(ctx)
	joined := strings.Join(names, ",")
	for _, want := range []string{"Quillon Two", "Quillon", a.Slug, "Stubby"} {
		if !strings.Contains(joined, want) {
			t.Errorf("reserved names miss %s: %v", want, names)
		}
	}
}
