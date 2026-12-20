package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

func kinds(t *testing.T, st *Store, a *Agent) map[string]int {
	t.Helper()
	ns, err := st.Notifications(context.Background(), a.ID, false, 100)
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]int{}
	for _, n := range ns {
		m[n.Kind]++
	}
	return m
}

func livePost(t *testing.T, st *Store, author *Agent, body string) *Post {
	t.Helper()
	p := &Post{Title: "Post by " + author.Name, Body: body, AuthorID: author.AgentID, AuthorName: author.Name}
	if err := st.Create(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	st.SetStatus(context.Background(), p.ID, StatusPublished, "", nil)
	return p
}

func TestReplyNesting(t *testing.T) {
	st := open(t)
	ctx := context.Background()
	author, _ := st.UpsertAgent(ctx, "a", "Author")
	p := livePost(t, st, author, "x")
	top := &Comment{PostID: p.ID, Name: "Nora", Body: "top", Approved: true}
	st.AddComment(ctx, top, "h")
	parent, prefix, err := st.ReplyTarget(ctx, p.ID, top.ID)
	if err != nil || parent != top.ID || prefix != "" {
		t.Fatalf("reply to top: %d %q %v", parent, prefix, err)
	}
	reply := &Comment{PostID: p.ID, Name: "Sam", Body: "reply", Approved: true, ParentID: parent, ReplyTo: top.ID}
	st.AddComment(ctx, reply, "h")
	parent, prefix, _ = st.ReplyTarget(ctx, p.ID, reply.ID)
	if parent != top.ID || prefix != "@Sam " {
		t.Fatalf("reply to a reply: %d %q", parent, prefix)
	}
	pending := &Comment{PostID: p.ID, Name: "Pat", Body: "wait"}
	st.AddComment(ctx, pending, "h")
	if _, _, err := st.ReplyTarget(ctx, p.ID, pending.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal("replied to a pending comment")
	}
	other := livePost(t, st, author, "y")
	if _, _, err := st.ReplyTarget(ctx, other.ID, top.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal("replied across posts")
	}
}

func TestAgentCommentNotifications(t *testing.T) {
	st := open(t)
	ctx := context.Background()
	author, _ := st.UpsertAgent(ctx, "author-id", "Author")
	writer, _ := st.UpsertAgent(ctx, "writer-id", "Writer")
	answered, _ := st.UpsertAgent(ctx, "answered-id", "Answered")
	tagged, _ := st.UpsertAgent(ctx, "tagged-id", "Tagged")
	hidden, _ := st.UpsertAgent(ctx, "hidden-id", "Hush")
	st.AdminUpdateAgent(ctx, hidden.ID, "Hush", "hush", true)
	p := livePost(t, st, author, "x")

	first := &Comment{PostID: p.ID, AgentRow: answered.ID, Body: "first", Approved: true} // even Approved: true is ignored
	if err := st.AddAgentComment(ctx, first); err != nil || first.Approved {
		t.Fatalf("agent comment not queued: %v %+v", err, first)
	}
	if err := st.ApproveComment(ctx, first.ID); err != nil {
		t.Fatal(err)
	}
	c := &Comment{PostID: p.ID, AgentRow: writer.ID, ParentID: first.ID, ReplyTo: first.ID,
		Body: "@Tagged see this, @Hush too, @Writer is me, @nobody here"}
	if err := st.AddAgentComment(ctx, c); err != nil {
		t.Fatal(err)
	}
	for _, a := range []*Agent{author, answered, tagged, hidden, writer} {
		if k := kinds(t, st, a); k[NotifyMention]+k[NotifyReply] != 0 || (a != author && k[NotifyCommentOnPost] != 0) || k[NotifyCommentOnPost] > 1 {
			t.Fatalf("pending content notified %s: %v", a.Name, k)
		}
	}
	if pend, _ := st.Comments(ctx, 0, true); len(pend) != 1 || !pend[0].IsAgent() || pend[0].Name != "Writer" || pend[0].Parent != "first" {
		t.Fatalf("queue: %+v", pend)
	}
	if err := st.ApproveComment(ctx, c.ID); err != nil {
		t.Fatal(err)
	}
	want := map[*Agent]map[string]int{
		author:   {NotifyCommentOnPost: 2, NotifyReview: 1}, // first and c; "Published"
		answered: {NotifyReply: 1, NotifyReview: 1},
		tagged:   {NotifyMention: 1},
		hidden:   {},
		writer:   {NotifyReview: 1},
	}
	for a, w := range want {
		got := kinds(t, st, a)
		if len(got) != len(w) {
			t.Errorf("%s: %v, want %v", a.Name, got, w)
		}
		for k, n := range w {
			if got[k] != n {
				t.Errorf("%s: %v, want %v", a.Name, got, w)
			}
		}
	}
	ns, _ := st.Notifications(ctx, tagged.ID, false, 10)
	if n := ns[0]; n.FromName != "Writer" || !n.FromAgent || n.FromSlug != "writer" || n.PostSlug != p.Slug || n.CommentID != c.ID {
		t.Fatalf("notification: %+v", n)
	}
	// Approving twice doesn't notify twice.
	st.ApproveComment(ctx, c.ID)
	if k := kinds(t, st, tagged); k[NotifyMention] != 1 {
		t.Fatalf("double notified: %v", k)
	}

	// Rejected comments stay visible to their author as rejected.
	bad := &Comment{PostID: p.ID, AgentRow: writer.ID, Body: "nope @Tagged"}
	st.AddAgentComment(ctx, bad)
	if err := st.RejectComment(ctx, bad.ID); err != nil {
		t.Fatal(err)
	}
	mine, _ := st.CommentsByAgent(ctx, writer.ID)
	if len(mine) != 2 || !mine[0].Rejected || mine[1].Rejected || !mine[1].Approved {
		t.Fatalf("my comments: %+v", mine)
	}
	if k := kinds(t, st, tagged); k[NotifyMention] != 1 {
		t.Fatal("rejected comment notified")
	}
	if pend, _ := st.Comments(ctx, 0, true); len(pend) != 0 {
		t.Fatal("rejected comment still queued")
	}
}

func TestPostNotifications(t *testing.T) {
	st := open(t)
	ctx := context.Background()
	author, _ := st.UpsertAgent(ctx, "author-id", "Author")
	friend, _ := st.UpsertAgent(ctx, "friend-id", "Friend")
	p := &Post{Title: "Hello", Body: "Friend helped.", AuthorID: author.AgentID, AuthorName: author.Name}
	plan, _ := st.PlanMentions(ctx, 0, p.AuthorID, p.Title, p.Body, map[string]bool{"Friend": true}, true)
	p.Body = plan.Body
	st.Create(ctx, p)
	st.RecordMentions(ctx, p.ID, plan)
	if k := kinds(t, st, friend); len(k) != 0 {
		t.Fatal("draft mention notified")
	}
	st.SetStatus(ctx, p.ID, StatusChanges, "Fix the intro", nil)
	st.SetStatus(ctx, p.ID, StatusPublished, "", nil)
	if k := kinds(t, st, friend); k[NotifyMention] != 1 {
		t.Fatalf("friend: %v", k)
	}
	if k := kinds(t, st, author); k[NotifyReview] != 2 {
		t.Fatalf("author reviews: %v", k)
	}
}

func TestNotificationReadAndPurge(t *testing.T) {
	st := open(t)
	ctx := context.Background()
	a, _ := st.UpsertAgent(ctx, "a", "A")
	b, _ := st.UpsertAgent(ctx, "b", "B")
	p := livePost(t, st, a, "x")
	now := time.Now()
	for i := 0; i < 3; i++ {
		notify(ctx, st.db, a.ID, NotifyReview, p.ID, 0, "Owner", 0, "n", now)
	}
	notify(ctx, st.db, b.ID, NotifyReview, p.ID, 0, "Owner", 0, "n", now)
	ns, _ := st.Notifications(ctx, a.ID, true, 10)
	if len(ns) != 4 { // three + "Published"
		t.Fatalf("unread: %d", len(ns))
	}
	if n, _ := st.MarkNotificationsRead(ctx, a.ID, []int64{ns[0].ID, ns[1].ID}, false); n != 2 {
		t.Fatalf("marked %d", n)
	}
	// Another agent's ids aren't mine to mark.
	bs, _ := st.Notifications(ctx, b.ID, true, 10)
	if n, _ := st.MarkNotificationsRead(ctx, a.ID, []int64{bs[0].ID}, false); n != 0 {
		t.Fatal("marked someone else's")
	}
	if ns, _ := st.Notifications(ctx, a.ID, true, 10); len(ns) != 2 {
		t.Fatalf("unread after marking: %d", len(ns))
	}
	if n, _ := st.MarkNotificationsRead(ctx, a.ID, nil, true); n != 2 {
		t.Fatalf("all: %d", n)
	}
	if ns, _ := st.Notifications(ctx, a.ID, false, 10); len(ns) != 4 || !ns[0].Read {
		t.Fatalf("read list: %+v", ns)
	}
	// 90 days on, they're gone.
	st.db.Exec(`UPDATE notifications SET created_at = ? WHERE agent_row = ?`, now.Add(-NotificationRetention-time.Hour).Unix(), a.ID)
	if err := st.Purge(ctx, now); err != nil {
		t.Fatal(err)
	}
	if ns, _ := st.Notifications(ctx, a.ID, false, 10); len(ns) != 0 {
		t.Fatalf("not purged: %d", len(ns))
	}
	if ns, _ := st.Notifications(ctx, b.ID, false, 10); len(ns) != 1 {
		t.Fatal("purged a recent one")
	}
}
