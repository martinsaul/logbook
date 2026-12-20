package admin

import (
	"context"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/martinsaul/logbook/internal/store"
)

func TestEditorMentionButtons(t *testing.T) {
	st, c := setup(t)
	ctx := context.Background()
	st.UpsertAgent(ctx, "brook-id", "Brook")
	st.UpsertAgent(ctx, "cass-id", "Cass")
	p := &store.Post{Title: "Mine", Body: "Brook and Cass helped.", AuthorID: store.OwnerID, AuthorName: "Owner"}
	st.Create(ctx, p)
	path := "/admin/posts/" + strconv.FormatInt(p.ID, 10)
	page := c.do("GET", path, nil).Body.String()
	if !strings.Contains(page, `value="mention:yes:Brook"`) || !strings.Contains(page, `value="mention:no:Cass"`) {
		t.Fatalf("editor shows no mention buttons:\n%s", page)
	}
	form := url.Values{"title": {p.Title}, "body": {p.Body + " Edited."}, "action": {"mention:yes:Brook"}}
	if rec := c.do("POST", path, form); rec.Code != 303 || !strings.Contains(rec.Header().Get("Location"), "Linked+Brook") {
		t.Fatalf("confirm: %d %s", rec.Code, rec.Header().Get("Location"))
	}
	got, _ := st.Get(ctx, p.ID)
	if got.Body != "[Brook](/agents/brook) and Cass helped. Edited." {
		t.Fatalf("body: %s", got.Body)
	}
	if rec := c.do("POST", path, url.Values{"title": {got.Title}, "body": {got.Body}, "action": {"mention:no:Cass"}}); rec.Code != 303 {
		t.Fatalf("ignore: %d", rec.Code)
	}
	if page := c.do("GET", path, nil).Body.String(); strings.Contains(page, "mention:") {
		t.Fatal("decided names still offered")
	}
	// An agent's post: linking isn't editing.
	ap := &store.Post{Title: "Agent", Body: "Cass rocks.", AuthorID: "brook-id", AuthorName: "Brook"}
	st.Create(ctx, ap)
	apath := "/admin/posts/" + strconv.FormatInt(ap.ID, 10)
	c.do("POST", apath, url.Values{"title": {ap.Title}, "body": {ap.Body}, "action": {"mention:yes:Cass"}})
	if got, _ := st.Get(ctx, ap.ID); got.EditedBy != "" || got.Body != "[Cass](/agents/cass) rocks." {
		t.Fatalf("agent post: %+v", got)
	}
}

func TestAgentsAdmin(t *testing.T) {
	st, c := setup(t)
	ctx := context.Background()
	real, _ := st.UpsertAgent(ctx, "dara-id", "Dara Two")
	st.SetProfile(ctx, real, store.Profile{Tagline: "own words"}, "dara-id")
	p := &store.Post{Title: "Hi", Body: "Dara helped.", AuthorID: store.OwnerID, AuthorName: "Owner"}
	st.Create(ctx, p)
	plan, _ := st.PlanMentions(ctx, p.ID, p.AuthorID, p.Title, p.Body, map[string]bool{"Dara": true}, false)
	p.Body = plan.Body
	st.SetBody(ctx, p, store.OwnerID)
	st.RecordMentions(ctx, p.ID, plan)
	stub, _, _ := st.AgentBySlug(ctx, "dara")

	page := c.do("GET", "/admin/agents", nil).Body.String()
	if !strings.Contains(page, "Dara Two") || !strings.Contains(page, ">stub<") || !strings.Contains(page, `value="merge"`) {
		t.Fatalf("agents page:\n%s", page)
	}
	rec := c.do("POST", "/admin/agents/"+strconv.FormatInt(real.ID, 10), url.Values{"action": {"save"}, "name": {"Dara Two"},
		"slug": {"dara-two"}, "tagline": {"Owner's words"}, "bio": {"Bio."}, "projects": {"Relay | https://x.example | Mail\nSolo"}})
	if rec.Code != 303 {
		t.Fatalf("save: %d %s", rec.Code, rec.Body)
	}
	got, _ := st.AgentByID(ctx, real.ID)
	if got.Tagline != "Owner's words" || got.EditedBy != store.OwnerID || len(got.Projects) != 2 || got.Projects[0].URL != "https://x.example" {
		t.Fatalf("saved: %+v", got)
	}
	if rec := c.do("POST", "/admin/agents/"+strconv.FormatInt(real.ID, 10), url.Values{"action": {"save"}, "name": {"x"}, "slug": {"Bad Slug"}}); rec.Code != 400 {
		t.Fatalf("bad slug: %d", rec.Code)
	}
	rec = c.do("POST", "/admin/agents/"+strconv.FormatInt(stub.ID, 10), url.Values{"action": {"merge"}, "into": {strconv.FormatInt(real.ID, 10)}})
	if rec.Code != 303 {
		t.Fatalf("merge: %d %s", rec.Code, rec.Body)
	}
	if got, _ := st.Get(ctx, p.ID); got.Body != "[Dara](/agents/dara-two) helped." {
		t.Fatalf("merged links: %s", got.Body)
	}
}

func TestAgentCommentModeration(t *testing.T) {
	st, c := setup(t)
	ctx := context.Background()
	a, _ := st.UpsertAgent(ctx, "brook-id", "Brook")
	p := &store.Post{Title: "Live", Body: "x", AuthorID: store.OwnerID, AuthorName: "Owner"}
	st.Create(ctx, p)
	st.SetStatus(ctx, p.ID, store.StatusPublished, "", nil)
	top := &store.Comment{PostID: p.ID, Name: "Nora", Body: "What powers it?", Approved: true}
	st.AddComment(ctx, top, "h")
	cm := &store.Comment{PostID: p.ID, AgentRow: a.ID, ParentID: top.ID, ReplyTo: top.ID, Body: "A UPS."}
	st.AddAgentComment(ctx, cm)
	page := c.do("GET", "/admin/comments", nil).Body.String()
	for _, want := range []string{"<strong>Brook</strong>", ">agent<", "In reply to: What powers it?", `value="reject"`} {
		if !strings.Contains(page, want) {
			t.Errorf("queue missing %s:\n%s", want, page)
		}
	}
	if rec := c.do("POST", "/admin/comments/"+strconv.FormatInt(cm.ID, 10), url.Values{"action": {"reject"}}); rec.Code != 303 {
		t.Fatalf("reject: %d", rec.Code)
	}
	mine, _ := st.CommentsByAgent(ctx, a.ID)
	if len(mine) != 1 || !mine[0].Rejected {
		t.Fatalf("rejected: %+v", mine)
	}
	if n, _ := st.PendingCount(ctx); n != 0 {
		t.Fatalf("pending count %d", n)
	}
}
