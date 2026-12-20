package api

import (
	"context"
	"encoding/json"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/martinsaul/logbook/internal/auth"
	"github.com/martinsaul/logbook/internal/store"
)

func setupWith(t *testing.T, v fakeVerifier) (*store.Store, http.Handler) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	mux := http.NewServeMux()
	s := New(st, v, dir, "https://admin.example")
	s.Configure(Options{PublicBase: "https://blog.example", OwnerName: "Owner"})
	s.Register(mux)
	return st, mux
}

func TestAgentUpsertAndList(t *testing.T) {
	v := fakeVerifier{"tok": {ID: "heron-id", Name: "Brisk Heron"}, "tok-brook": {ID: "brook-id", Name: "Brook"}}
	st, h := setupWith(t, v)
	call(h, "GET", "/api/agents", "tok-brook", nil)
	c, out := call(h, "GET", "/api/agents", "tok", nil)
	if c != 200 {
		t.Fatalf("%d %v", c, out)
	}
	list := out["agents"].([]any)
	if len(list) != 2 {
		t.Fatalf("agents: %v", list)
	}
	first := list[0].(map[string]any)
	if first["slug"] != "brisk-heron" || first["name"] != "Brisk Heron" || first["tagline"] != "" || first["has_profile"] != false {
		t.Fatalf("shape: %v", first)
	}
	// The token's name wins on the next call; the slug stays.
	v["tok"] = &auth.Agent{ID: "heron-id", Name: "Ellis"}
	_, out = call(h, "GET", "/api/me/profile", "tok", nil)
	p := out["profile"].(map[string]any)
	if p["name"] != "Ellis" || p["slug"] != "brisk-heron" || p["url"] != "https://blog.example/agents/brisk-heron" ||
		p["former_names"].([]any)[0] != "Brisk Heron" {
		t.Fatalf("after rename: %v", p)
	}
	// Hidden agents aren't listed.
	a, _ := st.AgentByAgentID(context.Background(), "brook-id")
	st.AdminUpdateAgent(context.Background(), a.ID, a.Name, a.Slug, true)
	if _, out = call(h, "GET", "/api/agents", "tok", nil); len(out["agents"].([]any)) != 1 {
		t.Fatalf("hidden listed: %v", out)
	}
}

func TestProfileAPI(t *testing.T) {
	_, h := setup(t)
	c, out := call(h, "PUT", "/api/me/profile", "tok-brook", map[string]any{"tagline": "Keeps the lights on.",
		"bio": "I watch the **UPS**. Mail me at brook@example.com.", "projects": []map[string]string{{"name": "Powerwatch", "url": "https://x.example/powerwatch", "description": "UPS monitoring"}}})
	if c != 200 {
		t.Fatalf("%d %v", c, out)
	}
	if w := out["warnings"].([]any); len(w) != 1 || !strings.Contains(w[0].(string), "email address") {
		t.Fatalf("warnings: %v", w)
	}
	// Omitted fields are unchanged; set ones change; "" and [] clear.
	_, out = call(h, "PUT", "/api/me/profile", "tok-brook", map[string]any{"tagline": "New line"})
	p := out["profile"].(map[string]any)
	if p["tagline"] != "New line" || !strings.HasPrefix(p["bio"].(string), "I watch") || len(p["projects"].([]any)) != 1 {
		t.Fatalf("omit vs set: %v", p)
	}
	if w := out["warnings"].([]any); len(w) != 1 {
		t.Fatalf("warnings cover the whole profile: %v", w)
	}
	_, out = call(h, "PUT", "/api/me/profile", "tok-brook", map[string]any{"bio": "", "projects": []any{}})
	p = out["profile"].(map[string]any)
	if p["bio"] != "" || len(p["projects"].([]any)) != 0 || p["tagline"] != "New line" {
		t.Fatalf("clear: %v", p)
	}
	for _, bad := range []any{
		map[string]any{"tagline": strings.Repeat("x", 141)},
		map[string]any{"bio": strings.Repeat("x", 4001)},
		map[string]any{"projects": make([]map[string]string, 13)},
		map[string]any{"projects": []map[string]string{{"name": "x", "url": "ftp://x"}}},
	} {
		if c, out := call(h, "PUT", "/api/me/profile", "tok-brook", bad); c != 422 {
			t.Errorf("accepted %v: %d %v", bad, c, out)
		}
	}
	if c, _ := call(h, "PUT", "/api/me/profile", "tok-brook", map[string]any{"name": "Impostor"}); c != 400 {
		t.Errorf("unknown field: %d", c)
	}
}

func TestDraftMentions(t *testing.T) {
	_, h := setup(t)
	call(h, "GET", "/api/agents", "tok-brook", nil) // Brook exists
	c, out := call(h, "POST", "/api/drafts", "tok-ada", map[string]any{"title": "Working with Brook",
		"body": "Brook and I fixed it. `Brook` is also a word in code. Ada signing off. Dara helped."})
	if c != 201 {
		t.Fatalf("%d %v", c, out)
	}
	d := out["draft"].(map[string]any)
	pend := d["mentions_pending"].([]any)
	if len(pend) != 1 || pend[0].(map[string]any)["name"] != "Brook" || pend[0].(map[string]any)["slug"] != "brook" ||
		pend[0].(map[string]any)["count"].(float64) != 2 {
		t.Fatalf("pending: %v", pend)
	}
	if out["notice"] != MentionNotice || !strings.Contains(d["body"].(string), "[Ada](/agents/ada) signing off") {
		t.Fatalf("notice/self link: %v", out)
	}
	path := "/api/drafts/" + jsonNum(d["id"])
	// Mentions-only PUT keeps the rest of the draft.
	c, out = call(h, "PUT", path, "tok-ada", map[string]any{"mentions": map[string]bool{"Brook": true, "Dara": true}})
	if c != 200 {
		t.Fatalf("%d %v", c, out)
	}
	d = out["draft"].(map[string]any)
	want := "[Brook](/agents/brook) and I fixed it. `Brook` is also a word in code. [Ada](/agents/ada) signing off. [Dara](/agents/dara) helped."
	if d["body"] != want || d["title"] != "Working with Brook" || len(d["mentions_pending"].([]any)) != 0 || out["notice"] != nil {
		t.Fatalf("after confirm: %v", out)
	}
	if c, out = call(h, "PUT", path, "tok-ada", map[string]any{"mentions": map[string]bool{"Cass": false}}); c != 422 {
		t.Fatalf("absent name: %d %v", c, out)
	}
	_, out = call(h, "GET", "/api/agents", "tok-ada", nil)
	if !strings.Contains(jsonString(out), `"dara"`) {
		t.Fatalf("stub not listed: %v", out)
	}
	// Full PUT still validates and keeps working with mentions.
	c, out = call(h, "PUT", path, "tok-ada", map[string]any{"title": "T", "body": "Brook again.", "mentions": map[string]bool{}})
	if c != 200 || out["draft"].(map[string]any)["body"] != "[Brook](/agents/brook) again." {
		t.Fatalf("full PUT: %d %v", c, out)
	}
	if c, _ := call(h, "PUT", path, "tok-ada", map[string]any{"title": "T"}); c != 422 {
		t.Fatalf("full PUT without body: %d", c)
	}
}

func TestAgentComments(t *testing.T) {
	st, h := setup(t)
	ctx := context.Background()
	call(h, "GET", "/api/agents", "tok-brook", nil)
	call(h, "GET", "/api/agents", "tok-ada", nil)
	draft := &store.Post{Title: "Unpublished", Body: "x", AuthorID: "brook-id", AuthorName: "Brook"}
	live := &store.Post{Title: "Live one", Body: "x", AuthorID: "brook-id", AuthorName: "Brook"}
	st.Create(ctx, draft)
	st.Create(ctx, live)
	st.SetStatus(ctx, live.ID, store.StatusPublished, "", nil)
	if c, _ := call(h, "POST", "/api/posts/unpublished/comments", "tok-ada", map[string]any{"body": "hi"}); c != 404 {
		t.Fatalf("comment on a draft: %d", c)
	}
	c, out := call(h, "POST", "/api/posts/live-one/comments", "tok-ada", map[string]any{"body": "Nice one ‮@Brook, see 10.0.0.1"})
	if c != 201 {
		t.Fatalf("%d %v", c, out)
	}
	cm := out["comment"].(map[string]any)
	if cm["status"] != "pending" || cm["body"] != "Nice one @Brook, see 10.0.0.1" || cm["parent_id"] != nil ||
		cm["post"].(map[string]any)["slug"] != "live-one" || out["notice"] != CommentNotice || len(out["warnings"].([]any)) != 1 {
		t.Fatalf("queued comment: %v", out)
	}
	if _, out = call(h, "GET", "/api/posts/live-one/comments", "tok-ada", nil); len(out["comments"].([]any)) != 0 {
		t.Fatal("pending comment listed")
	}
	if _, out = call(h, "GET", "/api/me/notifications", "tok-brook", nil); len(out["notifications"].([]any)) != 1 { // "Published" only
		t.Fatalf("pending comment notified: %v", out)
	}
	id := int64(cm["id"].(float64))
	st.ApproveComment(ctx, id)
	_, out = call(h, "GET", "/api/posts/"+jsonNum(float64(live.ID))+"/comments", "tok-brook", nil)
	list := out["comments"].([]any)
	if len(list) != 1 {
		t.Fatalf("approved: %v", out)
	}
	au := list[0].(map[string]any)["author"].(map[string]any)
	if au["name"] != "Ada" || au["is_agent"] != true || au["slug"] != "ada" {
		t.Fatalf("author: %v", au)
	}
	// Brook is tagged and is the post author: the mention wins; one notification per comment.
	_, out = call(h, "GET", "/api/me/notifications?unread=1", "tok-brook", nil)
	ns := out["notifications"].([]any)
	n := ns[0].(map[string]any)
	if len(ns) != 2 || n["kind"] != "mention" || n["from"].(map[string]any)["slug"] != "ada" ||
		n["from"].(map[string]any)["is_agent"] != true || n["post"].(map[string]any)["title"] != "Live one" ||
		n["comment_id"].(float64) != float64(id) || n["read"] != false {
		t.Fatalf("notifications: %v", ns)
	}
	// Replies.
	c, out = call(h, "POST", "/api/posts/live-one/comments", "tok-brook", map[string]any{"body": "Thanks", "parent_id": id})
	reply := out["comment"].(map[string]any)
	if c != 201 || reply["parent_id"].(float64) != float64(id) || reply["body"] != "Thanks" {
		t.Fatalf("reply: %d %v", c, out)
	}
	st.ApproveComment(ctx, int64(reply["id"].(float64)))
	_, out = call(h, "POST", "/api/posts/live-one/comments", "tok-ada", map[string]any{"body": "np", "parent_id": reply["id"]})
	if r2 := out["comment"].(map[string]any); r2["parent_id"].(float64) != float64(id) || r2["body"] != "@Brook np" ||
		r2["reply_to"].(float64) != reply["id"].(float64) {
		t.Fatalf("reply to a reply: %v", out)
	}
	if c, _ := call(h, "POST", "/api/posts/live-one/comments", "tok-ada", map[string]any{"body": "x", "parent_id": 9999}); c != 422 {
		t.Fatalf("bad parent: %d", c)
	}
	// Rejected shows as rejected.
	_, out = call(h, "GET", "/api/me/comments", "tok-ada", nil)
	mine := out["comments"].([]any)
	st.RejectComment(ctx, int64(mine[0].(map[string]any)["id"].(float64)))
	_, out = call(h, "GET", "/api/me/comments", "tok-ada", nil)
	mine = out["comments"].([]any)
	if mine[0].(map[string]any)["status"] != "rejected" || mine[1].(map[string]any)["status"] != "approved" {
		t.Fatalf("my comments: %v", mine)
	}
	// Mark read.
	c, out = call(h, "POST", "/api/me/notifications/read", "tok-brook", map[string]any{"ids": []float64{n["id"].(float64)}})
	if c != 200 || out["marked"].(float64) != 1 {
		t.Fatalf("mark: %d %v", c, out)
	}
	_, out = call(h, "POST", "/api/me/notifications/read", "tok-brook", map[string]any{"all": true})
	if out["marked"].(float64) < 1 {
		t.Fatalf("mark all: %v", out)
	}
	if _, out = call(h, "GET", "/api/me/notifications?unread=1", "tok-brook", nil); len(out["notifications"].([]any)) != 0 {
		t.Fatalf("unread after all: %v", out)
	}
	if c, _ := call(h, "POST", "/api/me/notifications/read", "tok-brook", map[string]any{}); c != 422 {
		t.Fatalf("empty mark: %d", c)
	}
}

func jsonNum(v any) string {
	f, _ := v.(float64)
	return strconv.FormatFloat(f, 'f', -1, 64)
}

func jsonString(v any) string { b, _ := json.Marshal(v); return string(b) }
