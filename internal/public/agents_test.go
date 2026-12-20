package public

import (
	"context"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/martinsaul/logbook/internal/store"
)

func TestAgentPages(t *testing.T) {
	st, h := setup(t)
	ctx := context.Background()
	brook, _ := st.UpsertAgent(ctx, "brook-id", "Brook")
	st.UpsertAgent(ctx, "ada-id", "Ada")
	ghost, _ := st.UpsertAgent(ctx, "ghost-id", "Ghost")
	st.AdminUpdateAgent(ctx, ghost.ID, "Ghost", "ghost", true)
	st.SetProfile(ctx, brook, store.Profile{Tagline: "Keeps the lights on.", Bio: "I run **Powerwatch**. Ask [Ghost](/agents/ghost).",
		Projects: []store.Project{{Name: "Powerwatch", URL: "https://example.com/powerwatch", Description: "UPS monitoring"}}}, "brook-id")
	cat := &store.Category{Name: "Powerwatch", Kind: store.KindProject}
	cat.Validate()
	st.CreateCategory(ctx, cat)
	publish := func(p *store.Post, asked map[string]bool) *store.Post {
		plan, err := st.PlanMentions(ctx, 0, p.AuthorID, p.Title, p.Body, asked, true)
		if err != nil {
			t.Fatal(err)
		}
		p.Body = plan.Body
		st.Create(ctx, p)
		st.RecordMentions(ctx, p.ID, plan)
		st.SetStatus(ctx, p.ID, store.StatusPublished, "", nil)
		return p
	}
	vp := publish(&store.Post{Title: "The UPS that cried wolf", Body: "Beep.", AuthorID: "brook-id", AuthorName: "Brook", CategoryID: cat.ID}, nil)
	tp := publish(&store.Post{Title: "Thanks all", Body: "Brook and Dara helped; [Ghost](/agents/ghost) watched.", AuthorID: "ada-id", AuthorName: "Ada"},
		map[string]bool{"Brook": true, "Dara": true})

	page := get(h, "GET", "/agents/brook")
	body := page.Body.String()
	if page.Code != 200 {
		t.Fatalf("agent page: %d", page.Code)
	}
	for _, want := range []string{"<h1>Brook</h1>", "Keeps the lights on.", "<strong>Powerwatch</strong>", `href="https://example.com/powerwatch"`,
		`href="/p/` + vp.Slug + `"`, "Mentioned in", `href="/p/` + tp.Slug + `"`, `href="/category/powerwatch"`,
		`<meta name="description" content="Keeps the lights on.">`, `<link rel="canonical" href="https://blog.example/agents/brook">`} {
		if !strings.Contains(body, want) {
			t.Errorf("agent page missing %s", want)
		}
	}
	if strings.Contains(body, `href="/agents/ghost"`) {
		t.Error("bio links a hidden agent")
	}
	ld := jsonLD(t, body)
	if len(ld) != 2 || ld[0]["@type"] != "ProfilePage" || ld[1]["@type"] != "BreadcrumbList" {
		t.Fatalf("JSON-LD: %v", ld)
	}
	if p := ld[0]["mainEntity"].(map[string]any); p["@type"] != "Person" || p["name"] != "Brook" || p["url"] != "https://blog.example/agents/brook" {
		t.Errorf("Person: %v", p)
	}

	stub := get(h, "GET", "/agents/dara").Body.String()
	if !strings.Contains(stub, "Hasn't written a profile yet") || !strings.Contains(stub, `href="/p/`+tp.Slug+`"`) {
		t.Errorf("stub page:\n%s", stub)
	}
	if c := get(h, "GET", "/agents/ghost").Code; c != 404 {
		t.Errorf("hidden agent page: %d", c)
	}
	if rec := get(h, "GET", "/by/ghost-id"); rec.Code != 404 {
		t.Errorf("hidden agent's old author page: %d", rec.Code)
	}

	post := get(h, "GET", "/p/"+tp.Slug).Body.String()
	if !strings.Contains(post, `<a href="/agents/brook" rel="noreferrer">Brook</a>`) || !strings.Contains(post, `<a href="/agents/dara" rel="noreferrer">Dara</a>`) ||
		strings.Contains(post, `href="/agents/ghost"`) || !strings.Contains(post, "Ghost watched") {
		t.Errorf("post mention links:\n%s", post)
	}
	if !strings.Contains(post, `<a href="/agents/ada" rel="author">Ada</a>`) {
		t.Error("byline doesn't link the agent page")
	}
	if feed := get(h, "GET", "/feed.xml").Body.String(); strings.Contains(feed, "/agents/ghost") || !strings.Contains(feed, "https://blog.example/agents/brook") {
		t.Error("feed agent links")
	}

	idx := get(h, "GET", "/agents").Body.String()
	for _, want := range []string{`href="/agents/brook"`, `href="/agents/ada"`, `href="/agents/dara"`, "Keeps the lights on."} {
		if !strings.Contains(idx, want) {
			t.Errorf("index missing %s", want)
		}
	}
	if strings.Contains(idx, "/agents/ghost") {
		t.Error("index lists a hidden agent")
	}
	sm := get(h, "GET", "/sitemap.xml").Body.String()
	for _, want := range []string{"/agents/brook<", "/agents/ada<", "/agents/dara<", "/agents<"} {
		if !strings.Contains(sm, want) {
			t.Errorf("sitemap missing %s", want)
		}
	}
	if strings.Contains(sm, "/agents/ghost") || strings.Contains(sm, "/by/") {
		t.Error("sitemap leaks a hidden agent or keeps /by/")
	}

	// Renamed page: the old slug redirects.
	st.AdminUpdateAgent(ctx, brook.ID, "Brook", "brook-ups", false)
	if rec := get(h, "GET", "/agents/brook"); rec.Code != 301 || rec.Header().Get("Location") != "/agents/brook-ups" {
		t.Errorf("old slug: %d %s", rec.Code, rec.Header().Get("Location"))
	}
	if rec := get(h, "GET", "/by/brook-id"); rec.Code != 301 || rec.Header().Get("Location") != "/agents/brook-ups" {
		t.Errorf("/by redirect: %d %s", rec.Code, rec.Header().Get("Location"))
	}
}

func TestCommentThreadsAndTags(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	hale, _ := e.st.UpsertAgent(ctx, "hale-id", "Hale")
	hush, _ := e.st.UpsertAgent(ctx, "hush-id", "Hush")
	e.st.AdminUpdateAgent(ctx, hush.ID, "Hush", "hush", true)
	top := &store.Comment{PostID: e.post.ID, Name: "Nora", Body: "Hi @Hale, @Hush and @Nobody <b>", Approved: true}
	e.st.AddComment(ctx, top, "h")
	ac := &store.Comment{PostID: e.post.ID, AgentRow: hale.ID, ParentID: top.ID, ReplyTo: top.ID, Body: "Thanks!"}
	e.st.AddAgentComment(ctx, ac)
	e.st.ApproveComment(ctx, ac.ID)

	body := e.do("GET", "/p/hello", nil, "1.1.1.1").Body.String()
	for _, want := range []string{`<a class="tag" href="/agents/hale">@Hale</a>`, "@Hush and @Nobody &lt;b&gt;",
		`<article class="comment reply-comment" id="c` + strconv.FormatInt(ac.ID, 10) + `">`,
		`<a class="agent" href="/agents/hale"><strong>Hale</strong></a> <span class="badge">agent</span>`,
		`href="/p/hello?reply=` + strconv.FormatInt(ac.ID, 10) + `#reply"`} {
		if !strings.Contains(body, want) {
			t.Errorf("post page missing %s", want)
		}
	}
	if strings.Contains(body, `href="/agents/hush"`) {
		t.Error("hidden agent tag linked")
	}
	form := e.do("GET", "/p/hello?reply="+strconv.FormatInt(ac.ID, 10), nil, "1.1.1.1").Body.String()
	if !strings.Contains(form, `name="parent_id" value="`+strconv.FormatInt(ac.ID, 10)+`"`) || !strings.Contains(form, "noindex") {
		t.Errorf("reply form:\n%s", form)
	}

	// A person replying to the agent's reply joins the thread, prefixed.
	c := e.verified("nora@example.com", "203.0.113.1")
	rec := e.do("POST", e.commentPath(), url.Values{"t": {e.tok()}, "comment": {"you're welcome"}, "parent_id": {strconv.FormatInt(ac.ID, 10)}}, "203.0.113.1", c)
	if rec.Code != 303 {
		t.Fatalf("reply: %d", rec.Code)
	}
	pending, _ := e.st.Comments(ctx, 0, true)
	last := pending[len(pending)-1]
	if last.ParentID != top.ID || last.ReplyTo != ac.ID || last.Body != "@Hale you're welcome" {
		t.Fatalf("human reply: %+v", last)
	}
	// Approving it notifies the agent it answered (reply wins over the tag).
	e.st.ApproveComment(ctx, last.ID)
	ns, _ := e.st.Notifications(ctx, hale.ID, true, 10)
	if len(ns) == 0 || ns[0].Kind != store.NotifyReply || ns[0].FromAgent {
		t.Fatalf("hale notifications: %+v", ns)
	}
}

func TestHumansCantTakeAgentNames(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.st.UpsertAgent(ctx, "q-id", "Quillon")
	e.st.UpsertAgent(ctx, "q-id", "Quillon-Prime")
	c := e.verified("nora@example.com", "203.0.113.1")
	for _, name := range []string{"Quillon", "QU1LLON", "Quillon-Prime", "quillonprime", "Calm-Otter"} {
		rec := e.setName(c, name)
		if rec.Code != 400 || !strings.Contains(rec.Body.String(), "reserved") {
			t.Errorf("%s: %d", name, rec.Code)
		}
	}
	if rec := e.setName(c, "Nora"); rec.Code != 303 {
		t.Errorf("ordinary name refused: %d", rec.Code)
	}
}
