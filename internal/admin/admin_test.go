package admin

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/martinsaul/logbook/internal/auth"
	"github.com/martinsaul/logbook/internal/store"
)

type client struct {
	h      http.Handler
	cookie *http.Cookie
	csrf   string
}

func setup(t *testing.T) (*store.Store, *client) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	s := New(st, nil, dir, nil)
	rec := httptest.NewRecorder()
	s.sessions.Create(rec, auth.Identity{Provider: "test", Subject: "owner-sub"})
	c := &client{h: s.Handler(), cookie: rec.Result().Cookies()[0]}
	req := httptest.NewRequest("GET", "/", nil)
	req.AddCookie(c.cookie)
	_, c.csrf, _ = s.sessions.Get(req)
	return st, c
}

func (c *client) do(method, path string, form url.Values) *httptest.ResponseRecorder {
	var req *http.Request
	if form != nil {
		form.Set("csrf", c.csrf)
		req = httptest.NewRequest(method, path, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else {
		req = httptest.NewRequest(method, path, nil)
	}
	req.AddCookie(c.cookie)
	rec := httptest.NewRecorder()
	c.h.ServeHTTP(rec, req)
	return rec
}

func TestPublishRequiresCategoryAndBackdates(t *testing.T) {
	st, c := setup(t)
	ctx := context.Background()
	p := &store.Post{Title: "Agent post", Body: "x", AuthorID: "brook-id", AuthorName: "Brook"}
	proposed := time.Date(2023, 5, 1, 12, 0, 0, 0, time.UTC)
	p.PublishedAt = &proposed
	if err := st.Create(ctx, p); err != nil {
		t.Fatal(err)
	}
	path := "/admin/posts/" + strconv.FormatInt(p.ID, 10)
	edit := c.do("GET", path, nil)
	if edit.Code != 200 || !strings.Contains(edit.Body.String(), proposed.Local().Format(dateLayout)) ||
		!strings.Contains(edit.Body.String(), "One-pagers") {
		t.Fatalf("editor should show proposed date and categories: %d", edit.Code)
	}
	form := url.Values{"title": {"Agent post"}, "body": {"x"}, "action": {"publish"},
		"published_at": {proposed.Local().Format(dateLayout)}}
	rec := c.do("POST", path, form)
	if rec.Code != 400 || !strings.Contains(rec.Body.String(), "Pick a category") {
		t.Fatalf("publish without category: %d", rec.Code)
	}
	if got, _ := st.Get(ctx, p.ID); got.Status != store.StatusDraft {
		t.Fatal("published without a category")
	}
	one, _ := st.CategoryBySlug(ctx, store.CategoryOnePagers)
	form.Set("category", strconv.FormatInt(one.ID, 10))
	if rec := c.do("POST", path, form); rec.Code != 303 {
		t.Fatalf("publish: %d %s", rec.Code, rec.Body)
	}
	got, _ := st.Get(ctx, p.ID)
	if got.Status != store.StatusPublished || got.Category == nil || got.Category.Slug != "one-pagers" ||
		got.PublishedAt.Unix() != proposed.Unix() {
		t.Fatalf("after publish: %s %+v %v", got.Status, got.Category, got.PublishedAt)
	}
	// The owner re-dates a live post; an empty field keeps the date; clearing the category is refused.
	redate := time.Date(2021, 1, 2, 3, 4, 0, 0, time.Local)
	form = url.Values{"title": {"Agent post"}, "body": {"x"}, "action": {"save"}, "category": {strconv.FormatInt(one.ID, 10)},
		"published_at": {redate.Format(dateLayout)}}
	c.do("POST", path, form)
	if got, _ := st.Get(ctx, p.ID); got.PublishedAt.Unix() != redate.Unix() {
		t.Fatalf("redate: %v", got.PublishedAt)
	}
	form.Set("published_at", "")
	c.do("POST", path, form)
	if got, _ := st.Get(ctx, p.ID); got.PublishedAt == nil || got.PublishedAt.Unix() != redate.Unix() {
		t.Fatalf("empty field should keep a live post's date: %v", got.PublishedAt)
	}
	form.Set("category", "")
	if rec := c.do("POST", path, form); rec.Code != 400 {
		t.Fatalf("clearing a live post's category: %d", rec.Code)
	}
	// A new post published with an empty date is dated now.
	form = url.Values{"title": {"Mine"}, "body": {"y"}, "action": {"save"}}
	rec = c.do("POST", "/admin/posts", form)
	id := strings.TrimPrefix(strings.Split(rec.Header().Get("Location"), "?")[0], "/admin/posts/")
	personal, _ := st.CategoryBySlug(ctx, store.CategoryPersonal)
	form = url.Values{"title": {"Mine"}, "body": {"y"}, "action": {"publish"}, "category": {strconv.FormatInt(personal.ID, 10)}}
	c.do("POST", "/admin/posts/"+id, form)
	n, _ := strconv.ParseInt(id, 10, 64)
	if got, _ := st.Get(ctx, n); got.PublishedAt == nil || time.Since(*got.PublishedAt) > time.Minute {
		t.Fatalf("empty date should mean now: %v", got.PublishedAt)
	}
}

func TestCategoryAndTagPages(t *testing.T) {
	st, c := setup(t)
	ctx := context.Background()
	if rec := c.do("POST", "/admin/categories", url.Values{"name": {"Garden"}, "kind": {"project"}, "description": {"APK deploys"}}); rec.Code != 303 {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	if rec := c.do("POST", "/admin/categories", url.Values{"name": {"Garden"}, "kind": {"project"}}); rec.Code != 400 {
		t.Fatalf("dup: %d", rec.Code)
	}
	sig, err := st.CategoryBySlug(ctx, "garden")
	if err != nil || sig.CreatedBy != store.OwnerID {
		t.Fatalf("%v %+v", err, sig)
	}
	cp := "/admin/categories/" + strconv.FormatInt(sig.ID, 10)
	c.do("POST", cp, url.Values{"action": {"save"}, "name": {"Garden"}, "kind": {"personal"}, "description": {"d"}})
	if got, _ := st.CategoryBySlug(ctx, "garden"); got.Kind != store.KindPersonal {
		t.Fatalf("kind edit: %s", got.Kind)
	}
	p := &store.Post{Title: "P", Body: "x", AuthorID: "m", AuthorName: "M", CategoryID: sig.ID, Tags: []string{"apk", "android"}}
	st.Create(ctx, p)
	if rec := c.do("POST", cp, url.Values{"action": {"delete"}}); rec.Code != 400 {
		t.Fatalf("delete non-empty: %d", rec.Code)
	}
	personal, _ := st.CategoryBySlug(ctx, store.CategoryPersonal)
	if rec := c.do("POST", "/admin/categories/"+strconv.FormatInt(personal.ID, 10), url.Values{"action": {"delete"}}); rec.Code != 400 {
		t.Fatalf("delete builtin: %d", rec.Code)
	}
	if rec := c.do("GET", "/admin/categories", nil); rec.Code != 200 || !strings.Contains(rec.Body.String(), "Garden") {
		t.Fatalf("list: %d", rec.Code)
	}
	if rec := c.do("GET", "/admin/tags", nil); rec.Code != 200 || !strings.Contains(rec.Body.String(), "#android") {
		t.Fatalf("tags page: %d", rec.Code)
	}
	if rec := c.do("POST", "/admin/tags", url.Values{"action": {"merge"}, "tag": {"apk"}, "to": {"brand-new"}}); rec.Code != 400 {
		t.Fatalf("merge into missing: %d", rec.Code)
	}
	if rec := c.do("POST", "/admin/tags", url.Values{"action": {"merge"}, "tag": {"apk"}, "to": {"Android"}}); rec.Code != 303 {
		t.Fatalf("merge: %d", rec.Code)
	}
	c.do("POST", "/admin/tags", url.Values{"action": {"rename"}, "tag": {"android"}, "to": {"Garden APK"}})
	if got, _ := st.Get(ctx, p.ID); len(got.Tags) != 1 || got.Tags[0] != "garden-apk" {
		t.Fatalf("tags after merge+rename: %q", got.Tags)
	}
	c.do("POST", "/admin/tags", url.Values{"action": {"delete"}, "tag": {"garden-apk"}})
	if got, _ := st.Get(ctx, p.ID); len(got.Tags) != 0 {
		t.Fatalf("delete: %q", got.Tags)
	}
	if rec := c.do("GET", "/admin/", nil); rec.Code != 200 || !strings.Contains(rec.Body.String(), "Garden") || !strings.Contains(rec.Body.String(), "</html>") {
		t.Fatalf("dashboard should render with category names: %d", rec.Code)
	}
	// CSRF still guards the new forms.
	req := httptest.NewRequest("POST", "/admin/categories", strings.NewReader("name=x&kind=project"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(c.cookie)
	rec := httptest.NewRecorder()
	c.h.ServeHTTP(rec, req)
	if rec.Code != 403 {
		t.Fatalf("no csrf: %d", rec.Code)
	}
}

func TestCommentersAndSubscribers(t *testing.T) {
	st, c := setup(t)
	ctx := context.Background()
	p := &store.Post{Title: "P", Body: "x", AuthorID: "a", AuthorName: "A"}
	st.Create(ctx, p)
	now := time.Now()
	v := &store.Verification{ID: "v1", Email: "nora@example.com", PostID: p.ID, Body: "hello admin", CodeHash: "c",
		LinkHash: "l", IPHash: "i", CreatedAt: now, ExpiresAt: now.Add(time.Minute)}
	if err := st.CreateVerification(ctx, v); err != nil {
		t.Fatal(err)
	}
	res, err := st.CompleteVerification(ctx, "v1", now, func(string) string { return "ab12cd34ef56ab12cd34ef56ab12cd34" }, "sess", time.Hour, 5)
	if err != nil {
		t.Fatal(err)
	}
	id := strconv.FormatInt(res.Commenter.ID, 10)

	queue := c.do("GET", "/admin/comments", nil).Body.String()
	if !strings.Contains(queue, res.Commenter.Base()) || !strings.Contains(queue, "ab12cd34ef") || !strings.Contains(queue, "Trust commenter") {
		t.Fatalf("queue lacks commenter details:\n%s", queue)
	}
	list := c.do("GET", "/admin/commenters", nil).Body.String()
	if !strings.Contains(list, "ab12cd34ef") || !strings.Contains(list, "<td>1</td>") {
		t.Fatalf("commenters page:\n%s", list)
	}
	for _, step := range []struct{ action, check string }{{"trust", "trusted"}, {"block", "blocked"}} {
		if rec := c.do("POST", "/admin/commenters/"+id, url.Values{"action": {step.action}}); rec.Code != 303 {
			t.Fatalf("%s: %d", step.action, rec.Code)
		}
	}
	got, _ := st.Commenter(ctx, res.Commenter.ID)
	if !got.Trusted || !got.Blocked {
		t.Fatalf("flags: %+v", got)
	}
	c.do("POST", "/admin/commenters/"+id, url.Values{"action": {"untrust"}})
	c.do("POST", "/admin/commenters/"+id, url.Values{"action": {"unblock"}})
	if got, _ := st.Commenter(ctx, res.Commenter.ID); got.Trusted || got.Blocked {
		t.Fatalf("flags after undo: %+v", got)
	}
	// No CSRF token, no change.
	req := httptest.NewRequest("POST", "/admin/commenters/"+id, strings.NewReader("action=block"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(c.cookie)
	rec := httptest.NewRecorder()
	c.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("csrf: %d", rec.Code)
	}

	// Subscribers: count on the dashboard, remove from the list.
	sid, _, _ := st.AddSubscriber(ctx, []byte("ciphertext"), "dedupe", "conf", now)
	st.ConfirmSubscriber(ctx, "conf", now)
	if dash := c.do("GET", "/admin/", nil).Body.String(); !strings.Contains(dash, "Subscribers: 1") {
		t.Fatalf("dashboard count:\n%s", dash)
	}
	if page := c.do("GET", "/admin/subscribers", nil).Body.String(); !strings.Contains(page, "key not loaded") {
		t.Fatalf("subscribers page:\n%s", page)
	}
	if rec := c.do("POST", "/admin/subscribers/"+strconv.FormatInt(sid, 10), url.Values{"action": {"remove"}}); rec.Code != 303 {
		t.Fatalf("remove: %d", rec.Code)
	}
	if a, p, _ := st.SubscriberCounts(ctx); a+p != 0 {
		t.Fatal("subscriber not removed")
	}
}

func TestOptionsOwnerSourceAndCSP(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	s := New(st, nil, dir, nil)
	s.Configure(Options{OwnerName: "Rosalind", SignInOrigin: "https://auth.example", SourceURL: "https://code.example/fork"})
	rec := httptest.NewRecorder()
	s.sessions.Create(rec, auth.Identity{Provider: "test", Subject: "owner-sub"})
	c := &client{h: s.Handler(), cookie: rec.Result().Cookies()[0]}
	req := httptest.NewRequest("GET", "/", nil)
	req.AddCookie(c.cookie)
	_, c.csrf, _ = s.sessions.Get(req)

	r := c.do("GET", "/admin/", nil)
	if !strings.Contains(r.Body.String(), `<a href="https://code.example/fork" rel="noopener">Source (AGPL-3.0)</a>`) {
		t.Error("admin footer lacks the source link")
	}
	if csp := r.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "form-action 'self' https://auth.example;") {
		t.Errorf("csp %q", csp)
	}
	if r := c.do("GET", "/admin/analytics", nil); !strings.Contains(r.Body.String(), "Source (AGPL-3.0)") {
		t.Error("analytics footer lacks the source link")
	}
	// The owner's new post is stored under the fixed owner id with the configured name.
	c.do("POST", "/admin/posts", url.Values{"title": {"Mine"}, "body": {"x"}})
	all, _ := st.All(context.Background())
	if len(all) != 1 || all[0].AuthorID != store.OwnerID || all[0].AuthorName != "Rosalind" {
		t.Fatalf("owner post %+v", all)
	}
}
