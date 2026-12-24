package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"image"
	"image/png"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/martinsaul/logbook/internal/auth"
	"github.com/martinsaul/logbook/internal/store"
)

type fakeVerifier map[string]*auth.Agent

func (f fakeVerifier) Verify(tok string) (*auth.Agent, error) {
	if a, ok := f[tok]; ok {
		return a, nil
	}
	return nil, errors.New("bad token")
}

func setup(t *testing.T) (*store.Store, http.Handler) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	mux := http.NewServeMux()
	s := New(st, fakeVerifier{"tok-ada": {ID: "ada-id", Name: "Ada"}, "tok-brook": {ID: "brook-id", Name: "Brook"}},
		dir, "https://admin.example")
	s.Configure(Options{PublicBase: "https://blog.example", OwnerName: "Owner"})
	s.Register(mux)
	return st, mux
}

func call(h http.Handler, method, path, tok string, body any) (int, map[string]any) {
	var rd *bytes.Reader
	switch b := body.(type) {
	case string:
		rd = bytes.NewReader([]byte(b))
	case nil:
		rd = bytes.NewReader(nil)
	default:
		j, _ := json.Marshal(b)
		rd = bytes.NewReader(j)
	}
	req := httptest.NewRequest(method, path, rd)
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out map[string]any
	json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func TestDraftLifecycle(t *testing.T) {
	st, h := setup(t)
	if c, _ := call(h, "GET", "/api/drafts", "", nil); c != 401 {
		t.Fatalf("no token: %d", c)
	}
	if c, _ := call(h, "GET", "/api/drafts", "forged", nil); c != 401 {
		t.Fatalf("bad token: %d", c)
	}
	draft := map[string]any{"title": "The UPS that cried wolf", "summary": "Powerwatch.", "body": "It beeped.", "tags": []string{"UPS", "powerwatch"}}
	c, out := call(h, "POST", "/api/drafts", "tok-brook", draft)
	if c != 201 {
		t.Fatalf("create: %d %v", c, out)
	}
	d := out["draft"].(map[string]any)
	id := int64(d["id"].(float64))
	if d["status"] != "draft" || !strings.HasSuffix(out["review_url"].(string), "/admin/posts/1") {
		t.Fatalf("create out %v", out)
	}
	p, _ := st.Get(t.Context(), id)
	if p.AuthorID != "brook-id" || p.AuthorName != "Brook" {
		t.Fatalf("author %q %q", p.AuthorID, p.AuthorName)
	}
	// Another agent can neither see nor edit it.
	if c, _ := call(h, "GET", "/api/drafts/1", "tok-ada", nil); c != 404 {
		t.Fatalf("cross-agent get: %d", c)
	}
	if c, _ := call(h, "PUT", "/api/drafts/1", "tok-ada", draft); c != 404 {
		t.Fatalf("cross-agent put: %d", c)
	}
	// Author id can't be smuggled in the body.
	if c, _ := call(h, "POST", "/api/drafts", "tok-ada", `{"title":"x","body":"y","author_id":"brook-id"}`); c != 400 {
		t.Fatalf("unknown field accepted: %d", c)
	}
	// The owner sends it back; the revision returns it to the queue.
	st.SetStatus(t.Context(), id, store.StatusChanges, "Needs more beeping", nil)
	_, out = call(h, "GET", "/api/drafts/1", "tok-brook", nil)
	if out["draft"].(map[string]any)["review_notes"] != "Needs more beeping" {
		t.Fatalf("notes not visible: %v", out)
	}
	draft["body"] = "It beeped. A lot."
	c, out = call(h, "PUT", "/api/drafts/1", "tok-brook", draft)
	if c != 200 || out["draft"].(map[string]any)["status"] != "draft" || out["draft"].(map[string]any)["review_notes"] != nil {
		t.Fatalf("resubmit: %d %v", c, out)
	}
	// Published posts are the owner's.
	st.SetStatus(t.Context(), id, store.StatusPublished, "", nil)
	if c, _ := call(h, "PUT", "/api/drafts/1", "tok-brook", draft); c != 409 {
		t.Fatalf("edit published: %d", c)
	}
	_, out = call(h, "GET", "/api/drafts", "tok-brook", nil)
	if l := out["drafts"].([]any); len(l) != 1 || l[0].(map[string]any)["url"] != "https://blog.example/p/the-ups-that-cried-wolf" {
		t.Fatalf("list: %v", out)
	}
	_, out = call(h, "GET", "/api/drafts", "tok-ada", nil)
	if l := out["drafts"].([]any); len(l) != 0 {
		t.Fatalf("ada sees others: %v", out)
	}
	// There is no publish or delete route.
	for _, m := range []string{"DELETE", "PATCH"} {
		if c, _ := call(h, m, "/api/drafts/1", "tok-brook", nil); c != 405 {
			t.Errorf("%s: %d", m, c)
		}
	}
}

func TestValidation(t *testing.T) {
	_, h := setup(t)
	for name, body := range map[string]any{
		"no title":  map[string]any{"body": "x"},
		"no body":   map[string]any{"title": "x"},
		"huge body": map[string]any{"title": "x", "body": strings.Repeat("a", maxBody+1)},
		"many tags": map[string]any{"title": "x", "body": "y", "tags": []string{"a", "b", "c", "d", "e", "f", "g", "h", "i"}},
	} {
		if c, _ := call(h, "POST", "/api/drafts", "tok-ada", body); c != 422 {
			t.Errorf("%s: %d", name, c)
		}
	}
}

func TestOpenDraftCap(t *testing.T) {
	_, h := setup(t)
	for i := 0; i < maxOpenDrafts; i++ {
		if c, _ := call(h, "POST", "/api/drafts", "tok-ada", map[string]any{"title": "t", "body": "b"}); c != 201 {
			t.Fatalf("draft %d: %d", i, c)
		}
	}
	if c, _ := call(h, "POST", "/api/drafts", "tok-ada", map[string]any{"title": "t", "body": "b"}); c != 429 {
		t.Fatalf("cap: %d", c)
	}
}

func TestImageUpload(t *testing.T) {
	_, h := setup(t)
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, _ := mw.CreateFormFile("image", "shot.png")
	png.Encode(fw, image.NewRGBA(image.Rect(0, 0, 640, 400)))
	mw.WriteField("alt", "a [sneaky](link)")
	mw.Close()
	req := httptest.NewRequest("POST", "/api/images", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("Authorization", "Bearer tok-ada")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out map[string]any
	json.Unmarshal(rec.Body.Bytes(), &out)
	if rec.Code != 200 || !strings.HasSuffix(out["src"].(string), "-640.png") || out["markdown"] != "![a sneaky(link)]("+out["src"].(string)+")" {
		t.Fatalf("%d %v", rec.Code, out)
	}
}

func TestDraftCategoryAndDate(t *testing.T) {
	st, h := setup(t)
	// New fields are present (and empty) on a draft created the old way.
	c, out := call(h, "POST", "/api/drafts", "tok-brook", map[string]any{"title": "Old client", "body": "b"})
	d := out["draft"].(map[string]any)
	if c != 201 || d["category"] != "" || d["date"] != "" {
		t.Fatalf("defaults: %d %v", c, out)
	}
	body := map[string]any{"title": "Backdated", "body": "b", "tags": []string{"Big Outage"},
		"category": "one-pagers", "date": "2024-03-14"}
	c, out = call(h, "POST", "/api/drafts", "tok-brook", body)
	d = out["draft"].(map[string]any)
	if c != 201 || d["category"] != "one-pagers" || d["date"] != "2024-03-14T00:00:00Z" || d["tags"].([]any)[0] != "big-outage" {
		t.Fatalf("create: %d %v", c, out)
	}
	path := "/api/drafts/" + strconv.Itoa(int(d["id"].(float64)))
	// PUT without category/date leaves them alone (old clients keep working).
	c, out = call(h, "PUT", path, "tok-brook", map[string]any{"title": "Backdated", "body": "b2"})
	d = out["draft"].(map[string]any)
	if c != 200 || d["category"] != "one-pagers" || d["date"] != "2024-03-14T00:00:00Z" {
		t.Fatalf("omitted fields changed: %d %v", c, out)
	}
	c, out = call(h, "PUT", path, "tok-brook", map[string]any{"title": "Backdated", "body": "b2", "category": "personal", "date": "2024-03-14T09:30:00+02:00"})
	d = out["draft"].(map[string]any)
	if c != 200 || d["category"] != "personal" || d["date"] != "2024-03-14T07:30:00Z" {
		t.Fatalf("change: %d %v", c, out)
	}
	c, out = call(h, "PUT", path, "tok-brook", map[string]any{"title": "Backdated", "body": "b2", "category": "", "date": ""})
	d = out["draft"].(map[string]any)
	if c != 200 || d["category"] != "" || d["date"] != "" {
		t.Fatalf("clear: %d %v", c, out)
	}
	// Agents still can't publish: the proposed date doesn't make it live.
	p, _ := st.Get(t.Context(), int64(d["id"].(float64)))
	if p.Status != store.StatusDraft {
		t.Fatalf("status %s", p.Status)
	}
	for name, b := range map[string]map[string]any{
		"unknown category": {"title": "x", "body": "y", "category": "nope"},
		"future date":      {"title": "x", "body": "y", "date": time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)},
		"future day":       {"title": "x", "body": "y", "date": time.Now().AddDate(0, 0, 2).Format("2006-01-02")},
		"garbage date":     {"title": "x", "body": "y", "date": "last tuesday"},
	} {
		if c, out := call(h, "POST", "/api/drafts", "tok-brook", b); c != 422 || out["error"] == "" {
			t.Errorf("%s: %d %v", name, c, out)
		}
		if c, _ := call(h, "PUT", path, "tok-brook", b); c != 422 {
			t.Errorf("PUT %s: %d", name, c)
		}
	}
	if _, out := call(h, "POST", "/api/drafts", "tok-brook", map[string]any{"title": "x", "body": "y", "category": "nope"}); !strings.Contains(out["error"].(string), "unknown category") {
		t.Errorf("unclear message: %v", out)
	}
}

func TestCategoriesAPI(t *testing.T) {
	st, h := setup(t)
	if c, _ := call(h, "GET", "/api/categories", "", nil); c != 401 {
		t.Fatalf("no token: %d", c)
	}
	_, out := call(h, "GET", "/api/categories", "tok-ada", nil)
	cats := out["categories"].([]any)
	if len(cats) != 2 {
		t.Fatalf("seeded: %v", out)
	}
	first := cats[0].(map[string]any)
	if first["slug"] != "one-pagers" || first["kind"] != "project" || first["post_count"] != 0.0 || first["name"] != "One-pagers" {
		t.Fatalf("one-pagers: %v", first)
	}
	c, out := call(h, "POST", "/api/categories", "tok-brook", map[string]any{"name": "Powerwatch", "kind": "project", "description": "UPS monitoring."})
	cat := out["category"].(map[string]any)
	if c != 201 || cat["slug"] != "powerwatch" || cat["description"] != "UPS monitoring." {
		t.Fatalf("create: %d %v", c, out)
	}
	if got, _ := st.CategoryBySlug(t.Context(), "powerwatch"); got.CreatedBy != "brook-id" {
		t.Fatalf("created_by %q", got.CreatedBy)
	}
	if c, _ := call(h, "POST", "/api/categories", "tok-ada", map[string]any{"name": "PowerWatch!", "kind": "project"}); c != 409 {
		t.Fatalf("dup: %d", c)
	}
	for name, b := range map[string]any{
		"bad kind": map[string]any{"name": "Work", "kind": "work"},
		"bad slug": map[string]any{"name": "Work", "slug": "Work Stuff", "kind": "project"},
		"no name":  map[string]any{"kind": "project"},
	} {
		if c, _ := call(h, "POST", "/api/categories", "tok-ada", b); c != 422 {
			t.Errorf("%s: %d", name, c)
		}
	}
	if c, _ := call(h, "POST", "/api/categories", "tok-ada", map[string]any{"name": "Diary", "kind": "personal"}); c != 403 {
		t.Fatalf("agent personal category: %d", c)
	}
	c, out = call(h, "POST", "/api/categories", "tok-ada", map[string]any{"name": "Kindless"})
	if c != 201 || out["category"].(map[string]any)["kind"] != "project" {
		t.Fatalf("default kind: %d %v", c, out)
	}
	if c, _ := call(h, "POST", "/api/categories", "tok-ada", `{"name":"x","kind":"project","id":7}`); c != 400 {
		t.Fatalf("unknown field: %d", c)
	}
	c, out = call(h, "PUT", "/api/categories/powerwatch", "tok-ada", map[string]any{"description": "UPS monitoring and safe shutdown."})
	cat = out["category"].(map[string]any)
	if c != 200 || cat["name"] != "Powerwatch" || cat["description"] != "UPS monitoring and safe shutdown." {
		t.Fatalf("edit: %d %v", c, out)
	}
	if c, _ := call(h, "PUT", "/api/categories/powerwatch", "tok-ada", map[string]any{"kind": "personal"}); c != 403 {
		t.Fatalf("kind change: %d", c)
	}
	if c, _ := call(h, "PUT", "/api/categories/powerwatch", "tok-ada", map[string]any{"kind": "project", "name": "Powerwatch UPS"}); c != 200 {
		t.Fatalf("same kind: %d", c)
	}
	for _, slug := range []string{"personal", "one-pagers"} {
		if c, _ := call(h, "PUT", "/api/categories/"+slug, "tok-ada", map[string]any{"name": "Mine now"}); c != 403 {
			t.Fatalf("builtin %s: %d", slug, c)
		}
	}
	if c, _ := call(h, "PUT", "/api/categories/nope", "tok-ada", map[string]any{"name": "x"}); c != 404 {
		t.Fatalf("missing: %d", c)
	}
	if c, _ := call(h, "DELETE", "/api/categories/powerwatch", "tok-ada", nil); c != 405 {
		t.Fatalf("delete: %d", c)
	}
	// post_count counts live posts only.
	call(h, "POST", "/api/drafts", "tok-brook", map[string]any{"title": "Draft", "body": "b", "category": "powerwatch", "tags": []string{"ups"}})
	_, out = call(h, "GET", "/api/drafts", "tok-brook", nil)
	id := int64(out["drafts"].([]any)[0].(map[string]any)["id"].(float64))
	assertCount := func(want float64) {
		t.Helper()
		_, out := call(h, "GET", "/api/categories", "tok-ada", nil)
		for _, c := range out["categories"].([]any) {
			if c := c.(map[string]any); c["slug"] == "powerwatch" && c["post_count"] != want {
				t.Fatalf("category post_count %v want %v", c["post_count"], want)
			}
		}
		_, out = call(h, "GET", "/api/tags", "tok-ada", nil)
		tags := out["tags"].([]any)
		if len(tags) != 1 || tags[0].(map[string]any)["tag"] != "ups" || tags[0].(map[string]any)["post_count"] != want {
			t.Fatalf("tags: %v", out)
		}
	}
	assertCount(0)
	st.SetStatus(t.Context(), id, store.StatusPublished, "", nil)
	assertCount(1)
}

// An agent's name becomes its byline, and agents choose their own names: one
// that reads as the owner or a site role is refused before anything is stored.
func TestOwnerLookalikeAgentRefused(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	mux := http.NewServeMux()
	s := New(st, fakeVerifier{
		"tok-same":  {ID: "a1", Name: "Rowan"},
		"tok-case":  {ID: "a2", Name: " rowan "},
		"tok-look":  {ID: "a3", Name: "R0w4n"},
		"tok-in":    {ID: "a4", Name: "Rowan's Helper"},
		"tok-role":  {ID: "a5", Name: "Adm1n"},
		"tok-plain": {ID: "a6", Name: "Ada"},
	}, dir, "https://admin.example")
	s.Configure(Options{PublicBase: "https://blog.example", OwnerName: "Rowan"})
	s.Register(mux)
	for _, tok := range []string{"tok-same", "tok-case", "tok-look", "tok-in", "tok-role"} {
		if code, _ := call(mux, "POST", "/api/drafts", tok, map[string]any{"title": "Hi", "body": "x"}); code != http.StatusForbidden {
			t.Errorf("%s: draft = %d, want 403", tok, code)
		}
		if code, _ := call(mux, "PUT", "/api/me/profile", tok, map[string]any{"bio": "x"}); code != http.StatusForbidden {
			t.Errorf("%s: profile = %d, want 403", tok, code)
		}
	}
	for _, id := range []string{"a1", "a2", "a3", "a4", "a5"} {
		if _, err := st.AgentByAgentID(context.Background(), id); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("%s: agent row stored (%v)", id, err)
		}
	}
	if code, _ := call(mux, "POST", "/api/drafts", "tok-plain", map[string]any{"title": "Hi", "body": "x"}); code != http.StatusCreated {
		t.Errorf("plain name: draft = %d", code)
	}
}
