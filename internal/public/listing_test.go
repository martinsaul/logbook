package public

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/martinsaul/logbook/internal/store"
)

// TestListingReadsInPlace: the newest post is shown whole, the rest open in
// place from a <details>, each keeps its permalink, and there's no script.
func TestListingReadsInPlace(t *testing.T) {
	st, h := setup(t)
	ctx := context.Background()
	var posts []*store.Post
	base := time.Now().Add(-time.Hour)
	for i := range pageSize + 2 {
		at := base.Add(time.Duration(i) * time.Minute)
		p := &store.Post{Title: fmt.Sprintf("Entry %02d", i), Summary: fmt.Sprintf("Summary %02d.", i),
			Body: fmt.Sprintf("Body text %02d.\n\n![pic](/img/0123456789abcdef-960.jpg)", i), Tags: []string{"notes"},
			AuthorID: "a1", AuthorName: "Ada"}
		if err := st.Create(ctx, p); err != nil {
			t.Fatal(err)
		}
		if err := st.SetStatus(ctx, p.ID, store.StatusPublished, "", &at); err != nil {
			t.Fatal(err)
		}
		posts = append(posts, p)
	}
	newest, second := posts[len(posts)-1], posts[len(posts)-2]
	c := &store.Comment{PostID: second.ID, Name: "Reader", Body: "Nice."}
	if err := st.AddComment(ctx, c, "h"); err != nil {
		t.Fatal(err)
	}
	if err := st.ApproveComment(ctx, c.ID); err != nil {
		t.Fatal(err)
	}

	for _, path := range []string{"/", "/tag/notes"} {
		rec := get(h, "GET", path)
		body := rec.Body.String()
		if rec.Code != 200 {
			t.Fatalf("%s: %d", path, rec.Code)
		}
		// The lead: whole body, outside any <details>, with its permalink.
		lead, rest, ok := strings.Cut(body, `<details`)
		if !ok || !strings.Contains(lead, `<article class="post lead">`) || !strings.Contains(lead, "Body text 11.") ||
			!strings.Contains(lead, `<h2><a href="/p/`+newest.Slug+`">Entry 11</a></h2>`) {
			t.Fatalf("%s: lead post not shown whole:\n%s", path, body)
		}
		if strings.Contains(lead, `loading="lazy"`) {
			t.Errorf("%s: the lead's first image should load eagerly", path)
		}
		// The rest: each body inside its own <details>, image lazy, links kept.
		if n := strings.Count(body, `<details class="expand">`); n != pageSize-1 {
			t.Errorf("%s: %d collapsed posts, want %d", path, n, pageSize-1)
		}
		for i := pageSize; i >= 2; i-- {
			if !strings.Contains(rest, fmt.Sprintf("Body text %02d.", i)) {
				t.Errorf("%s: body %02d not inside a <details>", path, i)
			}
		}
		if strings.Contains(body, "Body text 01.") {
			t.Errorf("%s: page 1 shows a page-2 post", path)
		}
		if strings.Count(rest, `<img loading="lazy"`) != pageSize-1 {
			t.Errorf("%s: collapsed images should all be lazy", path)
		}
		for _, want := range []string{`<h2><a href="/p/` + second.Slug + `">Entry 10</a></h2>`,
			`<a href="/p/` + second.Slug + `">Permalink</a>`, `<a href="/p/` + second.Slug + `#comments">Comments (1)</a>`,
			`<a href="/p/` + posts[9].Slug + `#comments">Discuss</a>`, `<summary>`, `rel="next"`} {
			if !strings.Contains(body, want) {
				t.Errorf("%s: missing %s", path, want)
			}
		}
		if strings.Count(body, "<script") != strings.Count(body, `<script type="application/ld+json">`) {
			t.Errorf("%s: public listing has a script", path)
		}
		if csp := rec.Header().Get("Content-Security-Policy"); strings.Contains(csp, "script-src") {
			t.Errorf("%s: CSP allows scripts: %s", path, csp)
		}
	}

	// Later pages have no lead: every post there is collapsed.
	rec := get(h, "GET", "/?page=2")
	body := rec.Body.String()
	if rec.Code != 200 || strings.Contains(body, `class="post lead"`) || strings.Count(body, `<details class="expand">`) != 2 ||
		!strings.Contains(body, "Body text 00.") || !strings.Contains(body, `rel="prev"`) {
		t.Fatalf("page 2 wrong: %d\n%s", rec.Code, body)
	}
}
