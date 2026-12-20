package public

import (
	"bytes"
	"context"
	"image"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/martinsaul/logbook/internal/store"
)

func TestSiteIdentityAndSourceLink(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	ctx := context.Background()
	p := &store.Post{Title: "Edited", Body: "x", AuthorID: "a1", AuthorName: "Ada"}
	st.Create(ctx, p)
	p.Body = "y"
	st.UpdateContent(ctx, p, store.OwnerID)
	at := time.Now().Add(-time.Hour)
	st.SetStatus(ctx, p.ID, store.StatusPublished, "", &at)

	h := New(Config{Title: "Field Log", Tagline: "Notes from the bench.", OwnerName: "Rosalind",
		SourceURL: "https://code.example/fork", BaseURL: "https://blog.example", ImgDir: dir,
		Secret: []byte("0123456789abcdef0123456789abcdef")}, st).Handler()
	body := get(h, "GET", "/").Body.String()
	for _, want := range []string{"Field Log", "Notes from the bench.", `<a href="https://code.example/fork" rel="noopener">Source (AGPL-3.0)</a>`, "edited by Rosalind"} {
		if !strings.Contains(body, want) {
			t.Errorf("index lacks %q", want)
		}
	}
	// No source URL configured: no link.
	h = New(Config{Title: "Logbook", BaseURL: "https://blog.example", ImgDir: dir, Secret: []byte("0123456789abcdef0123456789abcdef")}, st).Handler()
	if body := get(h, "GET", "/").Body.String(); strings.Contains(body, "Source (AGPL-3.0)") || !strings.Contains(body, "edited by Owner") {
		t.Error("defaults: unexpected source link or owner name")
	}
}

func TestCustomSocialCard(t *testing.T) {
	_, h := setup(t)
	if body := get(h, "GET", "/").Body.String(); !strings.Contains(body, "/static/og-default.png") {
		t.Fatal("built-in card not used by default")
	}

	dir := t.TempDir()
	var buf bytes.Buffer
	png.Encode(&buf, image.NewRGBA(image.Rect(0, 0, 600, 315)))
	card := filepath.Join(dir, "card.png")
	os.WriteFile(card, buf.Bytes(), 0o600)
	st, err := store.Open(filepath.Join(dir, "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	h = New(Config{Title: "Logbook", BaseURL: "https://blog.example", ImgDir: dir, CardFile: card,
		Secret: []byte("0123456789abcdef0123456789abcdef")}, st).Handler()
	body := get(h, "GET", "/").Body.String()
	if !strings.Contains(body, `og:image" content="https://blog.example/og-card.png?v=`) || !strings.Contains(body, `og:image:width" content="600"`) {
		t.Fatalf("custom card not in meta:\n%s", body)
	}
	if r := get(h, "GET", "/og-card.png"); r.Code != 200 || r.Header().Get("Content-Type") != "image/png" || !bytes.Equal(r.Body.Bytes(), buf.Bytes()) {
		t.Fatalf("custom card served %d %q", r.Code, r.Header().Get("Content-Type"))
	}

	// A broken card file falls back to the built-in one.
	bad := filepath.Join(dir, "bad.png")
	os.WriteFile(bad, []byte("not a png"), 0o600)
	h = New(Config{Title: "Logbook", BaseURL: "https://blog.example", ImgDir: dir, CardFile: bad,
		Secret: []byte("0123456789abcdef0123456789abcdef")}, st).Handler()
	if body := get(h, "GET", "/").Body.String(); !strings.Contains(body, "/static/og-default.png") {
		t.Fatal("bad card didn't fall back")
	}
}
