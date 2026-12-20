package newsletter

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/martinsaul/logbook/internal/ident"
	"github.com/martinsaul/logbook/internal/mail"
	"github.com/martinsaul/logbook/internal/store"
)

func setup(t *testing.T) (*store.Store, *ident.SubscriberKeys, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "t.db")
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	sk, _ := ident.NewSubscriberKeys(bytes.Repeat([]byte{3}, 32))
	return st, sk, path
}

func subscribe(t *testing.T, st *store.Store, sk *ident.SubscriberKeys, email string, confirm bool) {
	t.Helper()
	ctx := context.Background()
	norm := ident.NormalizeEmail(email)
	if _, _, err := st.AddSubscriber(ctx, sk.Seal(norm), sk.Dedupe(norm), "c-"+norm, time.Now()); err != nil {
		t.Fatal(err)
	}
	if confirm {
		st.ConfirmSubscriber(ctx, "c-"+norm, time.Now())
	}
}

func drain(t *testing.T, w *Worker) int {
	t.Helper()
	n := 0
	for i := 0; i < 100; i++ {
		ok, err := w.Step(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if !ok {
			return n
		}
		n++
	}
	t.Fatal("queue never drained")
	return n
}

func TestFanOutOnceAndSkipBackdated(t *testing.T) {
	st, sk, path := setup(t)
	ctx := context.Background()
	subscribe(t, st, sk, "nora@example.com", true)
	subscribe(t, st, sk, "bob@example.com", true)
	subscribe(t, st, sk, "pending@example.com", false)
	fake := &mail.Fake{}
	w := &Worker{St: st, Mail: fake, Keys: sk, BaseURL: "https://blog.example", SiteTitle: "Logbook"}

	p := &store.Post{Title: "New thing", Summary: "It is new.", Body: "x", AuthorID: "a", AuthorName: "A"}
	st.Create(ctx, p)
	if drain(t, w) != 0 {
		t.Fatal("draft announced")
	}
	st.SetStatus(ctx, p.ID, store.StatusPublished, "", nil)
	if n := drain(t, w); n != 2 {
		t.Fatalf("sent %d, want 2 (confirmed only)", n)
	}
	got := map[string]mail.Message{}
	for _, m := range fake.Messages() {
		got[m.To] = m
	}
	m, ok := got["nora@example.com"]
	if !ok || got["bob@example.com"].To == "" || len(got) != 2 {
		t.Fatalf("recipients: %v", got)
	}
	if m.Subject != "New thing" || !strings.Contains(m.Text, "It is new.") || !strings.Contains(m.Text, "https://blog.example/p/new-thing") {
		t.Fatalf("message:\n%+v", m)
	}
	if m.Headers["List-Unsubscribe-Post"] != "List-Unsubscribe=One-Click" || !strings.Contains(m.Text, "/unsubscribe?s=") ||
		!strings.Contains(m.Headers["List-Unsubscribe"], "https://blog.example/unsubscribe?s=") {
		t.Fatalf("unsubscribe missing: %+v", m.Headers)
	}

	// Re-saving and re-publishing never sends again.
	p.Body = "edited"
	st.UpdateContent(ctx, p, store.OwnerID)
	st.SetStatus(ctx, p.ID, store.StatusPublished, "", nil)
	st.SetStatus(ctx, p.ID, store.StatusDraft, "", nil)
	st.SetStatus(ctx, p.ID, store.StatusPublished, "", nil)
	if n := drain(t, w); n != 0 {
		t.Fatalf("re-publish sent %d", n)
	}

	// A "restart": reopen the database with a fresh worker. Nothing resent.
	st.Close()
	st2, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	w2 := &Worker{St: st2, Mail: fake, Keys: sk, BaseURL: "https://blog.example", SiteTitle: "Logbook"}
	if n := drain(t, w2); n != 0 {
		t.Fatalf("restart resent %d", n)
	}

	// Backdated publish (a backfill of an old story): silent.
	old := time.Now().Add(-30 * 24 * time.Hour)
	b := &store.Post{Title: "Old story", Body: "x", AuthorID: "a", AuthorName: "A", PublishedAt: &old}
	st2.Create(ctx, b)
	st2.SetStatus(ctx, b.ID, store.StatusPublished, "", nil)
	if n := drain(t, w2); n != 0 {
		t.Fatalf("backdated post sent %d", n)
	}
	if len(fake.Messages()) != 2 {
		t.Fatalf("total %d", len(fake.Messages()))
	}
}

func TestRestartMidFanOut(t *testing.T) {
	st, sk, path := setup(t)
	ctx := context.Background()
	for _, e := range []string{"a@example.com", "b@example.com", "c@example.com"} {
		subscribe(t, st, sk, e, true)
	}
	fake := &mail.Fake{}
	p := &store.Post{Title: "P", Body: "x", AuthorID: "a", AuthorName: "A"}
	st.Create(ctx, p)
	st.SetStatus(ctx, p.ID, store.StatusPublished, "", nil)
	w := &Worker{St: st, Mail: fake, Keys: sk, BaseURL: "https://blog.example", SiteTitle: "Logbook"}
	if ok, err := w.Step(ctx); !ok || err != nil {
		t.Fatalf("first step: %v %v", ok, err)
	}
	st.Close() // "crash" after one send
	st2, _ := store.Open(path)
	defer st2.Close()
	w2 := &Worker{St: st2, Mail: fake, Keys: sk, BaseURL: "https://blog.example", SiteTitle: "Logbook"}
	drain(t, w2)
	seen := map[string]int{}
	for _, m := range fake.Messages() {
		seen[m.To]++
	}
	if len(seen) != 3 || seen["a@example.com"] != 1 || seen["b@example.com"] != 1 || seen["c@example.com"] != 1 {
		t.Fatalf("after restart: %v", seen)
	}
}

func TestRelayDownPausesAndFailuresRetry(t *testing.T) {
	st, sk, _ := setup(t)
	ctx := context.Background()
	subscribe(t, st, sk, "a@example.com", true)
	fake := &mail.Fake{Down: true}
	p := &store.Post{Title: "P", Body: "x", AuthorID: "a", AuthorName: "A"}
	st.Create(ctx, p)
	st.SetStatus(ctx, p.ID, store.StatusPublished, "", nil)
	now := time.Now().Add(time.Second) // at or after send_after (whole seconds)
	w := &Worker{St: st, Mail: fake, Keys: sk, BaseURL: "https://blog.example", SiteTitle: "Logbook", Now: func() time.Time { return now }}
	if n := drain(t, w); n != 0 {
		t.Fatal("sent while relay down")
	}
	fake.Down, fake.Err = false, errors.New("421 try later")
	if n := drain(t, w); n != 1 {
		t.Fatalf("attempt: %d", n)
	}
	fake.Err = nil
	if n := drain(t, w); n != 0 {
		t.Fatal("retried immediately")
	}
	now = now.Add(6 * time.Minute)
	if n := drain(t, w); n != 1 || len(fake.Messages()) != 1 {
		t.Fatalf("retry: %d, %d delivered", n, len(fake.Messages()))
	}
}
