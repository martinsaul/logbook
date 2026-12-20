package store

import (
	"context"
	"testing"
	"time"
)

// The version-1 binary must still start against a migrated database and
// read/write comments with its own SQL.
func TestOldBinaryCompatible(t *testing.T) {
	st := open(t)
	ctx := context.Background()
	p := &Post{Title: "Hi", Body: "x", AuthorID: "a", AuthorName: "A"}
	st.Create(ctx, p)
	if _, err := st.db.Exec(schema); err != nil { // what the old Open runs first
		t.Fatalf("old schema against new db: %v", err)
	}
	// Old AddComment, verbatim column list.
	if _, err := st.db.Exec(`INSERT INTO comments (post_id, name, body, ip_hash, created_at) VALUES (?,?,?,?,?)`,
		p.ID, "Nora", "old binary comment", "h", time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
	// Old Comments query, verbatim.
	rows, err := st.db.Query(`SELECT c.id, c.post_id, p.title, p.slug, c.name, c.body, c.approved, c.created_at
	  FROM comments c JOIN posts p ON p.id = c.post_id WHERE c.approved = ? ORDER BY c.id`, false)
	if err != nil {
		t.Fatal(err)
	}
	rows.Close()
	cs, err := st.Comments(ctx, 0, true)
	if err != nil || len(cs) != 1 || !cs[0].Legacy() || cs[0].Name != "Nora" || cs[0].NameTag != "" {
		t.Fatalf("legacy comment: %v %+v", err, cs)
	}
}

func TestAnnouncementRules(t *testing.T) {
	st := open(t)
	ctx := context.Background()
	mk := func(title string, at *time.Time) *Post {
		p := &Post{Title: title, Body: "x", AuthorID: "a", AuthorName: "A", PublishedAt: at}
		if err := st.Create(ctx, p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	has := func(p *Post) bool { ok, _ := st.HasAnnouncement(ctx, p.ID); return ok }

	fresh := mk("Fresh", nil)
	st.SetStatus(ctx, fresh.ID, StatusPublished, "", nil)
	if !has(fresh) {
		t.Fatal("fresh post not announced")
	}
	old := time.Now().Add(-72 * time.Hour)
	back := mk("Backdated", &old)
	st.SetStatus(ctx, back.ID, StatusPublished, "", nil)
	if has(back) {
		t.Fatal("backdated post announced")
	}
	recent := time.Now().Add(-47 * time.Hour)
	yesterday := mk("Yesterday", &recent)
	st.SetStatus(ctx, yesterday.ID, StatusPublished, "", nil)
	if !has(yesterday) {
		t.Fatal("post dated within 48h not announced")
	}
	future := time.Now().Add(2 * time.Hour)
	sched := mk("Scheduled", &future)
	st.SetStatus(ctx, sched.ID, StatusPublished, "", nil)
	if !has(sched) {
		t.Fatal("scheduled post not queued")
	}
	// Re-publishing doesn't queue anything new.
	st.SetStatus(ctx, back.ID, StatusDraft, "", nil)
	st.SetStatus(ctx, back.ID, StatusPublished, "", nil)
	if has(back) {
		t.Fatal("republish of backdated post announced")
	}
	// A subscriber and the scheduled post: nothing is claimed until it is visible.
	st.AddSubscriber(ctx, []byte("enc"), "d1", "c1", time.Now())
	st.ConfirmSubscriber(ctx, "c1", time.Now())
	claimed := map[int64]int{}
	for {
		d, err := st.ClaimDelivery(ctx, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if d == nil {
			break
		}
		claimed[d.Post.ID]++
		st.FinishDelivery(ctx, d.Post.ID, d.SubscriberID, true, time.Now())
	}
	if claimed[fresh.ID] != 1 || claimed[yesterday.ID] != 1 || claimed[sched.ID] != 0 || len(claimed) != 2 {
		t.Fatalf("claims now: %v", claimed)
	}
	if d, _ := st.ClaimDelivery(ctx, future.Add(time.Minute)); d == nil || d.Post.ID != sched.ID {
		t.Fatalf("scheduled post not delivered once visible: %+v", d)
	}
}

func TestClaimRetriesFailuresThenStops(t *testing.T) {
	st := open(t)
	ctx := context.Background()
	p := &Post{Title: "P", Body: "x", AuthorID: "a", AuthorName: "A"}
	st.Create(ctx, p)
	st.AddSubscriber(ctx, []byte("enc"), "d1", "c1", time.Now())
	st.ConfirmSubscriber(ctx, "c1", time.Now())
	st.SetStatus(ctx, p.ID, StatusPublished, "", nil)
	now := time.Now().Add(time.Second) // at or after send_after (whole seconds)
	for i := 0; i < maxSendAttempts; i++ {
		at := now.Add(time.Duration(i) * (retryAfterFailed + time.Second))
		d, err := st.ClaimDelivery(ctx, at)
		if err != nil || d == nil {
			t.Fatalf("attempt %d: %v %v", i, d, err)
		}
		if d2, _ := st.ClaimDelivery(ctx, at); d2 != nil {
			t.Fatalf("attempt %d: claimed twice", i)
		}
		st.FinishDelivery(ctx, p.ID, d.SubscriberID, false, at)
	}
	if d, _ := st.ClaimDelivery(ctx, now.Add(time.Hour)); d != nil {
		t.Fatal("retried past the attempt cap")
	}
	stats, _ := st.DeliveryStats(ctx, p.ID)
	if stats["failed"] != 1 {
		t.Fatalf("stats %v", stats)
	}
}

func TestPurgeDropsPlainAddresses(t *testing.T) {
	st := open(t)
	ctx := context.Background()
	p := &Post{Title: "P", Body: "x", AuthorID: "a", AuthorName: "A"}
	st.Create(ctx, p)
	now := time.Now()
	v := &Verification{ID: "v1", Email: "nora@example.com", PostID: p.ID, Body: "hi", CodeHash: "c", LinkHash: "l",
		IPHash: "i", CreatedAt: now, ExpiresAt: now.Add(10 * time.Minute)}
	if err := st.CreateVerification(ctx, v); err != nil {
		t.Fatal(err)
	}
	countEmail := func() int {
		var n int
		st.db.QueryRow(`SELECT COUNT(*) FROM comment_verifications WHERE email IS NOT NULL`).Scan(&n)
		return n
	}
	st.Purge(ctx, now.Add(5*time.Minute))
	if countEmail() != 1 {
		t.Fatal("purged too early")
	}
	st.Purge(ctx, now.Add(10*time.Minute))
	if countEmail() != 0 {
		t.Fatal("plain address kept after expiry")
	}
	if _, err := st.Verification(ctx, "v1", now.Add(time.Minute)); err != ErrExpired {
		t.Fatalf("expired verification usable: %v", err)
	}
	st.Purge(ctx, now.Add(VerificationRetention))
	var n int
	st.db.QueryRow(`SELECT COUNT(*) FROM comment_verifications`).Scan(&n)
	if n != 0 {
		t.Fatal("row kept past 15 minutes")
	}
}
