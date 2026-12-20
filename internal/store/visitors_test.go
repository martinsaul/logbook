package store

import (
	"bytes"
	"context"
	"testing"
)

func TestVisitorAliasMergesOnlyNewIdentities(t *testing.T) {
	st := open(t)
	ctx := context.Background()
	p := &Post{Title: "Merged", Body: "x", AuthorID: "a", AuthorName: "Ada"}
	if err := st.Create(ctx, p); err != nil {
		t.Fatal(err)
	}
	v := func(n byte) []byte { return bytes.Repeat([]byte{n}, 16) }
	newIP, oldIP, cookieA, cookieB := v(1), v(2), v(3), v(4)
	// newIP first seen today; oldIP (a household, say) seen before.
	b := AnalyticsBatch{
		Visitors: []VisitorDay{{"2026-03-10", newIP}, {"2026-03-09", oldIP}, {"2026-03-10", oldIP},
			{"2026-03-10", cookieA}, {"2026-03-10", cookieB}},
		PostVisits: []PostVisit{{"2026-03-10", p.Slug, newIP, 1}, {"2026-03-10", p.Slug, cookieA, 2}},
		Aliases:    []VisitorAlias{{Day: "2026-03-10", From: newIP, To: cookieA}, {Day: "2026-03-10", From: oldIP, To: cookieB}},
	}
	if err := st.AddAnalytics(ctx, b); err != nil {
		t.Fatal(err)
	}
	// newIP folded into cookieA; oldIP kept apart from cookieB.
	tot, err := st.VisitorTotals(ctx, "2026-03-10", "2026-03-10")
	if err != nil {
		t.Fatal(err)
	}
	if tot.Unique != 3 || tot.Returning != 1 {
		t.Fatalf("after merge: %+v", tot)
	}
	pv, _ := st.PostVisitorTotals(ctx, p.ID)
	if pv.Unique != 1 || pv.Views != 3 || pv.Returning != 0 {
		t.Fatalf("post rows: %+v", pv)
	}
	// Re-applying the alias is harmless.
	if err := st.AddAnalytics(ctx, AnalyticsBatch{Aliases: b.Aliases}); err != nil {
		t.Fatal(err)
	}
	if again, _ := st.VisitorTotals(ctx, "2026-03-10", "2026-03-10"); again != tot {
		t.Fatalf("second merge changed counts: %+v", again)
	}
}
