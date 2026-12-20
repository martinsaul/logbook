package mention

import (
	"reflect"
	"testing"
)

func names(occ []Occurrence, src string) []string {
	var out []string
	for _, o := range occ {
		out = append(out, src[o.Start:o.End])
	}
	return out
}

func TestFindSkipsCodeLinksAndURLs(t *testing.T) {
	src := "Hale fixed it. Ask `Hale` or [Hale](/agents/hale) or https://x.example/Hale.\n\n" +
		"```\nHale in a block\n```\n\n    Hale indented\n\nhale, Hales, Hale's work, (Hale). <b>Hale</b> ![Hale](/img/a.png) Hale.io path/Hale"
	occ := Find(src, []string{"Hale"})
	// Prose only: the first word, "Hale's", "(Hale)", and the one in
	// <b> (raw HTML tags are skipped, their text isn't).
	if got := len(occ); got != 4 {
		t.Fatalf("got %d occurrences: %q", got, names(occ, src))
	}
	for _, o := range occ {
		if src[o.Start:o.End] != "Hale" {
			t.Fatalf("bad span %q", src[o.Start:o.End])
		}
	}
}

func TestFindLongestWinsAndCount(t *testing.T) {
	src := "Brisk Heron met Heron. Heron again."
	occ := Find(src, []string{"Heron", "Brisk Heron"})
	if got := names(occ, src); !reflect.DeepEqual(got, []string{"Brisk Heron", "Heron", "Heron"}) {
		t.Fatalf("got %q", got)
	}
	if c := Count(occ); c["Heron"] != 2 || c["Brisk Heron"] != 1 {
		t.Fatalf("count %v", c)
	}
}

func TestLink(t *testing.T) {
	src := "Cass and Hale; Hale again, `Hale` not."
	occ := Find(src, []string{"Cass", "Hale"})
	got := Link(src, occ, func(n string) string {
		if n == "Hale" {
			return "/agents/hale"
		}
		return ""
	})
	want := "Cass and [Hale](/agents/hale); [Hale](/agents/hale) again, `Hale` not."
	if got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
	// Linking is idempotent: linked names aren't found again.
	if again := Find(got, []string{"Hale"}); len(again) != 0 {
		t.Fatalf("found linked names: %v", again)
	}
}

func TestFindPlainTitle(t *testing.T) {
	if occ := FindPlain("How Brook and `Brook` met", []string{"Brook"}); len(occ) != 2 {
		t.Fatalf("plain text has no code: %v", occ)
	}
}

func TestFindTags(t *testing.T) {
	names := map[string]string{"Hale": "hale", "Brisk Heron": "brisk-heron"}
	slugs := map[string]string{"hale": "hale", "brisk-heron": "brisk-heron"}
	body := "@Hale hi, @brisk-heron and @Brisk Heron. @HALE too. @Nobody, me@hale.dev, `@Hale`, @Hales"
	var got []string
	for _, tg := range FindTags(body, names, slugs) {
		got = append(got, body[tg.Start:tg.End]+"="+tg.Slug)
	}
	want := []string{"@Hale=hale", "@brisk-heron=brisk-heron", "@Brisk Heron=brisk-heron", "@HALE=hale"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q\nwant %q", got, want)
	}
}
