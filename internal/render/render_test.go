package render

import (
	"strings"
	"testing"
)

func TestRender(t *testing.T) {
	cases := []struct{ in, want, not string }{
		{"run `gradle --stop` or **gradle --stop**", "gradle --stop</strong>", "–"},
		{"<script>alert(1)</script>\n\nhi", "hi", "<script"},
		{"<a href=\"x\" onclick=\"y\">raw</a>", "", "onclick"},
		{"| a | b |\n|---|---|\n| 1 | 2 |", "<td>1</td>", ""},
		{"[ok](https://example.com)", `rel="noreferrer noopener" target="_blank"`, ""},
		{"[x](javascript:alert(1))", "x", "javascript:"},
		{"![a](https://evil.example/x.png)", "", "evil.example"},
		{"![cat](/img/0123456789abcdef0123456789abcdef-1600.jpg)", `srcset="/img/0123456789abcdef0123456789abcdef-480.jpg 480w, /img/0123456789abcdef0123456789abcdef-960.jpg 960w, /img/0123456789abcdef0123456789abcdef-1600.jpg 1600w"`, ""},
		{"![s](/img/0123456789abcdef0123456789abcdef-300.png)", `srcset="/img/0123456789abcdef0123456789abcdef-300.png 300w"`, "480w"},
		{"<img src=\"/img/0123456789abcdef-480.jpg\" onerror=\"alert(1)\">", "", "onerror"},
	}
	for _, c := range cases {
		got := string(HTML(c.in))
		if c.want != "" && !strings.Contains(got, c.want) {
			t.Errorf("%q: want %q in %s", c.in, c.want, got)
		}
		if c.not != "" && strings.Contains(got, c.not) {
			t.Errorf("%q: must not contain %q: %s", c.in, c.not, got)
		}
	}
}

func TestRenderImages(t *testing.T) {
	const a, b = "0123456789abcdef0123456789abcdef", "fedcba9876543210fedcba9876543210"
	size := func(id string) (int, int, bool) {
		if id == a {
			return 1600, 900, true
		}
		return 0, 0, false
	}
	d := Render("![First & best](/img/"+a+"-960.jpg)\n\ntext\n\n![](/img/"+b+"-480.png)", size)
	got := string(d.HTML)
	first, second, _ := strings.Cut(got, "text")
	if strings.Contains(first, `loading="lazy"`) || !strings.Contains(second, `loading="lazy"`) {
		t.Errorf("only images after the first should be lazy: %s", got)
	}
	if !strings.Contains(first, `width="960" height="540"`) || strings.Contains(second, "height=") {
		t.Errorf("dimensions wrong: %s", got)
	}
	if !strings.Contains(first, `alt="First &amp; best"`) {
		t.Errorf("alt lost: %s", got)
	}
	if len(d.Images) != 2 || d.Images[0].Alt != "First & best" || d.Images[0].Src() != "/img/"+a+"-960.jpg" || d.Images[1].ID != b {
		t.Errorf("images: %+v", d.Images)
	}
}

func TestExcerpt(t *testing.T) {
	in := "# Heading\n\nThe *first* paragraph has a footnote[^1] & an entity.\n\n```\ncode block\n```\n\nSecond one.\n\n[^1]: The note."
	if got, want := Excerpt(in, 200), "The first paragraph has a footnote & an entity. Second one."; got != want {
		t.Errorf("got %q want %q", got, want)
	}
	if got := Excerpt("- only\n- a list", 200); got != "only a list" {
		t.Errorf("list-only: %q", got)
	}
	long := strings.Repeat("word ", 100)
	got := Excerpt(long, 50)
	if len([]rune(got)) > 50 || !strings.HasSuffix(got, "word…") {
		t.Errorf("truncation: %q", got)
	}
	if got := Truncate("short", 50); got != "short" {
		t.Errorf("no-op truncate: %q", got)
	}
}
