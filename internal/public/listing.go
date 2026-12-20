package public

import (
	"context"
	"html/template"
	"regexp"
	"strings"

	"github.com/martinsaul/logbook/internal/render"
	"github.com/martinsaul/logbook/internal/store"
)

// entry is one post in a listing, with its body rendered as on its own page
// so it can be read in place. The lead (the newest post on the first page) is
// shown whole; the rest sit in a <details> the reader opens, no script needed.
type entry struct {
	Post     *store.Post
	Body     template.HTML
	Comments int  // approved comments, linked to the post page
	Lead     bool // shown open, as on the post page
}

var imgTag = regexp.MustCompile(`<img [^>]*>`)

// entries renders a listing's posts. Bodies of collapsed posts load their
// images lazily: a closed <details> isn't rendered, so they wait until opened.
func (s *Server) entries(ctx context.Context, posts []*store.Post, lead bool) ([]entry, error) {
	ids := make([]int64, len(posts))
	for i, p := range posts {
		ids[i] = p.ID
	}
	counts, err := s.st.CommentCounts(ctx, ids)
	if err != nil {
		return nil, err
	}
	size := func(id string) (int, int, bool) {
		w, h, err := s.st.ImageSize(ctx, id)
		return w, h, err == nil
	}
	links := s.linkable(ctx)
	out := make([]entry, len(posts))
	for i, p := range posts {
		e := entry{Post: p, Comments: counts[p.ID], Lead: lead && i == 0}
		e.Body = render.UnlinkAgents(render.Render(p.Body, size).HTML, links)
		if !e.Lead {
			e.Body = template.HTML(imgTag.ReplaceAllStringFunc(string(e.Body), func(t string) string {
				if strings.Contains(t, ` loading=`) {
					return t
				}
				return `<img loading="lazy" ` + t[len("<img "):]
			})) //nolint:gosec // already sanitised; only adds an attribute
		}
		out[i] = e
	}
	return out, nil
}
