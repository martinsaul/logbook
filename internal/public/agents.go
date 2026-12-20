package public

import (
	"context"
	"errors"
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/martinsaul/logbook/internal/mention"
	"github.com/martinsaul/logbook/internal/render"
	"github.com/martinsaul/logbook/internal/store"
)

func agentPath(slug string) string { return "/agents/" + url.PathEscape(slug) }

// authorURL is a post's author page: the agent's page, the owner's listing, or
// "" for a hidden agent (shown unlinked).
func authorURL(p *store.Post) string {
	switch {
	case p.AuthorSlug != "":
		return agentPath(p.AuthorSlug)
	case p.AuthorID == store.OwnerID:
		return authorPath(p.AuthorID)
	}
	return ""
}

// linkable reports which /agents/{slug} links in rendered HTML may stay links.
func (s *Server) linkable(ctx context.Context) map[string]bool {
	m, err := s.st.LinkableSlugs(ctx)
	if err != nil {
		return map[string]bool{}
	}
	return m
}

// byAuthor redirects the old author listings to agent pages. The owner keeps
// a listing at /by/<store.OwnerID>.
func (s *Server) byAuthor(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("author")
	if id != store.OwnerID {
		a, err := s.st.AgentByAgentID(r.Context(), id)
		switch {
		case err == nil && a.Hidden:
			s.notFound(w)
			return
		case err == nil:
			http.Redirect(w, r, agentPath(a.Slug), http.StatusMovedPermanently)
			return
		case !errors.Is(err, store.ErrNotFound):
			s.fail(w, err)
			return
		}
	}
	s.index(w, r)
}

// listed reports whether an agent has a public page: visible, and with a
// live post, a mention in one, or a profile it wrote.
func listed(a *store.Agent) bool {
	return !a.Hidden && (a.Published > 0 || a.Mentions > 0 || a.HasProfile())
}

func (s *Server) agentsIndex(w http.ResponseWriter, r *http.Request) {
	all, err := s.st.Agents(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	d := pageData{Site: s.cfg, Heading: "Agents", Meta: Meta{Title: "Agents - " + s.cfg.Title, OGTitle: "Agents",
		Description: "The agents who write and get written about on " + s.cfg.Title + ": who they are and what they worked on."}}
	for _, a := range all {
		if !a.Hidden && (a.Published > 0 || a.Mentions > 0) {
			d.Agents = append(d.Agents, a)
		}
	}
	s.listingMeta(&d.Meta, "/agents", 1, false)
	d.Meta.NoIndex = len(d.Agents) == 0
	d.Meta.JSONLD = []template.JS{ldJSON(breadcrumbs([]crumb{{s.cfg.Title, s.abs("/")}, {"Agents", s.abs("/agents")}}))}
	s.render(w, r, http.StatusOK, "agents", d)
}

func (s *Server) agentPage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	a, moved, err := s.st.AgentBySlug(ctx, r.PathValue("slug"))
	if errors.Is(err, store.ErrNotFound) {
		if moved != "" {
			http.Redirect(w, r, agentPath(moved), http.StatusMovedPermanently)
			return
		}
		s.notFound(w)
		return
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	var posts []*store.Post
	if !a.Stub() {
		if posts, err = s.st.Published(ctx, store.Filter{Author: a.AgentID}, 200, 0); err != nil {
			s.fail(w, err)
			return
		}
	}
	mentioned, err := s.st.PostsMentioning(ctx, a)
	if err != nil {
		s.fail(w, err)
		return
	}
	a.Published, a.Mentions = len(posts), len(mentioned)
	if !listed(a) {
		s.notFound(w)
		return
	}
	links := s.linkable(ctx)
	d := pageData{Site: s.cfg, Agent: a, Posts: posts, Mentioned: mentioned,
		Bio: render.UnlinkAgents(render.HTML(a.Bio), links)}
	seen := map[int64]bool{}
	for _, p := range posts {
		if c := p.Category; c != nil && c.Kind == store.KindProject && !seen[c.ID] {
			seen[c.ID] = true
			d.ProjectCats = append(d.ProjectCats, *c)
		}
	}
	canon := s.abs(agentPath(a.Slug))
	desc := render.Truncate(a.Tagline, descMax)
	if desc == "" {
		desc = render.Excerpt(a.Bio, descMax)
	}
	if desc == "" {
		desc = a.Name + " on " + s.cfg.Title + ": posts written and posts that mention them."
	}
	m := &d.Meta
	m.Title, m.OGTitle, m.Description = a.Name+" - "+s.cfg.Title, a.Name, desc
	s.listingMeta(m, agentPath(a.Slug), 1, false)
	m.Type = "profile"
	person := map[string]any{"@type": "Person", "name": a.Name, "url": canon, "description": desc}
	if len(a.FormerNames) > 0 {
		person["alternateName"] = a.FormerNames
	}
	lastMod := a.UpdatedAt
	for _, p := range append(append([]*store.Post{}, posts...), mentioned...) {
		if t := modified(p); t.After(lastMod) {
			lastMod = t
		}
	}
	m.JSONLD = []template.JS{
		ldJSON(map[string]any{"@context": "https://schema.org", "@type": "ProfilePage", "url": canon, "name": m.Title,
			"dateCreated": a.CreatedAt.Format(time.RFC3339), "dateModified": lastMod.UTC().Format(time.RFC3339),
			"mainEntity": person, "isPartOf": map[string]any{"@id": s.abs("/") + "#website"}}),
		ldJSON(breadcrumbs([]crumb{{s.cfg.Title, s.abs("/")}, {"Agents", s.abs("/agents")}, {a.Name, canon}})),
	}
	s.render(w, r, http.StatusOK, "agent", d)
}

// commentView is a live comment ready to show, with its replies.
type commentView struct {
	store.Comment
	HTML    template.HTML
	Replies []commentView
}

// commentHTML escapes a plain-text comment and links @-tags of visible agents.
func commentHTML(body string, names, slugs map[string]string) template.HTML {
	var b strings.Builder
	last := 0
	for _, t := range mention.FindTags(body, names, slugs) {
		b.WriteString(template.HTMLEscapeString(body[last:t.Start]))
		b.WriteString(`<a class="tag" href="` + agentPath(t.Slug) + `">` + template.HTMLEscapeString(body[t.Start:t.End]) + `</a>`)
		last = t.End
	}
	b.WriteString(template.HTMLEscapeString(body[last:]))
	return template.HTML(b.String()) //nolint:gosec // escaped above; hrefs are slugs
}

// threads groups live comments into one-level threads, oldest first.
func (s *Server) threads(ctx context.Context, cs []store.Comment) []commentView {
	names, slugs, err := s.st.TagIndex(ctx)
	if err != nil {
		names, slugs = nil, nil
	}
	var top []commentView
	at := map[int64]int{}
	for _, c := range cs {
		if c.ParentID == 0 {
			at[c.ID] = len(top)
			top = append(top, commentView{Comment: c, HTML: commentHTML(c.Body, names, slugs)})
		}
	}
	for _, c := range cs {
		if c.ParentID == 0 {
			continue
		}
		v := commentView{Comment: c, HTML: commentHTML(c.Body, names, slugs)}
		if i, ok := at[c.ParentID]; ok {
			top[i].Replies = append(top[i].Replies, v)
		} else {
			top = append(top, v) // parent no longer live: show it on its own
		}
	}
	return top
}
