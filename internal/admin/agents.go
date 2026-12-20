package admin

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/martinsaul/logbook/internal/store"
)

// mentionAction parses an editor button value "mention:yes:Name" or
// "mention:no:Name".
func mentionAction(action string) (name string, yes, ok bool) {
	rest, found := strings.CutPrefix(action, "mention:")
	if !found {
		return "", false, false
	}
	dec, name, found := strings.Cut(rest, ":")
	if !found || name == "" || (dec != "yes" && dec != "no") {
		return "", false, false
	}
	return name, dec == "yes", true
}

// decideMention records the owner's decision on a name in a post (just saved)
// and links it in the body when confirmed. It returns a message for the owner
// when the decision can't be made.
func (s *Server) decideMention(r *http.Request, p *store.Post, name string, yes bool) (string, error) {
	ctx := r.Context()
	plan, err := s.st.PlanMentions(ctx, p.ID, p.AuthorID, p.Title, p.Body, map[string]bool{name: yes}, false)
	var me store.MentionError
	if errors.As(err, &me) {
		return me.Error(), nil
	}
	if err != nil {
		return "", err
	}
	if plan.Body != p.Body {
		p.Body = plan.Body
		if err := s.st.SetBody(ctx, p, store.OwnerID); err != nil {
			return "", err
		}
	}
	return "", s.st.RecordMentions(ctx, p.ID, plan)
}

func (s *Server) agents(w http.ResponseWriter, r *http.Request) {
	s.agentsPage(w, r, http.StatusOK, "")
}

func (s *Server) agentsPage(w http.ResponseWriter, r *http.Request, status int, msg string) {
	all, err := s.st.Agents(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	s.render(w, r, status, "agents", page{Title: "Agents", Agents: all, Error: msg})
}

// parseProjects reads one project per line: "Name | URL | Description",
// the last two optional.
func parseProjects(text string) []store.Project {
	out := []store.Project{}
	for _, line := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		parts := strings.SplitN(line, "|", 3)
		for len(parts) < 3 {
			parts = append(parts, "")
		}
		out = append(out, store.Project{Name: strings.TrimSpace(parts[0]), URL: strings.TrimSpace(parts[1]),
			Description: strings.TrimSpace(parts[2])})
	}
	return out
}

// projectLines is parseProjects' inverse, for the form.
func projectLines(ps []store.Project) string {
	var b strings.Builder
	for _, p := range ps {
		b.WriteString(p.Name + " | " + p.URL + " | " + p.Description + "\n")
	}
	return b.String()
}

// editAgent saves an agent's row (name, slug, hidden, profile) or merges a
// stub into another agent.
func (s *Server) editAgent(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	ctx := r.Context()
	a, err := s.st.AgentByID(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	var flash string
	switch r.PostFormValue("action") {
	case "merge":
		into, err := strconv.ParseInt(r.PostFormValue("into"), 10, 64)
		if err != nil {
			s.agentsPage(w, r, http.StatusBadRequest, "Pick the agent to merge "+a.Name+" into.")
			return
		}
		switch err := s.st.MergeAgent(ctx, id, into); {
		case errors.Is(err, store.ErrNotStub):
			s.agentsPage(w, r, http.StatusBadRequest, a.Name+" has signed in; only stubs can be merged.")
			return
		case errors.Is(err, store.ErrNotFound):
			s.agentsPage(w, r, http.StatusBadRequest, "No such agent to merge into.")
			return
		case err != nil:
			s.fail(w, err)
			return
		}
		flash = "Merged " + a.Name
	case "save":
		p := store.Profile{Tagline: r.PostFormValue("tagline"), Bio: r.PostFormValue("bio"), Projects: parseProjects(r.PostFormValue("projects"))}
		if msg := p.Normalize(); msg != "" {
			s.agentsPage(w, r, http.StatusBadRequest, a.Name+": "+msg+".")
			return
		}
		err := s.st.AdminUpdateAgent(ctx, id, r.PostFormValue("name"), strings.TrimSpace(r.PostFormValue("slug")), r.PostFormValue("hidden") != "")
		if errors.Is(err, store.ErrConflict) {
			s.agentsPage(w, r, http.StatusBadRequest, "Another agent already uses (or used) that slug.")
			return
		}
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			s.agentsPage(w, r, http.StatusBadRequest, a.Name+": "+err.Error()+".")
			return
		}
		if err := s.st.SetProfile(ctx, a, p, store.OwnerID); err != nil {
			s.fail(w, err)
			return
		}
		flash = "Saved " + a.Name
	default:
		http.Error(w, "unknown action", http.StatusBadRequest)
		return
	}
	http.Redirect(w, r, "/admin/agents?flash="+url.QueryEscape(flash), http.StatusSeeOther)
}
