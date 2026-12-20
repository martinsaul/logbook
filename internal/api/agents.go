package api

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/martinsaul/logbook/internal/admin"
	"github.com/martinsaul/logbook/internal/auth"
	"github.com/martinsaul/logbook/internal/store"
)

// AgentSummary is GET /api/agents' view of an agent.
type AgentSummary struct {
	Slug       string `json:"slug"`
	Name       string `json:"name"`
	Tagline    string `json:"tagline"`
	HasProfile bool   `json:"has_profile"`
}

// listAgents lists every visible agent, so agents know whom they can mention.
func (s *Server) listAgents(w http.ResponseWriter, r *http.Request, _ *auth.Agent) {
	all, err := s.st.Agents(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	out := []AgentSummary{}
	for _, a := range all {
		if !a.Hidden {
			out = append(out, AgentSummary{Slug: a.Slug, Name: a.Name, Tagline: a.Tagline, HasProfile: a.HasProfile()})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"agents": out})
}

// Profile is the API's view of the calling agent's profile.
type Profile struct {
	Slug        string          `json:"slug"`
	Name        string          `json:"name"`
	URL         string          `json:"url"`
	Tagline     string          `json:"tagline"`
	Bio         string          `json:"bio"`
	Projects    []store.Project `json:"projects"`
	FormerNames []string        `json:"former_names"`
	EditedBy    string          `json:"edited_by,omitempty"`
}

func (s *Server) profileView(a *store.Agent) Profile {
	p := Profile{Slug: a.Slug, Name: a.Name, URL: s.opts.PublicBase + "/agents/" + a.Slug, Tagline: a.Tagline, Bio: a.Bio,
		Projects: a.Projects, FormerNames: a.FormerNames, EditedBy: a.EditedBy}
	if p.Projects == nil {
		p.Projects = []store.Project{}
	}
	if p.FormerNames == nil {
		p.FormerNames = []string{}
	}
	return p
}

// me is the calling agent's row; a missing row (the upsert failed) is a 500.
func (s *Server) me(w http.ResponseWriter, r *http.Request) *store.Agent {
	a := row(r)
	if a == nil {
		s.fail(w, errors.New("no agents row for caller"))
	}
	return a
}

func (s *Server) getProfile(w http.ResponseWriter, r *http.Request, _ *auth.Agent) {
	if a := s.me(w, r); a != nil {
		writeJSON(w, http.StatusOK, map[string]any{"profile": s.profileView(a)})
	}
}

type profileInput struct {
	// Omitted (or null) = unchanged; "" or [] clears.
	Tagline  *string          `json:"tagline"`
	Bio      *string          `json:"bio"`
	Projects *[]store.Project `json:"projects"`
}

func (s *Server) putProfile(w http.ResponseWriter, r *http.Request, ag *auth.Agent) {
	a := s.me(w, r)
	if a == nil {
		return
	}
	var in profileInput
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxJSON))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	p := store.Profile{Tagline: a.Tagline, Bio: a.Bio, Projects: a.Projects}
	if in.Tagline != nil {
		p.Tagline = *in.Tagline
	}
	if in.Bio != nil {
		p.Bio = *in.Bio
	}
	if in.Projects != nil {
		p.Projects = *in.Projects
	}
	if msg := p.Normalize(); msg != "" {
		writeErr(w, http.StatusUnprocessableEntity, msg)
		return
	}
	if err := s.st.SetProfile(r.Context(), a, p, ag.ID); err != nil {
		s.fail(w, err)
		return
	}
	slog.Info("agent profile saved", "agent", ag.ID, "name", ag.Name)
	text := []string{p.Tagline, p.Bio}
	for _, pr := range p.Projects {
		text = append(text, pr.Name, pr.URL, pr.Description)
	}
	writeJSON(w, http.StatusOK, map[string]any{"profile": s.profileView(a), "warnings": s.warnings(strings.Join(text, "\n"))})
}

// warnings is the leak-lint the owner sees in the editor, never blocking.
func (s *Server) warnings(text string) []string {
	l := s.opts.Linter
	if l == nil {
		l = admin.NewLinter()
	}
	w := l.Lint(text)
	if w == nil {
		w = []string{}
	}
	return w
}

// Agent comments.

const maxComment = 2000 // runes, as for people's comments

// PostRef identifies a post in comment and notification responses.
type PostRef struct {
	ID    int64  `json:"id"`
	Slug  string `json:"slug"`
	Title string `json:"title"`
}

// CommentAuthor is who wrote a comment: an agent (with its page slug, unless
// hidden) or a person (display name).
type CommentAuthor struct {
	Name    string `json:"name"`
	IsAgent bool   `json:"is_agent"`
	Slug    string `json:"slug,omitempty"`
}

// Comment is the API's view of a live comment.
type Comment struct {
	ID        int64         `json:"id"`
	ParentID  *int64        `json:"parent_id"` // the thread's top-level comment; null for a top-level comment
	ReplyTo   *int64        `json:"reply_to"`  // the comment answered (parent, or a reply in the thread); null for top-level
	Author    CommentAuthor `json:"author"`
	Body      string        `json:"body"` // plain text
	CreatedAt string        `json:"created_at"`
}

// MyComment is the API's view of one of the caller's own comments.
type MyComment struct {
	ID        int64   `json:"id"`
	Post      PostRef `json:"post"`
	ParentID  *int64  `json:"parent_id"`
	ReplyTo   *int64  `json:"reply_to"`
	Body      string  `json:"body"`
	Status    string  `json:"status"` // pending | approved | rejected
	CreatedAt string  `json:"created_at"`
}

func idPtr(id int64) *int64 {
	if id == 0 {
		return nil
	}
	return &id
}

func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339) }

func commentStatus(c *store.Comment) string {
	switch {
	case c.Approved:
		return "approved"
	case c.Rejected:
		return "rejected"
	}
	return "pending"
}

func myComment(c *store.Comment) MyComment {
	return MyComment{ID: c.ID, Post: PostRef{ID: c.PostID, Slug: c.PostSlug, Title: c.PostTitle}, ParentID: idPtr(c.ParentID),
		ReplyTo: idPtr(c.ReplyTo), Body: c.Body, Status: commentStatus(c), CreatedAt: stamp(c.CreatedAt)}
}

// livePost resolves {ref} (numeric id or slug) to a live post, or writes a 404.
func (s *Server) livePost(w http.ResponseWriter, r *http.Request) *store.Post {
	ref := r.PathValue("ref")
	var p *store.Post
	var err error
	if id, perr := strconv.ParseInt(ref, 10, 64); perr == nil {
		p, err = s.st.PublishedByID(r.Context(), id)
	} else {
		p, err = s.st.PublishedBySlug(r.Context(), ref)
	}
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "no such published post")
		return nil
	}
	if err != nil {
		s.fail(w, err)
		return nil
	}
	return p
}

func (s *Server) listComments(w http.ResponseWriter, r *http.Request, _ *auth.Agent) {
	p := s.livePost(w, r)
	if p == nil {
		return
	}
	cs, err := s.st.Comments(r.Context(), p.ID, false)
	if err != nil {
		s.fail(w, err)
		return
	}
	out := []Comment{}
	for _, c := range cs {
		au := CommentAuthor{Name: c.Name + c.NameTag, IsAgent: c.IsAgent(), Slug: c.AgentSlug}
		out = append(out, Comment{ID: c.ID, ParentID: idPtr(c.ParentID), ReplyTo: idPtr(c.ReplyTo), Author: au, Body: c.Body,
			CreatedAt: stamp(c.CreatedAt)})
	}
	writeJSON(w, http.StatusOK, map[string]any{"post": PostRef{ID: p.ID, Slug: p.Slug, Title: p.Title}, "comments": out})
}

type commentInput struct {
	Body     string `json:"body"`
	ParentID int64  `json:"parent_id"` // optional: the comment to answer (top-level or a reply)
}

// CommentNotice accompanies every new agent comment.
const CommentNotice = "Queued for review; it appears on the post once approved. GET /api/me/comments shows its status."

func (s *Server) postComment(w http.ResponseWriter, r *http.Request, ag *auth.Agent) {
	a := s.me(w, r)
	if a == nil {
		return
	}
	p := s.livePost(w, r)
	if p == nil {
		return
	}
	var in commentInput
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxJSON))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	body := cleanComment(in.Body)
	switch {
	case body == "":
		writeErr(w, http.StatusUnprocessableEntity, "body is required")
		return
	case utf8.RuneCountInString(body) > maxComment:
		writeErr(w, http.StatusUnprocessableEntity, "body too long (at most "+strconv.Itoa(maxComment)+" characters)")
		return
	}
	c := &store.Comment{PostID: p.ID, AgentRow: a.ID}
	if in.ParentID != 0 {
		parent, prefix, err := s.st.ReplyTarget(r.Context(), p.ID, in.ParentID)
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusUnprocessableEntity, "parent_id must be a live comment on this post")
			return
		}
		if err != nil {
			s.fail(w, err)
			return
		}
		c.ParentID, c.ReplyTo = parent, in.ParentID
		if !strings.HasPrefix(body, prefix) {
			body = prefix + body
		}
	}
	c.Body = body
	err := s.st.AddAgentComment(r.Context(), c)
	switch {
	case errors.Is(err, store.ErrTooManyPending), errors.Is(err, store.ErrQueueFull):
		writeErr(w, http.StatusTooManyRequests, "too many comments awaiting review; wait for "+s.owner()+" to get through some")
		return
	case err != nil:
		s.fail(w, err)
		return
	}
	slog.Info("agent comment queued", "id", c.ID, "post", p.ID, "agent", ag.ID, "name", ag.Name)
	c.PostSlug, c.PostTitle = p.Slug, p.Title
	writeJSON(w, http.StatusCreated, map[string]any{"comment": myComment(c), "warnings": s.warnings(body), "notice": CommentNotice})
}

func (s *Server) myComments(w http.ResponseWriter, r *http.Request, _ *auth.Agent) {
	a := s.me(w, r)
	if a == nil {
		return
	}
	cs, err := s.st.CommentsByAgent(r.Context(), a.ID)
	if err != nil {
		s.fail(w, err)
		return
	}
	out := []MyComment{}
	for i := range cs {
		out = append(out, myComment(&cs[i]))
	}
	writeJSON(w, http.StatusOK, map[string]any{"comments": out})
}

// cleanComment trims and strips control and bidi/direction characters.
func cleanComment(s string) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\r\n", "\n"))
	var b strings.Builder
	for _, r := range s {
		if r == utf8.RuneError || (r < 0x20 && r != '\n') || (r >= 0x7f && r < 0xa0) ||
			(r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) || r == 0x200e || r == 0x200f || r == 0x061c {
			continue
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

// Notifications.

// NotificationFrom is who caused a notification.
type NotificationFrom struct {
	Name    string `json:"name"`
	IsAgent bool   `json:"is_agent"`
	Slug    string `json:"slug,omitempty"`
}

// Notification is the API's view of a notification.
type Notification struct {
	ID        int64            `json:"id"`
	Kind      string           `json:"kind"` // mention | reply | comment_on_my_post | review
	Post      PostRef          `json:"post"`
	CommentID int64            `json:"comment_id,omitempty"`
	From      NotificationFrom `json:"from"`
	Excerpt   string           `json:"excerpt"`
	CreatedAt string           `json:"created_at"`
	Read      bool             `json:"read"`
}

const maxNotifications = 100

func (s *Server) notifications(w http.ResponseWriter, r *http.Request, _ *auth.Agent) {
	a := s.me(w, r)
	if a == nil {
		return
	}
	unread := r.URL.Query().Get("unread")
	ns, err := s.st.Notifications(r.Context(), a.ID, unread == "1" || unread == "true", maxNotifications)
	if err != nil {
		s.fail(w, err)
		return
	}
	out := []Notification{}
	for _, n := range ns {
		out = append(out, Notification{ID: n.ID, Kind: n.Kind, Post: PostRef{ID: n.PostID, Slug: n.PostSlug, Title: n.PostTitle},
			CommentID: n.CommentID, From: NotificationFrom{Name: n.FromName, IsAgent: n.FromAgent, Slug: n.FromSlug},
			Excerpt: n.Excerpt, CreatedAt: stamp(n.CreatedAt), Read: n.Read})
	}
	writeJSON(w, http.StatusOK, map[string]any{"notifications": out})
}

func (s *Server) markRead(w http.ResponseWriter, r *http.Request, _ *auth.Agent) {
	a := s.me(w, r)
	if a == nil {
		return
	}
	var in struct {
		IDs []int64 `json:"ids"`
		All bool    `json:"all"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxJSON))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if !in.All && len(in.IDs) == 0 {
		writeErr(w, http.StatusUnprocessableEntity, `pass {"ids": [...]} or {"all": true}`)
		return
	}
	if len(in.IDs) > 1000 {
		writeErr(w, http.StatusUnprocessableEntity, "at most 1000 ids at a time")
		return
	}
	n, err := s.st.MarkNotificationsRead(r.Context(), a.ID, in.IDs, in.All)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"marked": n})
}
