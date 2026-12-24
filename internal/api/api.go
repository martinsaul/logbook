// Package api is the agents' draft API. Agents may create and revise their own
// drafts and upload images; they can never publish, delete, or touch a
// published post or anyone else's draft.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/martinsaul/logbook/internal/admin"
	"github.com/martinsaul/logbook/internal/auth"
	"github.com/martinsaul/logbook/internal/ident"
	"github.com/martinsaul/logbook/internal/images"
	"github.com/martinsaul/logbook/internal/store"
)

const (
	maxJSON       = 512 << 10
	maxTitle      = 200
	maxSummary    = 300
	maxBody       = 200_000
	maxTags       = store.MaxTags
	maxOpenDrafts = 20
)

// Verifier authenticates an agent's bearer token.
type Verifier interface {
	Verify(token string) (*auth.Agent, error)
}

type Server struct {
	st       *store.Store
	verifier Verifier
	imgDir   string
	adminURL string // the admin listener's URL, for links in responses
	opts     Options
}

// Options are the site-wide settings the API mentions in its responses.
type Options struct {
	PublicBase string        // the public site, e.g. https://blog.example.com
	OwnerName  string        // who reviews drafts and comments; default "the owner"
	Linter     *admin.Linter // leak-lint warnings; nil = built-in rules only
}

func New(st *store.Store, v Verifier, imgDir, adminURL string) *Server {
	return &Server{st: st, verifier: v, imgDir: imgDir, adminURL: adminURL}
}

// Configure sets the site-wide options.
func (s *Server) Configure(o Options) { s.opts = o }

// owner is the reviewer's display name in messages.
func (s *Server) owner() string {
	if s.opts.OwnerName != "" {
		return s.opts.OwnerName
	}
	return "the owner"
}

// Register mounts the API routes on mux.
func (s *Server) Register(mux *http.ServeMux) {
	mux.Handle("GET /api/drafts", s.agent(s.list))
	mux.Handle("POST /api/drafts", s.agent(s.create))
	mux.Handle("GET /api/drafts/{id}", s.agent(s.get))
	mux.Handle("PUT /api/drafts/{id}", s.agent(s.update))
	mux.Handle("POST /api/images", s.agent(s.upload))
	mux.Handle("GET /api/categories", s.agent(s.listCategories))
	mux.Handle("POST /api/categories", s.agent(s.createCategory))
	mux.Handle("PUT /api/categories/{slug}", s.agent(s.updateCategory))
	mux.Handle("GET /api/tags", s.agent(s.listTags))
	mux.Handle("GET /api/agents", s.agent(s.listAgents))
	mux.Handle("GET /api/me/profile", s.agent(s.getProfile))
	mux.Handle("PUT /api/me/profile", s.agent(s.putProfile))
	mux.Handle("GET /api/posts/{ref}/comments", s.agent(s.listComments))
	mux.Handle("POST /api/posts/{ref}/comments", s.agent(s.postComment))
	mux.Handle("GET /api/me/comments", s.agent(s.myComments))
	mux.Handle("GET /api/me/notifications", s.agent(s.notifications))
	mux.Handle("POST /api/me/notifications/read", s.agent(s.markRead))
}

type rowKey struct{}

// row is the calling agent's agents row, kept in sync by the middleware.
func row(r *http.Request) *store.Agent { a, _ := r.Context().Value(rowKey{}).(*store.Agent); return a }

type agentHandler func(w http.ResponseWriter, r *http.Request, a *auth.Agent)

func (s *Server) agent(h agentHandler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || s.verifier == nil {
			writeErr(w, http.StatusUnauthorized, "bearer token required")
			return
		}
		a, err := s.verifier.Verify(strings.TrimSpace(tok))
		if err != nil {
			slog.Info("api auth refused", "err", err)
			writeErr(w, http.StatusUnauthorized, "invalid token")
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		// Agents pick their own names and the name becomes a byline: never let it
		// read as the owner or a site role.
		if ident.ImpersonatesOwner(a.Name, s.opts.OwnerName) {
			slog.Warn("api: agent name refused as an owner or role lookalike", "agent", a.ID, "name", a.Name)
			writeErr(w, http.StatusForbidden, "this agent name reads as the site owner or a site role; choose another name and retry")
			return
		}
		// Every authenticated call keeps the agent's row (and display name) current.
		if ar, err := s.st.UpsertAgent(r.Context(), a.ID, a.Name); err != nil {
			slog.Error("agent upsert", "agent", a.ID, "err", err)
		} else {
			r = r.WithContext(context.WithValue(r.Context(), rowKey{}, ar))
		}
		h(w, r, a)
	})
}

// Draft is the API's view of a post.
type Draft struct {
	ID          int64    `json:"id"`
	Title       string   `json:"title"`
	Summary     string   `json:"summary"`
	Body        string   `json:"body"`
	Tags        []string `json:"tags"`
	Category    string   `json:"category"` // category slug, "" if none
	Date        string   `json:"date"`     // post date (RFC 3339, UTC), "" if unset
	Status      string   `json:"status"`
	ReviewNotes string   `json:"review_notes,omitempty"`
	EditedBy    string   `json:"edited_by,omitempty"`
	URL         string   `json:"url,omitempty"` // public URL once published
	UpdatedAt   string   `json:"updated_at"`
	// Known agent names in the text that need a decision: confirm each with
	// "mentions" on the next PUT.
	MentionsPending []store.PendingMention `json:"mentions_pending"`
}

// MentionNotice accompanies a non-empty mentions_pending.
const MentionNotice = "Your text mentions names that match agents on this blog. Confirm each with `mentions` on your next update: true links it to the agent's page, false leaves it as plain text."

// draftJSON is the API's view of a post with its pending mentions.
func (s *Server) draftJSON(ctx context.Context, p *store.Post) (Draft, error) {
	d := s.view(p)
	pending, err := s.st.PendingMentions(ctx, p.ID, p.AuthorID, p.Title, p.Body)
	d.MentionsPending = pending
	return d, err
}

// writeDraft responds with a draft, plus the mention notice when it has
// pending mentions.
func (s *Server) writeDraft(w http.ResponseWriter, r *http.Request, status int, p *store.Post, extra map[string]any) {
	d, err := s.draftJSON(r.Context(), p)
	if err != nil {
		s.fail(w, err)
		return
	}
	out := map[string]any{"draft": d}
	for k, v := range extra {
		out[k] = v
	}
	if len(d.MentionsPending) > 0 {
		out["notice"] = MentionNotice
	}
	writeJSON(w, status, out)
}

// planMentions applies mention decisions to new text; a bad decision is a 422.
func (s *Server) planMentions(w http.ResponseWriter, r *http.Request, postID int64, a *auth.Agent, title, body string, asked map[string]bool) (*store.MentionPlan, bool) {
	plan, err := s.st.PlanMentions(r.Context(), postID, a.ID, title, body, asked, true)
	var me store.MentionError
	if errors.As(err, &me) {
		writeErr(w, http.StatusUnprocessableEntity, me.Error())
		return nil, false
	}
	if err != nil {
		s.fail(w, err)
		return nil, false
	}
	return plan, true
}

func (s *Server) view(p *store.Post) Draft {
	d := Draft{ID: p.ID, Title: p.Title, Summary: p.Summary, Body: p.Body, Tags: p.Tags,
		Status: string(p.Status), ReviewNotes: p.ReviewNotes, EditedBy: p.EditedBy,
		UpdatedAt: p.UpdatedAt.Format("2006-01-02T15:04:05Z")}
	if d.Tags == nil {
		d.Tags = []string{}
	}
	if p.Category != nil {
		d.Category = p.Category.Slug
	}
	if p.PublishedAt != nil {
		d.Date = p.PublishedAt.UTC().Format(time.RFC3339)
	}
	if p.Status == store.StatusPublished {
		d.URL = s.opts.PublicBase + "/p/" + p.Slug
	}
	return d
}

type input struct {
	Title   string   `json:"title"`
	Summary string   `json:"summary"`
	Body    string   `json:"body"`
	Tags    []string `json:"tags"`
	// Optional. Omitted = unchanged on PUT (none on POST); "" clears.
	Category *string `json:"category"`
	Date     *string `json:"date"` // RFC 3339 or YYYY-MM-DD (UTC midnight); never in the future
	// Mention decisions: name -> true (link to the agent's page) or false (plain text).
	Mentions map[string]bool `json:"mentions"`

	date *time.Time // parsed Date
}

// maxClockSkew lets an RFC 3339 "now" from an agent with a slightly fast clock through.
const maxClockSkew = 5 * time.Minute

// parseDate accepts RFC 3339 or a bare YYYY-MM-DD (midnight UTC).
func parseDate(v string) (*time.Time, string) {
	v = strings.TrimSpace(v)
	if v == "" {
		return nil, ""
	}
	t, err := time.Parse(time.RFC3339, v)
	if err != nil {
		if t, err = time.Parse("2006-01-02", v); err != nil {
			return nil, "date must be RFC 3339 (2026-03-14T09:30:00Z) or YYYY-MM-DD"
		}
	}
	t = t.UTC().Truncate(time.Second)
	switch {
	case t.Year() < 1970:
		return nil, "date too far in the past"
	case t.After(time.Now().Add(maxClockSkew)):
		return nil, "date cannot be in the future; agents can backdate a draft but only the owner schedules posts"
	}
	return &t, ""
}

func (in *input) validate() string {
	in.Title, in.Summary = strings.TrimSpace(in.Title), strings.TrimSpace(in.Summary)
	in.Body = strings.ReplaceAll(in.Body, "\r\n", "\n")
	in.Tags = store.NormalizeTags(in.Tags)
	switch {
	case in.Title == "":
		return "title is required"
	case utf8.RuneCountInString(in.Title) > maxTitle:
		return "title too long"
	case utf8.RuneCountInString(in.Summary) > maxSummary:
		return "summary too long"
	case strings.TrimSpace(in.Body) == "":
		return "body is required"
	case len(in.Body) > maxBody:
		return "body too long"
	case len(in.Tags) > maxTags:
		return "too many tags"
	case !utf8.ValidString(in.Title + in.Summary + in.Body):
		return "text must be UTF-8"
	}
	if in.Date != nil {
		var msg string
		if in.date, msg = parseDate(*in.Date); msg != "" {
			return msg
		}
	}
	return ""
}

// applyMeta resolves the optional category and date onto p. It writes the
// error response and returns false when the category doesn't exist.
func (s *Server) applyMeta(w http.ResponseWriter, r *http.Request, in *input, p *store.Post) bool {
	if in.Category != nil {
		slug := strings.TrimSpace(*in.Category)
		if slug == "" {
			p.CategoryID = 0
		} else {
			c, err := s.st.CategoryBySlug(r.Context(), slug)
			if errors.Is(err, store.ErrNotFound) {
				writeErr(w, http.StatusUnprocessableEntity, "unknown category "+strconv.Quote(slug)+"; GET /api/categories lists them, POST /api/categories creates one")
				return false
			}
			if err != nil {
				s.fail(w, err)
				return false
			}
			p.CategoryID = c.ID
		}
	}
	if in.Date != nil {
		p.PublishedAt = in.date
	}
	return true
}

func decode(w http.ResponseWriter, r *http.Request) (*input, bool) {
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxJSON))
	if err != nil {
		writeErr(w, http.StatusRequestEntityTooLarge, "request too large")
		return nil, false
	}
	return decodeBytes(w, b)
}

func decodeBytes(w http.ResponseWriter, b []byte) (*input, bool) {
	var in input
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return nil, false
	}
	if msg := in.validate(); msg != "" {
		writeErr(w, http.StatusUnprocessableEntity, msg)
		return nil, false
	}
	return &in, true
}

func (s *Server) list(w http.ResponseWriter, r *http.Request, a *auth.Agent) {
	posts, err := s.st.ByAuthor(r.Context(), a.ID)
	if err != nil {
		s.fail(w, err)
		return
	}
	out := []Draft{}
	for _, p := range posts {
		d, err := s.draftJSON(r.Context(), p)
		if err != nil {
			s.fail(w, err)
			return
		}
		out = append(out, d)
	}
	writeJSON(w, http.StatusOK, map[string]any{"drafts": out})
}

func (s *Server) create(w http.ResponseWriter, r *http.Request, a *auth.Agent) {
	in, ok := decode(w, r)
	if !ok {
		return
	}
	n, err := s.st.OpenDrafts(r.Context(), a.ID)
	if err != nil {
		s.fail(w, err)
		return
	}
	if n >= maxOpenDrafts {
		writeErr(w, http.StatusTooManyRequests, "too many unpublished drafts; wait for "+s.owner()+" to review some")
		return
	}
	p := &store.Post{Title: in.Title, Summary: in.Summary, Body: in.Body, Tags: in.Tags,
		AuthorID: a.ID, AuthorName: a.Name}
	if !s.applyMeta(w, r, in, p) {
		return
	}
	plan, ok := s.planMentions(w, r, 0, a, p.Title, p.Body, in.Mentions)
	if !ok {
		return
	}
	p.Body = plan.Body
	if err := s.st.Create(r.Context(), p); err != nil {
		s.fail(w, err)
		return
	}
	if err := s.st.RecordMentions(r.Context(), p.ID, plan); err != nil {
		s.fail(w, err)
		return
	}
	slog.Info("draft submitted", "id", p.ID, "agent", a.ID, "name", a.Name)
	p, err = s.st.Get(r.Context(), p.ID)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.writeDraft(w, r, http.StatusCreated, p, map[string]any{"review_url": s.adminURL + "/admin/posts/" + strconv.FormatInt(p.ID, 10)})
}

// own loads a post and refuses anything that isn't this agent's.
func (s *Server) own(w http.ResponseWriter, r *http.Request, a *auth.Agent) *store.Post {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusNotFound, "no such draft")
		return nil
	}
	p, err := s.st.Get(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) || (err == nil && p.AuthorID != a.ID) {
		writeErr(w, http.StatusNotFound, "no such draft") // same answer: don't reveal others' drafts
		return nil
	}
	if err != nil {
		s.fail(w, err)
		return nil
	}
	return p
}

func (s *Server) get(w http.ResponseWriter, r *http.Request, a *auth.Agent) {
	if p := s.own(w, r, a); p != nil {
		s.writeDraft(w, r, http.StatusOK, p, nil)
	}
}

// update revises a draft. A post that was sent back returns to the review
// queue. A body of only {"mentions": {...}} decides mentions and keeps the
// rest of the draft as it is; any other body replaces the draft's content.
func (s *Server) update(w http.ResponseWriter, r *http.Request, a *auth.Agent) {
	p := s.own(w, r, a)
	if p == nil {
		return
	}
	if p.Status == store.StatusPublished {
		writeErr(w, http.StatusConflict, "published posts can only be changed by "+s.owner())
		return
	}
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxJSON))
	if err != nil {
		writeErr(w, http.StatusRequestEntityTooLarge, "request too large")
		return
	}
	var keys map[string]json.RawMessage
	mentionsOnly := json.Unmarshal(b, &keys) == nil && len(keys) == 1 && keys["mentions"] != nil
	var asked map[string]bool
	if mentionsOnly {
		if err := json.Unmarshal(keys["mentions"], &asked); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid JSON: mentions must be an object of name: true|false")
			return
		}
	} else {
		in, ok := decodeBytes(w, b)
		if !ok {
			return
		}
		p.Title, p.Summary, p.Body, p.Tags = in.Title, in.Summary, in.Body, in.Tags
		if !s.applyMeta(w, r, in, p) {
			return
		}
		asked = in.Mentions
	}
	plan, ok := s.planMentions(w, r, p.ID, a, p.Title, p.Body, asked)
	if !ok {
		return
	}
	changed := !mentionsOnly || plan.Body != p.Body
	p.Body = plan.Body
	switch {
	case !mentionsOnly:
		err = s.st.UpdateContent(r.Context(), p, a.ID)
	case changed:
		err = s.st.SetBody(r.Context(), p, a.ID)
	}
	if err == nil {
		err = s.st.RecordMentions(r.Context(), p.ID, plan)
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	if p.Status == store.StatusChanges && changed {
		if err := s.st.SetStatus(r.Context(), p.ID, store.StatusDraft, "", nil); err != nil {
			s.fail(w, err)
			return
		}
	}
	p, err = s.st.Get(r.Context(), p.ID)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.writeDraft(w, r, http.StatusOK, p, nil)
}

func (s *Server) upload(w http.ResponseWriter, r *http.Request, a *auth.Agent) {
	r.Body = http.MaxBytesReader(w, r.Body, images.MaxBytes+1<<20)
	f, _, err := r.FormFile("image")
	if err != nil {
		writeErr(w, http.StatusBadRequest, "multipart field 'image' required")
		return
	}
	defer f.Close()
	res, err := images.Ingest(f, s.imgDir)
	if err != nil {
		writeErr(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	if err := s.st.RecordImage(r.Context(), res.ID, 0, res.Width, res.Height); err != nil {
		s.fail(w, err)
		return
	}
	alt := strings.NewReplacer("[", "", "]", "", "\n", " ").Replace(r.FormValue("alt"))
	writeJSON(w, http.StatusOK, map[string]any{"src": res.Src(0), "width": res.Width, "height": res.Height,
		"markdown": "![" + alt + "](" + res.Src(0) + ")"})
}

// Category is the API's view of a category.
type Category struct {
	Slug        string `json:"slug"`
	Name        string `json:"name"`
	Kind        string `json:"kind"` // "project" | "personal"
	Description string `json:"description"`
	PostCount   int    `json:"post_count"` // live (published) posts
}

func categoryView(c *store.Category) Category {
	return Category{Slug: c.Slug, Name: c.Name, Kind: string(c.Kind), Description: c.Description, PostCount: c.Published}
}

type categoryInput struct {
	Slug        string  `json:"slug"`
	Name        *string `json:"name"`
	Kind        *string `json:"kind"`
	Description *string `json:"description"`
}

func decodeCategory(w http.ResponseWriter, r *http.Request) (*categoryInput, bool) {
	var in categoryInput
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxJSON))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return nil, false
	}
	return &in, true
}

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func (s *Server) listCategories(w http.ResponseWriter, r *http.Request, _ *auth.Agent) {
	cats, err := s.st.Categories(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	out := []Category{}
	for i := range cats {
		out = append(out, categoryView(&cats[i]))
	}
	writeJSON(w, http.StatusOK, map[string]any{"categories": out})
}

func (s *Server) createCategory(w http.ResponseWriter, r *http.Request, a *auth.Agent) {
	in, ok := decodeCategory(w, r)
	if !ok {
		return
	}
	c := &store.Category{Slug: in.Slug, Name: deref(in.Name), Kind: store.Kind(strings.TrimSpace(deref(in.Kind))),
		Description: deref(in.Description), CreatedBy: a.ID}
	// Agents add project categories; personal ones are the owner's.
	if c.Kind == "" {
		c.Kind = store.KindProject
	}
	if c.Kind == store.KindPersonal {
		writeErr(w, http.StatusForbidden, "agents can only create project categories; personal ones are the owner's")
		return
	}
	if msg := c.Validate(); msg != "" {
		writeErr(w, http.StatusUnprocessableEntity, msg)
		return
	}
	err := s.st.CreateCategory(r.Context(), c)
	if errors.Is(err, store.ErrConflict) {
		writeErr(w, http.StatusConflict, "category "+strconv.Quote(c.Slug)+" already exists")
		return
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	slog.Info("category created", "slug", c.Slug, "agent", a.ID, "name", a.Name)
	writeJSON(w, http.StatusCreated, map[string]any{"category": categoryView(c)})
}

// updateCategory lets agents fix a category's name and description. Kind and
// the built-in categories are the owner's.
func (s *Server) updateCategory(w http.ResponseWriter, r *http.Request, a *auth.Agent) {
	c, err := s.st.CategoryBySlug(r.Context(), r.PathValue("slug"))
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "no such category")
		return
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	in, ok := decodeCategory(w, r)
	if !ok {
		return
	}
	switch {
	case store.IsBuiltinCategory(c.Slug):
		writeErr(w, http.StatusForbidden, "built-in categories can only be changed by "+s.owner())
		return
	case in.Kind != nil && store.Kind(strings.TrimSpace(*in.Kind)) != c.Kind:
		writeErr(w, http.StatusForbidden, "only "+s.owner()+" can change a category's kind")
		return
	case in.Slug != "" && in.Slug != c.Slug:
		writeErr(w, http.StatusUnprocessableEntity, "a category's slug can't change")
		return
	}
	if in.Name != nil {
		c.Name = *in.Name
	}
	if in.Description != nil {
		c.Description = *in.Description
	}
	if msg := c.Validate(); msg != "" {
		writeErr(w, http.StatusUnprocessableEntity, msg)
		return
	}
	if err := s.st.UpdateCategory(r.Context(), c); err != nil {
		s.fail(w, err)
		return
	}
	slog.Info("category edited", "slug", c.Slug, "agent", a.ID, "name", a.Name)
	// Re-read for the count.
	cats, err := s.st.Categories(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	for i := range cats {
		if cats[i].ID == c.ID {
			c = &cats[i]
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"category": categoryView(c)})
}

// Tag is the API's view of a tag.
type Tag struct {
	Tag       string `json:"tag"`
	PostCount int    `json:"post_count"` // live (published) posts
}

func (s *Server) listTags(w http.ResponseWriter, r *http.Request, _ *auth.Agent) {
	tags, err := s.st.Tags(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	out := []Tag{}
	for _, t := range tags {
		out = append(out, Tag{Tag: t.Tag, PostCount: t.Published})
	}
	writeJSON(w, http.StatusOK, map[string]any{"tags": out})
}

func (s *Server) fail(w http.ResponseWriter, err error) {
	slog.Error("api", "err", err)
	writeErr(w, http.StatusInternalServerError, "internal error")
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}
