// Package admin is the owner's editing and approval panel. It is served only on
// the admin listener, which is never routed to the internet.
package admin

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"html/template"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/martinsaul/logbook/internal/auth"
	"github.com/martinsaul/logbook/internal/ident"
	"github.com/martinsaul/logbook/internal/images"
	"github.com/martinsaul/logbook/internal/render"
	"github.com/martinsaul/logbook/internal/store"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static
var staticFS embed.FS

// SignIn is the admin sign-in flow (the external sign-in service in production).
type SignIn interface {
	Start() (authorizeURL, state string)
	Finish(ctx context.Context, q url.Values, cookieState string) (sub string, err error)
}

type Server struct {
	st       *store.Store
	signin   SignIn
	sessions *auth.Sessions
	imgDir   string
	public   http.Handler // the public site, also reachable on the internal host
	pages    map[string]*template.Template
	extra    []func(*http.ServeMux)
	subKeys  *ident.SubscriberKeys // decrypts subscriber addresses for the list; nil = hidden
	opts     Options
}

// Options are site-wide admin settings.
type Options struct {
	OwnerName    string  // display name of the owner's posts and edits; default "Owner"
	SignInOrigin string  // the sign-in service origin, allowed as a form-action in the CSP
	SourceURL    string  // the source-code link in the footer (AGPL-3.0 section 13)
	Linter       *Linter // leak lint for the editor; nil = built-in rules only
}

// Configure sets the site-wide admin options.
func (s *Server) Configure(o Options) { s.opts = o }

func (s *Server) ownerName() string {
	if s.opts.OwnerName != "" {
		return s.opts.OwnerName
	}
	return "Owner"
}

func (s *Server) linter() *Linter {
	if s.opts.Linter != nil {
		return s.opts.Linter
	}
	return NewLinter()
}

// SetSubscriberKeys lets the Subscribers page show (decrypted) addresses.
func (s *Server) SetSubscriberKeys(k *ident.SubscriberKeys) { s.subKeys = k }

// Mount lets other packages (the agent API) add routes to the admin listener.
func (s *Server) Mount(register func(*http.ServeMux)) { s.extra = append(s.extra, register) }

func New(st *store.Store, signin SignIn, imgDir string, public http.Handler) *Server {
	s := &Server{st: st, signin: signin, sessions: auth.NewSessions(), imgDir: imgDir, public: public}
	funcs := template.FuncMap{
		"owner":   s.ownerName,
		"ownerID": func() string { return store.OwnerID },
		"md":      render.HTML,
		"tags":    func(t []string) string { return strings.Join(t, ", ") },
		"when":    func(t time.Time) string { return t.Local().Format("2 Jan 2006 15:04") },
		"dtlocal": func(t *time.Time) string {
			if t == nil {
				return ""
			}
			return t.Local().Format(dateLayout)
		},
		"builtin":      store.IsBuiltinCategory,
		"projectLines": projectLines,
		"label":        statusLabel,
		"dict": func(kv ...any) map[string]any {
			m := map[string]any{}
			for i := 0; i+1 < len(kv); i += 2 {
				m[kv[i].(string)] = kv[i+1]
			}
			return m
		},
	}
	pages := map[string]*template.Template{}
	for _, name := range []string{"login", "dashboard", "edit", "revisions", "preview", "comments", "categories", "tags", "commenters", "subscribers", "agents"} {
		pages[name] = template.Must(template.New("").Funcs(funcs).ParseFS(templateFS, "templates/layout.html", "templates/"+name+".html"))
	}
	s.pages = pages
	return s
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /admin/login", s.login)
	mux.HandleFunc("GET /admin/auth/start", s.authStart)
	mux.HandleFunc("GET /admin/auth/callback", s.authCallback)
	mux.Handle("GET /admin/static/", http.StripPrefix("/admin", http.FileServerFS(staticFS)))

	mux.Handle("POST /admin/logout", s.authed(s.logout))
	mux.Handle("GET /admin/{$}", s.authed(s.dashboard))
	mux.Handle("GET /admin/analytics", s.authed(s.analytics))
	mux.Handle("GET /admin/posts/new", s.authed(s.newPost))
	mux.Handle("POST /admin/posts", s.authed(s.create))
	mux.Handle("GET /admin/posts/{id}", s.authed(s.edit))
	mux.Handle("POST /admin/posts/{id}", s.authed(s.save))
	mux.Handle("GET /admin/posts/{id}/preview", s.authed(s.preview))
	mux.Handle("GET /admin/posts/{id}/revisions", s.authed(s.revisions))
	mux.Handle("POST /admin/images", s.authed(s.uploadImage))
	mux.Handle("GET /admin/comments", s.authed(s.comments))
	mux.Handle("POST /admin/comments/{id}", s.authed(s.moderate))
	mux.Handle("GET /admin/commenters", s.authed(s.commenters))
	mux.Handle("POST /admin/commenters/{id}", s.authed(s.editCommenter))
	mux.Handle("GET /admin/subscribers", s.authed(s.subscribers))
	mux.Handle("POST /admin/subscribers/{id}", s.authed(s.removeSubscriber))
	mux.Handle("GET /admin/categories", s.authed(s.categories))
	mux.Handle("POST /admin/categories", s.authed(s.createCategory))
	mux.Handle("POST /admin/categories/{id}", s.authed(s.editCategory))
	mux.Handle("GET /admin/tags", s.authed(s.tags))
	mux.Handle("GET /admin/agents", s.authed(s.agents))
	mux.Handle("POST /admin/agents/{id}", s.authed(s.editAgent))
	mux.Handle("POST /admin/tags", s.authed(s.editTag))
	mux.Handle("GET /admin", http.RedirectHandler("/admin/", http.StatusFound))
	for _, register := range s.extra {
		register(mux)
	}
	if s.public != nil {
		mux.Handle("/", s.public)
	}
	return adminHeaders(mux, s.opts.SignInOrigin)
}

type ctxKey struct{}

type sess struct{ sub, csrf string }

// authed requires a session, and a matching CSRF token on anything but GET.
func (s *Server) authed(h http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sub, csrf, ok := s.sessions.Get(r)
		if !ok {
			if r.Method == http.MethodGet {
				http.Redirect(w, r, "/admin/login", http.StatusFound)
			} else {
				http.Error(w, "signed out", http.StatusUnauthorized)
			}
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			tok := r.Header.Get("X-CSRF")
			if tok == "" {
				tok = r.PostFormValue("csrf")
			}
			if !auth.CSRFOK(csrf, tok) {
				http.Error(w, "bad csrf token", http.StatusForbidden)
				return
			}
		}
		h(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, sess{sub, csrf})))
	})
}

func current(r *http.Request) sess { v, _ := r.Context().Value(ctxKey{}).(sess); return v }

type page struct {
	SourceURL string // footer source link
	Title     string
	CSRF      string
	Flash     string
	Post      *store.Post
	Posts     map[string][]*store.Post // by status; string keys so the template's index works
	Revs      []store.Revision
	Lint      []string
	Error     string
	Schedule  string
	Comments  []store.Comment
	Pending   int
	Cats      []store.Category
	Tags      []store.TagCount
	Mentions  []store.PendingMention // agent names in the post awaiting a decision
	Agents    []store.Agent

	Commenters  []store.Commenter
	Subscribers []subscriberRow
	SubActive   int
	SubPending  int

	PostStats *postStats // last 30 days, on a published post's edit page
}

type subscriberRow struct {
	ID        int64
	Email     string
	Confirmed bool
	Since     time.Time
}

func (s *Server) render(w http.ResponseWriter, r *http.Request, status int, name string, p page) {
	p.CSRF = current(r).csrf
	p.SourceURL = s.opts.SourceURL
	if p.Flash == "" {
		p.Flash = r.URL.Query().Get("flash")
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if err := s.pages[name].ExecuteTemplate(w, "layout", p); err != nil {
		slog.Error("admin render", "page", name, "err", err)
	}
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, http.StatusOK, "login", page{Title: "Sign in", Error: r.URL.Query().Get("error")})
}

func (s *Server) authStart(w http.ResponseWriter, r *http.Request) {
	u, state := s.signin.Start()
	http.SetCookie(w, &http.Cookie{Name: auth.StateCookie, Value: state, Path: "/", HttpOnly: true,
		Secure: true, SameSite: http.SameSiteLaxMode, MaxAge: 300}) // Lax: it must survive the top-level redirect back
	http.Redirect(w, r, u, http.StatusFound)
}

func (s *Server) authCallback(w http.ResponseWriter, r *http.Request) {
	c, _ := r.Cookie(auth.StateCookie)
	http.SetCookie(w, &http.Cookie{Name: auth.StateCookie, Value: "", Path: "/", HttpOnly: true, Secure: true, MaxAge: -1})
	state := ""
	if c != nil {
		state = c.Value
	}
	sub, err := s.signin.Finish(r.Context(), r.URL.Query(), state)
	if err != nil {
		slog.Warn("admin sign-in failed", "err", err)
		http.Redirect(w, r, "/admin/login?error=Sign-in+failed", http.StatusFound)
		return
	}
	s.sessions.Create(w, sub)
	http.Redirect(w, r, "/admin/", http.StatusFound)
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	s.sessions.Destroy(w, r)
	http.Redirect(w, r, "/admin/login", http.StatusSeeOther)
}

func (s *Server) dashboard(w http.ResponseWriter, r *http.Request) {
	all, err := s.st.All(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	groups := map[string][]*store.Post{}
	for _, p := range all {
		groups[string(p.Status)] = append(groups[string(p.Status)], p)
	}
	pending, err := s.st.PendingCount(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	active, waiting, err := s.st.SubscriberCounts(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	s.render(w, r, http.StatusOK, "dashboard", page{Title: "Logbook admin", Posts: groups, Pending: pending,
		SubActive: active, SubPending: waiting})
}

func (s *Server) newPost(w http.ResponseWriter, r *http.Request) {
	s.editPage(w, r, http.StatusOK, page{Title: "New post", Post: &store.Post{}})
}

// editPage renders the editor with the category list filled in.
func (s *Server) editPage(w http.ResponseWriter, r *http.Request, status int, p page) {
	cats, err := s.st.Categories(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	p.Cats = cats
	s.render(w, r, status, "edit", p)
}

func (s *Server) create(w http.ResponseWriter, r *http.Request) {
	p := &store.Post{AuthorID: store.OwnerID, AuthorName: s.ownerName()}
	readForm(r, p)
	msg := s.formMeta(r, p, nil)
	if msg == "" && p.Title == "" {
		msg = "A title is required."
	}
	if msg != "" {
		s.editPage(w, r, http.StatusBadRequest, page{Title: "New post", Post: p, Error: msg})
		return
	}
	if err := s.st.Create(r.Context(), p); err != nil {
		s.fail(w, err)
		return
	}
	http.Redirect(w, r, "/admin/posts/"+strconv.FormatInt(p.ID, 10)+"?flash=Created", http.StatusSeeOther)
}

func (s *Server) load(w http.ResponseWriter, r *http.Request) *store.Post {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return nil
	}
	p, err := s.st.Get(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return nil
	}
	if err != nil {
		s.fail(w, err)
		return nil
	}
	return p
}

func (s *Server) edit(w http.ResponseWriter, r *http.Request) {
	p := s.load(w, r)
	if p == nil {
		return
	}
	pending, err := s.st.PendingMentions(r.Context(), p.ID, p.AuthorID, p.Title, p.Body)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.editPage(w, r, http.StatusOK, page{Title: "Edit: " + p.Title, Post: p, Lint: s.linter().Lint(p.Title + "\n" + p.Summary + "\n" + p.Body), Mentions: pending,
		PostStats: s.postStats(r.Context(), p)})
}

// save handles every button on the edit form: save, publish, unpublish, request changes.
func (s *Server) save(w http.ResponseWriter, r *http.Request) {
	p := s.load(w, r)
	if p == nil {
		return
	}
	before := *p
	readForm(r, p)
	ctx := r.Context()
	action := r.PostFormValue("action")
	bad := func(msg string) {
		s.editPage(w, r, http.StatusBadRequest, page{Title: "Edit", Post: p, Error: msg})
	}
	if msg := s.formMeta(r, p, before.PublishedAt); msg != "" {
		bad(msg)
		return
	}
	if p.Title == "" {
		bad("A title is required.")
		return
	}
	live := before.Status == store.StatusPublished && action != "unpublish"
	if p.CategoryID == 0 && (action == "publish" || live) {
		bad("Pick a category before publishing. Every live post needs one (One-pagers for single-post projects, Personal for your own).")
		return
	}
	contentChanged := p.Title != before.Title || p.Body != before.Body || p.Summary != before.Summary ||
		strings.Join(p.Tags, ",") != strings.Join(before.Tags, ",") || p.CoverImage != before.CoverImage
	metaChanged := p.CategoryID != before.CategoryID || !sameTime(p.PublishedAt, before.PublishedAt)
	switch {
	case contentChanged:
		if err := s.st.UpdateContent(ctx, p, store.OwnerID); err != nil {
			s.fail(w, err)
			return
		}
	case metaChanged:
		if err := s.st.SetMeta(ctx, p.ID, p.CategoryID, p.PublishedAt); err != nil {
			s.fail(w, err)
			return
		}
	}
	flash := "Saved"
	var err error
	if name, yes, ok := mentionAction(action); ok {
		msg, err := s.decideMention(r, p, name, yes)
		if err != nil {
			s.fail(w, err)
			return
		}
		if msg != "" {
			bad(msg)
			return
		}
		flash = name + " left as plain text"
		if yes {
			flash = "Linked " + name + " to their agent page"
		}
		action = "save"
	}
	switch action {
	case "publish":
		// An empty date means now; a set one (past or future) is kept.
		err = s.st.SetStatus(ctx, p.ID, store.StatusPublished, "", nil)
		flash = "Published"
		if p.PublishedAt != nil && p.PublishedAt.After(time.Now()) {
			flash = "Scheduled for " + p.PublishedAt.Local().Format("2 Jan 2006 15:04")
		} else if p.PublishedAt != nil {
			flash = "Published, dated " + p.PublishedAt.Local().Format("2 Jan 2006 15:04")
		}
		if pending, perr := s.st.PendingMentions(ctx, p.ID, p.AuthorID, p.Title, p.Body); perr == nil && len(pending) > 0 {
			flash += " (" + strconv.Itoa(len(pending)) + " agent name(s) left unlinked)"
		}
	case "unpublish":
		err, flash = s.st.SetStatus(ctx, p.ID, store.StatusDraft, "", nil), "Unpublished (back to draft)"
	case "changes":
		notes := strings.TrimSpace(r.PostFormValue("notes"))
		if notes == "" {
			bad("Say what needs changing.")
			return
		}
		err, flash = s.st.SetStatus(ctx, p.ID, store.StatusChanges, notes, nil), "Sent back to "+p.AuthorName
	default:
		if live && p.PublishedAt != nil && p.PublishedAt.After(time.Now()) {
			flash = "Saved; hidden until " + p.PublishedAt.Local().Format("2 Jan 2006 15:04")
		}
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	http.Redirect(w, r, "/admin/posts/"+strconv.FormatInt(p.ID, 10)+"?flash="+url.QueryEscape(flash), http.StatusSeeOther)
}

func sameTime(a, b *time.Time) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Unix() == b.Unix()
}

func (s *Server) preview(w http.ResponseWriter, r *http.Request) {
	if p := s.load(w, r); p != nil {
		s.render(w, r, http.StatusOK, "preview", page{Title: "Preview: " + p.Title, Post: p})
	}
}

func (s *Server) revisions(w http.ResponseWriter, r *http.Request) {
	p := s.load(w, r)
	if p == nil {
		return
	}
	revs, err := s.st.Revisions(r.Context(), p.ID)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.render(w, r, http.StatusOK, "revisions", page{Title: "History: " + p.Title, Post: p, Revs: revs})
}

func (s *Server) uploadImage(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, images.MaxBytes+1<<20)
	f, _, err := r.FormFile("image")
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "no image"})
		return
	}
	defer f.Close()
	res, err := images.Ingest(f, s.imgDir)
	if err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": err.Error()})
		return
	}
	postID, _ := strconv.ParseInt(r.FormValue("post"), 10, 64)
	if err := s.st.RecordImage(r.Context(), res.ID, postID, res.Width, res.Height); err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"src": res.Src(0), "width": res.Width, "height": res.Height})
}

func (s *Server) comments(w http.ResponseWriter, r *http.Request) {
	cs, err := s.st.Comments(r.Context(), 0, true)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.render(w, r, http.StatusOK, "comments", page{Title: "Comments", Comments: cs})
}

func (s *Server) moderate(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	flash := "Approved"
	switch r.PostFormValue("action") {
	case "delete":
		err, flash = s.st.DeleteComment(r.Context(), id), "Deleted"
	case "reject":
		err, flash = s.st.RejectComment(r.Context(), id), "Rejected"
	default:
		err = s.st.ApproveComment(r.Context(), id)
	}
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	http.Redirect(w, r, "/admin/comments?flash="+flash, http.StatusSeeOther)
}

func (s *Server) commenters(w http.ResponseWriter, r *http.Request) {
	cs, err := s.st.Commenters(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	s.render(w, r, http.StatusOK, "commenters", page{Title: "Commenters", Commenters: cs})
}

// editCommenter trusts/untrusts or blocks/unblocks a commenter.
func (s *Server) editCommenter(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	var flash string
	switch r.PostFormValue("action") {
	case "trust":
		err, flash = s.st.SetCommenterTrusted(r.Context(), id, true), "Trusted: their comments now go live immediately"
	case "untrust":
		err, flash = s.st.SetCommenterTrusted(r.Context(), id, false), "No longer trusted"
	case "block":
		err, flash = s.st.SetCommenterBlocked(r.Context(), id, true), "Blocked"
	case "unblock":
		err, flash = s.st.SetCommenterBlocked(r.Context(), id, false), "Unblocked"
	default:
		http.Error(w, "unknown action", http.StatusBadRequest)
		return
	}
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	back := "/admin/commenters"
	if r.PostFormValue("return") == "comments" {
		back = "/admin/comments"
	}
	http.Redirect(w, r, back+"?flash="+url.QueryEscape(flash), http.StatusSeeOther)
}

func (s *Server) subscribers(w http.ResponseWriter, r *http.Request) {
	subs, err := s.st.Subscribers(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	p := page{Title: "Subscribers"}
	for _, sub := range subs {
		row := subscriberRow{ID: sub.ID, Confirmed: sub.Confirmed, Since: sub.CreatedAt, Email: "(encrypted; key not loaded)"}
		if sub.ConfirmedAt != nil {
			row.Since = *sub.ConfirmedAt
		}
		if s.subKeys != nil {
			if e, err := s.subKeys.Open(sub.EmailEnc); err == nil {
				row.Email = e
			} else {
				row.Email = "(can't decrypt)"
			}
		}
		if sub.Confirmed {
			p.SubActive++
		} else {
			p.SubPending++
		}
		p.Subscribers = append(p.Subscribers, row)
	}
	s.render(w, r, http.StatusOK, "subscribers", p)
}

func (s *Server) removeSubscriber(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if err := s.st.DeleteSubscriber(r.Context(), id); err != nil {
		s.fail(w, err)
		return
	}
	http.Redirect(w, r, "/admin/subscribers?flash=Removed", http.StatusSeeOther)
}

func readForm(r *http.Request, p *store.Post) {
	p.Title = strings.TrimSpace(r.PostFormValue("title"))
	p.Summary = strings.TrimSpace(r.PostFormValue("summary"))
	p.Body = strings.ReplaceAll(r.PostFormValue("body"), "\r\n", "\n")
	p.Tags = store.NormalizeTags(strings.Split(r.PostFormValue("tags"), ","))
}

// dateLayout is the HTML datetime-local format, in the server's local zone.
const dateLayout = "2006-01-02T15:04"

// formMeta reads the category, post date and tag count from the editor form.
// keep is the date an empty field falls back to (a live post keeps its date);
// nil means an empty field clears it ("now, when published").
func (s *Server) formMeta(r *http.Request, p *store.Post, keep *time.Time) string {
	if len(p.Tags) > store.MaxTags {
		return "At most " + strconv.Itoa(store.MaxTags) + " tags."
	}
	p.CategoryID = 0
	if v := r.PostFormValue("category"); v != "" {
		id, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return "Unknown category."
		}
		c, err := s.st.CategoryByID(r.Context(), id)
		if err != nil {
			return "Unknown category."
		}
		p.CategoryID, p.Category = c.ID, c
	}
	v := strings.TrimSpace(r.PostFormValue("published_at"))
	if v == "" {
		if p.Status == store.StatusPublished {
			p.PublishedAt = keep
		} else {
			p.PublishedAt = nil
		}
		return ""
	}
	t, err := time.ParseInLocation(dateLayout, v, time.Local)
	if err != nil {
		return "Bad date; use the date picker (YYYY-MM-DDTHH:MM)."
	}
	if t.Year() < 1970 {
		return "Date too far in the past."
	}
	p.PublishedAt = &t
	return ""
}

func (s *Server) categories(w http.ResponseWriter, r *http.Request) {
	cats, err := s.st.Categories(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	s.render(w, r, http.StatusOK, "categories", page{Title: "Categories", Cats: cats})
}

func (s *Server) categoryError(w http.ResponseWriter, r *http.Request, msg string) {
	cats, err := s.st.Categories(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	s.render(w, r, http.StatusBadRequest, "categories", page{Title: "Categories", Cats: cats, Error: msg})
}

func (s *Server) createCategory(w http.ResponseWriter, r *http.Request) {
	c := &store.Category{Slug: r.PostFormValue("slug"), Name: r.PostFormValue("name"),
		Kind: store.Kind(r.PostFormValue("kind")), Description: r.PostFormValue("description"), CreatedBy: store.OwnerID}
	if msg := c.Validate(); msg != "" {
		s.categoryError(w, r, "New category: "+msg+".")
		return
	}
	err := s.st.CreateCategory(r.Context(), c)
	if errors.Is(err, store.ErrConflict) {
		s.categoryError(w, r, "A category with slug "+strconv.Quote(c.Slug)+" already exists.")
		return
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	http.Redirect(w, r, "/admin/categories?flash="+url.QueryEscape("Created "+c.Name), http.StatusSeeOther)
}

func (s *Server) editCategory(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	c, err := s.st.CategoryByID(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	flash := "Saved " + c.Name
	if r.PostFormValue("action") == "delete" {
		switch err := s.st.DeleteCategory(r.Context(), id); {
		case errors.Is(err, store.ErrBuiltin):
			s.categoryError(w, r, c.Name+" is built in and can't be deleted.")
			return
		case errors.Is(err, store.ErrNotEmpty):
			s.categoryError(w, r, c.Name+" still has posts; move them first.")
			return
		case err != nil:
			s.fail(w, err)
			return
		}
		flash = "Deleted " + c.Name
	} else {
		c.Name, c.Description, c.Kind = r.PostFormValue("name"), r.PostFormValue("description"), store.Kind(r.PostFormValue("kind"))
		if msg := c.Validate(); msg != "" {
			s.categoryError(w, r, c.Slug+": "+msg+".")
			return
		}
		if err := s.st.UpdateCategory(r.Context(), c); err != nil {
			s.fail(w, err)
			return
		}
	}
	http.Redirect(w, r, "/admin/categories?flash="+url.QueryEscape(flash), http.StatusSeeOther)
}

func (s *Server) tags(w http.ResponseWriter, r *http.Request) {
	tags, err := s.st.Tags(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	s.render(w, r, http.StatusOK, "tags", page{Title: "Tags", Tags: tags})
}

// editTag renames, merges or deletes a tag across every post.
func (s *Server) editTag(w http.ResponseWriter, r *http.Request) {
	tag, to := r.PostFormValue("tag"), r.PostFormValue("to")
	var flash string
	var err error
	switch r.PostFormValue("action") {
	case "delete":
		err, flash = s.st.DeleteTag(r.Context(), tag), "Deleted "+tag
	case "merge":
		ok, terr := s.tagExists(r, store.TagSlug(to))
		if terr != nil {
			s.fail(w, terr)
			return
		}
		if !ok {
			s.tagError(w, r, "Merge target "+strconv.Quote(to)+" isn't an existing tag. Use Rename to make a new one.")
			return
		}
		fallthrough
	case "rename":
		var final string
		var merged bool
		final, merged, err = s.st.RenameTag(r.Context(), tag, to)
		flash = "Renamed " + tag + " to " + final
		if merged {
			flash = "Merged " + tag + " into " + final
		}
	default:
		http.Error(w, "unknown action", http.StatusBadRequest)
		return
	}
	switch {
	case errors.Is(err, store.ErrNotFound):
		s.tagError(w, r, "No tag "+strconv.Quote(tag)+".")
		return
	case errors.Is(err, store.ErrEmptyTag):
		s.tagError(w, r, "The new name has no letters or digits.")
		return
	case err != nil:
		s.fail(w, err)
		return
	}
	http.Redirect(w, r, "/admin/tags?flash="+url.QueryEscape(flash), http.StatusSeeOther)
}

func (s *Server) tagExists(r *http.Request, tag string) (bool, error) {
	tags, err := s.st.Tags(r.Context())
	if err != nil {
		return false, err
	}
	for _, t := range tags {
		if t.Tag == tag {
			return true, nil
		}
	}
	return false, nil
}

func (s *Server) tagError(w http.ResponseWriter, r *http.Request, msg string) {
	tags, err := s.st.Tags(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	s.render(w, r, http.StatusBadRequest, "tags", page{Title: "Tags", Tags: tags, Error: msg})
}

func (s *Server) fail(w http.ResponseWriter, err error) {
	slog.Error("admin", "err", err)
	http.Error(w, "something broke", http.StatusInternalServerError)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func statusLabel(s store.Status) string {
	switch s {
	case store.StatusDraft:
		return "Draft"
	case store.StatusChanges:
		return "Changes requested"
	case store.StatusPublished:
		return "Published"
	}
	return string(s)
}

// adminHeaders sets the admin security headers. signInOrigin, when set, is
// allowed as a form-action so the sign-in redirect chain isn't blocked.
func adminHeaders(next http.Handler, signInOrigin string) http.Handler {
	formAction := ""
	if signInOrigin != "" && !strings.ContainsAny(signInOrigin, " ;'\"\r\n") {
		formAction = " " + signInOrigin
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/admin") {
			h := w.Header()
			h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' blob: data:; connect-src 'self'; form-action 'self'"+formAction+"; base-uri 'none'; frame-ancestors 'self'")
			h.Set("X-Content-Type-Options", "nosniff")
			h.Set("Referrer-Policy", "same-origin")
			h.Set("X-Robots-Tag", "noindex")
		}
		next.ServeHTTP(w, r)
	})
}
