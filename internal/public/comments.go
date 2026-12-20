package public

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/martinsaul/logbook/internal/clientip"

	"github.com/martinsaul/logbook/internal/ident"
	"github.com/martinsaul/logbook/internal/mail"
	"github.com/martinsaul/logbook/internal/store"
)

// Comments are email-verified. A visitor writes a comment and presses Send;
// without a commenter cookie they're asked for an email address, and get a
// one-time code plus a magic link. Verifying files the comment (moderated,
// unless the owner trusts the commenter) and sets a year-long cookie so they
// aren't asked again on this device. The address is never stored past
// verification: commenters are a keyed hash of it.
//
// Bots are still kept out before any email is sent: a hidden honeypot, an
// HMAC form token that must be between 3 s and 24 h old, and a per-IP token
// bucket. Every POST also passes net/http's cross-origin (CSRF) protection.
const (
	maxComment   = 2000
	maxBodyBytes = 8 << 10
	minFillTime  = 3 * time.Second
	maxFormAge   = 24 * time.Hour
	burst        = 3                // comments per IP...
	refill       = 10 * time.Minute // ...then one per refill period

	codeTTL         = 10 * time.Minute
	maxCodeTries    = 5
	sessionTTL      = 365 * 24 * time.Hour
	commenterCookie = "__Host-logbook-commenter"

	// Email send limits (codes and subscription confirmations).
	perEmailSends  = 3
	perEmailWindow = 15 * time.Minute
	perIPSends     = 10
	perIPWindow    = time.Hour
)

type limiter struct {
	mu      sync.Mutex
	buckets map[string]*bucket
}

type bucket struct {
	tokens float64
	last   time.Time
}

func (l *limiter) allow(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.buckets) > 10000 { // forget everyone rather than grow unbounded
		l.buckets = map[string]*bucket{}
	}
	b, ok := l.buckets[key]
	if !ok {
		b = &bucket{tokens: burst, last: now}
		l.buckets[key] = b
	}
	b.tokens += now.Sub(b.last).Seconds() / refill.Seconds()
	if b.tokens > burst {
		b.tokens = burst
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// formToken binds a timestamp to a post: base64(ts) + "." + base64(hmac).
// The subscribe box uses postID -1.
func (s *Server) formToken(postID int64, at time.Time) string {
	ts := make([]byte, 8)
	binary.BigEndian.PutUint64(ts, uint64(at.Unix()))
	return base64.RawURLEncoding.EncodeToString(ts) + "." + base64.RawURLEncoding.EncodeToString(s.mac(postID, ts))
}

func (s *Server) mac(postID int64, ts []byte) []byte {
	m := hmac.New(sha256.New, s.cfg.Secret)
	m.Write([]byte("comment-form\x00" + strconv.FormatInt(postID, 10) + "\x00"))
	m.Write(ts)
	return m.Sum(nil)[:16]
}

func (s *Server) checkToken(postID int64, tok string, now time.Time) error {
	a, b, ok := strings.Cut(tok, ".")
	if !ok {
		return errors.New("malformed token")
	}
	ts, err1 := base64.RawURLEncoding.DecodeString(a)
	sig, err2 := base64.RawURLEncoding.DecodeString(b)
	if err1 != nil || err2 != nil || len(ts) != 8 || !hmac.Equal(sig, s.mac(postID, ts)) {
		return errors.New("bad token")
	}
	age := now.Sub(time.Unix(int64(binary.BigEndian.Uint64(ts)), 0))
	if age < minFillTime {
		return errors.New("too fast")
	}
	if age > maxFormAge {
		return errors.New("form expired")
	}
	return nil
}

// sessionFormToken ties identity forms (/me) to the commenter's cookie.
func (s *Server) sessionFormToken(sessionHash string) string {
	m := hmac.New(sha256.New, s.cfg.Secret)
	m.Write([]byte("commenter-form\x00" + sessionHash))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil)[:16])
}

// clientIP is the visitor's address: the proxy-supplied header only when the
// peer is a trusted proxy, otherwise the peer itself.
func (s *Server) clientIP(r *http.Request) string {
	return clientip.ClientIP(r, s.cfg.TrustedProxies)
}

func (s *Server) ipHash(ip string) string {
	m := hmac.New(sha256.New, s.cfg.Secret)
	m.Write([]byte("ip\x00" + ip))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil)[:12])
}

func (s *Server) mailUp() bool { return s.cfg.Mail != nil && s.cfg.Mail.Available() }

// commentsOn: new visitors can verify (key present and the relay is up).
func (s *Server) commentsOn() bool { return s.cfg.CommenterKey != nil && s.mailUp() }

// identify resolves the commenter cookie. It returns nil when absent/invalid.
func (s *Server) identify(r *http.Request) (*store.Commenter, string) {
	if s.cfg.CommenterKey == nil {
		return nil, ""
	}
	c, err := r.Cookie(commenterCookie)
	if err != nil || c.Value == "" || len(c.Value) > 100 {
		return nil, ""
	}
	h := ident.TokenHash(c.Value)
	cm, err := s.st.CommenterBySession(r.Context(), h, s.now())
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			slog.Error("commenter session", "err", err)
		}
		return nil, ""
	}
	return cm, h
}

func setCommenterCookie(w http.ResponseWriter, tok string, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: commenterCookie, Value: tok, Path: "/", HttpOnly: true, Secure: true,
		SameSite: http.SameSiteLaxMode, MaxAge: maxAge})
}

// allowEmail applies the per-IP and per-address send limits. It reports
// (ipOK, emailOK); callers show a generic page either way for emailOK.
func (s *Server) allowEmail(ctx context.Context, ipBucket, emailBucket string) (bool, bool, error) {
	now := s.now()
	n, err := s.st.SendCount(ctx, ipBucket, now.Add(-perIPWindow))
	if err != nil {
		return false, false, err
	}
	if n >= perIPSends {
		return false, false, nil
	}
	n, err = s.st.SendCount(ctx, emailBucket, now.Add(-perEmailWindow))
	if err != nil {
		return false, false, err
	}
	return true, n < perEmailSends, nil
}

func (s *Server) postComment(w http.ResponseWriter, r *http.Request) {
	slug := r.PathValue("slug")
	back := "/p/" + slug
	p, err := s.st.PublishedBySlug(r.Context(), slug)
	if errors.Is(err, store.ErrNotFound) {
		s.notFound(w)
		return
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "comment too large", http.StatusRequestEntityTooLarge)
		return
	}
	now := s.now()
	redirect := func(state string) { http.Redirect(w, r, back+"?comment="+state+"#comments", http.StatusSeeOther) }

	// Bots that fill the honeypot get a cheerful lie.
	if r.PostForm.Get("website") != "" {
		redirect("pending")
		return
	}
	tok := r.PostForm.Get("t")
	if err := s.checkToken(p.ID, tok, now); err != nil {
		slog.Info("comment refused", "reason", err)
		redirect("retry")
		return
	}
	body := clean(r.PostForm.Get("comment"), maxComment, false)
	if body == "" {
		redirect("empty")
		return
	}
	// A reply: threads are one level deep, and answering a reply prefixes
	// "@Name ". An answered comment that's gone just starts a new thread.
	var parent, replyTo int64
	if id, err := strconv.ParseInt(r.PostForm.Get("parent_id"), 10, 64); err == nil && id > 0 {
		par, prefix, err := s.st.ReplyTarget(r.Context(), p.ID, id)
		switch {
		case err == nil:
			parent, replyTo = par, id
			if !strings.HasPrefix(body, prefix) {
				body = clean(prefix+body, maxComment, false)
			}
		case !errors.Is(err, store.ErrNotFound):
			s.fail(w, err)
			return
		}
	}
	if s.cfg.CommenterKey == nil {
		redirect("unavailable")
		return
	}
	hash := s.ipHash(s.clientIP(r))

	// Known on this device: post straight away.
	if cm, _ := s.identify(r); cm != nil {
		if cm.Blocked {
			redirect("blocked")
			return
		}
		if !s.limit.allow(hash, now) {
			redirect("slow")
			return
		}
		c := &store.Comment{PostID: p.ID, Body: body, CommenterID: cm.ID, Approved: cm.Trusted, ParentID: parent, ReplyTo: replyTo}
		err := s.st.AddComment(r.Context(), c, hash)
		if errors.Is(err, store.ErrQueueFull) {
			redirect("slow")
			return
		}
		if err != nil {
			s.fail(w, err)
			return
		}
		if cm.Trusted {
			redirect("posted")
		} else {
			redirect("pending")
		}
		return
	}

	if !s.mailUp() {
		redirect("unavailable")
		return
	}
	d := pageData{Site: s.cfg, Meta: Meta{Title: "Confirm your email - " + s.cfg.Title}, Post: p, FormTok: tok, Draft: body, ReplyID: replyTo}
	if r.PostForm.Get("step") != "email" {
		s.renderPrivate(w, http.StatusOK, "comment_email", d)
		return
	}
	email := ident.NormalizeEmail(r.PostForm.Get("email"))
	if !ident.ValidEmail(email) {
		d.Error = "That doesn't look like an email address."
		d.Email = r.PostForm.Get("email")
		s.renderPrivate(w, http.StatusBadRequest, "comment_email", d)
		return
	}
	ck := s.cfg.CommenterKey
	ipBucket, emailBucket := "ip:"+hash, "email:"+ck.LimitKey(email)
	ipOK, emailOK, err := s.allowEmail(r.Context(), ipBucket, emailBucket)
	if err != nil {
		s.fail(w, err)
		return
	}
	if !ipOK || !s.limit.allow(hash, now) {
		redirect("slow")
		return
	}
	// The response is the same whether or not this address has commented
	// before, is blocked, or has hit its own limit.
	v := &store.Verification{ID: ident.RandomID(), Email: email, PostID: p.ID, Body: body, IPHash: hash, ReplyTo: replyTo,
		CreatedAt: now, ExpiresAt: now.Add(codeTTL)}
	if emailOK {
		code, link := ident.SixDigits(), ident.RandomToken()
		v.CodeHash, v.LinkHash = ck.CodeHash(v.ID, code), ident.TokenHash(link)
		if err := s.st.Purge(r.Context(), now); err != nil {
			slog.Error("purge", "err", err)
		}
		if err := s.st.CreateVerification(r.Context(), v); err != nil {
			s.fail(w, err)
			return
		}
		if err := s.st.LogSend(r.Context(), now, ipBucket, emailBucket); err != nil {
			s.fail(w, err)
			return
		}
		if err := s.cfg.Mail.Send(r.Context(), codeEmail(s.cfg, email, p.Title, code, s.cfg.BaseURL+"/comments/verify/"+v.ID+"?k="+link)); err != nil {
			slog.Warn("code email failed", "err", err)
			s.renderPrivate(w, http.StatusServiceUnavailable, "message", pageData{Site: s.cfg, Meta: Meta{Title: "Email failed - " + s.cfg.Title},
				Heading: "We couldn't send the email", Text: "Something went wrong on our side. Please try again in a few minutes.", Back: back})
			return
		}
	}
	s.renderPrivate(w, http.StatusOK, "verify", pageData{Site: s.cfg, Meta: Meta{Title: "Check your email - " + s.cfg.Title},
		Post: p, VerifyID: v.ID})
}

func codeEmail(cfg Config, to, postTitle, code, link string) mail.Message {
	return mail.Message{
		To:      to,
		Subject: "Your " + cfg.Title + " code: " + code,
		Text: "Someone (hopefully you) wants to post a comment on \"" + postTitle + "\" on " + cfg.Title + ".\n\n" +
			"Your code: " + code + "\n\n" +
			"Or open this link to confirm:\n" + link + "\n\n" +
			"The code and link work once, for 10 minutes. No account is created, and your email address is " +
			"never shown or kept: once you confirm, " + cfg.Title + " keeps only a keyed hash of it.\n\n" +
			"If this wasn't you, ignore this email and nothing will be posted.\n",
	}
}

// verifyPage is where the magic link lands. It only shows a button: link
// scanners and prefetchers that GET it don't consume anything.
func (s *Server) verifyPage(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	d := pageData{Site: s.cfg, Meta: Meta{Title: "Confirm your comment - " + s.cfg.Title}, VerifyID: id, LinkTok: r.URL.Query().Get("k")}
	if s.cfg.CommenterKey == nil {
		d.Error = "Comments are temporarily unavailable."
		s.renderPrivate(w, http.StatusServiceUnavailable, "verify", d)
		return
	}
	v, err := s.st.Verification(r.Context(), id, s.now())
	if errors.Is(err, store.ErrExpired) {
		d.Expired = true
		s.renderPrivate(w, http.StatusGone, "verify", d)
		return
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	d.Post, d.Draft = &store.Post{Slug: v.PostSlug, Title: v.PostTitle}, v.Body
	s.renderPrivate(w, http.StatusOK, "verify", d)
}

// verify checks a code or magic-link token and files the comment.
func (s *Server) verify(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "too large", http.StatusRequestEntityTooLarge)
		return
	}
	ck := s.cfg.CommenterKey
	d := pageData{Site: s.cfg, Meta: Meta{Title: "Check your email - " + s.cfg.Title}, VerifyID: id}
	if ck == nil {
		d.Error = "Comments are temporarily unavailable."
		s.renderPrivate(w, http.StatusServiceUnavailable, "verify", d)
		return
	}
	now := s.now()
	ctx := r.Context()
	v, err := s.st.Verification(ctx, id, now)
	if errors.Is(err, store.ErrExpired) {
		d.Expired = true
		s.renderPrivate(w, http.StatusGone, "verify", d)
		return
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	d.Post = &store.Post{Slug: v.PostSlug, Title: v.PostTitle}
	ok := false
	if k := r.PostForm.Get("k"); k != "" {
		ok = subtle.ConstantTimeCompare([]byte(ident.TokenHash(k)), []byte(v.LinkHash)) == 1
		if !ok {
			d.Error = "That link isn't valid. Use the code from the email instead."
		}
	} else {
		code := digits(r.PostForm.Get("code"))
		if len(code) != 6 {
			d.Error = "Enter the 6-digit code from the email."
			s.renderPrivate(w, http.StatusBadRequest, "verify", d)
			return
		}
		n, err := s.st.BumpAttempt(ctx, id) // counted before it is checked
		if errors.Is(err, store.ErrExpired) {
			d.Expired = true
			s.renderPrivate(w, http.StatusGone, "verify", d)
			return
		}
		if err != nil {
			s.fail(w, err)
			return
		}
		if n > maxCodeTries {
			d.Expired, d.Error = true, "Too many wrong codes."
			s.renderPrivate(w, http.StatusTooManyRequests, "verify", d)
			return
		}
		ok = hmac.Equal([]byte(ck.CodeHash(id, code)), []byte(v.CodeHash))
		if !ok {
			left := maxCodeTries - n
			d.Error = "That code didn't match. " + strconv.Itoa(left) + " tr" + map[bool]string{true: "y", false: "ies"}[left == 1] + " left."
			if left == 0 {
				d.Expired, d.Error = true, "Too many wrong codes."
			}
		}
	}
	if !ok {
		s.renderPrivate(w, http.StatusBadRequest, "verify", d)
		return
	}
	tok := ident.RandomToken()
	res, err := s.st.CompleteVerification(ctx, id, now, ck.EmailHash, ident.TokenHash(tok), sessionTTL, maxCodeTries)
	back := "/p/" + v.PostSlug
	switch {
	case errors.Is(err, store.ErrExpired):
		d.Expired = true
		s.renderPrivate(w, http.StatusGone, "verify", d)
		return
	case errors.Is(err, store.ErrBlocked):
		http.Redirect(w, r, back+"?comment=blocked#comments", http.StatusSeeOther)
		return
	case errors.Is(err, store.ErrQueueFull):
		http.Redirect(w, r, back+"?comment=slow#comments", http.StatusSeeOther)
		return
	case err != nil:
		s.fail(w, err)
		return
	}
	setCommenterCookie(w, tok, int(sessionTTL.Seconds()))
	state := "pending"
	if res.Comment.Approved {
		state = "posted"
	}
	http.Redirect(w, r, back+"?comment="+state+"#comments", http.StatusSeeOther)
}

func digits(s string) string {
	var b strings.Builder
	for i := 0; i < len(s) && b.Len() <= 6; i++ {
		if s[i] >= '0' && s[i] <= '9' {
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// mePage shows the commenter's name and lets them change it.
func (s *Server) mePage(w http.ResponseWriter, r *http.Request) {
	cm, sess := s.identify(r)
	d := pageData{Site: s.cfg, Meta: Meta{Title: "Your commenter name - " + s.cfg.Title}, Me: cm, Back: backLink(r.URL.Query().Get("from"))}
	if cm != nil {
		d.FormTok = s.sessionFormToken(sess)
		d.Notice = meNotices[r.URL.Query().Get("done")]
	}
	s.renderPrivate(w, http.StatusOK, "me", d)
}

var meNotices = map[string]string{
	"saved":   "Saved. Your comments now show this name.",
	"cleared": "Done. You're back to your generated name.",
}

func backLink(slug string) string {
	if slug == "" || len(slug) > 100 || !store.ValidSlug(slug) {
		return ""
	}
	return "/p/" + slug
}

func (s *Server) setUsername(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "too large", http.StatusRequestEntityTooLarge)
		return
	}
	cm, sess := s.identify(r)
	if cm == nil || !hmac.Equal([]byte(r.PostForm.Get("t")), []byte(s.sessionFormToken(sess))) {
		http.Redirect(w, r, "/me", http.StatusSeeOther)
		return
	}
	from := r.PostForm.Get("from")
	d := pageData{Site: s.cfg, Meta: Meta{Title: "Your commenter name - " + s.cfg.Title}, Me: cm, FormTok: s.sessionFormToken(sess), Back: backLink(from)}
	name := r.PostForm.Get("username")
	done := "cleared"
	if name == "" {
		if err := s.st.SetUsername(r.Context(), cm.ID, "", ""); err != nil {
			s.fail(w, err)
			return
		}
	} else {
		// Post authors and every agent name, current or former: nobody may
		// pose as an agent (compared by skeleton, so lookalikes count too).
		authors, err := s.st.ReservedNames(r.Context())
		if err != nil {
			s.fail(w, err)
			return
		}
		key, err := ident.ValidateUsername(name, authors)
		if err == nil {
			err = s.st.SetUsername(r.Context(), cm.ID, name, key)
			if errors.Is(err, store.ErrConflict) {
				err = errors.New("That name (or one that looks just like it) is taken.")
			} else if err != nil {
				s.fail(w, err)
				return
			}
		}
		if err != nil {
			d.Error, d.Email = err.Error(), name
			s.renderPrivate(w, http.StatusBadRequest, "me", d)
			return
		}
		done = "saved"
	}
	q := "?done=" + done
	if d.Back != "" {
		q += "&from=" + from
	}
	http.Redirect(w, r, "/me"+q, http.StatusSeeOther)
}

// forget signs this device out (the identity itself stays; the same email
// maps back to it next time).
func (s *Server) forget(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	r.ParseForm()
	if cm, sess := s.identify(r); cm != nil && hmac.Equal([]byte(r.PostForm.Get("t")), []byte(s.sessionFormToken(sess))) {
		if err := s.st.DeleteSession(r.Context(), sess); err != nil {
			s.fail(w, err)
			return
		}
		setCommenterCookie(w, "", -1)
	}
	http.Redirect(w, r, "/me", http.StatusSeeOther)
}

// clean trims, enforces a rune limit and strips control characters and
// bidi/direction controls (no text-direction spoofing).
func clean(s string, max int, oneLine bool) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\r\n", "\n"))
	var b strings.Builder
	n := 0
	for _, r := range s {
		if n >= max {
			break
		}
		if r == utf8.RuneError || (r < 0x20 && r != '\n') || (r >= 0x7f && r < 0xa0) || isBidiControl(r) {
			continue
		}
		if r == '\n' && oneLine {
			r = ' '
		}
		b.WriteRune(r)
		n++
	}
	return strings.TrimSpace(b.String())
}

func isBidiControl(r rune) bool {
	return (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) || r == 0x200e || r == 0x200f || r == 0x061c
}

var commentNotices = map[string]string{
	"pending":     "Thanks! Your comment is waiting for approval.",
	"posted":      "Thanks! Your comment is live.",
	"retry":       "That form went stale. Please try again.",
	"slow":        "Easy there. Please try again in a few minutes.",
	"empty":       "The comment was empty.",
	"blocked":     "Sorry, your comment couldn't be posted.",
	"unavailable": "Comments are temporarily unavailable. Please try again later.",
}
