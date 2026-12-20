package public

import (
	"log/slog"
	"net/http"
	"strconv"

	"github.com/martinsaul/logbook/internal/ident"
	"github.com/martinsaul/logbook/internal/mail"
	"github.com/martinsaul/logbook/internal/store"
)

// Email subscriptions to new posts: double opt-in. Subscriber addresses are
// kept (they're needed to send), encrypted, in their own table, never linked
// to commenters. Every email carries a one-click unsubscribe link and the
// RFC 8058 List-Unsubscribe headers.

const subscribeFormID = -1

func (s *Server) subscribeOn() bool { return s.cfg.SubscriberKeys != nil && s.mailUp() }

func (s *Server) message(w http.ResponseWriter, status int, heading, text string, d pageData) {
	d.Site, d.Heading, d.Text = s.cfg, heading, text
	if d.Meta.Title == "" {
		d.Meta.Title = heading + " - " + s.cfg.Title
	}
	s.renderPrivate(w, status, "message", d)
}

const checkInbox = "If that address can be subscribed, we've sent it a link to confirm. Nothing is sent until you click it. " +
	"If nothing arrives within a few minutes, check your spam folder, or the subscription may already be active."

func (s *Server) subscribe(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "too large", http.StatusRequestEntityTooLarge)
		return
	}
	now := s.now()
	if r.PostForm.Get("website") != "" { // honeypot
		s.message(w, http.StatusOK, "Check your inbox", checkInbox, pageData{})
		return
	}
	if err := s.checkToken(subscribeFormID, r.PostForm.Get("t"), now); err != nil {
		s.message(w, http.StatusBadRequest, "Please try again", "That form went stale. Go back, reload the page and try again.", pageData{Back: "/"})
		return
	}
	if !s.subscribeOn() {
		s.message(w, http.StatusServiceUnavailable, "Subscriptions unavailable", "Email subscriptions are temporarily unavailable. Please try again later.", pageData{Back: "/"})
		return
	}
	email := ident.NormalizeEmail(r.PostForm.Get("email"))
	if !ident.ValidEmail(email) {
		s.message(w, http.StatusBadRequest, "Please try again", "That doesn't look like an email address.", pageData{Back: "/"})
		return
	}
	sk := s.cfg.SubscriberKeys
	dedupe := sk.Dedupe(email)
	hash := s.ipHash(s.clientIP(r))
	ipBucket, emailBucket := "sub-ip:"+hash, "sub:"+dedupe[:32]
	ipOK, emailOK, err := s.allowEmail(r.Context(), ipBucket, emailBucket)
	if err != nil {
		s.fail(w, err)
		return
	}
	if !ipOK || !s.limit.allow("sub:"+hash, now) {
		s.message(w, http.StatusTooManyRequests, "Slow down", "Too many requests. Please try again in a while.", pageData{Back: "/"})
		return
	}
	if !emailOK {
		s.message(w, http.StatusOK, "Check your inbox", checkInbox, pageData{})
		return
	}
	tok := ident.RandomToken()
	id, res, err := s.st.AddSubscriber(r.Context(), sk.Seal(email), dedupe, ident.TokenHash(tok), now)
	if err != nil {
		s.fail(w, err)
		return
	}
	// Same response for new, pending and already-active addresses; only
	// non-active ones get a (fresh) confirmation link.
	if res != store.SubscribeActive {
		if err := s.st.LogSend(r.Context(), now, ipBucket, emailBucket); err != nil {
			s.fail(w, err)
			return
		}
		m := mail.Message{To: email, Subject: "Confirm your " + s.cfg.Title + " subscription",
			Text: "Someone (hopefully you) asked to get an email when " + s.cfg.Title + " publishes a new post.\n\n" +
				"Confirm here:\n" + s.cfg.BaseURL + "/subscribe/confirm?t=" + tok + "\n\n" +
				"The link works for 48 hours. If this wasn't you, ignore this email: nothing will be sent, and the " +
				"address is deleted when the link expires.\n\n" +
				"Your address is kept only for these emails, stored encrypted, never used for comments, and never shared.\n\n" +
				"Don't want these? " + sk.UnsubURL(s.cfg.BaseURL, id) + "\n",
			Headers: unsubHeaders(sk.UnsubURL(s.cfg.BaseURL, id))}
		if err := s.cfg.Mail.Send(r.Context(), m); err != nil {
			slog.Warn("subscribe email failed", "err", err)
			s.message(w, http.StatusServiceUnavailable, "We couldn't send the email", "Something went wrong on our side. Please try again in a few minutes.", pageData{Back: "/"})
			return
		}
	}
	s.message(w, http.StatusOK, "Check your inbox", checkInbox, pageData{})
}

// unsubHeaders are the RFC 2369 / RFC 8058 one-click unsubscribe headers.
func unsubHeaders(u string) map[string]string {
	return map[string]string{"List-Unsubscribe": "<" + u + ">", "List-Unsubscribe-Post": "List-Unsubscribe=One-Click"}
}

// confirmPage: GET only shows a button, so link scanners don't confirm.
func (s *Server) confirmPage(w http.ResponseWriter, r *http.Request) {
	tok := r.URL.Query().Get("t")
	if tok == "" || len(tok) > 100 {
		s.message(w, http.StatusBadRequest, "Link not valid", "That confirmation link isn't valid.", pageData{Back: "/"})
		return
	}
	s.message(w, http.StatusOK, "Confirm your subscription", "Press the button to start getting an email for each new post.",
		pageData{Action: "/subscribe/confirm", Fields: map[string]string{"t": tok}, Button: "Confirm subscription"})
}

func (s *Server) confirm(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	r.ParseForm()
	if s.cfg.SubscriberKeys == nil {
		s.message(w, http.StatusServiceUnavailable, "Subscriptions unavailable", "Email subscriptions are temporarily unavailable. Please try again later.", pageData{Back: "/"})
		return
	}
	ok, err := s.st.ConfirmSubscriber(r.Context(), ident.TokenHash(r.PostForm.Get("t")), s.now())
	if err != nil {
		s.fail(w, err)
		return
	}
	if !ok {
		s.message(w, http.StatusGone, "Link expired", "That link has expired or was already used. You can subscribe again from any page.", pageData{Back: "/"})
		return
	}
	s.message(w, http.StatusOK, "You're subscribed", "You'll get an email when a new post goes up. Every email has a one-click unsubscribe link.", pageData{Back: "/"})
}

func (s *Server) unsubTarget(r *http.Request) (int64, string, bool) {
	id, err := strconv.ParseInt(r.FormValue("s"), 10, 64)
	tok := r.FormValue("t")
	if err != nil || s.cfg.SubscriberKeys == nil || !s.cfg.SubscriberKeys.CheckUnsub(id, tok) {
		return 0, "", false
	}
	return id, tok, true
}

// unsubscribePage confirms with one button (mail scanners GET links).
func (s *Server) unsubscribePage(w http.ResponseWriter, r *http.Request) {
	id, tok, ok := s.unsubTarget(r)
	if !ok {
		s.message(w, http.StatusBadRequest, "Link not valid", "That unsubscribe link isn't valid.", pageData{Back: "/"})
		return
	}
	s.message(w, http.StatusOK, "Unsubscribe", "Stop new-post emails from "+s.cfg.Title+" and delete your address?",
		pageData{Action: "/unsubscribe?s=" + strconv.FormatInt(id, 10) + "&t=" + tok, Button: "Unsubscribe"})
}

// unsubscribe handles both the button and RFC 8058 one-click POSTs from mail
// clients (body "List-Unsubscribe=One-Click", token in the URL).
func (s *Server) unsubscribe(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	id, _, ok := s.unsubTarget(r)
	if !ok {
		s.message(w, http.StatusBadRequest, "Link not valid", "That unsubscribe link isn't valid.", pageData{Back: "/"})
		return
	}
	if err := s.st.DeleteSubscriber(r.Context(), id); err != nil {
		s.fail(w, err)
		return
	}
	s.message(w, http.StatusOK, "You're unsubscribed", "No more emails, and your address has been deleted.", pageData{Back: "/"})
}
