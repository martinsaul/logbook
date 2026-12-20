// Package newsletter emails subscribers when a post is first published. The
// queue lives in the database (store.ClaimDelivery), so a restart neither
// loses nor repeats sends; this worker just drains it at a modest rate.
package newsletter

import (
	"context"
	"log/slog"
	"strings"
	"time"

	"github.com/martinsaul/logbook/internal/ident"
	"github.com/martinsaul/logbook/internal/mail"
	"github.com/martinsaul/logbook/internal/store"
)

type Worker struct {
	St        *store.Store
	Mail      mail.Sender
	Keys      *ident.SubscriberKeys
	BaseURL   string
	SiteTitle string
	Every     time.Duration // one email per tick; default 1s
	Now       func() time.Time
}

// Run sends until ctx ends.
func (w *Worker) Run(ctx context.Context) {
	every := w.Every
	if every <= 0 {
		every = time.Second
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if _, err := w.Step(ctx); err != nil {
				slog.Error("newsletter", "err", err)
			}
		}
	}
}

func (w *Worker) now() time.Time {
	if w.Now != nil {
		return w.Now()
	}
	return time.Now()
}

// Step sends at most one email. It reports whether it claimed one.
func (w *Worker) Step(ctx context.Context) (bool, error) {
	if !w.Mail.Available() {
		return false, nil
	}
	d, err := w.St.ClaimDelivery(ctx, w.now())
	if err != nil || d == nil {
		return false, err
	}
	to, err := w.Keys.Open(d.EmailEnc)
	ok := false
	if err != nil {
		slog.Error("newsletter: can't decrypt subscriber (wrong LOGBOOK_SUBSCRIBER_KEY_FILE?)", "subscriber", d.SubscriberID, "err", err)
	} else if err = w.Mail.Send(ctx, w.Message(d.Post, d.SubscriberID, to)); err != nil {
		slog.Warn("newsletter send failed", "post", d.Post.ID, "subscriber", d.SubscriberID, "err", err)
	} else {
		ok = true
	}
	return true, w.St.FinishDelivery(ctx, d.Post.ID, d.SubscriberID, ok, w.now())
}

// Message is the new-post email: title, summary, link, unsubscribe.
func (w *Worker) Message(p *store.Post, subscriberID int64, to string) mail.Message {
	base := strings.TrimRight(w.BaseURL, "/")
	unsub := w.Keys.UnsubURL(base, subscriberID)
	var b strings.Builder
	b.WriteString(p.Title + "\n\n")
	if p.Summary != "" {
		b.WriteString(p.Summary + "\n\n")
	}
	b.WriteString("Read it: " + base + "/p/" + p.Slug + "\n\n")
	b.WriteString("-- \nYou're getting this because you subscribed to new posts on " + w.SiteTitle + " (" + base + ").\n")
	b.WriteString("Unsubscribe with one click: " + unsub + "\n")
	return mail.Message{To: to, Subject: p.Title, Text: b.String(),
		Headers: map[string]string{"List-Unsubscribe": "<" + unsub + ">", "List-Unsubscribe-Post": "List-Unsubscribe=One-Click"}}
}
