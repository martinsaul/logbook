package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

type Subscriber struct {
	ID          int64
	EmailEnc    []byte
	Confirmed   bool
	CreatedAt   time.Time
	ConfirmedAt *time.Time
}

// SubscribeResult says what AddSubscriber did.
type SubscribeResult int

const (
	SubscribeNew     SubscribeResult = iota // new pending row: send a confirmation
	SubscribePending                        // still unconfirmed: confirmation re-sent with a fresh token
	SubscribeActive                         // already confirmed: nothing to do
)

// AddSubscriber files a pending subscription, keyed by the dedupe hash.
func (s *Store) AddSubscriber(ctx context.Context, enc []byte, dedupe, confirmHash string, now time.Time) (int64, SubscribeResult, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, err
	}
	defer tx.Rollback()
	var id int64
	var confirmed bool
	err = tx.QueryRowContext(ctx, `SELECT id, confirmed FROM subscribers WHERE email_hmac = ?`, dedupe).Scan(&id, &confirmed)
	res := SubscribeNew
	switch {
	case errors.Is(err, sql.ErrNoRows):
		r, err := tx.ExecContext(ctx, `INSERT INTO subscribers (email_enc, email_hmac, confirm_hash, created_at)
		  VALUES (?,?,?,?)`, enc, dedupe, confirmHash, now.Unix())
		if err != nil {
			return 0, 0, err
		}
		id, _ = r.LastInsertId()
	case err != nil:
		return 0, 0, err
	case confirmed:
		return id, SubscribeActive, nil
	default:
		res = SubscribePending
		if _, err := tx.ExecContext(ctx, `UPDATE subscribers SET email_enc = ?, confirm_hash = ?, created_at = ?
		  WHERE id = ?`, enc, confirmHash, now.Unix(), id); err != nil {
			return 0, 0, err
		}
	}
	return id, res, tx.Commit()
}

// ConfirmSubscriber activates the subscription holding this confirmation
// token hash, if it is younger than SubscribeConfirmTTL.
func (s *Store) ConfirmSubscriber(ctx context.Context, confirmHash string, now time.Time) (bool, error) {
	r, err := s.db.ExecContext(ctx, `UPDATE subscribers SET confirmed = 1, confirmed_at = ?, confirm_hash = NULL
	  WHERE confirm_hash = ? AND confirmed = 0 AND created_at > ?`, now.Unix(), confirmHash, now.Add(-SubscribeConfirmTTL).Unix())
	if err != nil {
		return false, err
	}
	n, _ := r.RowsAffected()
	return n == 1, nil
}

// DeleteSubscriber removes the row, and with it the encrypted address.
func (s *Store) DeleteSubscriber(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM subscribers WHERE id = ?`, id)
	return err
}

func (s *Store) Subscribers(ctx context.Context) ([]Subscriber, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, email_enc, confirmed, created_at, confirmed_at FROM subscribers ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Subscriber
	for rows.Next() {
		var sub Subscriber
		var created int64
		var confirmed sql.NullInt64
		if err := rows.Scan(&sub.ID, &sub.EmailEnc, &sub.Confirmed, &created, &confirmed); err != nil {
			return nil, err
		}
		sub.CreatedAt = time.Unix(created, 0).UTC()
		if confirmed.Valid {
			t := time.Unix(confirmed.Int64, 0).UTC()
			sub.ConfirmedAt = &t
		}
		out = append(out, sub)
	}
	return out, rows.Err()
}

// SubscriberCounts returns confirmed and pending totals.
func (s *Store) SubscriberCounts(ctx context.Context) (active, pending int, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT COALESCE(SUM(confirmed = 1), 0), COALESCE(SUM(confirmed = 0), 0) FROM subscribers`).Scan(&active, &pending)
	return
}

// Newsletter rules. A post is announced once, when first published, and only
// if its date is recent: publishing a backdated story (a backfill) is silent.
const (
	AnnounceWindow   = 48 * time.Hour
	maxSendAttempts  = 3
	retryAfterFailed = 5 * time.Minute
	inFlightGrace    = 10 * time.Minute // a "sending" row older than this died with a crash
)

// enqueueAnnouncement runs inside SetStatus when a post goes live.
func enqueueAnnouncement(ctx context.Context, tx *sql.Tx, postID int64, publishedAt, now time.Time) error {
	if publishedAt.Before(now.Add(-AnnounceWindow)) {
		return nil
	}
	after := publishedAt // a scheduled post is announced when it becomes visible
	if after.Before(now) {
		after = now
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO newsletter_issues (post_id, created_at, send_after) VALUES (?,?,?)
	  ON CONFLICT(post_id) DO NOTHING`, postID, now.Unix(), after.Unix())
	return err
}

// Delivery is one claimed newsletter email.
type Delivery struct {
	Post         *Post
	SubscriberID int64
	EmailEnc     []byte
}

// ClaimDelivery picks the next email to send and records it as "sending"
// before returning it, so a restart never sends it twice (at most once: an
// email in flight during a crash is not retried). It returns nil when idle.
func (s *Store) ClaimDelivery(ctx context.Context, now time.Time) (*Delivery, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `SELECT post_id, send_after FROM newsletter_issues
	  WHERE done_at IS NULL AND send_after <= ? ORDER BY send_after, post_id LIMIT 20`, now.Unix())
	if err != nil {
		return nil, err
	}
	type issue struct{ post, after int64 }
	var issues []issue
	for rows.Next() {
		var i issue
		if err := rows.Scan(&i.post, &i.after); err != nil {
			rows.Close()
			return nil, err
		}
		issues = append(issues, i)
	}
	rows.Close()
	done := func(id int64) error {
		_, err := tx.ExecContext(ctx, `UPDATE newsletter_issues SET done_at = ? WHERE post_id = ?`, now.Unix(), id)
		return err
	}
	for _, is := range issues {
		// Stale (e.g. mail was off for days): drop rather than announce old news.
		if now.Sub(time.Unix(is.after, 0)) > AnnounceWindow {
			if err := done(is.post); err != nil {
				return nil, err
			}
			continue
		}
		p, err := scanPost(tx.QueryRowContext(ctx, `SELECT `+postCols+` FROM`+postFrom+` WHERE p.id = ?`, is.post))
		if err != nil {
			return nil, err
		}
		if p.Status != StatusPublished || p.PublishedAt == nil || p.PublishedAt.After(now) {
			continue // unpublished again or not yet visible: wait
		}
		var subID int64
		var enc []byte
		err = tx.QueryRowContext(ctx, `SELECT s.id, s.email_enc FROM newsletter_deliveries d
		  JOIN subscribers s ON s.id = d.subscriber_id AND s.confirmed = 1
		  WHERE d.post_id = ? AND d.state = 'failed' AND d.attempts < ? AND d.updated_at <= ?
		  ORDER BY s.id LIMIT 1`, is.post, maxSendAttempts, now.Add(-retryAfterFailed).Unix()).Scan(&subID, &enc)
		if errors.Is(err, sql.ErrNoRows) {
			err = tx.QueryRowContext(ctx, `SELECT s.id, s.email_enc FROM subscribers s WHERE s.confirmed = 1
			  AND NOT EXISTS (SELECT 1 FROM newsletter_deliveries d WHERE d.post_id = ? AND d.subscriber_id = s.id)
			  ORDER BY s.id LIMIT 1`, is.post).Scan(&subID, &enc)
		}
		if errors.Is(err, sql.ErrNoRows) {
			var retry int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM newsletter_deliveries d
			  JOIN subscribers s ON s.id = d.subscriber_id AND s.confirmed = 1
			  WHERE d.post_id = ? AND ((d.state = 'failed' AND d.attempts < ?) OR (d.state = 'sending' AND d.updated_at > ?))`,
				is.post, maxSendAttempts, now.Add(-inFlightGrace).Unix()).Scan(&retry); err != nil {
				return nil, err
			}
			if retry == 0 { // nothing left to send, retry, or wait on
				if err := done(is.post); err != nil {
					return nil, err
				}
			}
			continue
		}
		if err != nil {
			return nil, err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO newsletter_deliveries (post_id, subscriber_id, state, attempts, updated_at)
		  VALUES (?, ?, 'sending', 1, ?) ON CONFLICT(post_id, subscriber_id)
		  DO UPDATE SET state = 'sending', attempts = attempts + 1, updated_at = excluded.updated_at`,
			is.post, subID, now.Unix()); err != nil {
			return nil, err
		}
		if err := tx.Commit(); err != nil {
			return nil, err
		}
		return &Delivery{Post: p, SubscriberID: subID, EmailEnc: enc}, nil
	}
	return nil, tx.Commit()
}

// FinishDelivery records the outcome of a claimed delivery.
func (s *Store) FinishDelivery(ctx context.Context, postID, subscriberID int64, ok bool, now time.Time) error {
	state := "sent"
	if !ok {
		state = "failed"
	}
	_, err := s.db.ExecContext(ctx, `UPDATE newsletter_deliveries SET state = ?, updated_at = ?
	  WHERE post_id = ? AND subscriber_id = ?`, state, now.Unix(), postID, subscriberID)
	return err
}

// DeliveryStats counts deliveries by state for one post (tests, admin).
func (s *Store) DeliveryStats(ctx context.Context, postID int64) (map[string]int, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT state, COUNT(*) FROM newsletter_deliveries WHERE post_id = ? GROUP BY state`, postID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var st string
		var n int
		if err := rows.Scan(&st, &n); err != nil {
			return nil, err
		}
		out[st] = n
	}
	return out, rows.Err()
}

// HasAnnouncement reports whether a post was queued for the newsletter.
func (s *Store) HasAnnouncement(ctx context.Context, postID int64) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM newsletter_issues WHERE post_id = ?`, postID).Scan(&n)
	return n > 0, err
}
