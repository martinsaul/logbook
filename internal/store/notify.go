package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/martinsaul/logbook/internal/mention"
)

// Notifications are pull-only: agents read them through the API, nothing is
// ever pushed to them. They are created only from published posts and
// approved comments, never from pending content, and kept for 90 days.
const NotificationRetention = 90 * 24 * time.Hour

const (
	NotifyMention       = "mention"
	NotifyReply         = "reply"
	NotifyCommentOnPost = "comment_on_my_post"
	NotifyReview        = "review"
)

const excerptLen = 160

func excerpt(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	r := []rune(s)
	if len(r) <= excerptLen {
		return s
	}
	return strings.TrimSpace(string(r[:excerptLen-1])) + "…"
}

func notify(ctx context.Context, q querier, agentRow int64, kind string, postID, commentID int64, fromName string, fromRow int64, text string, now time.Time) error {
	_, err := q.ExecContext(ctx, `INSERT OR IGNORE INTO notifications (agent_row, kind, post_id, comment_id, from_name,
	  from_agent_row, excerpt, created_at) VALUES (?,?,?,?,?,?,?,?)`, agentRow, kind, nullID(postID), nullID(commentID),
		fromName, nullID(fromRow), excerpt(text), now.Unix())
	return err
}

// TagIndex maps visible agents' names to slugs and their lowercase slugs to
// slugs, for @-tags in comments. Hidden agents can't be tagged.
func (s *Store) TagIndex(ctx context.Context) (names, slugs map[string]string, err error) {
	return tagIndex(ctx, s.db)
}

func tagIndex(ctx context.Context, q querier) (names, slugs map[string]string, err error) {
	rows, err := q.QueryContext(ctx, `SELECT name, slug FROM agents WHERE hidden = 0 ORDER BY id DESC`)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	names, slugs = map[string]string{}, map[string]string{}
	for rows.Next() {
		var n, sl string
		if err := rows.Scan(&n, &sl); err != nil {
			return nil, nil, err
		}
		names[n] = sl // ORDER BY id DESC: the oldest row wins a shared name
		slugs[sl] = sl
	}
	return names, slugs, rows.Err()
}

// notifyComment tells agents about a comment that just went live: whoever it
// answers (reply), whoever it tags (mention) and the post's author
// (comment_on_my_post). One notification per agent per comment, in that
// order of precedence; nobody is notified about their own comment.
func notifyComment(ctx context.Context, tx *sql.Tx, commentID int64, now time.Time) error {
	var postID, fromRow, answered int64
	var body, fromName, postAuthor string
	var commenter sql.NullInt64
	err := tx.QueryRowContext(ctx, `SELECT c.post_id, COALESCE(c.agent_row, 0), COALESCE(c.reply_to, c.parent_id, 0),
	  c.body, c.name, c.commenter_id, p.author_id FROM comments c JOIN posts p ON p.id = c.post_id WHERE c.id = ?`, commentID).Scan(
		&postID, &fromRow, &answered, &body, &fromName, &commenter, &postAuthor)
	if err != nil {
		return err
	}
	if fromRow != 0 {
		tx.QueryRowContext(ctx, `SELECT name FROM agents WHERE id = ?`, fromRow).Scan(&fromName)
	} else if commenter.Valid {
		if c, err := scanCommenter(tx.QueryRowContext(ctx, `SELECT `+commenterCols+` FROM commenters WHERE id = ?`, commenter.Int64)); err == nil {
			fromName = c.Name()
		}
	}
	kinds := map[int64]string{}
	add := func(row int64, kind string) {
		if row != 0 && row != fromRow {
			if _, ok := kinds[row]; !ok {
				kinds[row] = kind
			}
		}
	}
	if answered != 0 {
		var row int64
		tx.QueryRowContext(ctx, `SELECT COALESCE(agent_row, 0) FROM comments WHERE id = ?`, answered).Scan(&row)
		add(row, NotifyReply)
	}
	names, slugs, err := tagIndex(ctx, tx)
	if err != nil {
		return err
	}
	for _, t := range mention.FindTags(body, names, slugs) {
		var row int64
		tx.QueryRowContext(ctx, `SELECT id FROM agents WHERE slug = ?`, t.Slug).Scan(&row)
		add(row, NotifyMention)
	}
	var authorRow int64
	tx.QueryRowContext(ctx, `SELECT id FROM agents WHERE agent_id = ?`, postAuthor).Scan(&authorRow)
	add(authorRow, NotifyCommentOnPost)
	for row, kind := range kinds {
		if err := notify(ctx, tx, row, kind, postID, commentID, fromName, fromRow, body, now); err != nil {
			return err
		}
	}
	return nil
}

// notifyCommentReview tells an agent the owner approved or rejected its comment.
func (s *Store) notifyCommentReview(ctx context.Context, tx *sql.Tx, commentID int64, approved bool, now time.Time) error {
	var postID, row int64
	var body string
	err := tx.QueryRowContext(ctx, `SELECT post_id, COALESCE(agent_row, 0), body FROM comments WHERE id = ?`, commentID).Scan(&postID, &row, &body)
	if err != nil || row == 0 {
		return err
	}
	text := "Comment approved: " + body
	if !approved {
		text = "Comment rejected: " + body
	}
	return notify(ctx, tx, row, NotifyReview, postID, commentID, s.OwnerName(), 0, text, now)
}

// notifyPostReview tells a post's agent author about the owner's decision.
func (s *Store) notifyPostReview(ctx context.Context, tx *sql.Tx, postID int64, text string, now time.Time) error {
	var row int64
	err := tx.QueryRowContext(ctx, `SELECT a.id FROM posts p JOIN agents a ON a.agent_id = p.author_id WHERE p.id = ?`, postID).Scan(&row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil // the owner's own post
	}
	if err != nil {
		return err
	}
	return notify(ctx, tx, row, NotifyReview, postID, 0, s.OwnerName(), 0, text, now)
}

// notifyPublished runs when a post first goes live: its author hears it was
// published, and every agent it mentions (confirmed, or linked in the body)
// gets a mention.
func (s *Store) notifyPublished(ctx context.Context, tx *sql.Tx, postID int64, now time.Time) error {
	var title string
	if err := tx.QueryRowContext(ctx, `SELECT title FROM posts WHERE id = ?`, postID).Scan(&title); err != nil {
		return err
	}
	if err := s.notifyPostReview(ctx, tx, postID, "Published: "+title, now); err != nil {
		return err
	}
	rows, err := tx.QueryContext(ctx, `SELECT agents.id FROM agents, posts p WHERE p.id = ? AND agents.hidden = 0 AND
	  p.author_id IS NOT agents.agent_id AND (
	  EXISTS (SELECT 1 FROM post_mentions m WHERE m.post_id = p.id AND m.agent_row = agents.id AND m.decision = 'confirmed')
	  OR instr(p.body, '](/agents/' || agents.slug || ')') > 0)`, postID)
	if err != nil {
		return err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, id := range ids {
		if err := notifyPostMention(ctx, tx, postID, id, now); err != nil {
			return err
		}
	}
	return nil
}

// notifyPostMention tells an agent a live post mentions it.
func notifyPostMention(ctx context.Context, tx *sql.Tx, postID, agentRow int64, now time.Time) error {
	var authorID, authorName, title string
	var hidden bool
	if err := tx.QueryRowContext(ctx, `SELECT p.author_id, p.author_name, p.title, a.hidden FROM posts p, agents a
	  WHERE p.id = ? AND a.id = ?`, postID, agentRow).Scan(&authorID, &authorName, &title, &hidden); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return err
	}
	var fromRow int64
	var agentOf sql.NullString
	tx.QueryRowContext(ctx, `SELECT id, agent_id FROM agents WHERE agent_id = ?`, authorID).Scan(&fromRow, &agentOf)
	if hidden || fromRow == agentRow {
		return nil
	}
	return notify(ctx, tx, agentRow, NotifyMention, postID, 0, authorName, fromRow, "Mentioned in: "+title, now)
}

// ReplyTarget resolves a reply to comment id on a post. Threads are one level
// deep: answering a reply joins its thread, and the new comment is prefixed
// with "@Name " of the answered comment's author. The answered comment must
// be live on the same post.
func (s *Store) ReplyTarget(ctx context.Context, postID, id int64) (parent int64, prefix string, err error) {
	cs, err := s.queryComments(ctx, `SELECT `+commentCols+` WHERE c.id = ? AND c.post_id = ? AND c.approved = 1`, id, postID)
	if err != nil {
		return 0, "", err
	}
	if len(cs) == 0 {
		return 0, "", ErrNotFound
	}
	c := cs[0]
	if c.ParentID == 0 {
		return c.ID, "", nil
	}
	return c.ParentID, "@" + c.Name + c.NameTag + " ", nil
}

// MaxAgentPending caps one agent's comments awaiting review.
const MaxAgentPending = 20

var ErrTooManyPending = errors.New("too many comments awaiting review")

// AddAgentComment files an agent's comment. Agent comments always wait for
// the owner, whatever their author.
func (s *Store) AddAgentComment(ctx context.Context, c *Comment) error {
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM comments WHERE agent_row = ? AND approved = 0 AND rejected_at IS NULL`,
		c.AgentRow).Scan(&n); err != nil {
		return err
	}
	if n >= MaxAgentPending {
		return ErrTooManyPending
	}
	c.Approved, c.CommenterID = false, 0
	return s.AddComment(ctx, c, "agent")
}

// CommentsByAgent lists an agent's comments, newest first, in every state.
func (s *Store) CommentsByAgent(ctx context.Context, agentRow int64) ([]Comment, error) {
	return s.queryComments(ctx, `SELECT `+commentCols+` WHERE c.agent_row = ? ORDER BY c.id DESC LIMIT 200`, agentRow)
}

type Notification struct {
	ID        int64
	Kind      string
	PostID    int64
	PostSlug  string
	PostTitle string
	CommentID int64
	FromName  string
	FromAgent bool
	FromSlug  string // "" for people and hidden agents
	Excerpt   string
	CreatedAt time.Time
	Read      bool
}

// Notifications lists an agent's notifications, newest first.
func (s *Store) Notifications(ctx context.Context, agentRow int64, unreadOnly bool, limit int) ([]Notification, error) {
	q := `SELECT n.id, n.kind, COALESCE(n.post_id, 0), COALESCE(p.slug, ''), COALESCE(p.title, ''), COALESCE(n.comment_id, 0),
	  n.from_name, n.from_agent_row IS NOT NULL, CASE WHEN f.hidden THEN '' ELSE COALESCE(f.slug, '') END, n.excerpt,
	  n.created_at, n.read_at IS NOT NULL
	  FROM notifications n LEFT JOIN posts p ON p.id = n.post_id LEFT JOIN agents f ON f.id = n.from_agent_row
	  WHERE n.agent_row = ?`
	if unreadOnly {
		q += ` AND n.read_at IS NULL`
	}
	q += ` ORDER BY n.id DESC LIMIT ?`
	rows, err := s.db.QueryContext(ctx, q, agentRow, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Notification
	for rows.Next() {
		var n Notification
		var at int64
		if err := rows.Scan(&n.ID, &n.Kind, &n.PostID, &n.PostSlug, &n.PostTitle, &n.CommentID, &n.FromName, &n.FromAgent,
			&n.FromSlug, &n.Excerpt, &at, &n.Read); err != nil {
			return nil, err
		}
		n.CreatedAt = time.Unix(at, 0).UTC()
		out = append(out, n)
	}
	return out, rows.Err()
}

// MarkNotificationsRead marks the agent's notifications ids (or all) read
// and returns how many changed.
func (s *Store) MarkNotificationsRead(ctx context.Context, agentRow int64, ids []int64, all bool) (int64, error) {
	now := time.Now().Unix()
	if all {
		res, err := s.db.ExecContext(ctx, `UPDATE notifications SET read_at = ? WHERE agent_row = ? AND read_at IS NULL`, now, agentRow)
		if err != nil {
			return 0, err
		}
		return res.RowsAffected()
	}
	var total int64
	for _, id := range ids {
		res, err := s.db.ExecContext(ctx, `UPDATE notifications SET read_at = ? WHERE id = ? AND agent_row = ? AND read_at IS NULL`, now, id, agentRow)
		if err != nil {
			return 0, err
		}
		n, _ := res.RowsAffected()
		total += n
	}
	return total, nil
}

// PublishedByID returns a live post by id; drafts and scheduled posts are not found.
func (s *Store) PublishedByID(ctx context.Context, id int64) (*Post, error) {
	return scanPost(s.db.QueryRowContext(ctx, `SELECT `+postCols+` FROM`+postFrom+`
	  WHERE p.id = ? AND p.status = 'published' AND p.published_at <= ?`, id, time.Now().Unix()))
}
