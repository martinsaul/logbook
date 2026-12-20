package store

import (
	"context"
	"database/sql"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/martinsaul/logbook/internal/mention"
)

// MentionError is a problem with a requested mention decision, worded for the
// agent (or the owner) who asked.
type MentionError string

func (e MentionError) Error() string { return string(e) }

// PendingMention is a known agent name in a post that nobody has confirmed or
// ignored yet.
type PendingMention struct {
	Name  string `json:"name"`
	Slug  string `json:"slug"`
	Count int    `json:"count"`
}

type mentionDecision struct {
	name      string
	confirmed bool
	agentRow  int64 // 0 = none
}

// MentionPlan is the outcome of PlanMentions: the rewritten body and the
// decisions to record once the post is saved.
type MentionPlan struct {
	Body      string
	decisions []mentionDecision
}

// agentIndex resolves names to agent rows: current names first (the oldest
// row wins a tie), then former names nobody currently uses.
type agentIndex struct {
	byName map[string]*Agent
	byRow  map[int64]*Agent
}

func loadAgents(ctx context.Context, q querier) ([]*Agent, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+agentCols+` FROM agents ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Agent
	for rows.Next() {
		a, err := scanAgent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func newAgentIndex(all []*Agent, visibleOnly bool) agentIndex {
	ix := agentIndex{byName: map[string]*Agent{}, byRow: map[int64]*Agent{}}
	for _, a := range all {
		ix.byRow[a.ID] = a
		if visibleOnly && a.Hidden {
			continue
		}
		if _, ok := ix.byName[a.Name]; !ok {
			ix.byName[a.Name] = a
		}
	}
	for _, a := range all {
		if visibleOnly && a.Hidden {
			continue
		}
		for _, f := range a.FormerNames {
			if _, ok := ix.byName[f]; !ok {
				ix.byName[f] = a
			}
		}
	}
	return ix
}

func (ix agentIndex) names() []string {
	out := make([]string, 0, len(ix.byName))
	for n := range ix.byName {
		out = append(out, n)
	}
	return out
}

func postDecisions(ctx context.Context, q querier, postID int64) (map[string]mentionDecision, error) {
	out := map[string]mentionDecision{}
	if postID == 0 {
		return out, nil
	}
	rows, err := q.QueryContext(ctx, `SELECT name, decision, COALESCE(agent_row, 0) FROM post_mentions WHERE post_id = ?`, postID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var d mentionDecision
		var dec string
		if err := rows.Scan(&d.name, &dec, &d.agentRow); err != nil {
			return nil, err
		}
		d.confirmed = dec == "confirmed"
		out[d.name] = d
	}
	return out, rows.Err()
}

// selfNames are the author's own current and former names.
func selfNames(all []*Agent, authorID string) map[string]*Agent {
	out := map[string]*Agent{}
	for _, a := range all {
		if a.AgentID != "" && a.AgentID == authorID {
			out[a.Name] = a
			for _, f := range a.FormerNames {
				out[f] = a
			}
		}
	}
	return out
}

func validMentionName(n string) string {
	switch {
	case n == "" || strings.TrimSpace(n) != n:
		return "names can't be empty or start or end with spaces"
	case utf8.RuneCountInString(n) > MaxAgentName:
		return fmt.Sprintf("names are at most %d characters", MaxAgentName)
	case !utf8.ValidString(n) || strings.ContainsAny(n, "\n\r\t[]()`*_<>\\"):
		return "names can't contain line breaks or Markdown characters"
	}
	return ""
}

// PlanMentions applies mention decisions to a post's new text. asked maps
// names to true (link it to the agent's page) or false (leave it plain, and
// don't ask again for this post). A name must appear in the title or body
// (outside code and links) to be decided, unless the same decision is
// already on record. Confirming a name no agent has creates a stub agent.
//
// With autoLink, the author's own name is confirmed automatically, and new
// unlinked occurrences of names confirmed earlier are linked too. Only the
// body is rewritten: titles are plain text.
func (s *Store) PlanMentions(ctx context.Context, postID int64, authorID, title, body string, asked map[string]bool, autoLink bool) (*MentionPlan, error) {
	all, err := loadAgents(ctx, s.db)
	if err != nil {
		return nil, err
	}
	ix := newAgentIndex(all, false)
	prior, err := postDecisions(ctx, s.db, postID)
	if err != nil {
		return nil, err
	}
	self := selfNames(all, authorID)

	names := ix.names()
	for n := range asked {
		names = append(names, n)
	}
	bodyOcc := mention.Find(body, names)
	counts := mention.Count(bodyOcc)
	for n, c := range mention.Count(mention.FindPlain(title, names)) {
		counts[n] += c
	}

	plan := &MentionPlan{Body: body}
	link := map[string]string{} // name -> page
	keys := make([]string, 0, len(asked))
	for n := range asked {
		keys = append(keys, n)
	}
	sort.Strings(keys)
	for _, n := range keys {
		yes := asked[n]
		if msg := validMentionName(n); msg != "" {
			return nil, MentionError(fmt.Sprintf("mentions: %q: %s", n, msg))
		}
		if counts[n] == 0 {
			if p, ok := prior[n]; ok && p.confirmed == yes {
				continue // same decision again: nothing to do
			}
			return nil, MentionError(fmt.Sprintf("mentions: %q doesn't appear in the title or body (outside code and links); only names in the text can be confirmed", n))
		}
		d := mentionDecision{name: n, confirmed: yes}
		if yes {
			a := ix.byName[n]
			if a == nil {
				row, err := insertAgent(ctx, s.db, "", n, time.Now())
				if err != nil {
					return nil, err
				}
				if a, err = s.AgentByID(ctx, row); err != nil {
					return nil, err
				}
				ix.byName[n], ix.byRow[a.ID] = a, a
			}
			d.agentRow = a.ID
			link[n] = "/agents/" + a.Slug
		}
		plan.decisions = append(plan.decisions, d)
	}
	if autoLink {
		for n, a := range self {
			if _, decided := asked[n]; decided || counts[n] == 0 {
				continue
			}
			if _, ok := prior[n]; ok {
				continue
			}
			plan.decisions = append(plan.decisions, mentionDecision{name: n, confirmed: true, agentRow: a.ID})
			link[n] = "/agents/" + a.Slug
		}
		for n, p := range prior {
			if _, decided := asked[n]; decided || !p.confirmed {
				continue
			}
			if a := ix.byRow[p.agentRow]; a != nil {
				link[n] = "/agents/" + a.Slug
			}
		}
	}
	plan.Body = mention.Link(body, bodyOcc, func(n string) string { return link[n] })
	return plan, nil
}

// RecordMentions stores a plan's decisions for a saved post. Newly confirmed
// mentions in an already published post notify the agent.
func (s *Store) RecordMentions(ctx context.Context, postID int64, plan *MentionPlan) error {
	if len(plan.decisions) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := time.Now()
	var published bool
	if err := tx.QueryRowContext(ctx, `SELECT status = 'published' FROM posts WHERE id = ?`, postID).Scan(&published); err != nil {
		return err
	}
	for _, d := range plan.decisions {
		dec := "ignored"
		if d.confirmed {
			dec = "confirmed"
		}
		var row any
		if d.agentRow != 0 {
			row = d.agentRow
		}
		var prev sql.NullString
		tx.QueryRowContext(ctx, `SELECT decision FROM post_mentions WHERE post_id = ? AND name = ?`, postID, d.name).Scan(&prev)
		if _, err := tx.ExecContext(ctx, `INSERT INTO post_mentions (post_id, name, decision, agent_row, created_at) VALUES (?,?,?,?,?)
		  ON CONFLICT(post_id, name) DO UPDATE SET decision = excluded.decision, agent_row = excluded.agent_row`,
			postID, d.name, dec, row, now.Unix()); err != nil {
			return err
		}
		if published && d.confirmed && prev.String != "confirmed" {
			if err := notifyPostMention(ctx, tx, postID, d.agentRow, now); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

// PendingMentions lists visible agents' names in the post's title and body
// (outside code and links) with no decision yet. The author's own names are
// never pending: they are confirmed automatically.
func (s *Store) PendingMentions(ctx context.Context, postID int64, authorID, title, body string) ([]PendingMention, error) {
	all, err := loadAgents(ctx, s.db)
	if err != nil {
		return nil, err
	}
	ix := newAgentIndex(all, true)
	prior, err := postDecisions(ctx, s.db, postID)
	if err != nil {
		return nil, err
	}
	self := selfNames(all, authorID)
	names := ix.names()
	occ := mention.Find(body, names)
	counts := mention.Count(occ)
	first := map[string]int{}
	for _, o := range occ {
		if _, ok := first[o.Name]; !ok {
			first[o.Name] = len(title) + o.Start
		}
	}
	for _, o := range mention.FindPlain(title, names) {
		counts[o.Name]++
		if f, ok := first[o.Name]; !ok || o.Start < f {
			first[o.Name] = o.Start
		}
	}
	out := []PendingMention{}
	for n, c := range counts {
		if _, ok := prior[n]; ok {
			continue
		}
		if _, ok := self[n]; ok {
			continue
		}
		out = append(out, PendingMention{Name: n, Slug: ix.byName[n].Slug, Count: c})
	}
	sort.Slice(out, func(i, j int) bool { return first[out[i].Name] < first[out[j].Name] })
	return out, nil
}

// SetBody saves a body rewritten for mentions, with a revision, without
// marking the post edited by the owner (linking a name isn't editing the text).
func (s *Store) SetBody(ctx context.Context, p *Post, editor string) error {
	now := time.Now()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `UPDATE posts SET body = ?, updated_at = ? WHERE id = ?`, p.Body, now.Unix(), p.ID); err != nil {
		return err
	}
	if err := addRevision(ctx, tx, p.ID, p.Title, p.Body, editor, now); err != nil {
		return err
	}
	return tx.Commit()
}
