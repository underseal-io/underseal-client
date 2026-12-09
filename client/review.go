package client

// Review and unlock (the decisions API "Review and unlock", PROTOCOL.md section 14a). A safety 403 on
// /api/decisions may carry "review" {question, rule, token}: the first refused question's name, the rule and a 24 h
// unlock token. Only on the user's explicit yes (the CLI's prompt, the MCP elicitation or confirm step) the client
// sends POST /api/reviews {token, question: {name, type, instructions, criteria} exactly as sent, note}, sealed to the
// question key like /api/decisions; the state (the text) is never sent. GET /api/reviews/{id} reads its status.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"underseal.dev/client/internal/pqc"
)

// Review is a safety refusal's offer of a human review: the refused question's name, the rule that refused it and
// the token that files the review.
type Review struct {
	Question string `json:"question"`
	Rule     string `json:"rule"`
	Token    string `json:"token"`
}

// ReviewState is a filed review: its id and status (pending, approved, denied or revoked), with the reviewer's
// reason when one was given.
type ReviewState struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`
}

// ReviewsPath is the reviews endpoint.
const ReviewsPath = "/api/reviews"

// MaxReviewNote is the longest note to the reviewer the server takes, in bytes.
const MaxReviewNote = 2000

// Refusal reads a safety refusal out of err: the server's message and, when the server offers one, the review (nil
// for "refusal check unavailable" and for every question but the first refused). ok is false for any other error.
func Refusal(err error) (msg string, rv *Review, ok bool) {
	var ae *apiErr
	if !errors.As(err, &ae) || !ae.Safety() {
		return "", nil, false
	}
	if ae.Review != nil && ae.Review.Token != "" && ae.Review.Question != "" {
		rv = ae.Review
	}
	return strings.TrimPrefix(ae.Msg, "safety: "), rv, true
}

// RefusalText is what the user reads of a safety refusal, the review offer's question included when there is one.
func RefusalText(msg string, rv *Review) string {
	t := "Refused for safety: " + msg
	if rv != nil {
		t += fmt.Sprintf("\nQuestion %q", rv.Question)
		if rv.Rule != "" && rv.Rule != msg {
			t += " (rule: " + rv.Rule + ")"
		}
		t += ".\nSend this question to Underseal for review? Only the question is sent, never your text."
	}
	return t
}

// SendReview files rv for question q (the question exactly as it was sent with the refused request) with an optional
// note: POST /api/reviews, sealed. Call it only after the user said yes. The state is not sent.
func (c *Client) SendReview(ctx context.Context, rv *Review, q Question, note string) (*ReviewState, error) {
	if rv == nil || rv.Token == "" {
		return nil, fmt.Errorf("no review offered for this refusal")
	}
	if len(note) > MaxReviewNote {
		return nil, fmt.Errorf("the note is over %d bytes", MaxReviewNote)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reload()
	defer c.save(fPins, fTLS)
	cred, err := c.ready()
	if err != nil {
		return nil, err
	}
	qk, err := c.fetchQuestionKey(ctx)
	if err != nil {
		return nil, err
	}
	type rq struct {
		Name         string `json:"name"`
		Type         string `json:"type"`
		Instructions string `json:"instructions"`
		Criteria     any    `json:"criteria,omitempty"`
	}
	body, err := json.Marshal(struct {
		Token    string `json:"token"`
		Question rq     `json:"question"`
		Note     string `json:"note"`
	}{rv.Token, rq{rv.Question, q.Type, q.Instructions, q.Criteria}, note})
	if err != nil {
		return nil, err
	}
	wire, _, err := pqc.SealBody(qk, body) // as /api/decisions; the 202 answers plain
	if err != nil {
		return nil, err
	}
	out, _, err := c.call(ctx, SmallTimeout, "POST", ReviewsPath, wire, scoreHeaders(), cred) // never retried: one review a token
	if err != nil {
		return nil, fmt.Errorf("review: %w", err)
	}
	var st ReviewState
	if err := json.Unmarshal(out, &st); err != nil || st.ID == "" {
		return nil, fmt.Errorf("review: the answer is not {id, status}")
	}
	return &st, nil
}

var reviewID = regexp.MustCompile(`^[0-9a-f]{1,64}$`)

// ReviewStatus reads a filed review's status: GET /api/reviews/{id}.
func (c *Client) ReviewStatus(ctx context.Context, id string) (*ReviewState, error) {
	if !reviewID.MatchString(id) {
		return nil, fmt.Errorf("not a review id: %q", id)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reload()
	defer c.save(fTLS)
	cred, err := c.ready()
	if err != nil {
		return nil, err
	}
	out, _, err := c.retry(ctx, SmallTimeout, "GET", ReviewsPath+"/"+url.PathEscape(id), nil, nil, cred)
	if err != nil {
		return nil, fmt.Errorf("review: %w", err)
	}
	var st ReviewState
	if err := json.Unmarshal(out, &st); err != nil || st.Status == "" {
		return nil, fmt.Errorf("review: the answer is not {id, status}")
	}
	return &st, nil
}
