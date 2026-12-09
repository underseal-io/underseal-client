package mcp

// A safety refusal's review offer (client/review.go). check answers a refusal with its text and, when the
// server offers a review, asks the user "Send this question to Underseal for review?": through MCP elicitation when
// the client offers it (a yes/no plus an optional note), else as a REVIEW OFFER whose token the model passes back
// with check review_token only after the user's explicit yes. Only the refused question (exactly as sent)
// and the note go, sealed; the state never does. The offer lives in this session only.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"underseal.dev/client/client"
)

// offer is one refusal's review offer and the question as it was sent.
type offer struct {
	rv *client.Review
	q  client.Question
}

// refused answers a safety refusal of check (an error result either way).
func (s *Server) refused(ctx context.Context, msg string, rv *client.Review, qs map[string]client.Question) (string, any, error) {
	var q client.Question
	has := false
	if rv != nil {
		q, has = qs[rv.Question]
	}
	if !has {
		return "Don't rephrase the request to get around the refusal.", nil, errors.New(client.RefusalText(msg, nil))
	}
	refusal := errors.New(client.RefusalText(msg, rv))
	if s.elicit {
		r, err := s.request(ctx, "elicitation/create", map[string]any{
			"message": client.RefusalText(msg, rv),
			"requestedSchema": map[string]any{"type": "object", "properties": map[string]any{
				"send": map[string]any{"type": "boolean", "title": "Send for review",
					"description": "Send this question (not your text) to Underseal for review", "default": false},
				"note": map[string]any{"type": "string", "title": "Note for the reviewer (optional)", "maxLength": client.MaxReviewNote},
			}, "required": []string{"send"}},
		}, s.ElicitTimeout)
		if err == nil {
			var e struct {
				Action  string `json:"action"`
				Content struct {
					Send *bool  `json:"send"`
					Note string `json:"note"`
				} `json:"content"`
			}
			if json.Unmarshal(r, &e) == nil && e.Action == "accept" && e.Content.Send != nil && *e.Content.Send {
				st, err := s.c.SendReview(ctx, rv, q, e.Content.Note)
				if err != nil {
					return "The question was not sent for review (" + err.Error() + ").", nil, refusal
				}
				return sentText(st), st, refusal
			}
			return "The user chose not to send it for review; nothing was sent.", nil, refusal
		}
		if ctx.Err() != nil {
			return "", nil, ctx.Err()
		}
		// the client said it can elicit but did not: the confirm step below
	}
	s.pmu.Lock()
	s.offers[rv.Token] = offer{rv, q}
	s.pmu.Unlock()
	return "REVIEW OFFER. Ask the user exactly: \"Send this question to Underseal for review?\" (only the question " +
			"goes, never their text). Only if the user explicitly answers yes in their own message, call check " +
			"with review_token=\"" + rv.Token + "\" and, if they gave one, note=\"<their note to the reviewer>\". If they decline, " +
			"do nothing. Don't rephrase the request to get around the refusal.",
		map[string]any{"refused": true, "review_offer": map[string]any{"question": rv.Question, "rule": rv.Rule, "review_token": rv.Token}}, refusal
}

// sendReview sends this session's offer for token (the user said yes).
func (s *Server) sendReview(ctx context.Context, token, note string) (string, any, error) {
	s.pmu.Lock()
	o, ok := s.offers[token]
	s.pmu.Unlock()
	if !ok {
		return "", nil, errors.New("no review offer with this token in this session (a review is offered on the refusal itself)")
	}
	st, err := s.c.SendReview(ctx, o.rv, o.q, note)
	if err != nil {
		return "", nil, err
	}
	s.pmu.Lock()
	delete(s.offers, token)
	s.pmu.Unlock()
	return sentText(st), st, nil
}

func sentText(st *client.ReviewState) string {
	return fmt.Sprintf("Sent to Underseal for review (review %s, %s). Check it later with status review_id=%q. "+
		"Once approved, the same question is answered again.", st.ID, st.Status, st.ID)
}

func reviewText(st *client.ReviewState) string {
	t := fmt.Sprintf("Review %s: %s", st.ID, st.Status)
	if st.Reason != "" {
		t += " (" + st.Reason + ")"
	}
	return t
}
