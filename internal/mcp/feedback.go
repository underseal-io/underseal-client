package mcp

// The feedback tool (client/feedback.go): the user says an answer was wrong. The tool shows exactly what would be
// sent (the question, Underseal's answer, the correct answer, the note) and sends it only on the user's yes: through
// MCP elicitation when the client offers it, else a preview plus a confirm token the model passes back only after
// the user's explicit yes. It never takes the user's text, a ciphertext or a file. Pending previews live in this
// session only.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"underseal.dev/client/client"
)

// WrongAnswer is the last line of a sealed check's result.
const WrongAnswer = "Wrong answer? Use Underseal feedback."

func (s *Server) feedback(ctx context.Context, raw json.RawMessage) (string, any, error) {
	var a struct {
		client.Feedback
		ConfirmToken string `json:"confirm_token"`
		Cancel       bool   `json:"cancel"`
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields() // nothing but the feedback: a state, text or file argument is refused, not dropped
	if err := d.Decode(&a); err != nil {
		return "", nil, fmt.Errorf("feedback takes only name, question, answer, correct and note: %w", err)
	}
	if a.ConfirmToken != "" {
		s.pmu.Lock()
		f, ok := s.feedbacks[a.ConfirmToken]
		if ok && a.Cancel {
			delete(s.feedbacks, a.ConfirmToken)
		}
		s.pmu.Unlock()
		if !ok {
			return "", nil, errors.New("no feedback preview with this token in this session (call feedback without confirm_token first)")
		}
		if a.Cancel {
			return "Not sent.", nil, nil
		}
		return s.sendFeedback(ctx, a.ConfirmToken, f)
	}
	screen, err := client.FeedbackText(a.Feedback)
	if err != nil {
		return "", nil, err
	}
	if s.elicit {
		r, err := s.request(ctx, "elicitation/create", map[string]any{
			"message": screen,
			"requestedSchema": map[string]any{"type": "object", "properties": map[string]any{
				"send": map[string]any{"type": "boolean", "title": "Send",
					"description": "Send this feedback (not your text) to Underseal", "default": false},
			}, "required": []string{"send"}},
		}, s.ElicitTimeout)
		if err == nil {
			var e struct {
				Action  string `json:"action"`
				Content struct {
					Send *bool `json:"send"`
				} `json:"content"`
			}
			if json.Unmarshal(r, &e) == nil && e.Action == "accept" && e.Content.Send != nil && *e.Content.Send {
				return s.sendFeedback(ctx, "", a.Feedback)
			}
			return "Not sent: the user chose not to send it.", nil, nil
		}
		if ctx.Err() != nil {
			return "", nil, ctx.Err()
		}
		// the client said it can elicit but did not: the confirm step below
	}
	tok := make([]byte, 12)
	rand.Read(tok)
	token := "fb." + hex.EncodeToString(tok)
	s.pmu.Lock()
	s.feedbacks[token] = a.Feedback
	s.pmu.Unlock()
	return "CONFIRMATION NEEDED. Show the user this exactly and ask whether to send it:\n```\n" + screen +
			"\n```\nOnly if the user explicitly answers yes in their own message, call feedback with confirm_token=\"" + token +
			"\". If they decline, call feedback with cancel=true and confirm_token=\"" + token + "\". Nothing has been sent yet.",
		map[string]any{"confirm_needed": true, "confirm_token": token}, nil
}

// sendFeedback sends f (the user said yes to the preview, which ends with client.FeedbackConsentNote: their consent)
// and forgets its preview token once sent.
func (s *Server) sendFeedback(ctx context.Context, token string, f client.Feedback) (string, any, error) {
	f.Consent = true
	id, err := s.c.SendFeedback(ctx, f)
	if err != nil {
		return "", nil, err
	}
	if token != "" {
		s.pmu.Lock()
		delete(s.feedbacks, token)
		s.pmu.Unlock()
	}
	return client.FeedbackThanks, map[string]any{"id": id}, nil
}
