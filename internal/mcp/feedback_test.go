package mcp

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

const fbArgs = `{"name":"billing","question":{"type":"noul","instructions":"Is this text about billing?"},"answer":"yes","correct":"no","note":"it is about shipping"}`

// TestFeedbackConfirm: without elicitation feedback answers with the exact preview and a confirm token; nothing is
// sent until feedback comes back with that token; cancel drops it; an invalid feedback is refused at once.
func TestFeedbackConfirm(t *testing.T) {
	s, _, _ := server(t, false)
	text, data, err := s.call(context.Background(), "feedback", json.RawMessage(fbArgs))
	if err != nil || !strings.Contains(text, "CONFIRMATION NEEDED") || !strings.Contains(text,
		`question: {"instructions":"Is this text about billing?","name":"billing","type":"noul"}`) ||
		!strings.Contains(text, "correct answer: no") || !strings.Contains(text, "note: it is about shipping") {
		t.Fatalf("preview: %v\n%s", err, text)
	}
	tok, _ := data.(map[string]any)["confirm_token"].(string)
	if !strings.Contains(text, `confirm_token="`+tok+`"`) || len(s.feedbacks) != 1 {
		t.Fatalf("token %q: %s", tok, text)
	}
	// the yes: the client sends (not signed in here: it fails before any network call) and the preview stays
	if _, _, err := s.call(context.Background(), "feedback", json.RawMessage(`{"confirm_token":"`+tok+`"}`)); err == nil ||
		!strings.Contains(err.Error(), "not signed in") || len(s.feedbacks) != 1 {
		t.Fatalf("send: %v", err)
	}
	if text, _, err := s.call(context.Background(), "feedback", json.RawMessage(`{"confirm_token":"`+tok+`","cancel":true}`)); err != nil ||
		text != "Not sent." || len(s.feedbacks) != 0 {
		t.Fatalf("cancel: %v %q", err, text)
	}
	if _, _, err := s.call(context.Background(), "feedback", json.RawMessage(`{"confirm_token":"`+tok+`"}`)); err == nil ||
		!strings.Contains(err.Error(), "no feedback preview") {
		t.Fatalf("spent token: %v", err)
	}
	if _, _, err := s.call(context.Background(), "feedback", json.RawMessage(`{"question":{"type":"noul","instructions":"x"},"answer":"yes","correct":"maybe"}`)); err == nil ||
		len(s.feedbacks) != 0 {
		t.Fatalf("invalid: %v", err)
	}
	if _, _, err := s.call(context.Background(), "feedback", json.RawMessage(`{"question":{"type":"noul","instructions":"x"},"answer":"yes","correct":"no","state":{"text":"t"}}`)); err == nil {
		t.Fatal("feedback took a state")
	}
}

// TestFeedbackElicit: with elicitation the user sees the preview; a decline or send=false sends nothing; a yes sends.
func TestFeedbackElicit(t *testing.T) {
	for _, ans := range []string{`{"action":"decline"}`, `{"action":"accept","content":{"send":false}}`, `{"action":"accept","content":{"send":true}}`} {
		s, outR, _ := server(t, true)
		type res struct {
			text string
			err  error
		}
		done := make(chan res, 1)
		go func() {
			text, _, err := s.call(context.Background(), "feedback", json.RawMessage(fbArgs))
			done <- res{text, err}
		}()
		line := make([]byte, 1<<16)
		n, _ := outR.Read(line)
		var m msg
		json.Unmarshal(line[:n], &m)
		if m.Method != "elicitation/create" || !strings.Contains(string(m.Params), "Send this feedback to Underseal?") ||
			!strings.Contains(string(m.Params), "it is about shipping") {
			t.Fatalf("expected elicitation, got %s", line[:n])
		}
		s.pmu.Lock()
		ch := s.pending[string(m.ID)]
		s.pmu.Unlock()
		ch <- msg{Result: json.RawMessage(ans)}
		var r res
		select {
		case r = <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("no result")
		}
		if want := strings.Contains(ans, `"send":true`); want != (r.err != nil && strings.Contains(r.err.Error(), "not signed in")) ||
			(!want && (r.err != nil || !strings.HasPrefix(r.text, "Not sent"))) {
			t.Fatalf("%s: %q %v", ans, r.text, r.err) // the yes tries to send (not signed in here: the send's own error)
		}
	}
}
