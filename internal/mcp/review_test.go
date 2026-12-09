package mcp

import (
	"context"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"

	"underseal.dev/client/client"
	"underseal.dev/client/internal/keystore/keystoretest"
)

// TestReviewOfferSchema: the review folds into the existing tools (no new tool): check takes review_token
// and note, status takes review_id.
func TestReviewOfferSchema(t *testing.T) {
	s := start(t, `{}`)
	list := string(s.call("tools/list", `{}`))
	for _, want := range []string{`"review_token"`, `"note"`, `"review_id"`, `Send this question to Underseal for review?`} {
		if !strings.Contains(list, want) {
			t.Fatalf("tools/list lacks %s", want)
		}
	}
	if r := s.tool("check", `{"review_token":"rv1.unknown"}`); !r.IsError || !strings.Contains(r.Content[0].Text, "no review offer") {
		t.Fatalf("unknown token: %+v", r)
	}
	if r := s.tool("check", `{}`); !r.IsError || !strings.Contains(r.Content[0].Text, "needs state and questions") {
		t.Fatalf("empty: %+v", r)
	}
	if r := s.tool("status", `{"review_id":"../x"}`); !r.IsError || !strings.Contains(r.Content[0].Text, "not a review id") {
		t.Fatalf("bad id: %+v", r)
	}
}

func server(t *testing.T, elicit bool) (*Server, *io.PipeReader, *io.PipeWriter) {
	c, err := client.Open(t.TempDir(), client.Options{Keyring: &keystoretest.Mem{}, NoBrowser: true})
	if err != nil {
		t.Fatal(err)
	}
	outR, outW := io.Pipe()
	s := New(c, outW)
	s.elicit = elicit
	return s, outR, outW
}

var offerRV = &client.Review{Question: "kind", Rule: "refused by the refuse head", Token: "rv1.tok"}
var offerQS = map[string]client.Question{"kind": {Type: client.TypeNoul, Instructions: "Is it?"}}

// TestReviewOfferConfirm: without elicitation the refusal comes back as an error carrying a REVIEW OFFER (the
// question to ask, the token); nothing is sent until check comes back with that token.
func TestReviewOfferConfirm(t *testing.T) {
	s, _, _ := server(t, false)
	text, data, err := s.refused(context.Background(), "refused by the refuse head", offerRV, offerQS)
	if err == nil || !strings.Contains(err.Error(), "Refused for safety") || !strings.Contains(text, "REVIEW OFFER") ||
		!strings.Contains(text, `review_token="rv1.tok"`) || !strings.Contains(text, "Send this question to Underseal for review?") {
		t.Fatalf("offer: %q %v", text, err)
	}
	if o, _ := data.(map[string]any)["review_offer"].(map[string]any); o["review_token"] != "rv1.tok" {
		t.Fatalf("data %+v", data)
	}
	if _, ok := s.offers["rv1.tok"]; !ok {
		t.Fatal("offer not kept")
	}
	// the yes: the client sends (here it is not signed in, so it fails before any network call) and the offer stays
	if _, _, err := s.sendReview(context.Background(), "rv1.tok", "n"); err == nil || !strings.Contains(err.Error(), "not signed in") {
		t.Fatalf("send: %v", err)
	}
	// no offer (refusal check unavailable): the refusal only
	text, _, err = s.refused(context.Background(), "refusal check unavailable", nil, offerQS)
	if err == nil || strings.Contains(text, "REVIEW OFFER") {
		t.Fatalf("no offer: %q %v", text, err)
	}
}

// TestReviewOfferElicit: with elicitation the user is asked; a decline or send=false sends nothing; a yes sends.
func TestReviewOfferElicit(t *testing.T) {
	for _, ans := range []string{`{"action":"decline"}`, `{"action":"accept","content":{"send":false}}`, `{"action":"accept","content":{"send":true,"note":"hi"}}`} {
		s, outR, _ := server(t, true)
		type res struct {
			text string
			err  error
		}
		done := make(chan res, 1)
		go func() {
			text, _, err := s.refused(context.Background(), "refused", offerRV, offerQS)
			done <- res{text, err}
		}()
		line := make([]byte, 1<<16)
		n, _ := outR.Read(line)
		var m msg
		json.Unmarshal(line[:n], &m)
		if m.Method != "elicitation/create" || !strings.Contains(string(m.Params), "Send this question to Underseal for review?") ||
			!strings.Contains(string(m.Params), `"note"`) {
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
		if r.err == nil || !strings.Contains(r.err.Error(), "Refused for safety") {
			t.Fatalf("%s: %v", ans, r.err)
		}
		sent := !strings.Contains(r.text, "nothing was sent")
		if want := strings.Contains(ans, `"send":true`); sent != want || (want && !strings.Contains(r.text, "not sent for review (")) {
			t.Fatalf("%s: %q", ans, r.text) // the yes tries to send (not signed in here: the send's own error)
		}
	}
}
