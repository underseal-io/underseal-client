package client

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"underseal.dev/client/internal/pqc"
)

// serveReview is the stub's /api/reviews: POST sealed -> 202 {id, status: pending}; GET /api/reviews/{id} -> approved.
func (s *stub) serveReview(w http.ResponseWriter, r *http.Request, body []byte, authed bool, fail func(int, string)) {
	if !authed {
		fail(401, "invalid credential")
		return
	}
	switch {
	case r.Method == "POST" && r.URL.Path == ReviewsPath:
		s.reviewPosts++
		if r.Header.Get("Content-Type") != pqc.SealedType {
			fail(415, "unsealed body")
			return
		}
		b, err := io.ReadAll(pqc.OpenBody(bytes.NewReader(body), s.seed))
		if err != nil {
			fail(400, "sealed body: "+err.Error())
			return
		}
		s.reviewBody = b
		w.WriteHeader(http.StatusAccepted)
		w.Write([]byte(`{"id":"0123456789abcdef0123456789abcdef","status":"pending"}`))
	case r.Method == "GET" && r.URL.Path == ReviewsPath+"/0123456789abcdef0123456789abcdef":
		w.Write([]byte(`{"id":"0123456789abcdef0123456789abcdef","status":"approved","reason":"ok"}`))
	default:
		fail(404, r.URL.Path)
	}
}

// TestReviewFlow: a safety 403 with a review offer reads as a refusal plus the offer; SendReview posts the refused
// question exactly as sent and the note, sealed, and never the state; ReviewStatus reads the status. A refusal with
// no offer ("refusal check unavailable") has none.
func TestReviewFlow(t *testing.T) {
	s, c := ready(t)
	crit := map[string]any{"refund": "asks for money back", "other": ""}
	qs := map[string]Question{"billing": billing["billing"], "kind": {Type: TypeChoice, Instructions: "Which kind?", Criteria: crit}}
	s.fail, s.failMsg, s.failCheck, s.failQuestion = 403, "safety: refused by the refuse head (pending review)", "safety", "kind"
	s.failReview = &Review{Question: "kind", Rule: "refused by the refuse head (pending review)", Token: "rv1.tok"}
	const secret = "my secret state text"
	_, _, err := c.Decide(context.Background(), "", txt(secret), qs)
	msg, rv, ok := Refusal(err)
	if !ok || rv == nil || rv.Token != "rv1.tok" || rv.Question != "kind" || !strings.Contains(msg, "refuse head") {
		t.Fatalf("refusal: %v %+v %v", ok, rv, err)
	}
	if txt := RefusalText(msg, rv); !strings.Contains(txt, "Send this question to Underseal for review?") || !strings.Contains(txt, `"kind"`) ||
		strings.Contains(txt, "safety: safety:") || strings.Contains(txt, "rule:") { // the code prefix and a rule equal to the message are dropped
		t.Fatalf("text %q", txt)
	}
	st, err := c.SendReview(context.Background(), rv, qs[rv.Question], "billing triage")
	if err != nil || st.ID != "0123456789abcdef0123456789abcdef" || st.Status != "pending" {
		t.Fatalf("send: %v %+v", err, st)
	}
	var got map[string]any
	if err := json.Unmarshal(s.reviewBody, &got); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"token": "rv1.tok", "note": "billing triage",
		"question": map[string]any{"name": "kind", "type": "choice", "instructions": "Which kind?", "criteria": crit}}
	if a, b := mustJSON(got), mustJSON(want); a != b {
		t.Fatalf("review body %s, want %s", a, b)
	}
	if bytes.Contains(s.reviewBody, []byte(secret)) {
		t.Fatal("the state went with the review")
	}
	if st, err := c.ReviewStatus(context.Background(), "0123456789abcdef0123456789abcdef"); err != nil || st.Status != "approved" || st.Reason != "ok" {
		t.Fatalf("status: %v %+v", err, st)
	}
	if _, err := c.ReviewStatus(context.Background(), "../keys"); err == nil {
		t.Fatal("a non-id was sent")
	}
	if _, err := c.SendReview(context.Background(), rv, qs["kind"], strings.Repeat("x", MaxReviewNote+1)); err == nil || s.reviewPosts != 1 {
		t.Fatalf("long note: %v (%d posts)", err, s.reviewPosts)
	}
	s.failMsg, s.failReview = "refusal check unavailable", nil
	_, _, err = c.Decide(context.Background(), "", txt(secret), qs)
	if _, rv, ok := Refusal(err); !ok || rv != nil {
		t.Fatalf("no offer: %v %+v", ok, rv)
	}
	if _, _, ok := Refusal(context.Canceled); ok {
		t.Fatal("not a refusal")
	}
}

func mustJSON(v any) string { b, _ := json.Marshal(v); return string(b) }
