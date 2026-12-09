package client

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"underseal.dev/client/internal/pqc"
)

// feedbackStub is the stub's POST /api/feedback (the server's shape: exactly question_sealed, answer, correct,
// note?, consent; without "consent": true 428 req_feedback_consent before the seal is opened; the question sealed to
// the question key; 201 {id}).
type feedbackStub struct {
	fail     []string       // answer these first, one a request: "seal" (400 FeedbackSealCheck), "400" (another 400), "428", "429"
	posts    int            // POST /api/feedback requests
	body     map[string]any // the last body
	question string         // the last question, opened
	raw      [][]byte       // every body as sent
}

func (f *feedbackStub) serve(s *stub, w http.ResponseWriter, r *http.Request, body []byte, authed bool) {
	e := func(code int, check, msg string) {
		w.WriteHeader(code)
		json.NewEncoder(w).Encode(map[string]string{"check": check, "error": msg})
	}
	if !authed {
		e(401, "", "invalid credential")
		return
	}
	if r.Method != "POST" || r.Header.Get("Content-Type") != "application/json" {
		e(400, "req_feedback", "POST application/json")
		return
	}
	f.posts++
	f.raw = append(f.raw, bytes.Clone(body))
	f.body = nil
	if err := json.Unmarshal(body, &f.body); err != nil {
		e(400, "req_feedback", err.Error())
		return
	}
	for k := range f.body {
		if k != "question_sealed" && k != "answer" && k != "correct" && k != "note" && k != "consent" {
			e(400, "req_feedback", "unknown field "+k)
			return
		}
	}
	if f.body["consent"] != true || len(f.fail) > 0 && f.fail[0] == "428" {
		if len(f.fail) > 0 && f.fail[0] == "428" {
			f.fail = f.fail[1:]
		}
		e(428, FeedbackConsentCheck, `req_feedback_consent: Are you sure? Sending feedback sends this question and your note in a form the Underseal team can read. To send it, repeat the request with "consent": true.`)
		return
	}
	sealed, err := base64.StdEncoding.DecodeString(f.body["question_sealed"].(string))
	if err != nil {
		e(400, "req_feedback", "question_sealed is not base64")
		return
	}
	pt, err := pqc.Open(sealed, s.seed)
	if err != nil {
		e(400, "req_feedback", "the sealed question does not open")
		return
	}
	f.question = string(pt)
	if len(f.fail) > 0 {
		x := f.fail[0]
		f.fail = f.fail[1:]
		switch x {
		case "seal": // the server's exact answer
			e(400, FeedbackSealCheck, "req_feedback_key: question key changed: the sealed question did not open; refetch GET /api/question_key and seal it again")
		case "400":
			e(400, "req_feedback", "req_feedback: the note is over 500 characters")
		default:
			e(429, "", "feedback limit: 100 a day")
		}
		return
	}
	w.WriteHeader(201)
	json.NewEncoder(w).Encode(map[string]string{"id": "fb0123"})
}

var fbChoice = Feedback{Name: "kind", Question: Question{Type: TypeChoice, Instructions: "Which kind?",
	Criteria: map[string]any{"refund": "asks for money back", "other": ""}}, Answer: "other", Correct: "refund", Note: "it asks for a refund",
	Consent: true}

// TestFeedbackFlow: the preview shows exactly what goes; the POST carries only the sealed question (name inside),
// the two answers and the note; the question key is fetched again and the send retried once only on a 400
// req_feedback_key (a rolled key; a second one fails); a validation 400 (req_feedback) fails at once with the server's
// message; a 429 fails with a plain message.
func TestFeedbackFlow(t *testing.T) {
	s, c := ready(t)
	fs := &feedbackStub{}
	s.feedback = fs
	const secret = "my secret state text"
	if _, _, err := c.Decide(context.Background(), "", txt(secret), billing); err != nil {
		t.Fatal(err)
	}
	const wantQ = `{"criteria":{"other":"","refund":"asks for money back"},"instructions":"Which kind?","name":"kind","type":"choice"}`
	pv, err := FeedbackText(fbChoice)
	if err != nil || !strings.Contains(pv, "question: "+wantQ+"\n") || !strings.Contains(pv, "Underseal's answer: other\n") ||
		!strings.Contains(pv, "correct answer: refund\n") || !strings.Contains(pv, "note: it asks for a refund\n") ||
		!strings.Contains(pv, "Your text, files and encrypted data are not") || !strings.HasSuffix(pv, "\n"+FeedbackConsentNote) {
		t.Fatalf("preview %v\n%s", err, pv)
	}
	id, err := c.SendFeedback(context.Background(), fbChoice)
	if err != nil || id != "fb0123" || fs.posts != 1 || fs.question != wantQ {
		t.Fatalf("send: %v %q posts %d question %s", err, id, fs.posts, fs.question)
	}
	if fs.body["answer"] != "other" || fs.body["correct"] != "refund" || fs.body["note"] != "it asks for a refund" ||
		fs.body["consent"] != true || len(fs.body) != 5 {
		t.Fatalf("body %v", fs.body)
	}
	for _, b := range fs.raw {
		if bytes.Contains(b, []byte(secret)) || bytes.Contains(b, []byte("Which kind")) {
			t.Fatalf("plaintext in the body: %s", b)
		}
	}

	// no name, no note: neither is sent
	noul := Feedback{Question: billing["billing"], Answer: "yes", Correct: "no", Consent: true}
	if _, err := c.SendFeedback(context.Background(), noul); err != nil || fs.question != `{"instructions":"Is this text about billing?","type":"noul"}` {
		t.Fatalf("noul: %v %s", err, fs.question)
	}
	if _, ok := fs.body["note"]; ok || len(fs.body) != 4 {
		t.Fatalf("body %v", fs.body)
	}

	// a seal that does not open (a rolled question key): the key fetched again, sent again once
	gets := s.gets.Load()
	fs.fail, fs.posts = []string{"seal"}, 0
	if id, err := c.SendFeedback(context.Background(), fbChoice); err != nil || id != "fb0123" || fs.posts != 2 || s.gets.Load()-gets != 2 {
		t.Fatalf("retry: %v posts %d key fetches %d", err, fs.posts, s.gets.Load()-gets)
	}
	fs.fail, fs.posts = []string{"seal", "seal"}, 0
	if _, err := c.SendFeedback(context.Background(), fbChoice); err == nil || fs.posts != 2 {
		t.Fatalf("two seal 400s: %v posts %d", err, fs.posts)
	}
	// a validation 400 (req_feedback): final, the server's message shown, no retry and no second key fetch
	gets = s.gets.Load()
	fs.fail, fs.posts = []string{"400", "seal"}, 0
	if _, err := c.SendFeedback(context.Background(), fbChoice); err == nil || !strings.Contains(err.Error(), "the note is over 500 characters") ||
		fs.posts != 1 || s.gets.Load()-gets != 1 {
		t.Fatalf("validation 400: %v posts %d key fetches %d", err, fs.posts, s.gets.Load()-gets)
	}
	// no consent: nothing sent; the server's 428 (an SDK caller that sent anyway) is the same error, not retried
	fs.fail, fs.posts = nil, 0
	noConsent := fbChoice
	noConsent.Consent = false
	if _, err := c.SendFeedback(context.Background(), noConsent); !errors.Is(err, ErrFeedbackConsent) || fs.posts != 0 {
		t.Fatalf("no consent: %v posts %d", err, fs.posts)
	}
	fs.fail = []string{"428"}
	if _, err := c.SendFeedback(context.Background(), fbChoice); !errors.Is(err, ErrFeedbackConsent) || fs.posts != 1 ||
		!strings.Contains(err.Error(), FeedbackConsentNote) {
		t.Fatalf("428: %v posts %d", err, fs.posts)
	}
	fs.fail, fs.posts = []string{"429"}, 0
	if _, err := c.SendFeedback(context.Background(), fbChoice); err == nil || !strings.Contains(err.Error(), "100 a day") || fs.posts != 1 {
		t.Fatalf("429: %v posts %d", err, fs.posts)
	}
}

// TestFeedbackChecks: a feedback the server would refuse is refused before anything is sent.
func TestFeedbackChecks(t *testing.T) {
	s, c := ready(t)
	fs := &feedbackStub{}
	s.feedback = fs
	score := Question{Type: TypeScore, Instructions: "How urgent?", Criteria: []any{"low", "mid", "high"}}
	if _, err := FeedbackText(Feedback{Question: score, Answer: "low", Correct: "high"}); err != nil {
		t.Fatalf("score: %v", err)
	}
	for name, f := range map[string]Feedback{
		"answer not an option":  {Question: score, Answer: "none", Correct: "high"},
		"correct not an option": {Question: billing["billing"], Answer: "yes", Correct: "maybe"},
		"same answer":           {Question: billing["billing"], Answer: "yes", Correct: "yes"},
		"long note":             {Question: billing["billing"], Answer: "yes", Correct: "no", Note: strings.Repeat("é", MaxFeedbackNote+1)},
		"bad question":          {Question: Question{Type: TypeNoul, Instructions: "x", Criteria: []any{"a"}}, Answer: "yes", Correct: "no"},
		"bad name":              {Name: "a b", Question: billing["billing"], Answer: "yes", Correct: "no"},
	} {
		if _, err := FeedbackText(f); err == nil {
			t.Fatalf("%s: previewed", name)
		}
		if _, err := c.SendFeedback(context.Background(), f); err == nil {
			t.Fatalf("%s: sent", name)
		}
	}
	if _, err := FeedbackText(Feedback{Question: billing["billing"], Answer: "yes", Correct: "no", Note: strings.Repeat("é", MaxFeedbackNote)}); err != nil {
		t.Fatalf("a %d-character note: %v", MaxFeedbackNote, err)
	}
	if fs.posts != 0 {
		t.Fatalf("%d posts", fs.posts)
	}
}
