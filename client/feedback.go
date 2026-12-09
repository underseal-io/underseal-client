package client

// Feedback (PROTOCOL.md "Feedback"): the user says an answer was wrong. Only the question (exactly as asked: name,
// type, instructions, criteria), Underseal's answer, the correct answer and an optional note go, after the user saw
// FeedbackText and said yes; never the state (the text), a ciphertext or a file. POST /api/feedback
// {"question_sealed", "answer", "correct", "note"?, "consent": true}: the question JSON sealed to the question key as
// /api/decisions seals its question block; answer, correct and note plain. Feedback reaches Underseal in a form the
// team can read, so it is sent only with the user's consent (Feedback.Consent, set after their yes); without it the
// server answers 428 req_feedback_consent. Free; the server takes 100 a day per organization.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"underseal.dev/client/internal/pqc"
)

// FeedbackPath is the feedback endpoint.
const FeedbackPath = "/api/feedback"

// MaxFeedbackNote is the longest note the server takes, in characters.
const MaxFeedbackNote = 500

// FeedbackConsentNote is the sentence the user reads right before being asked to send feedback.
const FeedbackConsentNote = "Sending feedback sends this question and your note in a form the Underseal team can read."

// FeedbackConsentCheck is the check of the server's 428 for feedback sent without "consent": true.
const FeedbackConsentCheck = "req_feedback_consent"

// ErrFeedbackConsent: feedback without the user's consent (Feedback.Consent false); nothing was stored.
var ErrFeedbackConsent = errors.New("feedback: not sent: the user has not agreed to send it. " + FeedbackConsentNote +
	" Ask the user, and set Consent only after they say yes")

// FeedbackThanks is what the user reads once feedback was sent.
const FeedbackThanks = "Thanks — sent. Your text was not included."

// Feedback is one wrong answer: the question as it was asked (Name optional), Underseal's answer and the correct
// one (each an option of the question: a choice key, a score level, or yes / no), and an optional note.
type Feedback struct {
	Name     string   `json:"name,omitempty"`
	Question Question `json:"question"`
	Answer   string   `json:"answer"`
	Correct  string   `json:"correct"`
	Note     string   `json:"note,omitempty"`
	// Consent is the user's yes after reading FeedbackText (which ends with FeedbackConsentNote). Set it only then;
	// SendFeedback sends nothing without it. Never read from JSON: the caller sets it.
	Consent bool `json:"-"`
}

// check is the server's checks of f, before anything is sent: the question is a valid question, answer and correct
// are its options, the note is at most MaxFeedbackNote characters. It returns the question's JSON (canonical: the
// bytes that are sealed and whose sha256 GET /api/feedback lists).
func (f *Feedback) check() ([]byte, error) {
	name := f.Name
	if name == "" {
		name = "q" // checkQuestions wants a name; none is sent
	}
	qs, err := checkQuestions(map[string]Question{name: f.Question})
	if err != nil {
		return nil, err
	}
	q := qs[0]
	for _, a := range []struct{ what, v string }{{"Underseal's answer", f.Answer}, {"the correct answer", f.Correct}} {
		if !slices.Contains(q.options, a.v) {
			return nil, fmt.Errorf("%s %q is not one of the question's options (%s)", a.what, a.v, strings.Join(q.options, ", "))
		}
	}
	if f.Answer == f.Correct {
		return nil, errors.New("the correct answer is the same as Underseal's answer")
	}
	if !utf8.ValidString(f.Note) || utf8.RuneCountInString(f.Note) > MaxFeedbackNote {
		return nil, fmt.Errorf("the note must be UTF-8 text of at most %d characters", MaxFeedbackNote)
	}
	m := map[string]any{"type": q.typ, "instructions": q.instr}
	switch q.typ {
	case TypeChoice:
		m["criteria"] = q.desc
	case TypeNoul:
		if q.desc != nil {
			m["criteria"] = q.desc
		}
	case TypeScore:
		m["criteria"] = q.options
	}
	if f.Name != "" {
		m["name"] = f.Name
	}
	return CanonicalJSON(m)
}

// FeedbackText is exactly what SendFeedback sends, for the user to read before saying yes; an error when f would be
// refused (nothing is sent then).
func FeedbackText(f Feedback) (string, error) {
	qj, err := f.check()
	if err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString("Send this feedback to Underseal?\n\nquestion: " + string(qj) + "\nUnderseal's answer: " + f.Answer +
		"\ncorrect answer: " + f.Correct + "\n")
	if f.Note != "" {
		b.WriteString("note: " + f.Note + "\n")
	}
	b.WriteString("\nOnly this is sent (the question sealed). Your text, files and encrypted data are not.\n" + FeedbackConsentNote)
	return b.String(), nil
}

// FeedbackSealCheck is the check of the server's 400 for a sealed question that does not open (sealed to a question
// key the server no longer holds): the only answer SendFeedback retries, once, with the question key fetched again.
const FeedbackSealCheck = "req_feedback_key"

// SendFeedback sends f: POST /api/feedback, the question sealed, with "consent": true. Call it only after the user saw
// FeedbackText and said yes, with f.Consent set; without it nothing is sent (ErrFeedbackConsent, as for the server's
// 428 FeedbackConsentCheck). A 400 FeedbackSealCheck is retried once with the question key fetched again; any other 400 is final and
// carries the server's message.
func (c *Client) SendFeedback(ctx context.Context, f Feedback) (id string, err error) {
	qj, err := f.check()
	if err != nil {
		return "", err
	}
	if !f.Consent {
		return "", ErrFeedbackConsent
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reload()
	defer c.save(fPins, fTLS)
	cred, err := c.ready()
	if err != nil {
		return "", err
	}
	var out []byte
	for try := 0; ; try++ {
		qk, err := c.fetchQuestionKey(ctx)
		if err != nil {
			return "", err
		}
		sealed, err := pqc.Seal(qj, qk)
		if err != nil {
			return "", err
		}
		body, err := json.Marshal(struct {
			Sealed  string `json:"question_sealed"`
			Answer  string `json:"answer"`
			Correct string `json:"correct"`
			Note    string `json:"note,omitempty"`
			Consent bool   `json:"consent"`
		}{base64.StdEncoding.EncodeToString(sealed), f.Answer, f.Correct, f.Note, f.Consent})
		if err != nil {
			return "", err
		}
		out, _, err = c.call(ctx, SmallTimeout, "POST", FeedbackPath, body, map[string]string{"Content-Type": "application/json"}, cred)
		var ae *apiErr
		switch {
		case err == nil:
		case try == 0 && errors.As(err, &ae) && ae.Code == 400 && ae.Check == FeedbackSealCheck:
			continue
		case errors.As(err, &ae) && ae.Code == 428 && ae.Check == FeedbackConsentCheck:
			return "", ErrFeedbackConsent
		case errors.As(err, &ae) && ae.Code == 429:
			return "", errors.New("feedback: today's limit for your organization is reached (100 a day); try again tomorrow")
		default:
			return "", fmt.Errorf("feedback: %w", err)
		}
		break
	}
	var r struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(out, &r); err != nil || r.ID == "" {
		return "", errors.New("feedback: the answer is not {id}")
	}
	return r.ID, nil
}
