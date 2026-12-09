package client

// The decisions API: POST /api/decisions answers named questions about one encrypted state.
// The client canonicalises the state (canonical JSON, encrypted as raw bytes), checks the questions the way the server
// does before anything is sent, seals the question block, and reads the N-answer response: one encrypted answer a
// question, decrypted and range-checked here, then turned into the answer fields (choice / score / noul).

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"net/http/httptrace"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"underseal.dev/client/internal/ckks"
	"underseal.dev/client/internal/pqc"
)

// The server's question limits (the server answers a 400 naming the check past them).
const (
	MaxQuestions      = 16    // max_questions
	MaxOptions        = 255   // max_options: a choice question's options
	MinLevels         = 2     // a score question's levels
	MaxLevels         = 10    //
	MaxQuestionTokens = 32000 // max_schema_question_tokens: all questions together
	TokenBytes        = 4     // a question token is 4 bytes of its text (billing and the limit)
)

// Question types.
const (
	TypeChoice = "choice"
	TypeScore  = "score"
	TypeNoul   = "noul"
)

// Question is one named question of a decision. Criteria: choice -> map option -> description (description may be
// ""; map[string]string or JSON object); score -> the levels in order, 2 to 10 ([]string or JSON array); noul -> nil,
// or {"true": what a yes means, "false": what a no means} (both non-blank; the model reads these two texts for yes / no).
type Question struct {
	Type         string `json:"type"`
	Instructions string `json:"instructions"`
	Criteria     any    `json:"criteria,omitempty"`
}

// Decision is the answer to one state: the API's shape ({"model", "answers", "usage"}).
type Decision struct {
	Model   string            `json:"model"`
	Answers map[string]Answer `json:"answers"`
	Usage   Usage             `json:"usage"`
	Info    Info              `json:"-"` // how it was answered (status, MCP text); not part of the answer
}

// Usage is the billed tokens of this state's share of its request, and Cost its debit in exact dollars ("0.000341";
// the server's meta.usage.cost / X-Underseal-Cost, the amount charged). Cost is "" (absent) when the
// server sent none. A request carrying several states splits both by windows, the shares summing to the request's.
type Usage struct {
	Tokens int    `json:"tokens"`
	Cost   string `json:"cost,omitempty"`
}

// microUSD reads an exact dollar string ("0.000341", "12.50") as µ$; ok false for anything else (more than 6
// decimals, a sign, an exponent).
func microUSD(s string) (int64, bool) {
	whole, frac, _ := strings.Cut(s, ".")
	if whole == "" || len(frac) > 6 || strings.Trim(whole+frac, "0123456789") != "" {
		return 0, false
	}
	w, err := strconv.ParseInt(whole, 10, 64)
	if err != nil || w > 1<<40 {
		return 0, false
	}
	f, _ := strconv.ParseInt((frac + "000000")[:6], 10, 64)
	return w*1_000_000 + f, true
}

// usdText writes µ$ as exact dollars, at least 2 decimals, as the server writes them.
func usdText(m int64) string {
	f := strings.TrimRight(fmt.Sprintf("%06d", m%1_000_000), "0")
	for len(f) < 2 {
		f += "0"
	}
	return fmt.Sprintf("%d.%s", m/1_000_000, f)
}

// Answer is one question's answer (the API field names). choice: Choice, Probabilities (per option key), Confidence.
// score: Score (the expected level, 1-based, 2 decimals), Probabilities (per level), Legend ("1" -> level). noul:
// Noul (P(yes)). An answer with categories also carries Categories. Error: this answer failed (the server's error, or
// the client's range check); no other field is set then.
type Answer struct {
	Choice        string              `json:"choice,omitempty"`
	Score         *float64            `json:"score,omitempty"`
	Noul          *float64            `json:"noul,omitempty"`
	Probabilities map[string]float64  `json:"probabilities,omitempty"`
	Confidence    *float64            `json:"confidence,omitempty"`
	Relative      map[string]float64  `json:"relative,omitempty"` // multi-label lists: score less the top score
	Legend        map[string]string   `json:"legend,omitempty"`
	Categories    map[string]Category `json:"categories,omitempty"`
	Error         string              `json:"error,omitempty"`
}

// Category is one category of an answer with categories: what a person reads, its decision (score >= 0) and the
// sigmoid of its score.
type Category struct {
	Name    string  `json:"name"`
	Flagged bool    `json:"flagged"`
	P       float64 `json:"p"`
}

// Info is how one decision was answered (not part of the answer).
type Info struct {
	Version     any                `json:"version"`
	TLSGroup    string             `json:"tls_group"`
	Fingerprint string             `json:"fingerprint"`
	Windows     int                `json:"windows"`
	RequestB    int                `json:"request_bytes"` // the whole request (all its scans)
	Scans       int                `json:"scans"`         // states sent in that request (1: alone)
	Timing      map[string]float64 `json:"timing_s"`
}

// QuestionError is a question the server would refuse (checked before anything is sent), or the server's own 400.
// Check is the check's code (vectors/checks/checks.json); Question the question's name ("" when about all of them).
type QuestionError struct {
	Check    string
	Question string
	Msg      string
}

func (e *QuestionError) Error() string {
	if e.Question != "" {
		return fmt.Sprintf("question %q: %s (%s)", e.Question, e.Msg, e.Check)
	}
	return e.Msg + " (" + e.Check + ")"
}

var qName = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// question is one checked question: its options in the server's order and the text the model reads of each.
type question struct {
	name, typ, instr string
	options          []string          // choice: the keys sorted bytewise; score: the levels; noul: yes, no
	desc             map[string]string // choice: option -> description; noul: nil or {"true": text, "false": text}
	texts            []string          // what the model reads of each option
}

// checkQuestions is the server's question checks (req_questions, req_qname, req_qtype, req_criteria), in name order.
func checkQuestions(qs map[string]Question) ([]question, error) {
	if len(qs) < 1 || len(qs) > MaxQuestions {
		return nil, &QuestionError{"req_questions", "", fmt.Sprintf("give 1 to %d questions (got %d)", MaxQuestions, len(qs))}
	}
	var out []question
	tokens := 0
	for _, name := range slices.Sorted(maps.Keys(qs)) {
		q := qs[name]
		if !qName.MatchString(name) {
			return nil, &QuestionError{"req_qname", name, "a question name is 1 to 64 characters of A-Z a-z 0-9 _ -"}
		}
		bad := func(f string, a ...any) error { return &QuestionError{"req_criteria", name, fmt.Sprintf(f, a...)} }
		n := question{name: name, typ: q.Type, instr: q.Instructions}
		if !utf8.ValidString(q.Instructions) {
			return nil, bad("instructions are not UTF-8")
		}
		switch q.Type {
		case TypeChoice:
			m, ok := stringMap(q.Criteria)
			if !ok {
				return nil, bad("a choice question's criteria is an object: option -> description")
			}
			if len(m) < 2 || len(m) > MaxOptions {
				return nil, bad("a choice question has 2 to %d options (got %d)", MaxOptions, len(m))
			}
			n.desc = m
			n.options = slices.Sorted(maps.Keys(m))
			for _, o := range n.options {
				t := o
				if m[o] != "" {
					t = o + ": " + m[o]
				}
				n.texts = append(n.texts, t)
			}
		case TypeScore:
			l, ok := stringList(q.Criteria)
			if !ok {
				return nil, bad("a score question's criteria is a list of levels")
			}
			if len(l) < MinLevels || len(l) > MaxLevels {
				return nil, bad("a score question has %d to %d levels (got %d)", MinLevels, MaxLevels, len(l))
			}
			for i, x := range l {
				if slices.Contains(l[:i], x) {
					return nil, bad("level %q is given twice", x)
				}
			}
			n.options, n.texts = l, l
		case TypeNoul:
			n.options, n.texts = []string{"yes", "no"}, []string{"yes", "no"}
			if q.Criteria != nil && !isJSONNull(q.Criteria) { // the server's rule: exactly "true" and "false", both non-blank
				m, ok := stringMap(q.Criteria)
				if !ok || len(m) != 2 || strings.TrimSpace(m["true"]) == "" || strings.TrimSpace(m["false"]) == "" {
					return nil, bad(`a noul question's criteria is absent or {"true": text, "false": text}`)
				}
				n.desc, n.texts = m, []string{m["true"], m["false"]}
			}
		default:
			return nil, &QuestionError{"req_qtype", name, fmt.Sprintf("type %q is not choice, score or noul", q.Type)}
		}
		if q.Instructions == "" {
			return nil, bad("instructions is empty")
		}
		for _, t := range n.texts {
			if !utf8.ValidString(t) {
				return nil, bad("an option is not UTF-8")
			}
		}
		tokens += n.tokens()
		out = append(out, n)
	}
	if tokens > MaxQuestionTokens {
		return nil, &QuestionError{"req_questions", "", fmt.Sprintf("the questions total %d tokens, over %d", tokens, MaxQuestionTokens)}
	}
	return out, nil
}

// tokens is the question's billed tokens: ceil(UTF-8 bytes of instructions + each option text / TokenBytes).
func (q *question) tokens() int {
	n := len(q.instr)
	if q.typ != TypeNoul || q.desc != nil { // a bare noul's yes / no are the server's, not the caller's text
		for _, t := range q.texts {
			n += len(t)
		}
	}
	return (n + TokenBytes - 1) / TokenBytes
}

func isJSONNull(v any) bool {
	r, ok := v.(json.RawMessage)
	return ok && string(bytes.TrimSpace(r)) == "null"
}

// stringMap reads choice criteria: map[string]string, a JSON object of strings (map[string]any or RawMessage).
func stringMap(v any) (map[string]string, bool) {
	switch x := v.(type) {
	case map[string]string:
		return x, true
	case map[string]any:
		m := make(map[string]string, len(x))
		for k, d := range x {
			s, ok := d.(string)
			if !ok {
				return nil, false
			}
			m[k] = s
		}
		return m, true
	case json.RawMessage:
		var m map[string]string
		return m, json.Unmarshal(x, &m) == nil && m != nil
	}
	return nil, false
}

// stringList reads score criteria: []string, a JSON array of strings ([]any or RawMessage).
func stringList(v any) ([]string, bool) {
	switch x := v.(type) {
	case []string:
		return x, true
	case []any:
		l := make([]string, len(x))
		for i, d := range x {
			s, ok := d.(string)
			if !ok {
				return nil, false
			}
			l[i] = s
		}
		return l, true
	case json.RawMessage:
		var l []string
		return l, json.Unmarshal(x, &l) == nil && l != nil
	}
	return nil, false
}

// checkModel is the server's req_model check: "" (absent), "ellie" or "ellie-<version>".
func checkModel(model string) error {
	if model == "" || model == "ellie" || (strings.HasPrefix(model, "ellie-") && len(model) > len("ellie-")) {
		return nil
	}
	return &QuestionError{"req_model", "", fmt.Sprintf("model %q is not ellie or ellie-<version>", model)}
}

// questionBlock is the sealed question block's plaintext: canonical JSON of {"model"?, "questions": {name: {"type",
// "instructions", "criteria"?}}}.
func questionBlock(model string, qs []question) []byte {
	m := map[string]any{}
	for _, q := range qs {
		e := map[string]any{"type": q.typ, "instructions": q.instr}
		switch q.typ {
		case TypeChoice:
			e["criteria"] = q.desc
		case TypeNoul:
			if q.desc != nil {
				e["criteria"] = q.desc
			}
		case TypeScore:
			e["criteria"] = q.options
		}
		m[q.name] = e
	}
	b := map[string]any{"questions": m}
	if model != "" {
		b["model"] = model
	}
	out, err := CanonicalJSON(b)
	if err != nil {
		panic(err) // strings and maps of strings only: checked UTF-8
	}
	return out
}

// CanonicalJSON is v as canonical JSON: object keys sorted bytewise (UTF-8, so code point order), no whitespace,
// strings as UTF-8 with only '"', '\' and control characters below U+0020 escaped (no HTML escaping, no \u escapes of
// other characters), numbers as written (a json.RawMessage keeps its number text; Go numbers as encoding/json writes
// them). v is anything encoding/json marshals; a json.RawMessage or []byte input is read as JSON text and must be valid
// UTF-8 with no duplicate keys.
func CanonicalJSON(v any) ([]byte, error) {
	var raw []byte
	switch x := v.(type) {
	case json.RawMessage:
		raw = x
	case []byte:
		raw = x
	default:
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(v); err != nil {
			return nil, err
		}
		raw = buf.Bytes()
	}
	if !utf8.Valid(raw) {
		return nil, fmt.Errorf("canonical JSON: not UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var b bytes.Buffer
	if err := canonValue(dec, &b); err != nil {
		return nil, fmt.Errorf("canonical JSON: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("canonical JSON: more than one value")
	}
	return b.Bytes(), nil
}

// canonValue writes the next JSON value of dec canonically.
func canonValue(dec *json.Decoder, b *bytes.Buffer) error {
	t, err := dec.Token()
	if err != nil {
		return err
	}
	switch x := t.(type) {
	case json.Delim:
		switch x {
		case '{':
			kv := map[string][]byte{}
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return err
				}
				k := kt.(string)
				if _, dup := kv[k]; dup {
					return fmt.Errorf("key %q twice", k)
				}
				var vb bytes.Buffer
				if err := canonValue(dec, &vb); err != nil {
					return err
				}
				kv[k] = vb.Bytes()
			}
			dec.Token() // }
			b.WriteByte('{')
			for i, k := range slices.Sorted(maps.Keys(kv)) {
				if i > 0 {
					b.WriteByte(',')
				}
				canonString(b, k)
				b.WriteByte(':')
				b.Write(kv[k])
			}
			b.WriteByte('}')
		case '[':
			b.WriteByte('[')
			for i := 0; dec.More(); i++ {
				if i > 0 {
					b.WriteByte(',')
				}
				if err := canonValue(dec, b); err != nil {
					return err
				}
			}
			dec.Token() // ]
			b.WriteByte(']')
		default:
			return fmt.Errorf("unexpected %v", x)
		}
	case string:
		canonString(b, x)
	case json.Number:
		b.WriteString(x.String())
	case bool:
		b.WriteString(strconv.FormatBool(x))
	case nil:
		b.WriteString("null")
	}
	return nil
}

func canonString(b *bytes.Buffer, s string) {
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '"':
			b.WriteString(`\"`)
		case c == '\\':
			b.WriteString(`\\`)
		case c == '\n':
			b.WriteString(`\n`)
		case c == '\r':
			b.WriteString(`\r`)
		case c == '\t':
			b.WriteString(`\t`)
		case c == '\b':
			b.WriteString(`\b`)
		case c == '\f':
			b.WriteString(`\f`)
		case c < 0x20:
			fmt.Fprintf(b, `\u%04x`, c)
		default:
			b.WriteByte(c)
		}
	}
	b.WriteByte('"')
}

// stateBytes is the plaintext a state encrypts as (RenderState) and its text bytes.
func stateBytes(state any) ([]byte, int, error) { return renderState(state) }

// ErrEmpty: Decide's state is empty or only whitespace; refused before anything is encrypted or sent. (The
// hook's DecideMany checks an empty file with the rest: nothing to refuse there.)
var ErrEmpty = errors.New("the text is empty: there is nothing to check (nothing was sent or charged)")

// ---------------------------------------------------------------------------------------------------- Decide

// MaxScans: scans (states) one request carries at most.
const MaxScans = 64

// scan is one state waiting to be sent (grouped with others of the same model and questions when pending together).
type scan struct {
	ctx   context.Context
	state []byte // the plaintext (stateBytes: the encrypted bytes)
	text  int    // its text bytes (string values), for the too-long message
	model string
	qs    []question
	block []byte // the question block (canonical): the grouping key with model inside it
	res   *Decision
	alert *KeyChange
	err   error
	done  bool
}

func (s *scan) same(o *scan) bool { return bytes.Equal(s.block, o.block) }

// Decide answers questions about state under encryption: state (a string, json.RawMessage, []byte, or a Go value)
// is encrypted as RenderState gives it (a string or one string field: its bytes; else its own bytes as given), the questions are checked here first and go
// sealed. model: "" (Ellie, the latest version), "ellie" or "ellie-<version>". Calls pending at the same moment with
// the same model and questions go out as one request.
func (c *Client) Decide(ctx context.Context, model string, state any, questions map[string]Question) (*Decision, *KeyChange, error) {
	if b, _, err := stateBytes(state); err == nil && len(bytes.TrimSpace(b)) == 0 {
		return nil, nil, ErrEmpty
	}
	ds, alert, err := c.DecideMany(ctx, model, []any{state}, questions)
	if len(ds) == 0 {
		return nil, alert, err
	}
	return ds[0], alert, err
}

// DecideMany answers the same questions about several states (one turn's prompt and the files it touches), sent
// together as one request (up to MaxScans a request), one Decision a state in order. An answer that fails the range
// check (ckks.OutCheck) carries {"error"} and the call returns an error wrapping *ckks.RangeError
// along with every Decision (fail closed: the caller decides on the answers in range only).
func (c *Client) DecideMany(ctx context.Context, model string, states []any, questions map[string]Question) ([]*Decision, *KeyChange, error) {
	if len(states) == 0 {
		return nil, nil, fmt.Errorf("no state")
	}
	qs, err := checkQuestions(questions)
	if err != nil {
		return nil, nil, err
	}
	block := questionBlock(model, qs)
	mine := make([]*scan, len(states))
	for i, st := range states {
		b, n, err := stateBytes(st)
		if err != nil {
			return nil, nil, err
		}
		mine[i] = &scan{ctx: ctx, state: b, text: n, model: model, qs: qs, block: block}
	}
	c.scansMu.Lock()
	c.scans = append(c.scans, mine...)
	c.scansMu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	for {
		var lead *scan
		for _, s := range mine {
			if !s.done {
				lead = s
				break
			}
		}
		if lead == nil {
			break
		}
		group := c.takeGroup(lead, c.maxWin)
		res, alert, err := c.decide(ctx, group)
		if errors.Is(err, errRegroup) { // the plan's window cap, learnt just now: group again within it
			for _, s := range group {
				c.requeue(s)
			}
			continue
		}
		for i, s := range group {
			if err != nil && ctx.Err() != nil && s.ctx != ctx && s.ctx.Err() == nil {
				c.requeue(s) // this caller's own cancel: another's scan is sent again by its own call
				continue
			}
			s.alert, s.err, s.done = alert, err, true
			if res != nil {
				s.res = res[i]
			}
		}
	}
	out := make([]*Decision, len(mine))
	var bad error
	for i, s := range mine {
		var re *ckks.RangeError
		switch {
		case errors.As(s.err, &re):
			if bad == nil {
				bad = s.err
			}
		case s.err != nil:
			return nil, s.alert, s.err
		}
		out[i] = s.res
	}
	return out, nil, bad
}

// takeGroup removes lead and the pending scans with its questions (oldest first, up to MaxScans and, maxWin > 0, as
// long as the group's windows stay within maxWin; a scan whose caller has gone is answered with its context's error)
// from the queue. lead always goes, whatever its windows (decide refuses it alone when it is over).
func (c *Client) takeGroup(lead *scan, maxWin int) []*scan {
	c.scansMu.Lock()
	defer c.scansMu.Unlock()
	group, rest := []*scan{lead}, c.scans[:0]
	wins := ckks.Windows(len(lead.state))
	for _, s := range c.scans {
		switch {
		case s == lead:
		case s.done:
		case s.ctx.Err() != nil:
			s.err, s.done = s.ctx.Err(), true
		case len(group) < MaxScans && s.same(lead) && (maxWin <= 0 || wins+ckks.Windows(len(s.state)) <= maxWin):
			wins += ckks.Windows(len(s.state))
			group = append(group, s)
		default:
			rest = append(rest, s)
		}
	}
	clear(c.scans[len(rest):])
	c.scans = rest
	return group
}

func (c *Client) requeue(s *scan) {
	c.scansMu.Lock()
	c.scans = append(c.scans, s)
	c.scansMu.Unlock()
}

// errRegroup: decide's group is over the plan's window cap, learnt in that call (DecideMany groups again within it).
var errRegroup = errors.New("regroup within the window cap")

// TooLongError: one state is over the server's window cap (GET /api/plan max_windows), refused here before it is
// encrypted (the server would answer 413). Windows cover the state's plaintext (stateBytes: a text state is its bare
// UTF-8 text, so each window holds 256 bytes of it); Text is the state's text bytes and Usable the text bytes one
// request holds (UsableText).
type TooLongError struct{ Windows, Max, Text, Usable int }

// UsableText is the text bytes of a state one request of limit windows holds, from its plaintext and text bytes. A
// text state (plaintext == its text): the longest prefix of whole UTF-8 characters within limit x WinBytes. A joined
// state: limit x WinBytes less the rest of its plaintext (none since RenderState sends every byte as given).
func UsableText(plain []byte, text, limit int) int {
	room := limit * ckks.WinBytes
	if text == len(plain) {
		if room >= len(plain) {
			return len(plain)
		}
		n := room
		for n > 0 && !utf8.RuneStart(plain[n]) {
			n--
		}
		return n
	}
	return max(0, room-(len(plain)-text))
}

func tooLong(s *scan, wins, limit int) *TooLongError {
	return &TooLongError{Windows: wins, Max: limit, Text: s.text, Usable: UsableText(s.state, s.text, limit)}
}

func (e *TooLongError) Error() string {
	return fmt.Sprintf("This text is too long to check in one request: %s bytes; one request holds %s bytes of it "+
		"(%d windows of %d bytes). "+
		"Split the text into smaller requests.", comma(e.Text), comma(e.Usable), e.Max, ckks.WinBytes)
}

// DecisionsPath is the decisions endpoint.
const DecisionsPath = "/api/decisions"

// decide sends one request for group (one model and question set, c.mu held) -> one Decision a scan.
func (c *Client) decide(ctx context.Context, group []*scan) ([]*Decision, *KeyChange, error) {
	c.reload() // another process may have changed it
	tm := map[string]float64{}
	c.phase("state")
	res, alert, err := c.decideOnce(ctx, group, false, tm)
	if errors.Is(err, errStaleCache) { // the server rolled since the cache was fetched: fetch, encrypt again, send once more
		c.phase("stale cache")
		res, alert, err = c.decideOnce(ctx, group, true, tm)
	}
	return res, alert, err
}

// errStaleCache: a request made from the cached plan or question key was refused as made for another (staleRefusal).
var errStaleCache = errors.New("stale server cache")

func (c *Client) decideOnce(ctx context.Context, group []*scan, fresh bool, tm map[string]float64) ([]*Decision, *KeyChange, error) {
	lead := group[0]
	t0 := time.Now()
	var (
		cred, cerr = "", error(nil)
		credDone   = make(chan struct{})
	)
	go func() { cred, cerr = c.ready(); close(credDone) }() // the credential's keychain read alongside the seed's
	sk, fp, alert, err := c.requestKey()
	<-credDone
	if err != nil {
		return nil, alert, err
	}
	defer sk.Wipe()
	defer c.save(fPins, fTLS, fOrg)
	tm["keygen"] = time.Since(t0).Seconds()
	c.phase("keychain + key")
	if cerr != nil {
		return nil, nil, cerr
	}
	p, qk, cached, err := c.server(ctx, fresh)
	if err != nil {
		return nil, nil, err
	}
	if cached {
		c.phase("plan + question key (cache)")
	} else {
		c.phase("plan + question key (GET)")
	}
	if p.KeySet != c.st.Key.KeySet && cached { // a key-set roll: the fresh plan decides
		return nil, nil, errStaleCache
	}
	if p.KeySet != c.st.Key.KeySet {
		return nil, nil, fmt.Errorf("the server's key plan changed (key set %s, this key was made for %s): run setup again", p.KeySet, c.st.Key.KeySet)
	}
	if err := checkModel(lead.model); err != nil {
		return nil, nil, err
	}
	c.maxWin = p.MaxWindows
	if p.MaxWindows > 0 { // the window cap, before anything is encrypted or sent (the server's 413, said here)
		wins := 0
		for _, s := range group {
			wins += ckks.Windows(len(s.state))
		}
		switch {
		case wins <= p.MaxWindows:
		case cached: // the cap may have moved since the cache was fetched
			return nil, nil, errStaleCache
		case len(group) > 1:
			return nil, nil, errRegroup
		default:
			return nil, nil, tooLong(lead, wins, p.MaxWindows)
		}
	}
	sealed, err := pqc.Seal(lead.block, qk)
	if err != nil {
		return nil, nil, err
	}
	c.phase("seal question")
	t := time.Now()
	states := make([][]byte, len(group))
	for i, s := range group {
		states[i] = s.state
	}
	in, err := encodeInput(sk.P, p, states)
	if err != nil {
		return nil, nil, err
	}
	scans := in.scans
	c.phase("encode")
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	h := scoreHeaders()
	r := ckks.NewRand()
	defer clear(r.Master)
	// the whole body sealed to the server, sent while it is encrypted (stream.go)
	st, err := sealStream(sk, p, in, sealed, qk, r)
	if err != nil {
		return nil, nil, err
	}
	src := reqBody{s: st}
	c.phase("POST starts (encrypting)")
	tEnc := t
	t = time.Now()
	// --timing / timing_s marks: the upload handed to the OS, acknowledged, and the first response byte (sendq.go)
	pt := &postTrace{}
	out, hdr, err := c.retryB(httptrace.WithClientTrace(ctx, pt.trace()), scoreTimeout(st.n), "POST", DecisionsPath, src, h, cred) // same request id on every attempt
	if err != nil && !isKeyMissing(err) {
		st.stop() // a refusal (402, 403, 413...) or a lost request: the ciphertexts not begun are not computed
	}
	wire, body, serr := st.wait() // a re-send after a lost key needs the whole body: made on
	if err == nil && serr != nil {
		err = serr
	}
	c.postMarks(tm, tEnc, t, st.made, pt)
	// the server no longer holds this key: upload the same server key once, re-send (KeySettle)
	if isKeyMissing(err) {
		tm["request"] = time.Since(t).Seconds()
		t = time.Now()
		if rerr := c.reuploadKey(ctx, cred); rerr != nil {
			err = fmt.Errorf("the server lost this computer's server key and uploading it again failed: %w", rerr)
		} else {
			tm["reupload"] = time.Since(t).Seconds()
			t = time.Now()
			for _, wait := range KeySettle { // the uploaded key is usable within seconds
				if err = sleep(ctx, wait); err != nil {
					break
				}
				out, hdr, err = c.retry(ctx, scoreTimeout(len(wire)), "POST", DecisionsPath, wire, h, cred) // same request id
				if !isKeyMissing(err) {
					break
				}
			}
			if isKeyMissing(err) { // no loop: one re-upload per request, a bounded re-send
				err = errors.New("the server lost this computer's server key again right after it was uploaded again; " +
					"try again later (if it keeps happening, run reset and setup)")
			}
		}
	}
	if cached && staleRefusal(err) {
		return nil, nil, errStaleCache
	}
	c.phase("POST answered")
	if err == nil {
		tm["request"] = time.Since(t).Seconds()
		t = time.Now()
		out, err = openAnswer(st.sl, hdr, out)
		c.phase("open answer")
		tm["open"] = time.Since(t).Seconds()
	}
	qs := sha256.Sum256(qk)
	rec := c.wireRecord(strings.TrimRight(c.cfg.APIURL, "/")+DecisionsPath, h, cred, fp.Text, hex.EncodeToString(qs[:]),
		lead.block, states, scans, body) // the states searched for in what was made (verify); a stopped request: its part
	rec.sealed(wire)
	rec.TLSGroup, _ = c.tracker.Last()
	rec.Outcome = "answered"
	if err != nil {
		rec.Outcome = "not answered: " + err.Error()
	}
	c.keepLast(rec, body, wire) // the last request only, 0600 (underseal verify)
	// the org's setting rides every answer that names the org
	switch hdr.Get(AllowSendHeader) {
	case "1":
		c.seeOrg(true)
	case "0":
		c.seeOrg(false)
	}
	var ae *apiErr
	if errors.As(err, &ae) && ae.Code == 401 { // revoked or no longer valid: sign in again; the org setting goes too
		c.st.Key, c.st.Org = nil, nil
		c.save(fKey, fOrg)
	}
	if errors.As(err, &ae) && ae.Code == 400 && ae.Check != "" {
		return nil, nil, &QuestionError{ae.Check, ae.Question, ae.Msg}
	}
	if errors.As(err, &ae) { // the server's answer says it plainly (e.g. "Out of credits. ..." for a 402)
		return nil, nil, err
	}
	if err != nil {
		return nil, nil, fmt.Errorf("sending the request: %w", err)
	}
	g, _ := c.tracker.Last()
	info := Info{Fingerprint: fp.Text, TLSGroup: g, RequestB: len(body), Scans: len(group)}
	total, _ := strconv.Atoi(hdr.Get("X-Underseal-Tokens"))
	ds, kc, err := readDecisions(out, sk, lead.qs, scans, total, hdr.Get("X-Underseal-Cost"), info, tm)
	c.phase("decrypt done")
	return ds, kc, err
}

// answerMeta is one answer's entry in the response's meta: its type and options (choice, noul) or levels
// (score). Error: an answer the server marks failed (its array is empty); the client reads it if one comes.
type answerMeta struct {
	Type    string   `json:"type"`
	Options []string `json:"options"`
	Levels  []string `json:"levels"`
	Error   string   `json:"error"`
}

// responseMeta is the decisions response's meta. Model: the Ellie version that answered ("ellie-<version>"), or "ellie".
type responseMeta struct {
	Model   string                `json:"model"`
	Order   []string              `json:"order"`
	Answers map[string]answerMeta `json:"answers"`
	Usage   struct {
		Tokens         *int   `json:"tokens"`
		StateTokens    int    `json:"state_tokens"`
		QuestionTokens int    `json:"question_tokens"`
		Cost           string `json:"cost"`
	} `json:"usage"`
}

// readDecisions reads a decisions response (one frames message: meta, then one array a question in meta.order, each
// a single answer or a {"scans": n} group) -> one Decision a scan. total: X-Underseal-Tokens (meta.usage.tokens wins);
// cost: X-Underseal-Cost (meta.usage.cost wins; "" = none).
func readDecisions(out []byte, sk *ckks.SecretKey, qs []question, scans []int, total int, cost string, info Info, tm map[string]float64) ([]*Decision, *KeyChange, error) {
	t := time.Now()
	raw, arrs, err := ckks.FramesLoad(out)
	if err != nil {
		return nil, nil, fmt.Errorf("response: %w", err)
	}
	var m responseMeta
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, nil, fmt.Errorf("response meta: %w", err)
	}
	names := make([]string, len(qs))
	for i, q := range qs {
		names[i] = q.name
	}
	if !slices.Equal(m.Order, names) || len(arrs) != len(names) {
		return nil, nil, fmt.Errorf("response: answers %v (%d arrays) for questions %v", m.Order, len(arrs), names)
	}
	if m.Usage.Tokens != nil {
		total = *m.Usage.Tokens
	}
	if m.Usage.Cost != "" {
		cost = m.Usage.Cost
	}
	micro, costOK := microUSD(cost) // not an exact dollar string: no cost shown (never a guess)
	n := len(scans)
	windows := 0
	for _, w := range scans {
		windows += w
	}
	ds := make([]*Decision, n)
	for j := range ds {
		in := info
		in.Windows = scans[j]
		in.Timing = maps.Clone(tm)
		ds[j] = &Decision{Model: m.Model, Answers: map[string]Answer{}, Info: in}
		if windows > 0 {
			ds[j].Usage.Tokens = total * scans[j] / windows // this state's share
		}
	}
	if windows > 0 { // the shares sum to the request's tokens
		s := 0
		for _, d := range ds {
			s += d.Usage.Tokens
		}
		ds[0].Usage.Tokens += total - s
	}
	if costOK && n == 1 {
		ds[0].Usage.Cost = cost // as the server wrote it
	} else if costOK && windows > 0 { // shares by windows, summing to the request's debit
		var s int64
		for j := n - 1; j >= 0; j-- {
			c := micro * int64(scans[j]) / int64(windows)
			if j == 0 {
				c = micro - s
			}
			s += c
			ds[j].Usage.Cost = usdText(c)
		}
	}
	tm["split"] = time.Since(t).Seconds()
	var bad error // the first answer that failed the range check
	for i, q := range qs {
		am, ok := m.Answers[q.name]
		if !ok {
			return nil, nil, fmt.Errorf("response: no answer entry for %q", q.name)
		}
		if am.Error != "" {
			for _, d := range ds {
				d.Answers[q.name] = Answer{Error: am.Error}
			}
			continue
		}
		parts, err := ckks.SplitScans(arrs[i].Data, n)
		if err != nil {
			return nil, nil, fmt.Errorf("answer %q: %w", q.name, err)
		}
		for j, part := range parts {
			t := time.Now()
			a, ver, err := readAnswer(part, sk, q, am)
			var re *ckks.RangeError
			if errors.As(err, &re) { // this answer fails closed; the others are kept
				a = Answer{Error: err.Error()}
				if bad == nil {
					bad = fmt.Errorf("answer %q, state %d of %d: %w", q.name, j+1, n, err)
				}
			} else if err != nil {
				return nil, nil, fmt.Errorf("answer %q: %w", q.name, err)
			}
			ds[j].Answers[q.name] = a
			ds[j].Info.Timing["decrypt"] += time.Since(t).Seconds()
			if ds[j].Info.Version == nil {
				ds[j].Info.Version = ver // the first answer's model version (its meta)
			}
		}
	}
	return ds, nil, bad
}

// postMarks records the streamed POST's marks (started at post; encode began at enc) in tm and on --timing, in time
// order: encrypt done (made), upload handed to the OS (the last body byte written to the socket), upload done (the
// send queue empty: every byte acknowledged), first response byte. server = first byte - upload done: the
// server's work and the network back. Where the OS gives no send queue (sendQueue), upload done and server are not
// known and are left out (the time from the hand-off to the first byte still holds the upload). A mark that did not
// happen is left out.
func (c *Client) postMarks(tm map[string]float64, enc, post, made time.Time, pt *postTrace) {
	type mark struct {
		at   time.Time
		name string
	}
	var ms []mark
	if !made.IsZero() {
		tm["encrypt"] = made.Sub(enc).Seconds() // encode, encrypt and seal
		ms = append(ms, mark{made, "encrypt done"})
	}
	wrote, acked, first, noQ := pt.done()
	if !wrote.IsZero() {
		tm["upload_os"] = wrote.Sub(post).Seconds() // POST start to the last body byte handed to the OS
		name := "upload handed to OS (last body byte written to the socket)"
		if noQ {
			name += "; this OS gives no send queue: upload done and server time unknown"
		}
		ms = append(ms, mark{wrote, name})
	}
	if !acked.IsZero() {
		tm["upload"] = acked.Sub(post).Seconds() // POST start to the last body byte acknowledged
		ms = append(ms, mark{acked, "upload done (send queue empty: last body byte acknowledged)"})
	}
	if !first.IsZero() {
		name := "first response byte"
		if !acked.IsZero() && !first.Before(acked) {
			tm["server"] = first.Sub(acked).Seconds()
			name += fmt.Sprintf(" (server: %.1f ms after upload done)", float64(first.Sub(acked).Microseconds())/1000)
		}
		ms = append(ms, mark{first, name})
	}
	slices.SortStableFunc(ms, func(a, b mark) int { return a.at.Compare(b.at) })
	for _, m := range ms {
		c.phaseAt(m.at, m.name)
	}
}

// errMismatch: the server's answer is not for the options asked (fail closed for that answer).
var errMismatch = errors.New("the server answered other options than were asked")

// readAnswer decrypts one answer (its bytes) and builds its answer fields.
// The header names each answer's type and options / levels; its version, answer format and categories are in the
// answer's own meta, as for a single answer.
func readAnswer(part []byte, sk *ckks.SecretKey, q question, am answerMeta) (Answer, any, error) {
	resp, err := ckks.ParseResponse(part)
	if err != nil {
		return Answer{}, nil, err
	}
	if am.Type != "" && am.Type != q.typ {
		return Answer{Error: errMismatch.Error()}, resp.Version, nil
	}
	if resp.Head() { // an answer with categories: one score a category, in its order
		if resp.Omap != nil && len(resp.Omap) != len(q.options) {
			return Answer{Error: errMismatch.Error()}, resp.Version, nil
		}
		z, err := sk.P.OutOpen(resp, sk.Out, len(resp.Cats))
		if err != nil {
			return Answer{}, resp.Version, err
		}
		return categoryAnswer(q, resp, z), resp.Version, nil
	}
	sent := am.Options
	if q.typ == TypeScore {
		sent = am.Levels
	}
	if sent != nil && !slices.Equal(sent, q.options) {
		return Answer{Error: errMismatch.Error()}, resp.Version, nil
	}
	z, err := sk.P.OutOpen(resp, sk.Out, len(q.options))
	if err != nil {
		return Answer{}, resp.Version, err
	}
	a := optionAnswer(q, z)
	if resp.Read != nil && q.typ == TypeChoice { // the response's read picks the answer (stackAnswer)
		for _, j := range resp.Read.Has {
			if j < 0 || j >= len(q.options) {
				return Answer{Error: errMismatch.Error()}, resp.Version, nil
			}
		}
		a = stackAnswer(q, resp.Read, z, a)
	}
	return a, resp.Version, nil
}

// stackAnswer applies the response's read (ckks.StackRead) to a choice answer a: choice = the read's pick on the
// rounded scores, confidence its probability; with Rowrel, relative = each option's rounded score less the top one.
// probabilities are unchanged.
func stackAnswer(q question, rd *ckks.StackRead, z []float64, a Answer) Answer {
	r := make([]float64, len(z))
	for i, v := range z {
		r[i] = Round2(v)
	}
	b := rd.Pick(r)
	conf := a.Probabilities[q.options[b]]
	a.Choice, a.Confidence = q.options[b], &conf
	if rd.Rowrel {
		mx := slices.Max(r)
		a.Relative = map[string]float64{}
		for i, o := range q.options {
			a.Relative[o] = Round2(r[i] - mx)
		}
	}
	return a
}

// Probabilities: the server answers one score an option (the model's logits, not probabilities); the client takes
// the softmax of the scores rounded to 2 decimals (Round2: the raw decryption's low bits never leave the client), and rounds each probability to 4 decimals. In an answer with categories, each category's P is the sigmoid of its
// score (the category is flagged at score >= 0, P >= 0.5).

// round4 is x rounded to 4 decimals (-0 made 0).
func round4(x float64) float64 { return math.Round(x*1e4)/1e4 + 0 }

func softmax(z []float64) []float64 {
	mx := math.Inf(-1)
	for _, v := range z {
		mx = max(mx, v)
	}
	p, s := make([]float64, len(z)), 0.0
	for i, v := range z {
		p[i] = math.Exp(v - mx)
		s += p[i]
	}
	for i := range p {
		p[i] /= s
	}
	return p
}

func sigmoid(x float64) float64 { return 1 / (1 + math.Exp(-x)) }

func top(p []float64) int {
	b := 0
	for i, v := range p {
		if v > p[b] {
			b = i
		}
	}
	return b
}

// optionAnswer builds an option readout's answer from its scores z (one an option, q.options order).
func optionAnswer(q question, z []float64) Answer {
	r := make([]float64, len(z))
	for i, v := range z {
		r[i] = Round2(v)
	}
	p := softmax(r)
	probs := map[string]float64{}
	for i, o := range q.options {
		probs[o] = round4(p[i])
	}
	switch q.typ {
	case TypeScore:
		e := 0.0
		legend := map[string]string{}
		for i, l := range q.options {
			e += p[i] * float64(i+1)
			legend[strconv.Itoa(i+1)] = l
		}
		s := Round2(e)
		return Answer{Score: &s, Probabilities: probs, Legend: legend}
	case TypeNoul:
		y := round4(p[0])
		return Answer{Noul: &y}
	}
	b := top(p)
	conf := round4(p[b])
	return Answer{Choice: q.options[b], Probabilities: probs, Confidence: &conf}
}

// categoryAnswer builds an answer with categories (scores z, one a category in resp.Cats order): each category's
// decision (resp.HeadFlags: score >= 0, or the top-1 decode) and P = sigmoid(score). With an option map (resp.Omap:
// the categories answer the question's own options) the answer is in those options (omapAnswer). Else noul = the sigmoid
// of the top score (>= 0.5 when any category is flagged); choice = the top category with the softmax over
// categories; a score question has no meaning here.
func categoryAnswer(q question, resp *ckks.Response, z []float64) Answer {
	flags := resp.HeadFlags(z)
	cats := map[string]Category{}
	r := make([]float64, len(z))
	for i, c := range resp.Cats {
		r[i] = Round2(z[i])
		name := c
		if i < len(resp.Names) {
			name = resp.Names[i]
		}
		cats[c] = Category{Name: name, Flagged: flags[c], P: round4(sigmoid(r[i]))}
	}
	a := Answer{Categories: cats}
	if len(r) == 0 {
		return a
	}
	if resp.Omap != nil {
		return omapAnswer(q, resp, r, flags, a)
	}
	switch q.typ {
	case TypeNoul: // on the side of 0.5 the flags say (a top-1 decode can leave a score >= 0 unflagged)
		y := sideOf(sigmoid(slices.Max(r)), slices.Contains(slices.Collect(maps.Values(flags)), true))
		a.Noul = &y
	case TypeChoice:
		p := softmax(r)
		a.Probabilities = map[string]float64{}
		for i, c := range resp.Cats {
			a.Probabilities[c] = round4(p[i])
		}
		b := top(p)
		conf := round4(p[b])
		a.Choice, a.Confidence = resp.Cats[b], &conf
	default:
		return Answer{Error: "this answer has categories, not levels"}
	}
	return a
}

// omapAnswer reads a head's answer in the question's own options through resp.Omap:
// the options chosen are resp.OmapChosen(flags). Each option's score: the top score of its cats, or for the [] option
// minus the top score of every cat the options hold; its P is the sigmoid of that, kept on the chosen side of 0.5
// (a top-1 decode can leave a category with a score >= 0 unflagged). noul = P("yes"); choice = the chosen option
// with the highest P (none chosen: the highest P), probabilities the softmax of the option scores.
func omapAnswer(q question, resp *ckks.Response, r []float64, flags map[string]bool, a Answer) Answer {
	at := map[string]int{}
	for i, c := range resp.Cats {
		at[c] = i
	}
	held := math.Inf(-1)
	for _, cs := range resp.Omap {
		for _, c := range cs {
			held = max(held, r[at[c]])
		}
	}
	chosen := resp.OmapChosen(flags)
	sc, p := make([]float64, len(resp.Omap)), make([]float64, len(resp.Omap))
	for i, cs := range resp.Omap {
		sc[i] = -held
		if len(cs) > 0 {
			sc[i] = math.Inf(-1)
			for _, c := range cs {
				sc[i] = max(sc[i], r[at[c]])
			}
		}
		if math.IsInf(sc[i], 0) { // no cats held at all: the [] option alone, always chosen
			sc[i] = 0
		}
		p[i] = sideOf(sigmoid(sc[i]), slices.Contains(chosen, i))
	}
	switch q.typ {
	case TypeNoul: // options yes, no
		y := p[0]
		a.Noul = &y
	case TypeChoice:
		sm := softmax(sc)
		a.Probabilities = map[string]float64{}
		for i, o := range q.options {
			a.Probabilities[o] = round4(sm[i])
		}
		b := top(p)
		for _, i := range chosen {
			if !slices.Contains(chosen, b) || p[i] > p[b] {
				b = i
			}
		}
		conf := p[b]
		a.Choice, a.Confidence = q.options[b], &conf
	default:
		return Answer{Error: "this answer has categories, not levels"}
	}
	return a
}

// sideOf is p rounded to 4 decimals and kept on the decision's side of 0.5 (on: >= 0.5).
func sideOf(p float64, on bool) float64 {
	if on {
		return round4(max(p, 0.5))
	}
	return round4(min(p, 0.4999))
}

// Flagged is the names of the flagged categories of an answer with categories, sorted by category key; none: clean.
func (a *Answer) Flagged() []string {
	var on []string
	for _, k := range slices.Sorted(maps.Keys(a.Categories)) {
		if a.Categories[k].Flagged {
			on = append(on, a.Categories[k].Name)
		}
	}
	return on
}
