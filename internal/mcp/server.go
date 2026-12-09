// Package mcp is the client's MCP server over stdio (JSON-RPC 2.0, one message per line): tools setup,
// check, check_file (advisory, not a gate), status, verify and feedback. Setup never runs by itself: it shows the key image and creates the key
// only after the user's Allow, through MCP elicitation when the client offers it, else a preview plus a confirm token
// that the model must only use after the user said yes. A safety refusal that offers a review is handled the same way
// (review.go): the question goes to Underseal for review only on the user's yes; status reads its status. feedback
// (feedback.go) sends a wrong answer's question and the correct answer, also only on the user's yes.
package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"time"

	"underseal.dev/client/client"
)

var protocols = []string{"2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"}

type msg struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *rpcErr         `json:"error,omitempty"`
}

type rpcErr struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// Server is one stdio session.
type Server struct {
	c       *client.Client
	out     io.Writer
	wmu     sync.Mutex
	pmu     sync.Mutex
	pending map[string]chan msg
	running map[string]context.CancelFunc // in-flight requests by id, for notifications/cancelled (S10)
	next    int
	elicit  bool             // the client declared the elicitation capability
	offers  map[string]offer // review offers of this session's safety refusals, by token (pmu)
	// feedback previews awaiting the user's yes, by confirm token (pmu)
	feedbacks map[string]client.Feedback
	wg        sync.WaitGroup
	// ElicitTimeout bounds the wait for the user's answer.
	ElicitTimeout time.Duration
	// Plugin: the Claude Code plugin's server (`underseal mcp --plugin`), PluginTools only (the plugin blocks; it does
	// not answer questions). False: every tool (the Desktop extension).
	Plugin bool
}

// PluginTools are the plugin's tools: setup, status and verify.
var PluginTools = []string{"setup", "status", "verify"}

// instructions: the server's instructions for Claude (the plugin's only name its tools).
func (s *Server) instructions() string {
	if s.Plugin {
		return "Underseal checks the user's prompts and the files Claude reads for sensitive data while they stay " +
			"encrypted, and blocks them. Call setup when the user asks to set it up (it asks the user before creating a key, " +
			"then the user approves in the browser). status shows the key image and where the key lives; verify shows the " +
			"last request byte for byte and searches it for the user's text."
	}
	return "Underseal answers questions about a state with fully homomorphic encryption: the state is encrypted on this device " +
		"and the server only sees ciphertexts. Call setup once (it asks the user before creating a key); " +
		"then check (a safety refusal may offer a review: ask the user first). check_file checks a local file the user asks about (advisory, not a gate). status shows the key image, where the key lives and the last TLS group; " +
		"verify shows the last request byte for byte and searches it for the user's text. feedback reports a wrong answer " +
		"(the question and the correct answer only, never the text; ask the user first)."
}

// offered: the tools this server lists and calls.
func (s *Server) offered() []map[string]any {
	ts := tools()
	if s.Plugin {
		ts = slices.DeleteFunc(ts, func(t map[string]any) bool { return !slices.Contains(PluginTools, t["name"].(string)) })
	}
	return ts
}

// New makes a server for client c writing to out.
func New(c *client.Client, out io.Writer) *Server {
	return &Server{c: c, out: out, pending: map[string]chan msg{}, offers: map[string]offer{}, feedbacks: map[string]client.Feedback{}, running: map[string]context.CancelFunc{}, ElicitTimeout: 10 * time.Minute}
}

func (s *Server) send(m msg) {
	m.JSONRPC = "2.0"
	b, _ := json.Marshal(m)
	s.wmu.Lock()
	s.out.Write(append(b, '\n'))
	s.wmu.Unlock()
}

func (s *Server) reply(id json.RawMessage, result any, err *rpcErr) {
	if err != nil {
		s.send(msg{ID: id, Error: err})
		return
	}
	b, _ := json.Marshal(result)
	s.send(msg{ID: id, Result: b})
}

// request sends a server -> client request and waits for its answer.
func (s *Server) request(ctx context.Context, method string, params any, timeout time.Duration) (json.RawMessage, error) {
	s.pmu.Lock()
	s.next++
	id := fmt.Sprintf(`"us-%d"`, s.next)
	ch := make(chan msg, 1)
	s.pending[id] = ch
	s.pmu.Unlock()
	b, _ := json.Marshal(params)
	s.send(msg{ID: json.RawMessage(id), Method: method, Params: b})
	select {
	case m := <-ch:
		if ctx.Err() != nil { // cancelled as the answer came: the answer is void
			return nil, ctx.Err()
		}
		if m.Error != nil {
			return nil, fmt.Errorf("%s: %s", method, m.Error.Message)
		}
		return m.Result, nil
	case <-time.After(timeout):
		s.forget(id)
		return nil, fmt.Errorf("%s: no answer", method)
	case <-ctx.Done():
		s.forget(id)
		return nil, ctx.Err()
	}
}

func (s *Server) forget(id string) {
	s.pmu.Lock()
	delete(s.pending, id)
	s.pmu.Unlock()
}

// idKey: a request id in one spelling (the client may space or quote a cancellation's requestId differently).
func idKey(id json.RawMessage) string {
	var v any
	json.Unmarshal(id, &v)
	b, _ := json.Marshal(v)
	return string(b)
}

// cancel ends the in-flight request a notifications/cancelled names; an unknown or finished one is ignored.
func (s *Server) cancel(params json.RawMessage) {
	var p struct {
		RequestID json.RawMessage `json:"requestId"`
	}
	json.Unmarshal(params, &p)
	s.pmu.Lock()
	stop := s.running[idKey(p.RequestID)]
	s.pmu.Unlock()
	if stop != nil {
		stop()
	}
}

// Serve reads messages until EOF.
func (s *Server) Serve(in io.Reader) error {
	r := bufio.NewReaderSize(in, 1<<20)
	for {
		line, err := r.ReadBytes('\n')
		if len(strings.TrimSpace(string(line))) > 0 {
			var m msg
			if json.Unmarshal(line, &m) != nil {
				s.send(msg{ID: json.RawMessage("null"), Error: &rpcErr{-32700, "parse error"}})
			} else if m.Method == "" && m.ID != nil { // an answer to our request
				s.pmu.Lock()
				ch, ok := s.pending[string(m.ID)]
				delete(s.pending, string(m.ID))
				s.pmu.Unlock()
				if ok {
					ch <- m
				}
			} else if m.Method == "initialize" { // handled inline: capabilities must be known before any call
				s.handle(context.Background(), m)
			} else if m.Method == "notifications/cancelled" { // inline: a cancel must not overtake its request
				s.cancel(m.Params)
			} else {
				ctx, stop := context.WithCancel(context.Background())
				key := idKey(m.ID)
				if m.ID != nil { // registered before the request starts, so a cancel that follows it at once finds it
					s.pmu.Lock()
					s.running[key] = stop
					s.pmu.Unlock()
				}
				s.wg.Add(1)
				go func() {
					defer s.wg.Done()
					defer stop()
					s.handle(ctx, m)
					if m.ID != nil {
						s.pmu.Lock()
						delete(s.running, key)
						s.pmu.Unlock()
					}
				}()
			}
		}
		if err != nil {
			s.wg.Wait()
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}

// handle answers m; a request cancelled through ctx gets no answer (MCP: the receiver does not respond to it).
func (s *Server) handle(ctx context.Context, m msg) {
	notify := m.ID == nil
	defer func() { // a bug in one request must not take the tools away from Claude
		if r := recover(); r != nil {
			if !notify {
				s.reply(m.ID, nil, &rpcErr{-32603, fmt.Sprintf("internal error: %v", r)})
			}
		}
	}()
	switch m.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
			Capabilities    struct {
				Elicitation json.RawMessage `json:"elicitation"`
			} `json:"capabilities"`
		}
		json.Unmarshal(m.Params, &p)
		s.elicit = p.Capabilities.Elicitation != nil && string(p.Capabilities.Elicitation) != "null"
		v := protocols[len(protocols)-1]
		for _, x := range protocols {
			if x == p.ProtocolVersion {
				v = x
				break
			}
		}
		s.reply(m.ID, map[string]any{"protocolVersion": v, "capabilities": map[string]any{"tools": map[string]any{}},
			"serverInfo":   map[string]any{"name": "underseal", "version": client.Version},
			"instructions": s.instructions()}, nil)
	case "ping":
		s.reply(m.ID, map[string]any{}, nil)
	case "tools/list":
		s.reply(m.ID, map[string]any{"tools": s.offered()}, nil)
	case "tools/call":
		var p struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(m.Params, &p); err != nil {
			s.reply(m.ID, nil, &rpcErr{-32602, err.Error()})
			return
		}
		var text string
		var data any
		var err error
		if s.Plugin && !slices.Contains(PluginTools, p.Name) {
			err = fmt.Errorf("unknown tool %s", p.Name)
		} else {
			text, data, err = s.call(ctx, p.Name, p.Arguments)
		}
		if ctx.Err() != nil {
			return
		}
		res := map[string]any{"content": []map[string]any{{"type": "text", "text": text}}}
		if data != nil {
			res["structuredContent"] = data
		}
		if err != nil {
			res["content"] = []map[string]any{{"type": "text", "text": err.Error() + optional(text)}}
			res["isError"] = true
		}
		s.reply(m.ID, res, nil)
	default:
		if !notify {
			s.reply(m.ID, nil, &rpcErr{-32601, "method not found: " + m.Method})
		}
	}
}

func optional(t string) string {
	if t == "" {
		return ""
	}
	return "\n\n" + t
}

func tools() []map[string]any {
	obj := func(props map[string]any, req ...string) map[string]any {
		o := map[string]any{"type": "object", "properties": props, "additionalProperties": false}
		if len(req) > 0 {
			o["required"] = req
		}
		return o
	}
	str := func(d string) map[string]any { return map[string]any{"type": "string", "description": d} }
	ts := []map[string]any{
		{"name": "setup", "title": "Underseal setup",
			"description": "One-time setup: shows the user the new encryption key's image and creates the key only after " +
				"the user allows it. Call with no arguments to start. If the result asks for confirmation, show the user the " +
				"text and key image exactly as given and ask them to Allow; call again with confirm_token ONLY after the user " +
				"explicitly says yes (never on your own), or with cancel=true if they decline.",
			"inputSchema": obj(map[string]any{
				"confirm_token": str("The token from the preview; pass it only after the user explicitly allowed the key."),
				"cancel":        map[string]any{"type": "boolean", "description": "Discard the previewed key (the user declined)."},
			})},
		{"name": "check", "title": "Underseal check",
			"description": "Answers named questions about a JSON state without the server seeing it: the state is encrypted " +
				"on this device, the questions are sealed (hybrid ML-KEM-1024 + P-384), and only this device can read the answers. " +
				"Each question is {type, instructions, criteria}: type choice (criteria: an object of option name to description), " +
				"score (criteria: an array of 2 to 10 level names, lowest first) or noul (yes/no; criteria: leave out, or {\"true\": what yes means, \"false\": what no means}). Pass the full state " +
				"(never shortened). Requires setup first; it never sets up by itself. If a result is a safety refusal " +
				"with a REVIEW OFFER, ask the user \"Send this question to Underseal for review?\" and call again with only " +
				"review_token (and an optional note) ONLY after the user explicitly says yes; never on your own. The result's " +
				"first line says whether it was sealed and checked (\"Underseal: not checked: ...\" if not); show it as given.",
			"inputSchema": obj(map[string]any{
				"review_token": str("Only to send a refused question for review, after the user said yes: the token from the " +
					"REVIEW OFFER (then leave out state and questions; the text is never sent)."),
				"note":  str("Optional, with review_token: the user's note to the reviewer (at most 2000 bytes)."),
				"model": str("Optional model: ellie (default, the latest version) or ellie-<version>."),
				"state": map[string]any{"type": "object", "description": "The state to decide on, in full, e.g. {\"text\": \"...\"}."},
				"questions": map[string]any{"type": "object", "description": "Named questions, e.g. {\"billing\": {\"type\": \"noul\", " +
					"\"instructions\": \"Is this text about billing?\"}}. Names: 1 to 64 of A-Z a-z 0-9 _ -.",
					"additionalProperties": obj(map[string]any{
						"type":         map[string]any{"type": "string", "enum": []string{"choice", "score", "noul"}},
						"instructions": str("What to decide."),
						"criteria":     map[string]any{"description": "choice: {option: description}; score: [level, ...]; noul: leave out, or {\"true\": what yes means, \"false\": what no means}."},
					}, "type", "instructions")},
			})}, // state and questions are required unless review_token is given (checked in call)
		{"name": "check_file", "title": "Underseal file check",
			"description": "Checks one local file for sensitive data before the user shares it: this device reads the file " +
				"and sends it only encrypted; the result is only the verdict (the file's contents are not returned). Call it when " +
				"the user asks whether a file is safe to share. It is advisory, not a gate: it runs only when called, and " +
				"Underseal does not check chat messages or attachments. Show the result exactly as given.",
			"inputSchema": obj(map[string]any{
				"path": str("The file's full (absolute) path on this computer."),
			}, "path")},
		{"name": "status", "title": "Underseal status",
			"description": "Shows this device's key image and fingerprint, where the key lives, the preset and security " +
				"settings, the TLS group of the last request and when the key was registered, plus any key-change alert. " +
				"Show the key image in a code block exactly as given. With review_id: that review's status instead.",
			"inputSchema": obj(map[string]any{
				"review_id": str("Optional: a review's id (from a review sent with check) to show its status."),
			})},
		{"name": "verify", "title": "Underseal verify",
			"description": "Shows the last request exactly as it went to the server: endpoint, TLS group, key fingerprint, " +
				"each field with its size, the head and sha256 of the ciphertext, and a search of every byte for the user's " +
				"text (plaintext found: yes/no). With no request yet it builds a demo request on a sample text and does not " +
				"send it. Show the output in a code block exactly as given.",
			"inputSchema": obj(map[string]any{
				"search": str("Optional: a text to look for in the request's bytes (the user's own check)."),
			})},
		{"name": "feedback", "title": "Underseal feedback",
			"description": "Reports a wrong answer of check to Underseal: the question exactly as asked (name, type, " +
				"instructions and options), Underseal's answer, the correct answer and an optional note. It never takes or " +
				"sends the user's text, encrypted data or files. Use it when the user says an answer was wrong. If the result " +
				"asks for confirmation, show the user the text exactly as given and call again with confirm_token ONLY after " +
				"the user explicitly says yes (never on your own), or with cancel=true if they decline. Show the result as given.",
			"inputSchema": obj(map[string]any{
				"name": str("Optional: the question's name as it was asked in check."),
				"question": obj(map[string]any{
					"type":         map[string]any{"type": "string", "enum": []string{"choice", "score", "noul"}},
					"instructions": str("The question's instructions, exactly as asked."),
					"criteria":     map[string]any{"description": "The options exactly as asked: choice: {option: description}; score: [level, ...]; noul: leave out, or {\"true\": what yes means, \"false\": what no means}."},
				}, "type", "instructions"),
				"answer":        str("Underseal's answer: an option of the question (a choice key, a score level, or yes / no)."),
				"correct":       str("The correct answer, in the same form."),
				"note":          str("Optional: the user's note on why (at most 500 characters; never the text that was checked)."),
				"confirm_token": str("The token from the preview; pass it only after the user explicitly said yes."),
				"cancel":        map[string]any{"type": "boolean", "description": "Discard the previewed feedback (the user declined)."},
			})}, // question, answer and correct are required unless confirm_token is given (checked in feedback)
	}
	for _, t := range ts { // the display name where the client reads it from annotations (MCP 2025-03-26)
		t["annotations"] = map[string]any{"title": t["title"]}
	}
	return ts
}

func (s *Server) call(ctx context.Context, name string, raw json.RawMessage) (string, any, error) {
	switch name {
	case "status":
		var a struct {
			ReviewID string `json:"review_id"`
		}
		json.Unmarshal(raw, &a)
		if a.ReviewID != "" {
			r, err := s.c.ReviewStatus(ctx, a.ReviewID)
			if err != nil {
				return "", nil, err
			}
			return reviewText(r), r, nil
		}
		st := s.c.Status()
		return "```\n" + st.Text() + "```", st, nil
	case "verify":
		var a struct {
			Search string `json:"search"`
		}
		json.Unmarshal(raw, &a)
		v, err := s.c.Verify(ctx, client.VerifyOptions{Search: a.Search})
		if err != nil {
			return "", nil, err
		}
		return "```\n" + v.Text() + "```", v, nil
	case "check_file":
		var a struct {
			Path string `json:"path"`
		}
		json.Unmarshal(raw, &a)
		r, err := s.c.CheckFile(ctx, a.Path)
		if err != nil {
			cause, fix := client.FailReason(err)
			return "", nil, notChecked("couldn't check " + a.Path + " (" + cause + ").\n" + fix + "\n" + client.NotAGate)
		}
		if r.Unchecked != "" {
			return NotChecked + r.Unchecked + ".\n" + client.NotAGate, r, nil
		}
		return Sealed + "\n" + r.Text(), r, nil
	case "setup":
		var a struct {
			ConfirmToken string `json:"confirm_token"`
			Cancel       bool   `json:"cancel"`
		}
		json.Unmarshal(raw, &a)
		return s.setup(ctx, a.ConfirmToken, a.Cancel)
	case "feedback":
		return s.feedback(ctx, raw)
	case "check":
		var a struct {
			Model       string                     `json:"model"`
			State       json.RawMessage            `json:"state"`
			Questions   map[string]client.Question `json:"questions"`
			ReviewToken string                     `json:"review_token"`
			Note        string                     `json:"note"`
		}
		if err := json.Unmarshal(raw, &a); err != nil {
			return "", nil, notChecked(err.Error())
		}
		if a.ReviewToken != "" {
			return s.sendReview(ctx, a.ReviewToken, a.Note)
		}
		if len(a.State) == 0 || a.Questions == nil {
			return "", nil, notChecked("check needs state and questions")
		}
		d, alert, err := s.c.Decide(ctx, a.Model, a.State, a.Questions)
		if msg, rv, ok := client.Refusal(err); ok {
			text, data, rerr := s.refused(ctx, msg, rv, a.Questions) // always an error result: the refusal
			if rerr == nil {
				rerr = errors.New(client.RefusalText(msg, nil))
			}
			return text, data, notChecked(rerr.Error())
		}
		return checkResult(d, alert, err)
	}
	return "", nil, fmt.Errorf("unknown tool %s", name)
}

// Sealed is the first line of a check that was sealed and answered; a result without it was not checked (NotChecked).
const (
	Sealed     = "\U0001F512 Underseal: sealed and checked"
	NotChecked = "Underseal: not checked: "
)

func notChecked(reason string) error { return errors.New(NotChecked + reason) }

// checkResult is check's result for Decide's answer: the sealed line and the answer, or not checked and why (a key
// change, an error, an answer out of range).
func checkResult(d *client.Decision, alert *client.KeyChange, err error) (string, any, error) {
	if alert != nil {
		return "```\nKEY CHANGE ALERT: " + alert.Reason + "\n" + alert.Images + "\n```", alert, notChecked("the key changed")
	}
	if d == nil {
		if err == nil {
			err = errors.New("no answer")
		}
		return "", nil, notChecked(err.Error())
	}
	// the answer as the person sees it: no cost or tokens in a tool result
	v := answer{d.Model, d.Answers}
	b, _ := json.MarshalIndent(v, "", "  ")
	text := string(b) + fmt.Sprintf("\nEllie %v", d.Info.Version) // crypto stays hidden here: status, verify and the CLI show it
	if err != nil {                                               // an answer out of range is that answer's {"error"}; the call fails closed with it
		return text, v, notChecked(err.Error())
	}
	return Sealed + "\n" + text + "\n" + WrongAnswer, v, nil
}

// answer is a Decision as a tool result shows it (no usage).
type answer struct {
	Model   string                   `json:"model"`
	Answers map[string]client.Answer `json:"answers"`
}

func (s *Server) setup(ctx context.Context, token string, cancel bool) (string, any, error) {
	if cancel {
		s.c.SetupCancel(token)
		return "Setup cancelled; no key was created.", nil, nil
	}
	if token != "" {
		d, err := s.c.SetupConfirm(token)
		if err != nil {
			return "", nil, err
		}
		st := s.c.Status()
		text := "The key was created and stored in " + d.StoreWhere + ".\n```\n" + st.Image + "\n" + st.Fingerprint + "\n```"
		si, err := s.c.StartSignIn()
		if err != nil {
			return text + "\nSet up, but signing in could not start (" + err.Error() + "); call setup again to retry.", d, nil
		}
		si.Open()
		return text + "\nLast step: approve this computer in the browser at " + si.URL + " (code " + si.UserCode +
				"; the same key image is shown there). Show the user this link. Decide works once it is approved.",
			map[string]any{"device": d, "approve_url": si.URL, "user_code": si.UserCode}, nil
	}
	pv, err := s.c.SetupPreview()
	if errors.Is(err, client.ErrSetUp) {
		st := s.c.Status()
		if !strings.HasPrefix(st.SignIn, "signed in") && !strings.Contains(st.SignIn, "waiting") {
			si, err := s.c.StartSignIn()
			if err != nil {
				return "", nil, err
			}
			si.Open()
			return "This computer has a key but is not signed in. Approve it in the browser at " + si.URL + " (code " +
				si.UserCode + "). Show the user this link.", map[string]any{"approve_url": si.URL, "user_code": si.UserCode}, nil
		}
		return "Already set up on this device.\n```\n" + st.Text() + "```", st, nil
	}
	if err != nil {
		return "", nil, err
	}
	screen := pv.Text + "\n\n" + pv.Image + "\n" + pv.Fingerprint + "\n\nThe key will be kept in: " + pv.Where
	if s.elicit {
		r, err := s.request(ctx, "elicitation/create", map[string]any{
			"message": screen,
			"requestedSchema": map[string]any{"type": "object", "properties": map[string]any{
				"allow": map[string]any{"type": "boolean", "title": "Allow", "description": "Create this key on this device", "default": true},
			}, "required": []string{"allow"}},
		}, s.ElicitTimeout)
		if err == nil {
			var e struct {
				Action  string `json:"action"`
				Content struct {
					Allow *bool `json:"allow"`
				} `json:"content"`
			}
			json.Unmarshal(r, &e)
			if e.Action == "accept" && (e.Content.Allow == nil || *e.Content.Allow) {
				return s.setup(ctx, pv.Token, false)
			}
			s.c.SetupCancel(pv.Token)
			return "The user did not allow the key; nothing was created.", nil, nil
		}
		if ctx.Err() != nil { // the tool call was cancelled while the user was asked: nothing is created
			s.c.SetupCancel(pv.Token)
			return "", nil, ctx.Err()
		}
		// the client said it can elicit but did not: fall back to the confirm step below
	}
	return "CONFIRMATION NEEDED. Show the user this screen exactly (the key image in a code block) and ask whether to Allow:\n```\n" +
		screen + "\n```\nOnly if the user explicitly answers yes, call setup with confirm_token=\"" + pv.Token +
		"\". If they decline, call setup with cancel=true and confirm_token=\"" + pv.Token + "\". Nothing has been " +
		"created or sent yet; the preview expires in 15 minutes.", map[string]any{"confirm_needed": true, "confirm_token": pv.Token,
		"fingerprint": pv.Fingerprint, "image": pv.Image, "text": pv.Text}, nil
}
