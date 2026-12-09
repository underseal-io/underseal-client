package client

// The plugin's block hook (block only, no audit). Claude Code runs
// `underseal hook` on UserPromptSubmit. The prompt and the local files it @-references go in one encrypted request
// (grouping), each distinct content once (hash-once cache in the config dir), and the prompt is blocked when the
// check flags any of them.
//
// Not set up (no key on this computer, or setup not finished): prompts and reads go through, with one notice per
// session ("type /underseal:setup"). A prompt blocked for sensitive data is sent if the person submits it again
// unchanged within HookSendAnywayWindow (the warning's time is kept in the hash-once cache under a hash of the
// submission, never its text).
//
// when the check cannot run (out of credits, rate limited, service
// down or slow, key revoked, any error) the prompt is NOT sent; the block names the cause and the fix. Only when the
// organization's "allow send anyway" setting is on (cached from the server's last answer, OrgSeen) can a prompt that
// could not be checked be sent: the person submits the same prompt again within HookOverrideWindow; the hook tries the
// check once more first and sends it unchecked (with a notice) only if it fails again. A prompt holding text the check
// blocked is never sendable this way, and an unchecked send never enters the hash-once cache.

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"underseal.dev/client/internal/ckks"
)

// HookQuestion is the instructions of the one question the hook asks: a noul question (no criteria) named
// HookQuestionName; the answer carries the flagged categories.
const HookQuestion = "Does this text contain sensitive data?"

// HookQuestionName is the hook's question's name in the decisions request (and its answer's).
const HookQuestionName = "sensitive"

// hookQuestions is the hook's decisions question set; each text goes as the state {"text": text}.
var hookQuestions = map[string]Question{HookQuestionName: {Type: TypeNoul, Instructions: HookQuestion}}

// HookTimeout bounds one hook run, under the plugin's hook timeout (hooks.json: 60 s, with onFailure "block" so a
// killed hook blocks too). It is the binding budget: the check (key, plan, encrypt, the score call and its retries)
// runs under it, and past it the hook answers "not sent" and abandons the request. A variable so tests
// can shorten it.
var HookTimeout = 50 * time.Second

// HookOverrideWindow: how long a prompt that could not be checked can be sent anyway by submitting it again (only when
// the org allows it).
const HookOverrideWindow = 10 * time.Minute

// HookSendAnywayWindow: how long after a sensitive-data block the same submission, sent again unchanged, goes through.
const HookSendAnywayWindow = 2 * time.Minute

// NotSetUpNotice is the one notice a session gets while Underseal is not set up (the prompt goes through).
const NotSetUpNotice = "Underseal isn't set up yet. Type /underseal:setup."

// hookNow is the hook's clock (tests move it).
var hookNow = time.Now

// HookCommands are prompts the hook lets through without a check: the plugin's own commands typed alone (no
// arguments, so no text of the person's), so that setup, status and verify work while prompts are blocked.
var HookCommands = []string{"/underseal:setup", "/underseal:allow", "/underseal:status", "/underseal:verify"}

// HookSeenMax: contents the hash-once cache remembers (the oldest are forgotten past it, and scanned again).
const HookSeenMax = 4096

// HookIn is the hook input Claude Code writes to stdin (the fields the hook reads): UserPromptSubmit's prompt, or
// PreToolUse's tool name and input (the file check, hookread.go).
type HookIn struct {
	Event          string    `json:"hook_event_name"`
	SessionID      string    `json:"session_id"`
	Prompt         string    `json:"prompt"`
	Cwd            string    `json:"cwd"`
	ToolName       string    `json:"tool_name"`
	ToolInput      ReadInput `json:"tool_input"`
	PermissionMode string    `json:"permission_mode"`
	TurnID         string    `json:"turn_id"` // Codex only (codex.go)
}

// HookOut is the hook's stdout JSON. Block: decision "block" with the reason shown to the user (the prompt is not
// sent; with suppressOriginalPrompt Claude Code leaves the prompt out of the block message). A notice: systemMessage
// shown to the user, the prompt goes on. Clean: nothing. PreToolUse answers in HookSpecificOutput (hookread.go).
type HookOut struct {
	Decision           string        `json:"decision,omitempty"`
	Reason             string        `json:"reason,omitempty"`
	SystemMessage      string        `json:"systemMessage,omitempty"`
	HookSpecificOutput *HookSpecific `json:"hookSpecificOutput,omitempty"`
}

type hookItem struct {
	label string // "your prompt" or the file's path as typed
	text  string
	hash  string
	bad   error // an @-file the check cannot run on (errUnchecked: image / PDF, over HookFileMax, unreadable)
}

type seenEntry struct {
	Flags  []string `json:"flags"` // the flagged categories' names (what a person reads); empty: clean
	At     int64    `json:"at"`
	Warned int64    `json:"warned,omitempty"` // keyed by a submission hash: when its sensitive-data block was shown
}

var atRef = regexp.MustCompile(`(?:^|\s)@(\S+)`)

// hookItems: the prompt, then each distinct regular file the prompt @-references (relative to cwd; "~/" is the home
// dir; a trailing , . ; : ) ] is tried off), in order. Directories and names that are no file are skipped. A file the
// check cannot run on (an image or PDF, over HookFileMax, unreadable) is an item with bad set.
func hookItems(in HookIn) []hookItem {
	items := []hookItem{{label: "your prompt", text: in.Prompt}}
	seen := map[string]bool{}
	for _, m := range atRef.FindAllStringSubmatch(in.Prompt, -1) {
		ref := m[1]
		for _, cand := range []string{ref, strings.TrimRight(ref, ",.;:)]'\"")} {
			p := cand
			if strings.HasPrefix(p, "~/") {
				if h, err := os.UserHomeDir(); err == nil {
					p = filepath.Join(h, p[2:])
				}
			} else if !filepath.IsAbs(p) {
				p = filepath.Join(in.Cwd, p)
			}
			if fi, err := os.Stat(p); err != nil || !fi.Mode().IsRegular() {
				continue
			}
			if !seen[p] {
				seen[p] = true
				it := hookItem{label: cand}
				if noText(p) {
					it.bad, it.text = errNoText(cand), "\x00unchecked\x00"+p
				} else if b, err := os.ReadFile(p); err != nil {
					it.bad, it.text = errUnreadable(cand, err), "\x00unchecked\x00"+p
				} else if it.text = string(b); len(b) > HookFileMax {
					it.bad = errTooBig(cand)
				}
				items = append(items, it)
			}
			break
		}
	}
	for i := range items {
		items[i].hash = itemHash(items[i].text)
	}
	return items
}

// Hook runs the block hook on one UserPromptSubmit input, or the file check on one PreToolUse input (hookread.go). It
// answers within HookTimeout whatever the check is doing.
func (c *Client) Hook(ctx context.Context, in HookIn) HookOut {
	ctx, cancel := context.WithTimeout(ctx, HookTimeout)
	defer cancel()
	if in.Event == "PreToolUse" {
		return c.hookRead(ctx, in)
	}
	if slices.Contains(HookCommands, strings.TrimSpace(in.Prompt)) {
		return HookOut{}
	}
	items := hookItems(in)
	sub := submission(items)
	if err := c.enrollWait(); err != nil { // not joined yet (joining, or the join failed)
		return c.checkFailed(sub, items, err)
	}
	if !c.setUp() {
		return c.notSetUp(in.SessionID)
	}
	cache := c.hookSeen()
	flagged := map[string][]string{} // label -> categories
	var send []hookItem
	for _, it := range items {
		if it.bad != nil {
			continue
		}
		if e, ok := cache[it.hash]; ok {
			if len(e.Flags) > 0 {
				flagged[it.label] = e.Flags
			}
			continue
		}
		if !slices.ContainsFunc(send, func(s hookItem) bool { return s.hash == it.hash }) {
			send = append(send, it)
		}
	}
	if len(send) > 0 {
		rs, err := c.hookCheck(ctx, send)
		var re *ckks.RangeError
		var ae *errAnswer
		if errors.As(err, &re) || errors.As(err, &ae) { // an answer failed: the others still count (a flag blocks as sensitive, not cached)
			for i, it := range send {
				if i < len(rs) && rs[i] != nil {
					if on := rs[i].Flagged(); len(on) > 0 {
						for _, x := range items {
							if x.hash == it.hash {
								flagged[x.label] = on
							}
						}
					}
				}
			}
		}
		if err != nil {
			if len(flagged) > 0 { // blocked text in it, the rest unchecked: blocked, not sendable anyway
				c.overrideDrop(sub)
				return blocked(items, flagged, false)
			}
			return c.checkFailed(sub, items, err)
		}
		now := time.Now().Unix()
		for i, it := range send {
			on := rs[i].Flagged()
			cache[it.hash] = seenEntry{Flags: on, At: now}
			for _, x := range items {
				if x.hash == it.hash && len(on) > 0 {
					flagged[x.label] = on
				}
			}
		}
		c.hookSave(cache)
	}
	if len(flagged) > 0 {
		c.overrideDrop(sub)
		return c.sendAnyway(sub, items, flagged)
	}
	for _, it := range items { // an @-file the check cannot run on: check-failed, the org setting applies
		if it.bad != nil {
			return c.checkFailed(sub, items, it.bad)
		}
	}
	c.overrideDrop(sub) // checked: an earlier "send anyway" offer for it is spent
	return HookOut{}
}

// errHookTimeout: the check did not answer within HookTimeout.
var errHookTimeout = errors.New("no answer within the hook's time limit")

// hookCheck runs the check on send under ctx and gives up at ctx's end (the request is abandoned; the call's own
// timeouts sit under ctx, so nothing outlives the hook): one decisions request (no model: Ellie), the noul question
// hookQuestions, each text as the state {"text": text}. -> each text's answer (nil when it failed: the error says
// why, and the others still count). A panic in the check is an error, not a crash (a crashed hook would otherwise
// leave the decision to Claude Code).
func (c *Client) hookCheck(ctx context.Context, send []hookItem) ([]*Answer, error) {
	type answer struct {
		rs  []*Answer
		err error
	}
	ch := make(chan answer, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				ch <- answer{err: fmt.Errorf("internal error: %v", r)}
			}
		}()
		states := make([]any, len(send))
		for i, it := range send {
			states[i] = map[string]string{"text": it.text}
		}
		ds, alert, err := c.DecideMany(ctx, "", states, hookQuestions)
		if alert != nil {
			err = &keyAlert{alert.Reason}
		}
		var rs []*Answer
		if ds != nil {
			rs = make([]*Answer, len(ds))
			for i, d := range ds {
				a, ok := d.Answers[HookQuestionName]
				switch {
				case !ok:
					err = cmp.Or(err, error(&errAnswer{"no answer to the question"}))
				case a.Error != "":
					err = cmp.Or(err, error(&errAnswer{a.Error}))
				case a.Categories == nil:
					err = cmp.Or(err, errNoCategories)
				default:
					rs[i] = &a
				}
			}
		}
		ch <- answer{rs, err}
	}()
	select {
	case a := <-ch:
		if a.err != nil && errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, errHookTimeout
		}
		return a.rs, a.err
	case <-ctx.Done():
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, errHookTimeout
		}
		return nil, ctx.Err()
	}
}

// errAnswer: the answer came back failed (the server's error for it, or the client's range check).
type errAnswer struct{ msg string }

func (e *errAnswer) Error() string { return "the answer failed: " + e.msg }

type keyAlert struct{ reason string }

func (k *keyAlert) Error() string { return "key change alert: " + k.reason }

var errNoCategories = errors.New("the server's answer carries no categories")

// sendAnyway: a fully checked submission with sensitive data. The first time it is blocked (BlockText) and the
// warning's time kept under the submission's hash; sent again unchanged within HookSendAnywayWindow it goes through
// (one send per warning). An edit changes the hash, so the edited prompt is checked afresh.
func (c *Client) sendAnyway(sub string, items []hookItem, flagged map[string][]string) HookOut {
	now := hookNow()
	cache := c.hookSeen()
	if w := cache[sub].Warned; w > 0 && now.Sub(time.Unix(w, 0)) <= HookSendAnywayWindow {
		delete(cache, sub)
		c.hookSave(cache)
		return HookOut{SystemMessage: "Underseal: sent anyway, as you chose."}
	}
	cache[sub] = seenEntry{At: now.Unix(), Warned: now.Unix()}
	c.hookSave(cache)
	return blocked(items, flagged, true)
}

// blocked: the sensitive-data block naming each flagged item (BlockText), the prompt left out of the message.
func blocked(items []hookItem, flagged map[string][]string, anyway bool) HookOut {
	var parts []string
	for _, it := range items {
		if f, ok := flagged[it.label]; ok {
			parts = append(parts, it.label+" ("+strings.Join(f, ", ")+")")
			delete(flagged, it.label)
		}
	}
	return HookOut{Decision: "block", Reason: BlockText(strings.Join(parts, "; "), anyway),
		HookSpecificOutput: &HookSpecific{HookEventName: "UserPromptSubmit", SuppressOriginalPrompt: true}}
}

// BlockText: the sensitive-data block message; what names the flagged items, e.g. "your prompt (pii, secrets)".
func BlockText(what string, anyway bool) string {
	if anyway {
		return "Underseal blocked this: sensitive data in " + what + ". Edit it, or send it again unchanged to send anyway."
	}
	return "Underseal blocked this: sensitive data in " + what + ". Edit it and send again."
}

// setUp: whether this computer has a key signed in to the server (false: not set up, or setup not finished). Local
// state only, no request.
func (c *Client) setUp() bool {
	if c.st.Device == nil {
		return false
	}
	_, err := c.ready()
	return !errors.Is(err, ErrNotSignedIn)
}

// notSetUp: not set up, so nothing is checked and the prompt or read goes through; the session's first one carries
// NotSetUpNotice, the rest nothing.
func (c *Client) notSetUp(session string) HookOut {
	p := filepath.Join(c.Dir, "hook-notice")
	if b, err := os.ReadFile(p); err == nil && string(b) == "session "+session {
		return HookOut{}
	}
	os.WriteFile(p, []byte("session "+session), 0o600)
	return HookOut{SystemMessage: NotSetUpNotice}
}

// checkFailed: the check could not run. Not sent, naming the cause and the fix; when the org allows
// sending anyway, the second submission of the same prompt (sub) within HookOverrideWindow is sent with a notice.
func (c *Client) checkFailed(sub string, items []hookItem, err error) HookOut {
	cause, fix := FailReason(err)
	now := time.Now()
	if !c.orgAllows(now) || c.anyFlagged(items) || refused(err) { // a safety refusal is never sendable anyway
		c.overrideDrop(sub)
		return HookOut{Decision: "block", Reason: NotSent(cause, fix, false)}
	}
	if c.overrideTake(sub, now) {
		return HookOut{SystemMessage: "Sent without an Underseal check (" + cause + "), as your organization allows."}
	}
	c.overrideAdd(sub, now)
	return HookOut{Decision: "block", Reason: NotSent(cause, fix, true)}
}

// refused: the server's 403 safety refusal (the whole request; allow-send never overrides it, so neither does the
// hook: a block, never a check failure eligible for "send anyway").
func refused(err error) bool {
	var ae *apiErr
	return errors.As(err, &ae) && ae.Safety()
}

// NotSent is the block message of a prompt that could not be checked: the cause, the fix, and with anyway the one
// line saying how to send it anyway.
func NotSent(cause, fix string, anyway bool) string {
	m := "Not sent: Underseal couldn't check this prompt (" + cause + ").\n" + fix
	if anyway {
		m += "\nTo send it anyway, submit the same prompt again within 10 minutes (Underseal tries once more first)."
	}
	return m
}

// FailReason: why the check could not run and what fixes it, one short line each, in plain words.
func FailReason(err error) (cause, fix string) {
	var ae *apiErr
	var le *lostErr
	var tl *TooLongError
	var ka *keyAlert
	var ue *url.Error
	var ne net.Error
	var eu *errUnchecked
	var re *ckks.RangeError
	var qe *QuestionError
	var an *errAnswer
	const later = "Try again in a minute."
	const setup = "To sign in again, type /underseal:setup."
	var ee *errEnroll
	switch {
	case errors.Is(err, ErrEnrolling):
		return "this computer is still joining your organization", "Try again in a minute."
	case errors.As(err, &ee):
		return "this computer couldn't join your organization", ee.msg
	case errors.As(err, &eu):
		return eu.cause, eu.fix
	case errors.As(err, &re): // a failed check like any other (the org setting applies)
		return "the check's answer was out of range", "Remove unusual characters (long runs of symbols or control characters) and send again."
	case errors.Is(err, ErrNotSetUp):
		return "Underseal isn't set up on this computer", "To set it up, type /underseal:setup."
	case errors.Is(err, ErrSigningIn):
		return "this computer isn't approved yet", "Approve it on the page Underseal opened in your browser, then send again."
	case errors.Is(err, ErrNotSignedIn):
		return "this computer isn't signed in", "To sign in, type /underseal:setup."
	case errors.As(err, &ka):
		return "this computer's key changed", "Type /underseal:status, and don't continue until you know why."
	case errors.As(err, &ae) && ae.SafetyUnavailable():
		msg := strings.TrimRight(strings.TrimSpace(ae.Msg), ".")
		if msg == "" {
			msg = "the safety check is unavailable right now"
		}
		return msg, NotCharged
	case errors.As(err, &le):
		return fmt.Sprintf("no answer arrived for request %s, which may have been charged, so it was not sent again", le.ReqID),
			"Check Usage on the Billing page of the Underseal console for that request, then send again."
	case errors.As(err, &tl):
		return fmt.Sprintf("it is too long to check in one request (%s bytes; one request holds %s bytes of this text)", comma(tl.Text), comma(tl.Usable)),
			"Split it into smaller parts, then send again."
	case errors.As(err, &ae) && ae.Code == 413:
		return "it is too long to check in one request", "Split it into smaller parts, then send again."
	case errors.Is(err, errHookTimeout):
		return "no answer in time", later
	case errors.Is(err, context.Canceled):
		return "the check was stopped", "Send the prompt again."
	case errors.As(err, &ae) && ae.Lost != "":
		return fmt.Sprintf("no answer arrived for request %s, which may have been charged, and its retry was refused (HTTP %d)", ae.ReqID, ae.Code),
			"Check Usage on the Billing page of the Underseal console for that request, then send again."
	case errors.As(err, &ae) && ae.Code == 402:
		return "your organization is out of credits", "An owner can add credits on the Billing page of the Underseal console."
	case errors.As(err, &ae) && ae.Code == 429:
		return "too many requests right now", "Wait a minute, then send again."
	case errors.As(err, &ae) && ae.Code == 401:
		return "this computer's key was revoked or replaced", setup
	case errors.As(err, &ae) && ae.Safety():
		q := ""
		if ae.Question != "" {
			q = fmt.Sprintf(" (question %q)", ae.Question)
		}
		return "the request was refused for safety" + q, "This request can't be sent; change what it asks."
	case errors.As(err, &ae) && ae.Code == 400 && ae.Check != "":
		return "the server refused the request (" + ae.Error() + ")", "Type /underseal:status; if it keeps happening, update Underseal."
	case errors.As(err, &qe):
		return "the request's questions were refused (" + qe.Error() + ")", "Type /underseal:status; if it keeps happening, update Underseal."
	case errors.As(err, &an):
		return "the check's answer failed", later
	case errors.As(err, &ae) && ae.Code == 403:
		return "your organization's account is closed", "Ask an owner of your organization."
	case errors.As(err, &ae) && ae.busy():
		return "the server is restarting or busy", later
	case errors.As(err, &ae) && ae.Code >= 500:
		return "service unavailable", later
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return "no answer in time", later
	case errors.As(err, &ue), errors.As(err, &ne):
		return "service unreachable", "Check this computer's internet connection, then try again in a minute."
	}
	return "unexpected error: " + clip(oneLine(err), 120), "Try again in a minute. If it keeps happening, type /underseal:status."
}

// submission: one hash for what a prompt sends (the prompt and its @-files' contents, in order).
func submission(items []hookItem) string {
	h := sha256.New()
	for _, it := range items {
		h.Write([]byte(it.hash))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// anyFlagged: whether the hash-once cache holds a sensitive-data block for any of items (never sendable anyway).
func (c *Client) anyFlagged(items []hookItem) bool {
	m := c.hookSeen()
	return slices.ContainsFunc(items, func(it hookItem) bool { return len(m[it.hash].Flags) > 0 })
}

func (c *Client) overridePath() string { return filepath.Join(c.Dir, "hook-override.json") }

// overrides: submission hash -> unix time its "send anyway" offer ends (expired ones dropped).
func (c *Client) overrides(now time.Time) map[string]int64 {
	m := map[string]int64{}
	if b, err := os.ReadFile(c.overridePath()); err == nil {
		json.Unmarshal(b, &m)
	}
	maps.DeleteFunc(m, func(_ string, end int64) bool { return end <= now.Unix() })
	return m
}

func (c *Client) overrideAdd(sub string, now time.Time) {
	m := c.overrides(now)
	m[sub] = now.Add(HookOverrideWindow).Unix()
	writeJSON(c.overridePath(), m)
}

// overrideTake spends sub's live offer -> whether there was one (one send per offer).
func (c *Client) overrideTake(sub string, now time.Time) bool {
	m := c.overrides(now)
	_, ok := m[sub]
	delete(m, sub)
	writeJSON(c.overridePath(), m)
	return ok
}

func (c *Client) overrideDrop(sub string) {
	m := c.overrides(time.Now())
	if _, ok := m[sub]; ok {
		delete(m, sub)
		writeJSON(c.overridePath(), m)
	}
}

// writeJSON writes v to path atomically (0600); a failed write is dropped.
func writeJSON(path string, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		return
	}
	tmp := fmt.Sprintf("%s.%d.tmp", path, os.Getpid())
	if os.WriteFile(tmp, b, 0o600) == nil {
		os.Rename(tmp, path)
	}
}

func clip(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "..."
	}
	return s
}

func oneLine(err error) string { return strings.Join(strings.Fields(err.Error()), " ") }

func (c *Client) hookPath() string { return filepath.Join(c.Dir, "hook-seen.json") }

// hookSeen: the hash-once cache (sha256 of question name + question + content -> flagged names); empty when absent or unreadable.
func (c *Client) hookSeen() map[string]seenEntry {
	m := map[string]seenEntry{}
	if b, err := os.ReadFile(c.hookPath()); err == nil {
		json.Unmarshal(b, &m)
	}
	return m
}

// hookSave writes the cache (oldest dropped past HookSeenMax) atomically; a failed write only means a rescan later.
func (c *Client) hookSave(m map[string]seenEntry) {
	if len(m) > HookSeenMax {
		ks := slices.SortedFunc(maps.Keys(m), func(a, b string) int { return cmp.Compare(m[a].At, m[b].At) })
		for _, k := range ks[:len(m)-HookSeenMax] {
			delete(m, k)
		}
	}
	writeJSON(c.hookPath(), m)
}
