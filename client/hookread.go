package client

// The file check. Claude Code runs `underseal hook` on PreToolUse for the Read tool (hooks.json matcher
// "Read", onFailure "block"). The client reads the file itself, raw bytes, and checks it through the same path as a
// prompt (one encrypted request, hash-once cache). A flagged file is denied, never readable anyway. A file the check
// cannot run on (any check failure, an unreadable file, an image or PDF) is denied too; only when the
// organization's "allow send anyway" setting is on does the person get a yes / no prompt to let Claude read it
// unchecked (never in modes where no one is asked).
//
// Size: HookFileMax a check, the largest size and Read's own
// whole-file limit. A file at or under it is checked whole (later ranged reads of it hit the cache). A larger file is
// checked on exactly the lines a Read asks for (offset / limit), when those fit; otherwise the read is denied and
// Claude is told to read it in parts, each part checked.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// HookFileMax: the most bytes one check covers (Read's 256 KB).
const HookFileMax = 256 * 1024

// hookNoText: file kinds Read hands to Claude as pictures or rendered pages, so their raw bytes hold no readable
// text: the check cannot run on them (Read tool behavior, code.claude.com/docs/en/tools-reference).
var hookNoText = []string{".png", ".jpg", ".jpeg", ".gif", ".webp", ".pdf"}

// ReadInput is the Read tool's input (tool_input) as PreToolUse hands it over: file_path is always absolute.
type ReadInput struct {
	FilePath string `json:"file_path"`
	Offset   *int   `json:"offset,omitempty"`
	Limit    *int   `json:"limit,omitempty"`
}

// HookSpecific is PreToolUse's decision: "deny" (the reason goes to Claude) or "ask" (the reason goes to the person,
// in a yes / no prompt); on UserPromptSubmit only suppressOriginalPrompt.
type HookSpecific struct {
	HookEventName            string `json:"hookEventName"`
	PermissionDecision       string `json:"permissionDecision,omitempty"`
	PermissionDecisionReason string `json:"permissionDecisionReason,omitempty"`
	SuppressOriginalPrompt   bool   `json:"suppressOriginalPrompt,omitempty"` // UserPromptSubmit: leave the prompt out of the block message
}

// errUnchecked: a reason the check cannot run on an item that is not a service failure (a kind of file it cannot
// read, a file too large, a file the client cannot open). A check-failed cause: the org setting applies.
type errUnchecked struct{ cause, fix string }

func (e *errUnchecked) Error() string { return e.cause }

func errNoText(label string) error {
	return &errUnchecked{label + " is an image or PDF, which Underseal can't check",
		"Put the text you need in a text file or in your prompt."}
}

func errTooBig(label string) error {
	return &errUnchecked{fmt.Sprintf("%s is over %d KB, the most Underseal checks at once", label, HookFileMax/1024),
		"Mention a smaller file, or ask Claude to read the part you need."}
}

func errUnreadable(label string, err error) error {
	var pe *os.PathError
	if errors.As(err, &pe) {
		err = pe.Err
	}
	return &errUnchecked{label + " can't be opened (" + clip(oneLine(err), 80) + ")",
		"Check the file's permissions, then try again."}
}

func noText(path string) bool {
	return slices.Contains(hookNoText, strings.ToLower(filepath.Ext(path)))
}

func itemHash(text string) string {
	h := sha256.Sum256([]byte(HookQuestionName + "\x00" + HookQuestion + "\x00" + text))
	return hex.EncodeToString(h[:])
}

// readText: what a Read will hand Claude, as raw bytes to check: the whole file when it fits, else the asked lines
// (offset is the 1-based first line, limit the line count; no limit: to the end) when those fit. ok false: the
// path is not a regular file (Read itself refuses it, nothing reaches Claude). err: an errUnchecked.
func readText(in ReadInput) (text string, ok bool, err error) {
	p := in.FilePath
	fi, serr := os.Stat(p)
	if serr != nil {
		if errors.Is(serr, os.ErrNotExist) {
			return "", false, nil
		}
		return "", true, errUnreadable("the file", serr)
	}
	if !fi.Mode().IsRegular() {
		return "", false, nil
	}
	if noText(p) {
		return "", true, errNoText("the file")
	}
	b, rerr := os.ReadFile(p)
	if rerr != nil {
		return "", true, errUnreadable("the file", rerr)
	}
	if len(b) <= HookFileMax {
		return string(b), true, nil
	}
	if in.Offset == nil && in.Limit == nil {
		return "", true, errReadParts(p)
	}
	start := 0
	if in.Offset != nil {
		if *in.Offset < 0 { // counted from the end: not a range this check resolves
			return "", true, errReadParts(p)
		}
		start = max(*in.Offset-1, 0)
	}
	lines := bytes.SplitAfter(b, []byte("\n"))
	if start >= len(lines) {
		return "", true, nil // past the last line: Read answers with the line count only
	}
	end := len(lines)
	if in.Limit != nil && *in.Limit >= 0 {
		end = min(start+*in.Limit, end)
	}
	part := bytes.Join(lines[start:end], nil)
	if len(part) > HookFileMax {
		return "", true, errReadParts(p)
	}
	return string(part), true, nil
}

// errReadParts: a read of more than HookFileMax of a large file. Claude can always fix it (each part is checked), so
// it is told how, and the org setting does not apply.
type errParts struct{ path string }

func (e *errParts) Error() string { return e.path + " is too large to check in one read" }

func errReadParts(p string) error { return &errParts{p} }

// hookRead runs the file check on one PreToolUse input for Read (Hook bounds it by HookTimeout).
func (c *Client) hookRead(ctx context.Context, in HookIn) HookOut {
	if in.ToolName != "Read" {
		return HookOut{}
	}
	path := in.ToolInput.FilePath
	text, ok, err := readText(in.ToolInput)
	var parts *errParts
	switch {
	case errors.As(err, &parts):
		return denyRead(fmt.Sprintf("Underseal checks at most %d KB a read, and %s is larger: read it in parts of at "+
			"most %d KB with offset and limit (each part is checked).", HookFileMax/1024, path, HookFileMax/1024), "")
	case err != nil:
		return c.readFailed(in, path, err)
	case !ok:
		return HookOut{}
	}
	if err := c.enrollWait(); err != nil { // not joined yet (joining, or the join failed)
		return c.readFailed(in, path, err)
	}
	if !c.setUp() {
		return c.notSetUp(in.SessionID)
	}
	h := itemHash(text)
	cache := c.hookSeen()
	e, hit := cache[h]
	if !hit {
		rs, err := c.hookCheck(ctx, []hookItem{{label: path, text: text, hash: h}})
		if err != nil {
			return c.readFailed(in, path, err)
		}
		e = seenEntry{Flags: rs[0].Flagged(), At: time.Now().Unix()}
		cache[h] = e
		c.hookSave(cache)
	}
	if len(e.Flags) == 0 {
		return HookOut{}
	}
	cats := strings.Join(e.Flags, ", ")
	return denyRead("Underseal blocked reading "+path+": it holds sensitive data ("+cats+"). Don't read it another "+
		"way; tell the person, who can remove the data and ask again.",
		"Underseal blocked Claude from reading "+path+": sensitive data ("+cats+").")
}

// readFailed: the check could not run on the file. Denied, naming the cause and the fix; when the org
// allows sending anyway and someone is there to answer, the person is asked instead.
func (c *Client) readFailed(in HookIn, path string, err error) HookOut {
	cause, fix := FailReason(err)
	if c.orgAllows(time.Now()) && askable(in.PermissionMode) && !refused(err) { // a safety refusal: denied, never asked
		return HookOut{HookSpecificOutput: &HookSpecific{HookEventName: "PreToolUse", PermissionDecision: "ask",
			PermissionDecisionReason: "Underseal couldn't check " + path + " (" + cause + "). Your organization allows " +
				"reading it unchecked: let Claude read it?"}}
	}
	return HookFailed(in, cause, fix)
}

// askable: permission modes where an "ask" reaches a person (bypassPermissions and auto may approve without one;
// dontAsk denies it, which is safe but says nothing).
func askable(mode string) bool {
	return mode == "" || mode == "default" || mode == "acceptEdits" || mode == "plan"
}

// HookFailed: the answer when the hook cannot even start the check (not set up, unreadable input, a crash): the
// prompt is not sent, or the read is denied, naming the cause and the fix.
func HookFailed(in HookIn, cause, fix string) HookOut {
	if in.Event == "PreToolUse" {
		what := "this file"
		if in.ToolInput.FilePath != "" {
			what = in.ToolInput.FilePath
		}
		return denyRead("Underseal couldn't check "+what+" ("+cause+"), so it was not read. Tell the person; don't read "+
			"it another way.", "Not read: Underseal couldn't check "+what+" ("+cause+").\n"+fix)
	}
	return HookOut{Decision: "block", Reason: NotSent(cause, fix, false)}
}

func denyRead(toClaude, toPerson string) HookOut {
	return HookOut{SystemMessage: toPerson, HookSpecificOutput: &HookSpecific{HookEventName: "PreToolUse",
		PermissionDecision: "deny", PermissionDecisionReason: toClaude}}
}

// FileCheck is the answer of CheckFile (the Desktop extension's advisory tool): Flags names the flagged categories
// (empty: none); Unchecked says why the check could not run on the file ("" when it ran).
type FileCheck struct {
	Path      string   `json:"path"`
	Flags     []string `json:"flags"`
	Unchecked string   `json:"unchecked,omitempty"`
}

// CheckFile checks one local file the way the Read hook does (raw bytes, hash-once, HookFileMax), for a person who
// asks. It is advisory, not a gate: nothing stops the file from being sent elsewhere. A file over HookFileMax is
// reported as too large (this tool takes no line range). err: the check itself could not run (FailReason names it).
func (c *Client) CheckFile(ctx context.Context, path string) (FileCheck, error) {
	ctx, cancel := context.WithTimeout(ctx, HookTimeout)
	defer cancel()
	r := FileCheck{Path: path}
	if !filepath.IsAbs(path) {
		return r, fmt.Errorf("give the file's full path (got %q)", path)
	}
	text, ok, err := readText(ReadInput{FilePath: path})
	var eu *errUnchecked
	switch {
	case errors.As(err, &eu):
		r.Unchecked = eu.cause
		return r, nil
	case err != nil: // errParts: no range here
		r.Unchecked = fmt.Sprintf("the file is over %d KB, the most Underseal checks at once", HookFileMax/1024)
		return r, nil
	case !ok:
		return r, fmt.Errorf("no such file: %s", path)
	}
	h := itemHash(text)
	cache := c.hookSeen()
	e, hit := cache[h]
	if !hit {
		rs, err := c.hookCheck(ctx, []hookItem{{label: path, text: text, hash: h}})
		if err != nil {
			return r, err
		}
		e.Flags = rs[0].Flagged()
		e.At = time.Now().Unix()
		cache[h] = e
		c.hookSave(cache)
	}
	r.Flags = append([]string{}, e.Flags...)
	return r, nil
}

// NotAGate is the line every advisory answer carries (label what is not a gate as such).
const NotAGate = "This is a check you asked for, not a gate: Underseal does not check Claude Desktop chat messages or attachments."

// Text is the person-facing answer of a file check.
func (r FileCheck) Text() string {
	switch {
	case r.Unchecked != "":
		return "Not checked: " + r.Unchecked + ".\n" + NotAGate
	case len(r.Flags) > 0:
		return "Sensitive data found in " + r.Path + ": " + strings.Join(r.Flags, ", ") + ". Don't attach or paste this file.\n" + NotAGate
	}
	return "No sensitive data found in " + r.Path + ".\n" + NotAGate
}
