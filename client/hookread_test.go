package client

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func readIn(path string, off, lim *int) HookIn {
	return HookIn{Event: "PreToolUse", ToolName: "Read", ToolInput: ReadInput{FilePath: path, Offset: off, Limit: lim}}
}

func ip(n int) *int { return &n }

func denied(out HookOut) bool {
	return out.HookSpecificOutput != nil && out.HookSpecificOutput.PermissionDecision == "deny"
}

// TestHookRead: a file Claude reads is checked on its raw bytes in one request; flagged denies
// (reason to Claude, notice to the person); the same contents again send nothing (hash-once), and a clean file passes.
func TestHookRead(t *testing.T) {
	s, c := ready(t)
	dir := t.TempDir()
	p := filepath.Join(dir, "notes.txt")
	os.WriteFile(p, []byte("SSN 078-05-1120"), 0o600)
	s.scans = nil
	out := c.Hook(context.Background(), readIn(p, nil, nil))
	if !denied(out) || out.HookSpecificOutput.HookEventName != "PreToolUse" ||
		out.HookSpecificOutput.PermissionDecisionReason != "Underseal blocked reading "+p+": it holds sensitive data (category 0). "+
			"Don't read it another way; tell the person, who can remove the data and ask again." ||
		out.SystemMessage != "Underseal blocked Claude from reading "+p+": sensitive data (category 0)." || out.Decision != "" {
		t.Fatalf("flag: %+v %+v", out, out.HookSpecificOutput)
	}
	if len(s.scans) != 1 || s.scans[0] != 1 || s.question != `{"questions":{"sensitive":{"instructions":"`+HookQuestion+`","type":"noul"}}}` {
		t.Fatalf("requests %v question %s", s.scans, s.question)
	}
	// cache hit: same contents (any range of a small file is the whole file), no request
	for _, in := range []HookIn{readIn(p, nil, nil), readIn(p, ip(1), ip(1))} {
		if again := c.Hook(context.Background(), in); !denied(again) || len(s.scans) != 1 {
			t.Fatalf("hash-once: %+v, requests %v", again, s.scans)
		}
	}
	// the @-file check and the Read check share the cache: a prompt @-mentioning it sends only the prompt
	c.Hook(context.Background(), HookIn{Event: "UserPromptSubmit", Prompt: "look at @notes.txt", Cwd: dir})
	if len(s.scans) != 2 || s.scans[1] != 1 {
		t.Fatalf("shared cache: %v", s.scans)
	}
	// pass: a content the model answered clean (the stub's fixed answer flags category 0, so the clean answer is
	// planted in the cache as an earlier check left it); a clean read says nothing
	q := filepath.Join(dir, "clean.txt")
	os.WriteFile(q, []byte("lunch at noon"), 0o600)
	m := c.hookSeen()
	m[itemHash("lunch at noon")] = seenEntry{At: time.Now().Unix()}
	c.hookSave(m)
	if out := c.Hook(context.Background(), readIn(q, nil, nil)); out.Decision != "" || out.SystemMessage != "" || out.HookSpecificOutput != nil || len(s.scans) != 2 {
		t.Fatalf("clean: %+v", out)
	}
	// not a file Read can return: missing, a directory, another tool: through, nothing sent
	for _, in := range []HookIn{readIn(filepath.Join(dir, "missing"), nil, nil), readIn(dir, nil, nil),
		{Event: "PreToolUse", ToolName: "Bash"}} {
		if out := c.Hook(context.Background(), in); out != (HookOut{}) || len(s.scans) != 2 {
			t.Fatalf("not a file %+v: %+v", in, out)
		}
	}
}

// TestHookReadSize: a file over HookFileMax is checked on the lines a Read asks for; a read of more than that is
// denied with how to read it in parts (Claude fixes it; the org setting does not apply).
func TestHookReadSize(t *testing.T) {
	s, c := ready(t)
	dir := t.TempDir()
	p := filepath.Join(dir, "big.log")
	line := strings.Repeat("x", 99) + "\n" // 100 bytes a line
	os.WriteFile(p, []byte(strings.Repeat(line, HookFileMax/100+10)), 0o600)
	s.scans = nil
	for _, in := range []HookIn{readIn(p, nil, nil), readIn(p, ip(1), nil), readIn(p, ip(-5), ip(5)),
		readIn(p, nil, ip(HookFileMax/100+1))} {
		out := c.Hook(context.Background(), in)
		if !denied(out) || out.SystemMessage != "" || !strings.Contains(out.HookSpecificOutput.PermissionDecisionReason,
			"read it in parts of at most 256 KB with offset and limit") || len(s.scans) != 0 {
			t.Fatalf("over-size %+v: %+v", in.ToolInput, out)
		}
	}
	got, ok, err := readText(ReadInput{FilePath: p, Offset: ip(3), Limit: ip(2)})
	if !ok || err != nil || got != line+line {
		t.Fatalf("range: %q %v %v", got, ok, err)
	}
	if got, ok, err := readText(ReadInput{FilePath: p, Offset: ip(1 << 20)}); !ok || err != nil || got != "" {
		t.Fatalf("past the end: %q %v %v", got, ok, err)
	}
	// a range that fits is checked: one request with exactly those bytes
	if out := c.Hook(context.Background(), readIn(p, ip(10), ip(100))); !denied(out) || len(s.scans) != 1 {
		t.Fatalf("range checked: %+v %v", out, s.scans)
	}
	// a file of exactly HookFileMax is checked whole
	q := filepath.Join(dir, "edge.txt")
	os.WriteFile(q, []byte(strings.Repeat("y", HookFileMax)), 0o600)
	if got, ok, err := readText(ReadInput{FilePath: q}); !ok || err != nil || len(got) != HookFileMax {
		t.Fatalf("edge: %d %v %v", len(got), ok, err)
	}
}

// TestHookReadFailClosed (fail closed on the file check): an image or PDF, an unreadable file, and a check that
// cannot run are denied naming the cause and fix; with the org setting on the person is asked instead (never in modes
// where no one answers), and a flagged file is never askable.
func TestHookReadFailClosed(t *testing.T) {
	for _, allow := range []string{"", "1"} {
		s, c := readyAllow(t, allow)
		noSleep(t)
		dir := t.TempDir()
		img := filepath.Join(dir, "scan.PNG")
		os.WriteFile(img, []byte("\x89PNG..."), 0o600)
		locked := filepath.Join(dir, "locked.txt")
		os.WriteFile(locked, []byte("x"), 0o000)
		fresh := filepath.Join(dir, "fresh.txt")
		os.WriteFile(fresh, []byte("new text"), 0o600)
		cases := []struct {
			in    HookIn
			cause string
			fail  int
		}{
			{readIn(img, nil, nil), "the file is an image or PDF, which Underseal can't check", 0},
			{readIn(filepath.Join(dir, "doc.pdf"), nil, nil), "", 0},      // missing: Read refuses it, nothing sent
			{readIn(fresh, nil, nil), "too many requests right now", 429}, // a 5xx after the body is a lost answer (TestHookFailClosed)
		}
		if os.Getuid() != 0 {
			cases = append(cases, struct {
				in    HookIn
				cause string
				fail  int
			}{readIn(locked, nil, nil), "the file can't be opened (permission denied)", 0})
		}
		for _, tc := range cases {
			s.fail, s.failMsg = tc.fail, "down"
			for _, mode := range []string{"default", "bypassPermissions", "auto", "dontAsk"} {
				tc.in.PermissionMode = mode
				out := c.Hook(context.Background(), tc.in)
				if tc.cause == "" {
					if out != (HookOut{}) {
						t.Fatalf("missing: %+v", out)
					}
					continue
				}
				hs := out.HookSpecificOutput
				if allow == "1" && (mode == "default") {
					if hs == nil || hs.PermissionDecision != "ask" || out.SystemMessage != "" || hs.PermissionDecisionReason !=
						"Underseal couldn't check "+tc.in.ToolInput.FilePath+" ("+tc.cause+"). Your organization allows reading it unchecked: let Claude read it?" {
						t.Fatalf("allow %s %s: %+v %+v", tc.cause, mode, out, hs)
					}
					continue
				}
				if !denied(out) || !strings.HasPrefix(out.SystemMessage, "Not read: Underseal couldn't check "+tc.in.ToolInput.FilePath+" ("+tc.cause+").\n") ||
					hs.PermissionDecisionReason != "Underseal couldn't check "+tc.in.ToolInput.FilePath+" ("+tc.cause+"), so it was not read. Tell the person; don't read it another way." {
					t.Fatalf("deny %q %s %s: %+v %+v", allow, tc.cause, mode, out, hs)
				}
			}
		}
		if _, ok := c.hookSeen()[itemHash("new text")]; ok {
			t.Fatal("a failed check was cached")
		}
		// flagged, then the service fails: still denied, never askable
		s.fail = 0
		f := filepath.Join(dir, "flag.txt")
		os.WriteFile(f, []byte("SSN 078-05-1120"), 0o600)
		c.Hook(context.Background(), readIn(f, nil, nil))
		s.fail = 503
		in := readIn(f, nil, nil)
		in.PermissionMode = "default"
		if out := c.Hook(context.Background(), in); !denied(out) || !strings.Contains(out.SystemMessage, "sensitive data") {
			t.Fatalf("flagged then down (%q): %+v", allow, out)
		}
	}
}

// TestHookAtFileUnchecked: an @-file the check cannot run on (image, over-size, unreadable) is a check-failed item of
// the prompt: not sent, naming it; with flagged text alongside it is blocked as sensitive (never sendable anyway).
func TestHookAtFileUnchecked(t *testing.T) {
	_, c := ready(t)
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "shot.png"), []byte("\x89PNG"), 0o600)
	os.WriteFile(filepath.Join(dir, "big.txt"), []byte(strings.Repeat("z", HookFileMax+1)), 0o600)
	m := c.hookSeen()
	m[itemHash("see @shot.png")] = seenEntry{At: time.Now().Unix()}
	m[itemHash("see @big.txt")] = seenEntry{At: time.Now().Unix()}
	c.hookSave(m)
	for _, tc := range []struct{ prompt, cause, fix string }{
		{"see @shot.png", "shot.png is an image or PDF, which Underseal can't check", "Put the text you need in a text file or in your prompt."},
		{"see @big.txt", "big.txt is over 256 KB, the most Underseal checks at once", "Mention a smaller file, or ask Claude to read the part you need."},
	} {
		out := c.Hook(context.Background(), HookIn{Event: "UserPromptSubmit", Prompt: tc.prompt, Cwd: dir})
		if out.Decision != "block" || out.Reason != NotSent(tc.cause, tc.fix, false) {
			t.Fatalf("%s: %+v", tc.prompt, out)
		}
	}
	out := c.Hook(context.Background(), HookIn{Event: "UserPromptSubmit", Prompt: "SSN 078-05-1120 @shot.png", Cwd: dir})
	if out.Decision != "block" || !strings.Contains(out.Reason, "sensitive data in your prompt") {
		t.Fatalf("flagged + image: %+v", out)
	}
}

// TestCheckFile: the advisory check reads the file, checks it once (hash-once, shared with the hooks) and says it is
// not a gate; a file it cannot check says why, without a request.
func TestCheckFile(t *testing.T) {
	s, c := ready(t)
	dir := t.TempDir()
	p := filepath.Join(dir, "notes.txt")
	os.WriteFile(p, []byte("SSN 078-05-1120"), 0o600)
	s.scans = nil
	r, err := c.CheckFile(context.Background(), p)
	if err != nil || len(r.Flags) != 1 || r.Text() != "Sensitive data found in "+p+": category 0. Don't attach or paste this file.\n"+NotAGate {
		t.Fatalf("flag: %+v %v", r, err)
	}
	if again, err := c.CheckFile(context.Background(), p); err != nil || len(again.Flags) != 1 || len(s.scans) != 1 {
		t.Fatalf("hash-once: %+v %v %v", again, err, s.scans)
	}
	if out := c.Hook(context.Background(), readIn(p, nil, nil)); !denied(out) || len(s.scans) != 1 {
		t.Fatalf("shared with the Read hook: %+v %v", out, s.scans)
	}
	big := filepath.Join(dir, "big.txt")
	os.WriteFile(big, []byte(strings.Repeat("b", HookFileMax+1)), 0o600)
	if r, err := c.CheckFile(context.Background(), big); err != nil || !strings.HasPrefix(r.Text(), "Not checked: the file is over 256 KB") || len(s.scans) != 1 {
		t.Fatalf("big: %+v %v", r, err)
	}
	m := c.hookSeen()
	m[itemHash("ok")] = seenEntry{At: time.Now().Unix()}
	c.hookSave(m)
	q := filepath.Join(dir, "ok.txt")
	os.WriteFile(q, []byte("ok"), 0o600)
	if r, err := c.CheckFile(context.Background(), q); err != nil || r.Text() != "No sensitive data found in "+q+".\n"+NotAGate {
		t.Fatalf("clean: %+v %v", r, err)
	}
	if _, err := c.CheckFile(context.Background(), filepath.Join(dir, "none")); err == nil {
		t.Fatal("missing file: no error")
	}
}

// TestHookAtFileSendAnyway: with the org setting on, a prompt whose @-file cannot be checked is sent by submitting it
// again (the fail-closed rule, unchanged for this cause).
func TestHookAtFileSendAnyway(t *testing.T) {
	_, c := readyAllow(t, "1")
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "shot.png"), []byte("\x89PNG"), 0o600)
	m := c.hookSeen()
	m[itemHash("see @shot.png")] = seenEntry{At: time.Now().Unix()}
	c.hookSave(m)
	in := HookIn{Event: "UserPromptSubmit", Prompt: "see @shot.png", Cwd: dir}
	cause, fix := "shot.png is an image or PDF, which Underseal can't check", "Put the text you need in a text file or in your prompt."
	if out := c.Hook(context.Background(), in); out.Decision != "block" || out.Reason != NotSent(cause, fix, true) {
		t.Fatalf("first: %+v", out)
	}
	if out := c.Hook(context.Background(), in); out.Decision != "" || !strings.HasPrefix(out.SystemMessage, "Sent without an Underseal check ("+cause) {
		t.Fatalf("again: %+v", out)
	}
}

// TestHookFailed: the answers when the hook cannot start (main.go): a prompt is blocked, a read denied.
func TestHookFailed(t *testing.T) {
	if out := HookFailed(HookIn{Event: "UserPromptSubmit"}, "c", "f"); out.Decision != "block" || out.Reason != NotSent("c", "f", false) {
		t.Fatalf("prompt: %+v", out)
	}
	out := HookFailed(HookIn{Event: "PreToolUse", ToolInput: ReadInput{FilePath: "/x"}}, "c", "f")
	if !denied(out) || out.SystemMessage != "Not read: Underseal couldn't check /x (c).\nf" {
		t.Fatalf("read: %+v", out)
	}
}
