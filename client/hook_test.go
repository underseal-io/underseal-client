package client

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// ready: a client set up and signed in against the stub, the stub answering with categories (cat0 flagged).
func ready(t *testing.T) (*stub, *Client) { return readyAllow(t, "") }

// readyAllow is ready with the stub's org setting (AllowSendHeader value; "" not said) set before the sign-in.
func readyAllow(t *testing.T, allow string) (*stub, *Client) {
	s, srv, opt := setup(t)
	s.allowSend = allow
	t.Setenv("UNDERSEAL_API_URL", srv.URL)
	c, err := Open(t.TempDir(), opt)
	if err != nil {
		t.Fatal(err)
	}
	pv, err := c.SetupPreview()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.SetupConfirm(pv.Token); err != nil {
		t.Fatal(err)
	}
	pollSleep = func(time.Duration) {}
	t.Cleanup(func() { pollSleep = noPoll })
	si, err := c.StartSignIn()
	if err != nil || si.Wait() != nil {
		t.Fatal("sign-in", err)
	}
	s.response = tokenpoolResp(t, s.master)
	return s, c
}

// TestHook: the prompt and its @-files go as one request, blocked on a flag naming each item; the
// same contents again send nothing (hash-once) and block the same; a scan that cannot run lets the prompt through
// with a notice.
func TestHook(t *testing.T) {
	s, c := ready(t)
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("SSN 078-05-1120"), 0o600)
	os.Mkdir(filepath.Join(dir, "sub"), 0o700)
	in := HookIn{Event: "UserPromptSubmit", Cwd: dir,
		Prompt: "summarise @notes.txt, and @notes.txt again; not @sub nor @missing.md nor me@example.com"}
	if items := hookItems(in); len(items) != 2 || items[1].label != "notes.txt" || items[1].text != "SSN 078-05-1120" {
		t.Fatalf("items %+v", items)
	}
	s.scans = nil
	out := c.Hook(context.Background(), in)
	if out.Decision != "block" || !strings.Contains(out.Reason, "your prompt (category 0)") || !strings.Contains(out.Reason, "notes.txt (category 0)") {
		t.Fatalf("hook %+v", out)
	}
	if len(s.scans) != 1 || s.scans[0] != 2 || s.question != `{"questions":{"sensitive":{"instructions":"`+HookQuestion+`","type":"noul"}}}` {
		t.Fatalf("requests %v question %s", s.scans, s.question)
	}
	if out.HookSpecificOutput == nil || !out.HookSpecificOutput.SuppressOriginalPrompt {
		t.Fatalf("block echoes the prompt: %+v", out)
	}
	// the same contents again send nothing (hash-once): the second is the send-anyway, the third blocks again
	if again := c.Hook(context.Background(), in); again.Decision != "" || len(s.scans) != 1 {
		t.Fatalf("hash-once: %+v, requests %v", again, s.scans)
	}
	if again := c.Hook(context.Background(), in); again.Decision != "block" || len(s.scans) != 1 {
		t.Fatalf("hash-once: %+v, requests %v", again, s.scans)
	}
	// a new content, and the server refuses the key: not sent; the registration is dropped (sign in again)
	s.revoked = true
	out = c.Hook(context.Background(), HookIn{Prompt: "something new", Cwd: dir})
	if out.Decision != "block" || out.Reason != NotSent("this computer's key was revoked or replaced", "To sign in again, type /underseal:setup.", false) {
		t.Fatalf("revoked: %+v", out)
	}
	if st, _ := readState(c.Dir); st.Key != nil || st.Org != nil {
		t.Fatalf("revoked: registration kept %+v", st)
	}
	// the plugin's own commands typed alone go through
	for _, p := range HookCommands {
		if out := c.Hook(context.Background(), HookIn{Prompt: " " + p + "\n"}); out != (HookOut{}) {
			t.Fatalf("%s: %+v", p, out)
		}
	}
}

// TestHookNotSetUp: not set up, prompts and reads go through unchecked; one notice per session, then nothing.
func TestHookNotSetUp(t *testing.T) {
	s, c := ready(t)
	c2, _ := Open(t.TempDir(), Options{Keyring: c.opt.Keyring, NoBrowser: true})
	c2.ks.Delete()
	s.scans = nil
	notice := HookOut{SystemMessage: "Underseal isn't set up yet. Type /underseal:setup."}
	f := filepath.Join(t.TempDir(), "a.txt")
	os.WriteFile(f, []byte("SSN 078-05-1120"), 0o600)
	read := HookIn{Event: "PreToolUse", ToolName: "Read", ToolInput: ReadInput{FilePath: f}}
	for i, tc := range []struct {
		in   HookIn
		want HookOut
	}{
		{HookIn{SessionID: "s1", Prompt: "SSN 078-05-1120"}, notice},
		{HookIn{SessionID: "s1", Prompt: "SSN 078-05-1120"}, HookOut{}},
		{HookIn{SessionID: "s1", Prompt: "another"}, HookOut{}},
		{func() HookIn { r := read; r.SessionID = "s1"; return r }(), HookOut{}},
		{HookIn{SessionID: "s2", Prompt: "new session"}, notice},
		{func() HookIn { r := read; r.SessionID = "s3"; return r }(), notice},
	} {
		if out := c2.Hook(context.Background(), tc.in); out != tc.want {
			t.Fatalf("%d: %+v, want %+v", i, out, tc.want)
		}
	}
	if len(s.scans) != 0 {
		t.Fatalf("not set up sent %v", s.scans)
	}
}

// TestHookSendAnywayFlag: a prompt blocked for sensitive data goes through when sent again unchanged within 2
// minutes (once); edited, or sent again later, it is blocked. The cache keeps only hashes, never the prompt.
func TestHookSendAnywayFlag(t *testing.T) {
	_, c := ready(t)
	now := time.Now()
	hookNow = func() time.Time { return now }
	t.Cleanup(func() { hookNow = time.Now })
	in := HookIn{Prompt: "my SSN is 078-05-1120"}
	want := "Underseal blocked this: sensitive data in your prompt (category 0). Edit it, or send it again unchanged to send anyway."
	if out := c.Hook(context.Background(), in); out.Decision != "block" || out.Reason != want ||
		out.HookSpecificOutput == nil || !out.HookSpecificOutput.SuppressOriginalPrompt {
		t.Fatalf("first: %+v", out)
	}
	if b, _ := os.ReadFile(c.hookPath()); strings.Contains(string(b), "078-05") {
		t.Fatal("the cache holds the prompt's text")
	}
	now = now.Add(119 * time.Second)
	if out := c.Hook(context.Background(), in); out.Decision != "" {
		t.Fatalf("same within 2 min: %+v", out)
	}
	if out := c.Hook(context.Background(), in); out.Decision != "block" { // one send per warning
		t.Fatalf("third: %+v", out)
	}
	edited := HookIn{Prompt: "my SSN is 078-05-1120 "}
	if out := c.Hook(context.Background(), edited); out.Decision != "block" {
		t.Fatalf("edited: %+v", out)
	}
	now = now.Add(121 * time.Second)
	if out := c.Hook(context.Background(), in); out.Decision != "block" {
		t.Fatalf("late: %+v", out)
	}
}

// TestBlockText: the block message's format, with and without the send-anyway line.
func TestBlockText(t *testing.T) {
	if got := BlockText("your prompt (pii, secrets)", true); got != "Underseal blocked this: sensitive data in your prompt (pii, secrets). Edit it, or send it again unchanged to send anyway." {
		t.Fatal(got)
	}
	if got := BlockText("your prompt (pii); notes.txt (secrets)", false); got != "Underseal blocked this: sensitive data in your prompt (pii); notes.txt (secrets). Edit it and send again." {
		t.Fatal(got)
	}
}

func noSleep(t *testing.T) {
	sleep = func(context.Context, time.Duration) error { return nil }
	t.Cleanup(func() { sleep = noWait })
}

// TestHookFailClosed: every cause the check can fail on blocks the prompt with its cause and fix; with
// the org setting off (or never seen) there is no way through, however often the prompt is sent.
func TestHookFailClosed(t *testing.T) {
	s, c := ready(t)
	noSleep(t)
	for _, tc := range []struct {
		name  string
		code  int
		msg   string
		drop  bool
		cause string
		fix   string
	}{
		{"credits", 402, "Out of credits: an owner can buy credits in Billing", false, "your organization is out of credits", "An owner can add credits on the Billing page of the Underseal console."},
		{"rate", 429, "rate limited", false, "too many requests right now", "Wait a minute, then send again."},
		{"down", 503, "key service unavailable", false, lostCause, lostFix}, // after the body: never re-sent (TestRetryPost)
		{"closed", 403, "organization closed", false, "your organization's account is closed", "Ask an owner of your organization."},
		{"dropped", 0, "", true, lostCause, lostFix},
	} {
		s.fail, s.failMsg, s.drop = tc.code, tc.msg, tc.drop
		in := HookIn{Prompt: "new text for " + tc.name}
		for range 3 {
			out := c.Hook(context.Background(), in)
			if out.Decision != "block" || anyReq(out.Reason) != NotSent(tc.cause, tc.fix, false) || out.SystemMessage != "" {
				t.Fatalf("%s: %+v", tc.name, out)
			}
		}
		if _, ok := c.hookSeen()[hookItems(in)[0].hash]; ok {
			t.Fatalf("%s: a failed check was cached", tc.name)
		}
	}
	if st, _ := readState(c.Dir); st.Org != nil {
		t.Fatalf("org setting appeared from nowhere: %+v", st.Org)
	}
}

// TestFailReason: the causes the stub cannot easily make, one line each.
func TestFailReason(t *testing.T) {
	for _, tc := range []struct {
		err   error
		cause string
	}{
		{ErrSigningIn, "this computer isn't approved yet"},
		{fmt.Errorf("%w to x: run setup", ErrNotSignedIn), "this computer isn't signed in"},
		{&keyAlert{"x"}, "this computer's key changed"},
		{errHookTimeout, "no answer in time"},
		{fmt.Errorf("score: %w", context.DeadlineExceeded), "no answer in time"},
		{context.Canceled, "the check was stopped"},
		{&url.Error{Op: "Post", URL: "https://x", Err: errors.New("connection refused")}, "service unreachable"},
		{errors.New("odd\nthing"), "unexpected error: odd thing"},
	} {
		cause, fix := FailReason(tc.err)
		if cause != tc.cause || fix == "" || strings.Contains(cause+fix, "\n") {
			t.Fatalf("%v: %q %q", tc.err, cause, fix)
		}
	}
}

// TestHookSendAnyway: with the org setting on, a prompt that could not be checked is sent by
// submitting it again within the window (one check tried first), once, with a notice, and never cached as checked;
// past the window it is not; text the check blocked is never sendable this way, alone or with new text.
func TestHookSendAnyway(t *testing.T) {
	s, c := readyAllow(t, "1")
	noSleep(t)
	if st, _ := readState(c.Dir); st.Org == nil || !st.Org.AllowSendAnyway || st.Org.URL != c.cfg.APIURL {
		t.Fatalf("activation did not carry the setting: %+v", st.Org)
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "secret.txt"), []byte("SSN 078-05-1120"), 0o600)
	if out := c.Hook(context.Background(), HookIn{Prompt: "SSN 078-05-1120 in @secret.txt", Cwd: dir}); out.Decision != "block" || !strings.Contains(out.Reason, "sensitive data") {
		t.Fatalf("flag: %+v", out)
	}
	s.fail, s.failMsg = 503, "down"
	in := HookIn{Prompt: "a new question", Cwd: dir}
	anyway := NotSent(lostCause, lostFix, true) // a 503 after the body: a lost answer (TestRetryPost)
	if out := c.Hook(context.Background(), in); out.Decision != "block" || anyReq(out.Reason) != anyway {
		t.Fatalf("first: %+v", out)
	}
	n := len(s.reqIDs)
	out := c.Hook(context.Background(), in)
	if out.Decision != "" || anyReq(out.SystemMessage) != "Sent without an Underseal check ("+lostCause+"), as your organization allows." {
		t.Fatalf("again: %+v", out)
	}
	if len(s.reqIDs) == n {
		t.Fatal("sent anyway without trying the check once more")
	}
	if _, ok := c.hookSeen()[hookItems(in)[0].hash]; ok {
		t.Fatal("an unchecked send entered the hash-once cache")
	}
	if out := c.Hook(context.Background(), in); out.Decision != "block" || anyReq(out.Reason) != anyway { // once per offer
		t.Fatalf("third: %+v", out)
	}
	// past the window: not sent
	writeJSON(c.overridePath(), map[string]int64{submission(hookItems(in)): time.Now().Add(-time.Second).Unix()})
	if out := c.Hook(context.Background(), in); out.Decision != "block" {
		t.Fatalf("expired offer sent: %+v", out)
	}
	// blocked text, alone or with new text whose check fails: blocked for it, never sendable anyway, in every mode
	os.WriteFile(filepath.Join(dir, "new.txt"), []byte("unchecked new file"), 0o600)
	for _, p := range []string{"SSN 078-05-1120 in @secret.txt", "a new ask about @secret.txt and @new.txt"} {
		bin := HookIn{Prompt: p, Cwd: dir}
		writeJSON(c.overridePath(), map[string]int64{submission(hookItems(bin)): time.Now().Add(time.Minute).Unix()})
		for range 3 {
			if p == "SSN 078-05-1120 in @secret.txt" {
				break // fully checked: the person's own send-anyway applies (TestHookSendAnywayFlag)
			}
			if out := c.Hook(context.Background(), bin); out.Decision != "block" || !strings.Contains(out.Reason, "sensitive data in") ||
				!strings.Contains(out.Reason, "secret.txt (category 0)") {
				t.Fatalf("%q: %+v", p, out)
			}
		}
		// and the failure path itself refuses an offer for text the cache holds as blocked
		if out := c.checkFailed(submission(hookItems(bin)), hookItems(bin), errHookTimeout); out.Decision != "block" || strings.Contains(out.Reason, "anyway") {
			t.Fatalf("%q eligible: %+v", p, out)
		}
	}
	// the org turns it off (a score answer says 0): no way through
	s.fail, s.allowSend = 0, "0"
	c.Hook(context.Background(), HookIn{Prompt: "fresh one", Cwd: dir})
	s.fail = 503
	in2 := HookIn{Prompt: "another new question", Cwd: dir}
	for range 3 {
		if out := c.Hook(context.Background(), in2); out.Decision != "block" || anyReq(out.Reason) != NotSent(lostCause, lostFix, false) {
			t.Fatalf("off: %+v", out)
		}
	}
}

// TestOrgSetting: unknown, stale, future-dated or another server's setting is off; reset clears it.
func TestOrgSetting(t *testing.T) {
	_, c := readyAllow(t, "1")
	now := time.Now()
	if !c.orgAllows(now) {
		t.Fatal("fresh on")
	}
	set := func(o *OrgSeen) {
		c.mu.Lock()
		c.st.Org = o
		c.save(fOrg)
		c.mu.Unlock()
	}
	for _, o := range []*OrgSeen{nil, {true, now.Add(-OrgMaxAge - time.Minute), c.cfg.APIURL},
		{true, now.Add(time.Hour), c.cfg.APIURL}, {true, now, "https://other.example"}, {false, now, c.cfg.APIURL}} {
		set(o)
		if c.orgAllows(now) {
			t.Fatalf("on for %+v", o)
		}
	}
	set(&OrgSeen{true, now.Add(-OrgMaxAge + time.Minute), c.cfg.APIURL})
	if !c.orgAllows(now) {
		t.Fatal("within bound")
	}
	if err := c.Reset(); err != nil {
		t.Fatal(err)
	}
	if st, _ := readState(c.Dir); st.Org != nil || c.orgAllows(now) {
		t.Fatalf("reset kept %+v", st.Org)
	}
}

// TestHookBudget: the hook's own budget is the binding one: a score call that does not answer is abandoned at
// HookTimeout (the server sees the request end) and the prompt is not sent.
func TestHookBudget(t *testing.T) {
	s, c := ready(t)
	HookTimeout = 300 * time.Millisecond
	t.Cleanup(func() { HookTimeout = 50 * time.Second })
	s.hang, s.gaveUp, s.arrived = make(chan struct{}), make(chan struct{}, 1), make(chan struct{}, 1)
	t.Cleanup(func() { close(s.hang) })
	t0 := time.Now()
	out := c.Hook(context.Background(), HookIn{Prompt: "slow"})
	if el := time.Since(t0); el > 5*time.Second || out.Decision != "block" || out.Reason != NotSent("no answer in time", "Try again in a minute.", false) {
		t.Fatalf("%v %+v", el, out)
	}
	select { // a slow machine (-race) may time out before the request is sent: then it is never sent
	case <-s.arrived:
		select {
		case <-s.gaveUp:
		case <-time.After(5 * time.Second):
			t.Fatal("the score request outlived the hook")
		}
	case <-time.After(10 * time.Second):
	}
	c.mu.Lock() // the abandoned decide still writes last-request.bin before it lets go: wait for it (TempDir cleanup)
	c.mu.Unlock()
}

// TestHookSeenBounded: the hash-once cache keeps the newest HookSeenMax contents.
func TestHookSeenBounded(t *testing.T) {
	c := &Client{Dir: t.TempDir()}
	m := map[string]seenEntry{}
	for i := range HookSeenMax + 5 {
		m[strings.Repeat("h", 1)+time.Unix(int64(i), 0).Format(time.RFC3339)] = seenEntry{At: int64(i)}
	}
	c.hookSave(m)
	got := c.hookSeen()
	if len(got) != HookSeenMax {
		t.Fatalf("%d kept", len(got))
	}
	for _, e := range got {
		if e.At < 5 {
			t.Fatalf("kept an oldest entry %d", e.At)
		}
	}
}

// lostCause, lostFix: FailReason of a lost answer, with its request id as anyReq writes it.
const (
	lostCause = "no answer arrived for request ID, which may have been charged, so it was not sent again"
	lostFix   = "Check Usage on the Billing page of the Underseal console for that request, then send again."
)

// anyReq: s with each 32-hex request id written "ID".
func anyReq(s string) string { return reqIDRe.ReplaceAllString(s, "request ID") }

var reqIDRe = regexp.MustCompile(`request [0-9a-f]{32}`)
