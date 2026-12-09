package client

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// codexIn is the UserPromptSubmit input Codex 0.173 wrote to a hook (captured; ids shortened).
const codexIn = `{"session_id":"01a258b2","turn_id":"01a258b2-b375","transcript_path":"/x/rollout.jsonl","cwd":"/w",` +
	`"hook_event_name":"UserPromptSubmit","model":"gpt-6.2-sol","permission_mode":"bypassPermissions","prompt":"my SSN is 078-05-1120"}`

// TestCodexHook: Codex's input is read as the prompt hook's (and known as Codex's, Claude Code's is not); the shared
// core blocks with the same text, and the same prompt sent again unchanged goes through. In Codex's words the
// answer drops suppressOriginalPrompt and names the terminal command instead of a /underseal:* command.
func TestCodexHook(t *testing.T) {
	var in HookIn
	if err := json.Unmarshal([]byte(codexIn), &in); err != nil || !in.Codex() || in.Event != "UserPromptSubmit" ||
		in.Prompt != "my SSN is 078-05-1120" || in.SessionID != "01a258b2" {
		t.Fatalf("codex input: %+v %v", in, err)
	}
	var cc HookIn
	json.Unmarshal([]byte(`{"session_id":"s","hook_event_name":"UserPromptSubmit","prompt":"p","cwd":"/w"}`), &cc)
	if cc.Codex() {
		t.Fatal("Claude Code input taken for Codex's")
	}
	_, c := ready(t)
	now := time.Now()
	hookNow = func() time.Time { return now }
	t.Cleanup(func() { hookNow = time.Now })
	out := ForCodex(c.Hook(context.Background(), in))
	b, _ := json.Marshal(out)
	if want := `{"decision":"block","reason":"Underseal blocked this: sensitive data in your prompt (category 0). Edit it, or send it again unchanged to send anyway."}`; string(b) != want {
		t.Fatalf("block: %s", b)
	}
	now = now.Add(time.Minute)
	if out := ForCodex(c.Hook(context.Background(), in)); out.Decision != "" {
		t.Fatalf("sent again unchanged: %+v", out)
	}

	t.Setenv("PLUGIN_ROOT", "/p")
	got := ForCodex(HookOut{SystemMessage: NotSetUpNotice})
	if want := `Underseal isn't set up yet. In a terminal, run "/p/server/underseal" setup.`; got.SystemMessage != want {
		t.Fatalf("notice: %q", got.SystemMessage)
	}
	_, fix := FailReason(ErrNotSignedIn)
	got = ForCodex(HookFailed(in, "x", fix))
	if got.Decision != "block" || strings.Contains(got.Reason, "/underseal:") || !strings.Contains(got.Reason, `in a terminal, run "/p/server/underseal" setup`) {
		t.Fatalf("failure: %+v", got)
	}
	read := denyRead("Underseal couldn't check it. Type /underseal:status.", "Not read.")
	if got := ForCodex(read); got.HookSpecificOutput == nil || got.HookSpecificOutput.PermissionDecision != "deny" ||
		strings.Contains(got.HookSpecificOutput.PermissionDecisionReason, "/underseal:") || read.HookSpecificOutput.PermissionDecisionReason != "Underseal couldn't check it. Type /underseal:status." {
		t.Fatalf("PreToolUse: %+v (original %+v)", got.HookSpecificOutput, read.HookSpecificOutput)
	}
}
