package client

import (
	"encoding/json"
	"testing"
)

// TestHookInGrok: the inputs Grok Build 2.0.15 hands a Claude Code plugin hook (recorded, ids trimmed) decode to the
// Claude Code form: the prompt as is, and its read_file / target_file as Read / file_path. Claude Code's own is unchanged.
func TestHookInGrok(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want HookIn
	}{
		{`{"hookEventName":"user_prompt_submit","sessionId":"s1","cwd":"/p","workspaceRoot":"/p","promptId":"x",` +
			`"permissionMode":"default","prompt":"hello","hook_event_name":"UserPromptSubmit","session_id":"s1","permission_mode":"default"}`,
			HookIn{Event: "UserPromptSubmit", SessionID: "s1", Prompt: "hello", Cwd: "/p", PermissionMode: "default"}},
		{`{"hookEventName":"pre_tool_use","sessionId":"s1","cwd":"/p","permissionMode":"bypassPermissions","toolName":"read_file",` +
			`"toolInput":{"target_file":"/p/notes.txt"},"hook_event_name":"PreToolUse","session_id":"s1",` +
			`"permission_mode":"bypassPermissions","tool_name":"read_file","tool_input":{"target_file":"/p/notes.txt"}}`,
			HookIn{Event: "PreToolUse", SessionID: "s1", Cwd: "/p", PermissionMode: "bypassPermissions", ToolName: "Read",
				ToolInput: ReadInput{FilePath: "/p/notes.txt"}}},
		{`{"hook_event_name":"PreToolUse","tool_name":"Read","tool_input":{"file_path":"/p/a.txt"}}`,
			HookIn{Event: "PreToolUse", ToolName: "Read", ToolInput: ReadInput{FilePath: "/p/a.txt"}}},
		{`{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"target_file":"/p/a.txt"}}`,
			HookIn{Event: "PreToolUse", ToolName: "Bash"}},
	} {
		var in HookIn
		if err := json.Unmarshal([]byte(tc.raw), &in); err != nil || in != tc.want {
			t.Errorf("%s:\n got %+v (%v)\nwant %+v", tc.raw, in, err, tc.want)
		}
	}
}
