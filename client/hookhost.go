package client

// Other hosts of the same hook. xAI Grok Build reads Claude Code plugins and hook files and hands each hook the Claude
// Code input (hook_event_name, session_id, prompt, cwd, tool_name, tool_input, next to its own camelCase copies), and
// it honours the Claude Code answers (decision "block", hookSpecificOutput permissionDecision "deny"). One field
// differs: its PreToolUse for the Read matcher names Grok's own tool, tool_name "read_file" with tool_input
// {"target_file": path}. HookIn's decoding maps that to Claude Code's Read, so the one hook core serves both.

import "encoding/json"

// grokRead is Grok Build's file read tool, matched by a Claude Code "Read" matcher.
const grokRead = "read_file"

// UnmarshalJSON decodes a hook input from Claude Code or Grok Build into the Claude Code form.
func (in *HookIn) UnmarshalJSON(b []byte) error {
	type plain HookIn
	if err := json.Unmarshal(b, (*plain)(in)); err != nil {
		return err
	}
	if in.ToolName != grokRead {
		return nil
	}
	var g struct {
		Input struct {
			TargetFile string `json:"target_file"`
		} `json:"tool_input"`
	}
	if err := json.Unmarshal(b, &g); err != nil {
		return err
	}
	in.ToolName = "Read"
	if in.ToolInput.FilePath == "" {
		in.ToolInput.FilePath = g.Input.TargetFile
	}
	return nil
}
