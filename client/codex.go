package client

// The block hook in the OpenAI Codex CLI and app. Codex installs this same plugin (it
// reads the repo's .claude-plugin/marketplace.json and the plugin's hooks/hooks.json) and runs the same
// `underseal hook` on UserPromptSubmit with Claude Code's input fields plus turn_id, and it honours the same answer
// (decision "block" + reason, systemMessage). So the hook core is shared as is, and only the answer's words change:
// Codex has no /underseal:* commands, so the fixes name the terminal command instead, and the Claude Code only
// suppressOriginalPrompt is left out.

import (
	"os"
	"path/filepath"
	"regexp"
)

// Codex: whether the hook input came from Codex (its input carries turn_id; Claude Code's has none).
func (in HookIn) Codex() bool { return in.TurnID != "" }

var (
	typeCmd  = regexp.MustCompile(`\b([Tt])ype /underseal:([a-z]+)`)
	slashCmd = regexp.MustCompile(`/underseal:([a-z]+)`)
)

// ForCodex is out in Codex's words: each "type /underseal:<cmd>" becomes "in a terminal, run "<bin>" <cmd>" (bin
// the plugin's launcher, CodexBin), and a UserPromptSubmit answer drops HookSpecificOutput (suppressOriginalPrompt
// is Claude Code's). Blocks stay blocks and notices stay notices.
func ForCodex(out HookOut) HookOut {
	bin := `"` + CodexBin() + `"`
	words := func(s string) string {
		s = typeCmd.ReplaceAllStringFunc(s, func(m string) string {
			p := typeCmd.FindStringSubmatch(m)
			in := "in"
			if p[1] == "T" {
				in = "In"
			}
			return in + " a terminal, run " + bin + " " + p[2]
		})
		return slashCmd.ReplaceAllString(s, bin+" $1")
	}
	out.Reason, out.SystemMessage = words(out.Reason), words(out.SystemMessage)
	if h := out.HookSpecificOutput; h != nil {
		if h.HookEventName != "PreToolUse" {
			out.HookSpecificOutput = nil
		} else {
			c := *h
			c.PermissionDecisionReason = words(c.PermissionDecisionReason)
			out.HookSpecificOutput = &c
		}
	}
	return out
}

// CodexBin is the command a person runs in a terminal for setup / status / verify: the plugin's launcher
// ($PLUGIN_ROOT/server/underseal, Codex sets PLUGIN_ROOT for plugin hooks), else this binary, else "underseal".
func CodexBin() string {
	if r := os.Getenv("PLUGIN_ROOT"); r != "" {
		return filepath.Join(r, "server", "underseal")
	}
	if p, err := os.Executable(); err == nil {
		return p
	}
	return "underseal"
}
