//go:build windows

package client

import (
	"os/exec"
	"syscall"
)

// detach starts cmd without a console and in its own process group, so it outlives the hook or MCP server that
// started it.
func detach(cmd *exec.Cmd) {
	const detachedProcess, newGroup, noWindow = 0x00000008, 0x00000200, 0x08000000
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: detachedProcess | newGroup | noWindow, HideWindow: true}
}
