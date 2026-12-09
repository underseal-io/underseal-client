//go:build !windows

package client

import (
	"os/exec"
	"syscall"
)

// detach makes cmd its own session, so it outlives the hook or MCP server that started it.
func detach(cmd *exec.Cmd) { cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true} }
