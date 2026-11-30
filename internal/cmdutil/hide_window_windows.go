//go:build windows

package cmdutil

import (
	"os/exec"
	"syscall"
)

// HideWindow hides the console window for subprocesses spawned on Windows.
func HideWindow(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.HideWindow = true
}
