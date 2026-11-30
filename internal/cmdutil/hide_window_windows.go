//go:build windows

package cmdutil

import (
	"os/exec"
	"syscall"
	"time"
)

const defaultCmdWaitDelay = 500 * time.Millisecond

// HideWindow hides the console window for subprocesses spawned on Windows
// and configures a bounded WaitDelay so cancelled commands with inherited pipes do not hang.
func HideWindow(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.HideWindow = true
	if cmd.WaitDelay == 0 {
		cmd.WaitDelay = defaultCmdWaitDelay
	}
}
