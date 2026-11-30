//go:build !windows

package cmdutil

import (
	"os/exec"
	"time"
)

const defaultCmdWaitDelay = 500 * time.Millisecond

// HideWindow configures subprocess wait safety on non-Windows platforms.
func HideWindow(cmd *exec.Cmd) {
	if cmd != nil && cmd.WaitDelay == 0 {
		cmd.WaitDelay = defaultCmdWaitDelay
	}
}
