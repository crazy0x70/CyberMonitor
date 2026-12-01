//go:build !windows

package cmdutil

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
	"time"
)

const defaultCmdWaitDelay = 500 * time.Millisecond

// HideWindow configures subprocess process-group isolation and wait safety
// on non-Windows platforms so timed-out or cancelled commands kill their
// entire process group and reap cleanly without hanging or leaking children.
func HideWindow(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setpgid = true
	// Only override Cancel when CommandContext created the command (Cancel != nil);
	// setting Cancel without a context causes exec.Cmd.Start to fail.
	if cmd.Cancel != nil {
		cmd.Cancel = func() error {
			if cmd.Process == nil || cmd.Process.Pid <= 0 {
				return nil
			}
			err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			if errors.Is(err, syscall.ESRCH) {
				return os.ErrProcessDone
			}
			if err != nil {
				return cmd.Process.Kill()
			}
			return nil
		}
	}
	if cmd.WaitDelay == 0 {
		cmd.WaitDelay = defaultCmdWaitDelay
	}
}
