//go:build !windows

package updater

import (
	"os"
	"strings"
	"syscall"
)

func MaybeRunWindowsRestartHelper() bool { return false }

func RestartSelf() error {
	exePath := rememberedReplacedExecutablePath()
	if exePath == "" {
		var err error
		if exePath, err = resolveExecutablePath(); err != nil {
			return err
		}
	}
	var env []string
	for _, e := range os.Environ() {
		if k, _, ok := strings.Cut(e, "="); !ok || (k != containerVersionEnvKey && k != containerCommitEnvKey && !strings.HasPrefix(k, "CM_WINDOWS_RESTART_")) {
			env = append(env, e)
		}
	}
	return syscall.Exec(exePath, append([]string{exePath}, os.Args[1:]...), env)
}
