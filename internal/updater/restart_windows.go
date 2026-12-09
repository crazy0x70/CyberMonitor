//go:build windows

package updater

import (
	"cmp"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	winRestartPIDEnv     = "CM_WINDOWS_RESTART_PID"
	winRestartSvcEnv     = "CM_WINDOWS_RESTART_SVC"
	winRestartBackupEnv  = "CM_WINDOWS_RESTART_BACKUP"
	winRestartHasHookEnv = "CM_WINDOWS_RESTART_HAS_HOOK"
	winServiceNameEnv    = "CM_WINDOWS_SERVICE_NAME"
)

func filterWinRestartEnv(extra ...string) []string {
	var env []string
	for _, e := range os.Environ() {
		k, _, ok := strings.Cut(e, "=")
		if !ok || (k != containerVersionEnvKey && k != containerCommitEnvKey && !strings.HasPrefix(k, "CM_WINDOWS_RESTART_")) {
			env = append(env, e)
		}
	}
	return append(env, extra...)
}

func startDetachedWinProcess(exePath string, args, env []string) error {
	cmd := exec.Command(exePath, args...)
	cmd.Env = env
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: windows.CREATE_NEW_PROCESS_GROUP | windows.DETACHED_PROCESS,
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	_ = cmd.Process.Release()
	return nil
}

func RestartSelf() error {
	exePath := rememberedReplacedExecutablePath()
	if exePath == "" {
		var err error
		if exePath, err = resolveExecutablePath(); err != nil {
			return err
		}
	}
	backupPath := cmp.Or(rememberedBackupExecutablePath(), exePath+".backup")
	svcName := strings.TrimSpace(os.Getenv(winServiceNameEnv))
	if isSvc, err := svc.IsWindowsService(); err != nil || !isSvc {
		svcName = ""
	}
	extra := []string{
		winRestartPIDEnv + "=" + strconv.Itoa(os.Getpid()),
		winRestartBackupEnv + "=" + backupPath,
	}
	if hasStopHook() {
		extra = append(extra, winRestartHasHookEnv+"=1")
	}
	if svcName != "" {
		extra = append(extra, winRestartSvcEnv+"="+svcName)
	}
	if err := startDetachedWinProcess(exePath, os.Args[1:], filterWinRestartEnv(extra...)); err != nil {
		return fmt.Errorf("启动 Windows 更新重启助手失败: %w", err)
	}
	if triggerStopHook() {
		return nil
	}
	if svcName == "" {
		os.Exit(0)
	}
	return nil
}

func isWinProcessAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	h, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	res, err := windows.WaitForSingleObject(h, 0)
	return err == nil && res == uint32(windows.WAIT_TIMEOUT)
}

func cleanupWinBackupTargets(exePath string) {
	cleanupTargets := []string{strings.TrimSpace(os.Getenv(winRestartBackupEnv))}
	if exePath != "" {
		cleanupTargets = append(cleanupTargets, exePath+".backup")
		if oldMatches, err := filepath.Glob(exePath + ".old.*"); err == nil {
			cleanupTargets = append(cleanupTargets, oldMatches...)
		}
	}
	for range 10 {
		pending := false
		for _, p := range cleanupTargets {
			if p == "" {
				continue
			}
			if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
				pending = true
			}
		}
		if !pending {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func waitWinProcessExit(pid int, timeoutMs uint32) {
	if pid <= 0 {
		return
	}
	if h, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(pid)); err == nil {
		_, _ = windows.WaitForSingleObject(h, timeoutMs)
		_ = windows.CloseHandle(h)
	}
}

func MaybeRunWindowsRestartHelper() bool {
	pidStr := strings.TrimSpace(os.Getenv(winRestartPIDEnv))
	if pidStr == "" {
		return false
	}
	oldPID, _ := strconv.Atoi(pidStr)
	exePath, _ := resolveExecutablePath()
	svcName := strings.TrimSpace(os.Getenv(winRestartSvcEnv))
	hasHook := strings.TrimSpace(os.Getenv(winRestartHasHookEnv)) == "1"

	if svcName != "" {
		// If a stop hook is registered (e.g. Agent), give the process time to exit gracefully first;
		// if no stop hook is registered (e.g. Server), stop immediately via SCM instead of stalling 30s.
		if hasHook {
			waitWinProcessExit(oldPID, 30_000)
		}
		if !restartWindowsServiceViaSCM(svcName, oldPID, exePath) {
			cleanupWinBackupTargets(exePath)
			cmd := exec.Command("sc.exe", "start", svcName)
			cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
			_ = cmd.Run()
		}
		return true
	}

	waitWinProcessExit(oldPID, 30_000)
	cleanupWinBackupTargets(exePath)
	if exePath != "" {
		_ = startDetachedWinProcess(exePath, os.Args[1:], filterWinRestartEnv())
	}
	return true
}

func restartWindowsServiceViaSCM(name string, oldPID int, exePath string) bool {
	m, err := mgr.Connect()
	if err != nil {
		return false
	}
	defer m.Disconnect()
	s, err := m.OpenService(name)
	if err != nil {
		return false
	}
	defer s.Close()
	if oldPID > 0 && isWinProcessAlive(oldPID) {
		_, _ = s.Control(svc.Stop)
	}
	cleaned := false
	deadline := time.Now().Add(25 * time.Second)
	for time.Now().Before(deadline) {
		st, err := s.Query()
		if err != nil {
			return false
		}
		switch st.State {
		case svc.Running, svc.StartPending:
			if oldPID <= 0 || (!isWinProcessAlive(oldPID) && st.ProcessId != 0 && st.ProcessId != uint32(oldPID)) {
				if !cleaned {
					cleanupWinBackupTargets(exePath)
				}
				return true
			}
		case svc.Stopped:
			waitWinProcessExit(oldPID, 5_000)
			if !cleaned {
				cleanupWinBackupTargets(exePath)
				cleaned = true
			}
			if err := s.Start(); err == nil {
				return true
			}
		}
		time.Sleep(300 * time.Millisecond)
	}
	return false
}
