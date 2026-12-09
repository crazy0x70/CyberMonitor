//go:build windows

package cmdutil

import (
	"context"
	"errors"
	"log"
	"os"
	"os/exec"
	"syscall"
	"time"

	"golang.org/x/sys/windows/svc"
)

func HideWindow(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.HideWindow = true
	if cmd.WaitDelay == 0 {
		cmd.WaitDelay = 500 * time.Millisecond
	}
}

type windowsService struct {
	label       string
	stopTimeout time.Duration
	run         func(context.Context) error
}

func (s *windowsService) Execute(_ []string, r <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.run(ctx) }()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	cp, hint := uint32(0), uint32(s.stopTimeout/time.Millisecond)
	var deadline, tick <-chan time.Time
	for {
		select {
		case req := <-r:
			if req.Cmd == svc.Interrogate {
				status <- req.CurrentStatus
			} else if (req.Cmd == svc.Stop || req.Cmd == svc.Shutdown) && deadline == nil {
				cp = 1
				status <- svc.Status{State: svc.StopPending, CheckPoint: cp, WaitHint: hint}
				cancel()
				deadline = time.After(s.stopTimeout)
				t := time.NewTicker(time.Second)
				defer t.Stop()
				tick = t.C
			}
		case <-tick:
			cp++
			status <- svc.Status{State: svc.StopPending, CheckPoint: cp, WaitHint: hint}
		case <-deadline:
			log.Printf("%s未在 %v 内退出，放弃等待", s.label, s.stopTimeout)
			return false, 0
		case err := <-done:
			if deadline == nil {
				status <- svc.Status{State: svc.StopPending}
			}
			if err != nil && !errors.Is(err, context.Canceled) {
				log.Printf("%s运行失败: %v", s.label, err)
				return deadline == nil, map[bool]uint32{true: 1}[deadline == nil]
			}
			return false, 0
		}
	}
}
func RunWindowsService(name, label string, stopTimeout time.Duration, run func(context.Context) error) (bool, error) {
	if ok, err := svc.IsWindowsService(); err != nil || !ok {
		return false, nil
	}
	_ = os.Setenv("CM_WINDOWS_SERVICE_NAME", name)
	return true, svc.Run(name, &windowsService{label: label, stopTimeout: stopTimeout, run: run})
}
