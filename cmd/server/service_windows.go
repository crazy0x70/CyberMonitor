//go:build windows

package main

import (
	"context"
	"errors"
	"log"
	"time"

	"cyber_monitor/internal/server"
	"golang.org/x/sys/windows/svc"
)

const gracefulStopTimeout = 20 * time.Second

type serverService struct {
	cfg server.Config
}

func (s *serverService) Execute(args []string, r <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- server.Run(ctx, s.cfg)
	}()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}

	for {
		select {
		case req := <-r:
			switch req.Cmd {
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				cancel()
				select {
				case err := <-done:
					if err != nil && !errors.Is(err, context.Canceled) {
						log.Printf("服务运行失败: %v", err)
					}
				case <-time.After(gracefulStopTimeout):
					log.Printf("服务未在 %v 内退出，放弃等待", gracefulStopTimeout)
				}
				status <- svc.Status{State: svc.Stopped}
				return false, 0
			case svc.Interrogate:
				status <- req.CurrentStatus
			}
		case err := <-done:
			status <- svc.Status{State: svc.StopPending}
			if err != nil && !errors.Is(err, context.Canceled) {
				log.Printf("服务运行失败: %v", err)
			}
			status <- svc.Status{State: svc.Stopped}
			return false, 0
		}
	}
}

func maybeRunServerAsService(cfg server.Config) (bool, error) {
	isService, err := svc.IsWindowsService()
	if err != nil || !isService {
		return false, nil
	}
	return true, svc.Run("CyberMonitorServer", &serverService{cfg: cfg})
}
