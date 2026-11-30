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

const gracefulStopTimeout = 30 * time.Second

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
				var checkPoint uint32 = 1
				waitHintMs := uint32(gracefulStopTimeout / time.Millisecond)
				status <- svc.Status{
					State:      svc.StopPending,
					CheckPoint: checkPoint,
					WaitHint:   waitHintMs,
				}
				cancel()
				deadline := time.NewTimer(gracefulStopTimeout)
				ticker := time.NewTicker(time.Second)
				waitDone := false
				for !waitDone {
					select {
					case err := <-done:
						if err != nil && !errors.Is(err, context.Canceled) {
							log.Printf("服务运行失败: %v", err)
						}
						waitDone = true
					case <-ticker.C:
						checkPoint++
						status <- svc.Status{
							State:      svc.StopPending,
							CheckPoint: checkPoint,
							WaitHint:   waitHintMs,
						}
					case <-deadline.C:
						log.Printf("服务未在 %v 内退出，放弃等待", gracefulStopTimeout)
						waitDone = true
					}
				}
				ticker.Stop()
				deadline.Stop()
				return false, 0
			case svc.Interrogate:
				status <- req.CurrentStatus
			}
		case err := <-done:
			status <- svc.Status{State: svc.StopPending}
			if err != nil && !errors.Is(err, context.Canceled) && ctx.Err() == nil {
				log.Printf("服务运行失败: %v", err)
				return true, 1
			}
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
