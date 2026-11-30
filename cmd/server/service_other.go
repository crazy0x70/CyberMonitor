//go:build !windows

package main

import "cyber_monitor/internal/server"

func maybeRunServerAsService(cfg server.Config) (bool, error) {
	return false, nil
}
