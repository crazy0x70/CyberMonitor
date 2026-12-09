//go:build windows

package main

import "cyber_monitor/internal/cmdutil"

var maybeRunWindowsService = cmdutil.RunWindowsService
