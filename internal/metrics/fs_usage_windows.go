//go:build windows

package metrics

import (
	"strings"

	"golang.org/x/sys/windows"
)

var statFilesystemUsage = func(path string) (filesystemUsage, error) {
	target := strings.TrimSpace(path)
	if len(target) == 2 && target[1] == ':' {
		target += `\`
	}
	targetPtr, err := windows.UTF16PtrFromString(target)
	if err != nil {
		return filesystemUsage{}, err
	}
	var freeAvail, total, free uint64
	if err := windows.GetDiskFreeSpaceEx(targetPtr, &freeAvail, &total, &free); err != nil {
		return filesystemUsage{}, err
	}
	free = min(free, total)
	used := total - free
	return filesystemUsage{Total: total, Used: used, Free: free, UsedPercent: percentOf(used, total)}, nil
}
