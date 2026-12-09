//go:build !windows

package metrics

import (
	"fmt"
	"syscall"
)

var statFilesystemUsage = func(path string) (filesystemUsage, error) {
	var stat syscall.Statfs_t
	if err := syscall.Statfs(path, &stat); err != nil {
		return filesystemUsage{}, err
	}
	return computeFilesystemUsage(stat.Blocks, stat.Bfree, statfsBlockSize(&stat))
}

func computeFilesystemUsage(blocks, bfree uint64, bsize int64) (filesystemUsage, error) {
	if bsize <= 0 {
		return filesystemUsage{}, fmt.Errorf("invalid filesystem block size: %d", bsize)
	}
	unit := uint64(bsize)
	total, used, free := mulUint64Saturating(blocks, unit), mulUint64Saturating(diffUint64(blocks, bfree), unit), mulUint64Saturating(bfree, unit)
	return filesystemUsage{Total: total, Used: used, Free: free, UsedPercent: percentOf(used, total)}, nil
}
