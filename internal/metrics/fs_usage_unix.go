//go:build !windows

package metrics

import (
	"fmt"
	"syscall"
)

var statFilesystemUsage = defaultStatFilesystemUsage

func defaultStatFilesystemUsage(path string) (filesystemUsage, error) {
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
	var usedBlocks uint64
	if blocks > bfree {
		usedBlocks = blocks - bfree
	}
	total := mulUint64Saturating(blocks, unit)
	used := mulUint64Saturating(usedBlocks, unit)
	free := mulUint64Saturating(bfree, unit)
	return filesystemUsage{
		Total:       total,
		Used:        used,
		Free:        free,
		UsedPercent: percentOf(used, total),
	}, nil
}
