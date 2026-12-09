//go:build !windows && !linux

package metrics

import "syscall"

func statfsBlockSize(stat *syscall.Statfs_t) int64 {
	if stat == nil {
		return 0
	}
	return int64(stat.Bsize)
}
