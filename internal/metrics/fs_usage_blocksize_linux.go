//go:build linux

package metrics

import "syscall"

func statfsBlockSize(stat *syscall.Statfs_t) int64 {
	if stat == nil {
		return 0
	}
	if int64(stat.Frsize) > 0 {
		return int64(stat.Frsize)
	}
	return int64(stat.Bsize)
}
