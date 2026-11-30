package server

import (
	"math"

	"cyber_monitor/internal/metrics"
)

func addUint64Saturating(a, b uint64) uint64 {
	if math.MaxUint64-a < b {
		return math.MaxUint64
	}
	return a + b
}

// nodeDiskUsage 返回节点的磁盘总用量（Σused / Σtotal，包含本地磁盘与挂载的云盘/网络盘）。
// 使用饱和加法防止多个超大虚拟配额云盘累加溢出 uint64；total == 0 时 ok=false。
func nodeDiskUsage(disks []metrics.DiskPartition) (used, total uint64, pct float64, ok bool) {
	for _, d := range disks {
		used = addUint64Saturating(used, d.Used)
		total = addUint64Saturating(total, d.Total)
	}
	if total == 0 {
		return 0, 0, 0, false
	}
	if used >= total {
		return used, total, 100, true
	}
	pct = float64(used) / float64(total) * 100
	if pct < 0 {
		pct = 0
	} else if pct > 100 {
		pct = 100
	}
	return used, total, pct, true
}
