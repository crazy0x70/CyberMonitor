//go:build !windows

package metrics

import (
	"context"

	"github.com/shirou/gopsutil/v4/disk"
)

func isWindowsSkippedPartition(string) bool                              { return false }
func scanWindowsLogicalDrives(context.Context) []windowsLogicalDriveInfo { return nil }
func listLocalPartitions(map[string]struct{}) ([]disk.PartitionStat, error) {
	return disk.Partitions(false)
}
func readLocalDiskIOCounters(map[string]struct{}) (map[string]disk.IOCountersStat, error) {
	return disk.IOCounters()
}
