package metrics

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"cyber_monitor/internal/cmdutil"

	"github.com/shirou/gopsutil/v4/disk"
)

const (
	maxDiskDevices        = 64
	smartctlDeviceTimeout = 4 * time.Second
	darwinDiskCmdTimeout  = 4 * time.Second
	windowsDiskCmdTimeout = 5 * time.Second
	freebsdDiskCmdTimeout = 4 * time.Second
	nvmeDataUnitBytes     = 512000
	defaultLogicalBlkSize = 512
)

var (
	lookupSmartctlPath = defaultLookupSmartctlPath
	runSmartctlJSON    = defaultRunSmartctlJSON
)

func sanitizeDiskDevices(devices *[]DiskDevice) {
	if devices == nil || len(*devices) == 0 {
		return
	}
	list := *devices
	if len(list) > maxDiskDevices {
		list = list[:maxDiskDevices]
	}
	for i := range list {
		list[i].Name = cleanDiskText(list[i].Name, 64)
		list[i].Model = cleanDiskText(list[i].Model, 160)
		list[i].Type = cleanDiskText(list[i].Type, 32)
		list[i].UsedPercent = clampPercent(list[i].UsedPercent)
		list[i].ReadBytesPerSec = finiteNonNegative(list[i].ReadBytesPerSec)
		list[i].WriteBytesPerSec = finiteNonNegative(list[i].WriteBytesPerSec)
	}
	*devices = list
}

func cleanDiskText(raw string, maxLen int) string {
	value := strings.Join(strings.Fields(strings.TrimSpace(raw)), " ")
	if maxLen > 0 {
		runes := []rune(value)
		if len(runes) > maxLen {
			value = string(runes[:maxLen])
		}
	}
	return value
}

func (c *Collector) recordPerDiskIORates(now time.Time, counters map[string]disk.IOCountersStat) {
	if len(counters) == 0 {
		return
	}
	c.diskIOMu.Lock()
	defer c.diskIOMu.Unlock()

	if !c.prevPerDiskIOTime.IsZero() && len(c.prevPerDiskIO) > 0 {
		delta := now.Sub(c.prevPerDiskIOTime).Seconds()
		if delta > 0 {
			rates := make(map[string][2]float64, len(counters))
			for name, cur := range counters {
				prev, ok := c.prevPerDiskIO[name]
				if !ok {
					continue
				}
				readRate := float64(diffUint64(cur.ReadBytes, prev.ReadBytes)) / delta
				writeRate := float64(diffUint64(cur.WriteBytes, prev.WriteBytes)) / delta
				rates[name] = [2]float64{finiteNonNegative(readRate), finiteNonNegative(writeRate)}
			}
			c.perDiskRates = rates
		}
	}

	copied := make(map[string]disk.IOCountersStat, len(counters))
	for k, v := range counters {
		copied[k] = v
	}
	c.prevPerDiskIO = copied
	c.prevPerDiskIOTime = now
}

func (c *Collector) snapshotPerDiskIORates() map[string][2]float64 {
	c.diskIOMu.Lock()
	defer c.diskIOMu.Unlock()
	if len(c.perDiskRates) == 0 {
		return nil
	}
	copied := make(map[string][2]float64, len(c.perDiskRates))
	for k, v := range c.perDiskRates {
		copied[k] = v
	}
	return copied
}

// CollectDiskDetails 采集物理硬盘列表与系统盘优先解析出的主磁盘类型。
// 该方法设计为可在后台协程异步调用，不与 Collect() 共享无锁可变状态。
func (c *Collector) CollectDiskDetails(ctx context.Context) ([]DiskDevice, string) {
	if ctx == nil {
		ctx = context.Background()
	}
	diskCounters, _ := disk.IOCounters()
	perDiskRates := c.snapshotPerDiskIORates()
	smartctlPath := lookupSmartctlPath()

	var devices []DiskDevice
	switch runtime.GOOS {
	case "linux":
		partitions := c.collectDiskUsageIsolated()
		devices = enumerateLinuxDiskDevices(ctx, c.hostRoot, partitions, diskCounters, perDiskRates, smartctlPath)
		devices = append(devices, collectMountedRemoteDiskDevices(ctx, c.hostRoot)...)
	case "darwin":
		partitions := c.collectDiskUsageIsolated()
		devices = collectDarwinDiskDevices(ctx, partitions, diskCounters, perDiskRates, smartctlPath)
		devices = append(devices, collectMountedRemoteDiskDevices(ctx, "")...)
	case "windows":
		devices = collectWindowsDiskDevices(ctx, diskCounters, perDiskRates, smartctlPath)
	case "freebsd":
		partitions := c.collectDiskUsageIsolated()
		devices = collectFreeBSDDiskDevices(ctx, partitions, diskCounters, perDiskRates, smartctlPath)
		devices = append(devices, collectMountedRemoteDiskDevices(ctx, "")...)
	}

	sortDiskDevices(devices)
	sanitizeDiskDevices(&devices)

	primaryType := resolvePrimaryDiskType(devices)
	if primaryType != "" {
		c.setStaticDiskType(primaryType)
	}
	return devices, primaryType
}

// collectDiskUsageIsolated 在不触碰 Collector 主循环缓存的前提下独立读取当前挂载分区用量。
func (c *Collector) collectDiskUsageIsolated() []DiskPartition {
	mountDirCache := make(map[string]bool)
	blockTotalCache := make(map[string]uint64)

	hostRoot := strings.TrimSpace(c.hostRoot)
	if hostRoot != "" && isDir(hostRoot) {
		if mounts, err := readHostMounts(hostRoot); err == nil && len(mounts) > 0 {
			candidates := make([]mountCandidate, 0, len(mounts))
			for _, mount := range mounts {
				candidates = append(candidates, mountCandidate{
					Device:     mount.Device,
					Mountpoint: mount.Mountpoint,
					Fstype:     mount.Fstype,
					StatPath:   resolveHostMountPath(hostRoot, mount.Mountpoint),
					ReadOnly:   mount.ReadOnly,
				})
			}
			if usage := collectPartitionUsageCached(candidates, hostRoot, mountDirCache, blockTotalCache); len(usage) > 0 {
				return usage
			}
		}
	}

	partitions, err := disk.Partitions(false)
	if err != nil || len(partitions) == 0 {
		return nil
	}
	candidates := make([]mountCandidate, 0, len(partitions))
	for _, p := range partitions {
		readOnly := false
		for _, opt := range p.Opts {
			if strings.TrimSpace(opt) == "ro" {
				readOnly = true
				break
			}
		}
		candidates = append(candidates, mountCandidate{
			Device:     p.Device,
			Mountpoint: p.Mountpoint,
			Fstype:     p.Fstype,
			StatPath:   p.Mountpoint,
			ReadOnly:   readOnly,
		})
	}
	return collectPartitionUsageCached(candidates, hostRoot, mountDirCache, blockTotalCache)
}

func isMountedRemoteDiskType(diskType string) bool {
	switch strings.ToLower(strings.TrimSpace(diskType)) {
	case "cloud", "network", "fuse":
		return true
	default:
		return false
	}
}

func sortDiskDevices(devices []DiskDevice) {
	sort.SliceStable(devices, func(i, j int) bool {
		if devices[i].System != devices[j].System {
			return devices[i].System
		}
		iRemote := isMountedRemoteDiskType(devices[i].Type)
		jRemote := isMountedRemoteDiskType(devices[j].Type)
		if iRemote != jRemote {
			return !iRemote
		}
		return devices[i].Name < devices[j].Name
	})
}

func resolvePrimaryDiskType(devices []DiskDevice) string {
	var systemTypes []string
	var allTypes []string
	for _, dev := range devices {
		diskType := normalizeDiskMediaType(dev.Type)
		if diskType == "" {
			continue
		}
		allTypes = append(allTypes, diskType)
		if dev.System {
			systemTypes = append(systemTypes, diskType)
		}
	}
	if bestSystem := pickHighestDiskType(systemTypes); bestSystem != "" {
		return bestSystem
	}
	return pickHighestDiskType(allTypes)
}

func pickHighestDiskType(types []string) string {
	hasNVMe := false
	hasSSD := false
	hasHDD := false
	for _, t := range types {
		switch normalizeDiskMediaType(t) {
		case "NVMe":
			hasNVMe = true
		case "SSD":
			hasSSD = true
		case "HDD":
			hasHDD = true
		}
	}
	if hasNVMe {
		return "NVMe"
	}
	if hasSSD {
		return "SSD"
	}
	if hasHDD {
		return "HDD"
	}
	return ""
}

func normalizeDiskMediaType(raw string) string {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "NVME":
		return "NVMe"
	case "SSD":
		return "SSD"
	case "HDD":
		return "HDD"
	default:
		return ""
	}
}

// ---------- smartctl 解析与增强 ----------

type smartctlInfo struct {
	Model        string
	Type         string
	Capacity     uint64
	PowerOnHours *uint64
	ReadBytes    *uint64
	WriteBytes   *uint64
}

type smartctlJSONPayload struct {
	Device struct {
		Type     string `json:"type"`
		Protocol string `json:"protocol"`
	} `json:"device"`
	ModelName        string `json:"model_name"`
	SCSIModelName    string `json:"scsi_model_name"`
	LogicalBlockSize uint64 `json:"logical_block_size"`
	UserCapacity     struct {
		Bytes uint64 `json:"bytes"`
	} `json:"user_capacity"`
	NVMeTotalCapacity uint64 `json:"nvme_total_capacity"`
	RotationRate      *int   `json:"rotation_rate"`
	PowerOnTime       *struct {
		Hours *uint64 `json:"hours"`
	} `json:"power_on_time"`
	NVMeSmartLog *struct {
		PowerOnHours     *uint64 `json:"power_on_hours"`
		DataUnitsRead    *uint64 `json:"data_units_read"`
		DataUnitsWritten *uint64 `json:"data_units_written"`
	} `json:"nvme_smart_health_information_log"`
	ATASmartAttributes *struct {
		Table []struct {
			ID   int    `json:"id"`
			Name string `json:"name"`
			Raw  struct {
				Value  uint64 `json:"value"`
				String string `json:"string"`
			} `json:"raw"`
		} `json:"table"`
	} `json:"ata_smart_attributes"`
}

func defaultLookupSmartctlPath() string {
	if path, err := exec.LookPath("smartctl"); err == nil && path != "" {
		return path
	}
	var candidates []string
	if runtime.GOOS == "windows" {
		candidates = []string{
			`C:\Program Files\smartmontools\bin\smartctl.exe`,
			`C:\Program Files (x86)\smartmontools\bin\smartctl.exe`,
		}
	} else {
		candidates = []string{
			"/usr/sbin/smartctl",
			"/sbin/smartctl",
			"/usr/local/sbin/smartctl",
			"/usr/local/bin/smartctl",
			"/opt/homebrew/sbin/smartctl",
			"/opt/homebrew/bin/smartctl",
		}
	}
	for _, candidate := range candidates {
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			return candidate
		}
	}
	return ""
}

func defaultRunSmartctlJSON(ctx context.Context, smartctlPath, devPath string) ([]byte, error) {
	if smartctlPath == "" || devPath == "" {
		return nil, os.ErrNotExist
	}
	cmdCtx, cancel := context.WithTimeout(ctx, smartctlDeviceTimeout)
	defer cancel()
	cmd := exec.CommandContext(cmdCtx, smartctlPath, "--json=c", "-n", "standby", "-a", devPath)
	cmdutil.HideWindow(cmd)
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	err := cmd.Run()
	if cmdCtx.Err() != nil {
		return nil, cmdCtx.Err()
	}
	return stdout.Bytes(), err
}

func enrichDiskWithSmartctl(ctx context.Context, smartctlPath, devPath string, dev *DiskDevice) {
	if smartctlPath == "" || devPath == "" || dev == nil {
		return
	}
	if ctx != nil && ctx.Err() != nil {
		return
	}
	// smartctl 使用位掩码退出码，即使返回非 0 退出码也经常会输出完整的 JSON。
	raw, _ := runSmartctlJSON(ctx, smartctlPath, devPath)
	if len(bytes.TrimSpace(raw)) == 0 {
		return
	}
	info, ok := parseSmartctlJSON(raw)
	if !ok {
		return
	}
	applySmartctlInfo(dev, info)
}

func parseSmartctlJSON(raw []byte) (smartctlInfo, bool) {
	var payload smartctlJSONPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return smartctlInfo{}, false
	}

	var info smartctlInfo
	info.Model = cleanDiskText(payload.ModelName, 160)
	if info.Model == "" {
		info.Model = cleanDiskText(payload.SCSIModelName, 160)
	}
	if payload.UserCapacity.Bytes > 0 {
		info.Capacity = payload.UserCapacity.Bytes
	} else if payload.NVMeTotalCapacity > 0 {
		info.Capacity = payload.NVMeTotalCapacity
	}

	isNVMe := strings.Contains(strings.ToLower(payload.Device.Protocol), "nvme") ||
		strings.Contains(strings.ToLower(payload.Device.Type), "nvme") ||
		payload.NVMeSmartLog != nil ||
		payload.NVMeTotalCapacity > 0

	if isNVMe {
		info.Type = "NVMe"
	} else if payload.RotationRate != nil {
		if *payload.RotationRate > 0 {
			info.Type = "HDD"
		} else {
			info.Type = "SSD"
		}
	}

	if payload.PowerOnTime != nil && payload.PowerOnTime.Hours != nil {
		v := *payload.PowerOnTime.Hours
		info.PowerOnHours = &v
	} else if payload.NVMeSmartLog != nil && payload.NVMeSmartLog.PowerOnHours != nil {
		v := *payload.NVMeSmartLog.PowerOnHours
		info.PowerOnHours = &v
	}

	if payload.NVMeSmartLog != nil {
		if payload.NVMeSmartLog.DataUnitsRead != nil {
			v := mulUint64Saturating(*payload.NVMeSmartLog.DataUnitsRead, nvmeDataUnitBytes)
			info.ReadBytes = &v
		}
		if payload.NVMeSmartLog.DataUnitsWritten != nil {
			v := mulUint64Saturating(*payload.NVMeSmartLog.DataUnitsWritten, nvmeDataUnitBytes)
			info.WriteBytes = &v
		}
	}

	if payload.ATASmartAttributes != nil {
		blockSize := payload.LogicalBlockSize
		if blockSize == 0 {
			blockSize = defaultLogicalBlkSize
		}
		for _, attr := range payload.ATASmartAttributes.Table {
			switch attr.ID {
			case 9:
				if info.PowerOnHours == nil {
					if hours, ok := parseATAPowerOnHours(attr.Raw.Value, attr.Raw.String); ok {
						info.PowerOnHours = &hours
					}
				}
			case 241:
				if info.WriteBytes == nil {
					v := mulUint64Saturating(attr.Raw.Value, blockSize)
					info.WriteBytes = &v
				}
			case 242:
				if info.ReadBytes == nil {
					v := mulUint64Saturating(attr.Raw.Value, blockSize)
					info.ReadBytes = &v
				}
			}
		}
	}

	return info, true
}

func applySmartctlInfo(dev *DiskDevice, info smartctlInfo) {
	if dev == nil {
		return
	}
	if info.Model != "" {
		dev.Model = info.Model
	}
	if dev.Total == 0 && info.Capacity > 0 {
		dev.Total = info.Capacity
	}
	if info.Type != "" && (dev.Type != "NVMe" || info.Type == "NVMe") {
		dev.Type = info.Type
	}
	if info.PowerOnHours != nil {
		v := *info.PowerOnHours
		dev.PowerOnHours = &v
	}
	if info.ReadBytes != nil {
		v := *info.ReadBytes
		dev.ReadBytes = &v
	}
	if info.WriteBytes != nil {
		v := *info.WriteBytes
		dev.WriteBytes = &v
	}
}

func parseATAPowerOnHours(rawVal uint64, rawStr string) (uint64, bool) {
	// 部分厂商会在高字节编码分钟/秒数导致 raw.value 极大；优先取 raw.string 开头整数。
	if trimmed := strings.TrimSpace(rawStr); trimmed != "" {
		i := 0
		for i < len(trimmed) && trimmed[i] >= '0' && trimmed[i] <= '9' {
			i++
		}
		if i > 0 {
			if parsed, err := strconv.ParseUint(trimmed[:i], 10, 64); err == nil {
				return parsed, true
			}
		}
	}
	return rawVal, true
}

func mulUint64Saturating(a, b uint64) uint64 {
	if a == 0 || b == 0 {
		return 0
	}
	if a > math.MaxUint64/b {
		return math.MaxUint64
	}
	return a * b
}

func applyDiskIOCountersFallback(
	dev *DiskDevice,
	counterKeys []string,
	counters map[string]disk.IOCountersStat,
	rates map[string][2]float64,
) {
	if dev == nil || len(counterKeys) == 0 {
		return
	}
	if len(counters) > 0 && (dev.ReadBytes == nil || dev.WriteBytes == nil) {
		var readSum, writeSum uint64
		matched := false
		seen := make(map[string]struct{}, len(counterKeys))
		for _, key := range counterKeys {
			if key == "" {
				continue
			}
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
			if stat, ok := counters[key]; ok {
				readSum += stat.ReadBytes
				writeSum += stat.WriteBytes
				matched = true
			}
		}
		if matched {
			if dev.ReadBytes == nil {
				v := readSum
				dev.ReadBytes = &v
			}
			if dev.WriteBytes == nil {
				v := writeSum
				dev.WriteBytes = &v
			}
		}
	}
	if len(rates) > 0 {
		var readRate, writeRate float64
		seen := make(map[string]struct{}, len(counterKeys))
		for _, key := range counterKeys {
			if key == "" {
				continue
			}
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
			if rate, ok := rates[key]; ok {
				readRate += rate[0]
				writeRate += rate[1]
			}
		}
		dev.ReadBytesPerSec = finiteNonNegative(readRate)
		dev.WriteBytesPerSec = finiteNonNegative(writeRate)
	}
}

// ---------- Linux ----------

func isIgnoredLinuxBlockDevice(name string) bool {
	name = strings.TrimSpace(name)
	if name == "" {
		return true
	}
	for _, prefix := range []string{"loop", "ram", "zram", "dm-", "md", "sr", "fd", "nbd"} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

func listLinuxPhysicalBlockSet(hostRoot string) map[string]struct{} {
	entries, err := os.ReadDir(hostSysPath(hostRoot, "block"))
	if err != nil {
		return nil
	}
	set := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		name := strings.TrimSpace(entry.Name())
		if isIgnoredLinuxBlockDevice(name) {
			continue
		}
		set[name] = struct{}{}
	}
	return set
}

func linuxBlockDiskType(hostRoot, block string) string {
	block = strings.TrimSpace(block)
	if block == "" || isIgnoredLinuxBlockDevice(block) {
		return ""
	}
	if strings.HasPrefix(block, "nvme") {
		return "NVMe"
	}
	rotational, ok := readRotational(hostRoot, block)
	if !ok {
		return ""
	}
	if rotational == 0 {
		return "SSD"
	}
	return "HDD"
}

func readLinuxBlockSizeBytes(hostRoot, block string) (uint64, bool) {
	data, err := os.ReadFile(hostSysPath(hostRoot, "block", block, "size"))
	if err != nil {
		return 0, false
	}
	sectors, err := strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64)
	if err != nil {
		return 0, false
	}
	return sectors * 512, true
}

func readLinuxBlockModel(hostRoot, block string) string {
	for _, rel := range [][]string{
		{"block", block, "device", "model"},
		{"block", block, "device", "name"},
	} {
		data, err := os.ReadFile(hostSysPath(hostRoot, rel...))
		if err == nil {
			if model := cleanDiskText(string(data), 160); model != "" {
				return model
			}
		}
	}
	return ""
}

func readLinuxBlockSlaves(hostRoot, block string) []string {
	block = strings.TrimSpace(block)
	if block == "" {
		return nil
	}
	for _, dir := range []string{
		hostSysPath(hostRoot, "class", "block", block, "slaves"),
		hostSysPath(hostRoot, "block", block, "slaves"),
	} {
		entries, err := os.ReadDir(dir)
		if err != nil || len(entries) == 0 {
			continue
		}
		slaves := make([]string, 0, len(entries))
		for _, entry := range entries {
			if name := strings.TrimSpace(entry.Name()); name != "" {
				slaves = append(slaves, name)
			}
		}
		return slaves
	}
	return nil
}

func resolveLinuxDMNameToBlock(hostRoot, dmName string) string {
	dmName = strings.TrimSpace(dmName)
	if dmName == "" {
		return ""
	}
	entries, err := os.ReadDir(hostSysPath(hostRoot, "block"))
	if err != nil {
		return ""
	}
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, "dm-") {
			continue
		}
		raw, err := os.ReadFile(hostSysPath(hostRoot, "block", name, "dm", "name"))
		if err == nil && strings.TrimSpace(string(raw)) == dmName {
			return name
		}
	}
	return ""
}

func resolveLinuxDeviceToBlockName(device, hostRoot string) string {
	dev := strings.TrimSpace(device)
	if !strings.HasPrefix(dev, "/dev/") {
		return ""
	}

	// 先尝试在对应根目录解析设备符号链接（支持 /dev/mapper/*、/dev/disk/by-uuid/*）。
	root := strings.TrimSpace(hostRoot)
	candidatePath := dev
	if root != "" {
		candidatePath = filepath.Join(root, strings.TrimPrefix(dev, "/"))
	}
	if resolved, err := filepath.EvalSymlinks(candidatePath); err == nil && resolved != "" {
		if base := filepath.Base(resolved); base != "" && base != "." && base != "/" {
			return base
		}
	}

	// 容器未挂载 /dev 时，回退通过 /sys/block/dm-*/dm/name 映射 LVM / mapper 路径。
	rel := strings.TrimPrefix(dev, "/dev/")
	if strings.HasPrefix(rel, "mapper/") {
		if dm := resolveLinuxDMNameToBlock(hostRoot, strings.TrimPrefix(rel, "mapper/")); dm != "" {
			return dm
		}
	}
	if parts := strings.Split(rel, "/"); len(parts) == 2 && parts[0] != "" && parts[1] != "" {
		dmName := strings.ReplaceAll(parts[0], "-", "--") + "-" + strings.ReplaceAll(parts[1], "-", "--")
		if dm := resolveLinuxDMNameToBlock(hostRoot, dmName); dm != "" {
			return dm
		}
	}
	return filepath.Base(dev)
}

func resolveLinuxPhysicalDisks(device, hostRoot string, physicalSet map[string]struct{}) []string {
	start := resolveLinuxDeviceToBlockName(device, hostRoot)
	if start == "" {
		return nil
	}
	visited := make(map[string]struct{})
	found := make(map[string]struct{})

	var walk func(blk string)
	walk = func(blk string) {
		blk = strings.TrimSpace(blk)
		if blk == "" {
			return
		}
		if _, seen := visited[blk]; seen {
			return
		}
		visited[blk] = struct{}{}

		if len(physicalSet) > 0 {
			if _, ok := physicalSet[blk]; ok {
				found[blk] = struct{}{}
				return
			}
		} else if !isIgnoredLinuxBlockDevice(blk) {
			if _, err := os.Stat(hostSysPath(hostRoot, "block", blk)); err == nil {
				found[blk] = struct{}{}
				return
			}
		}

		if slaves := readLinuxBlockSlaves(hostRoot, blk); len(slaves) > 0 {
			for _, slave := range slaves {
				walk(slave)
			}
			return
		}

		parent := blockDeviceName("/dev/" + blk)
		if parent != "" && parent != blk {
			if len(physicalSet) > 0 {
				if _, ok := physicalSet[parent]; ok {
					found[parent] = struct{}{}
					return
				}
			} else if !isIgnoredLinuxBlockDevice(parent) {
				if _, err := os.Stat(hostSysPath(hostRoot, "block", parent)); err == nil {
					found[parent] = struct{}{}
					return
				}
			}
			walk(parent)
		}
	}

	walk(start)
	if len(found) == 0 {
		return nil
	}
	result := make([]string, 0, len(found))
	for name := range found {
		result = append(result, name)
	}
	sort.Strings(result)
	return result
}

func resolveLinuxSmartctlDevicePath(hostRoot, block string) string {
	candidates := []string{filepath.Join("/dev", block)}
	if root := strings.TrimSpace(hostRoot); root != "" {
		candidates = append(candidates, filepath.Join(root, "dev", block))
	}
	for _, path := range candidates {
		if _, err := os.Stat(path); err == nil {
			return path
		}
	}
	return ""
}

func enumerateLinuxDiskDevices(
	ctx context.Context,
	hostRoot string,
	partitions []DiskPartition,
	diskCounters map[string]disk.IOCountersStat,
	perDiskRates map[string][2]float64,
	smartctlPath string,
) []DiskDevice {
	entries, err := os.ReadDir(hostSysPath(hostRoot, "block"))
	if err != nil {
		return nil
	}

	physicalSet := make(map[string]struct{}, len(entries))
	disksByName := make(map[string]*DiskDevice, len(entries))
	names := make([]string, 0, len(entries))

	for _, entry := range entries {
		name := strings.TrimSpace(entry.Name())
		if isIgnoredLinuxBlockDevice(name) {
			continue
		}
		total, hasSize := readLinuxBlockSizeBytes(hostRoot, name)
		if hasSize && total == 0 {
			continue
		}
		physicalSet[name] = struct{}{}
		names = append(names, name)
		disksByName[name] = &DiskDevice{
			Name:  name,
			Model: readLinuxBlockModel(hostRoot, name),
			Type:  linuxBlockDiskType(hostRoot, name),
			Total: total,
		}
	}

	if len(disksByName) == 0 {
		return nil
	}

	usedByDisk := make(map[string]uint64, len(disksByName))
	freeByDisk := make(map[string]uint64, len(disksByName))
	partTotalByDisk := make(map[string]uint64, len(disksByName))

	for _, part := range partitions {
		physDisks := resolveLinuxPhysicalDisks(part.Device, hostRoot, physicalSet)
		if len(physDisks) == 0 {
			continue
		}
		isRoot := filepath.Clean(strings.TrimSpace(part.Mountpoint)) == "/"
		for _, diskName := range physDisks {
			if isRoot {
				if dev, ok := disksByName[diskName]; ok {
					dev.System = true
				}
			}
		}
		if len(physDisks) == 1 {
			diskName := physDisks[0]
			usedByDisk[diskName] += part.Used
			freeByDisk[diskName] += part.Free
			partTotalByDisk[diskName] += part.Total
		}
	}

	// 容器或特殊挂载场景下若 partitions 未命中 "/"，补充从 hostRoot mountinfo 探测系统盘。
	hasSystem := false
	for _, dev := range disksByName {
		if dev.System {
			hasSystem = true
			break
		}
	}
	if !hasSystem && strings.TrimSpace(hostRoot) != "" {
		if mounts, err := readHostMounts(hostRoot); err == nil {
			for _, m := range mounts {
				if filepath.Clean(strings.TrimSpace(m.Mountpoint)) != "/" {
					continue
				}
				for _, diskName := range resolveLinuxPhysicalDisks(m.Device, hostRoot, physicalSet) {
					if dev, ok := disksByName[diskName]; ok {
						dev.System = true
					}
				}
			}
		}
	}

	sort.Strings(names)
	devices := make([]DiskDevice, 0, len(names))
	for _, name := range names {
		dev := disksByName[name]
		if devPath := resolveLinuxSmartctlDevicePath(hostRoot, name); devPath != "" && smartctlPath != "" {
			enrichDiskWithSmartctl(ctx, smartctlPath, devPath, dev)
		}
		finalizeDiskUsage(dev, usedByDisk[name], freeByDisk[name], partTotalByDisk[name])
		applyDiskIOCountersFallback(dev, []string{name}, diskCounters, perDiskRates)
		devices = append(devices, *dev)
	}
	return devices
}

func finalizeDiskUsage(dev *DiskDevice, used, free, partTotal uint64) {
	if dev == nil {
		return
	}
	if used == 0 && free == 0 && partTotal == 0 {
		return
	}
	if dev.Total == 0 && partTotal > 0 {
		dev.Total = partTotal
	}
	if dev.Total > 0 && used > dev.Total {
		used = dev.Total
	}
	dev.Used = used
	if free > 0 && (dev.Total == 0 || free <= dev.Total) {
		dev.Free = free
	} else if dev.Total >= used {
		dev.Free = dev.Total - used
	}
	if dev.Total > 0 {
		dev.UsedPercent = clampPercent(percentOf(dev.Used, dev.Total))
	}
}

// ---------- macOS ----------

var darwinPartitionSuffixPattern = regexp.MustCompile(`^(disk\d+)(?:s\d+)+$`)

func darwinWholeDiskName(dev string) string {
	base := filepath.Base(strings.TrimSpace(dev))
	if m := darwinPartitionSuffixPattern.FindStringSubmatch(base); m != nil {
		return m[1]
	}
	return base
}

func runCommandWithTimeout(ctx context.Context, timeout time.Duration, name string, args ...string) ([]byte, error) {
	cmdCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(cmdCtx, name, args...)
	cmdutil.HideWindow(cmd)
	return cmd.Output()
}

type plistDict map[string]any

func parsePlistDict(raw []byte) (plistDict, error) {
	decoder := xml.NewDecoder(bytes.NewReader(raw))
	for {
		tok, err := decoder.Token()
		if err != nil {
			return nil, err
		}
		if start, ok := tok.(xml.StartElement); ok && start.Name.Local == "dict" {
			val, err := decodePlistDict(decoder)
			if err != nil {
				return nil, err
			}
			return val, nil
		}
	}
}

func decodePlistValue(decoder *xml.Decoder, start xml.StartElement) (any, error) {
	switch start.Name.Local {
	case "dict":
		return decodePlistDict(decoder)
	case "array":
		var items []any
		for {
			tok, err := decoder.Token()
			if err != nil {
				return nil, err
			}
			switch elem := tok.(type) {
			case xml.StartElement:
				v, err := decodePlistValue(decoder, elem)
				if err != nil {
					return nil, err
				}
				items = append(items, v)
			case xml.EndElement:
				if elem.Name.Local == "array" {
					return items, nil
				}
			}
		}
	case "string":
		var s string
		if err := decoder.DecodeElement(&s, &start); err != nil {
			return nil, err
		}
		return s, nil
	case "integer":
		var s string
		if err := decoder.DecodeElement(&s, &start); err != nil {
			return nil, err
		}
		if u, err := strconv.ParseUint(strings.TrimSpace(s), 10, 64); err == nil {
			return u, nil
		}
		if i, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64); err == nil {
			return i, nil
		}
		return s, nil
	case "true":
		if err := decoder.Skip(); err != nil {
			return nil, err
		}
		return true, nil
	case "false":
		if err := decoder.Skip(); err != nil {
			return nil, err
		}
		return false, nil
	default:
		if err := decoder.Skip(); err != nil && err != io.EOF {
			return nil, err
		}
		return nil, nil
	}
}

func decodePlistDict(decoder *xml.Decoder) (plistDict, error) {
	dict := make(plistDict)
	var currentKey string
	for {
		tok, err := decoder.Token()
		if err != nil {
			return nil, err
		}
		switch elem := tok.(type) {
		case xml.StartElement:
			if elem.Name.Local == "key" {
				var k string
				if err := decoder.DecodeElement(&k, &elem); err != nil {
					return nil, err
				}
				currentKey = k
			} else {
				v, err := decodePlistValue(decoder, elem)
				if err != nil {
					return nil, err
				}
				if currentKey != "" {
					dict[currentKey] = v
					currentKey = ""
				}
			}
		case xml.EndElement:
			if elem.Name.Local == "dict" {
				return dict, nil
			}
		}
	}
}

func plistString(d plistDict, key string) string {
	if s, ok := d[key].(string); ok {
		return strings.TrimSpace(s)
	}
	return ""
}

func plistBool(d plistDict, key string) (bool, bool) {
	b, ok := d[key].(bool)
	return b, ok
}

func plistUint64(d plistDict, key string) (uint64, bool) {
	switch v := d[key].(type) {
	case uint64:
		return v, true
	case int64:
		if v >= 0 {
			return uint64(v), true
		}
	}
	return 0, false
}

func plistStringSlice(d plistDict, key string) []string {
	arr, ok := d[key].([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(arr))
	for _, item := range arr {
		if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
			out = append(out, strings.TrimSpace(s))
		}
	}
	return out
}

func darwinExtractAPFSPhysicalWholeDisks(info plistDict) []string {
	seen := make(map[string]struct{})
	var out []string
	if stores, ok := info["APFSPhysicalStores"].([]any); ok {
		for _, item := range stores {
			sub, ok := item.(plistDict)
			if !ok {
				continue
			}
			if store := plistString(sub, "APFSPhysicalStore"); store != "" {
				whole := darwinWholeDiskName(store)
				if _, dup := seen[whole]; !dup && whole != "" {
					seen[whole] = struct{}{}
					out = append(out, whole)
				}
			}
		}
	}
	if len(out) == 0 {
		if parent := darwinWholeDiskName(plistString(info, "ParentWholeDisk")); parent != "" {
			out = append(out, parent)
		}
	}
	return out
}

func collectDarwinDiskDevices(
	ctx context.Context,
	partitions []DiskPartition,
	diskCounters map[string]disk.IOCountersStat,
	perDiskRates map[string][2]float64,
	smartctlPath string,
) []DiskDevice {
	listRaw, err := runCommandWithTimeout(ctx, darwinDiskCmdTimeout, "/usr/sbin/diskutil", "list", "-plist", "physical")
	if err != nil {
		return nil
	}
	listDict, err := parsePlistDict(listRaw)
	if err != nil {
		return nil
	}
	wholeDisks := plistStringSlice(listDict, "WholeDisks")
	if len(wholeDisks) == 0 {
		return nil
	}

	physicalSet := make(map[string]struct{}, len(wholeDisks))
	disksByName := make(map[string]*DiskDevice, len(wholeDisks))
	for _, name := range wholeDisks {
		physicalSet[name] = struct{}{}
		infoRaw, err := runCommandWithTimeout(ctx, darwinDiskCmdTimeout, "/usr/sbin/diskutil", "info", "-plist", name)
		if err != nil {
			continue
		}
		info, err := parsePlistDict(infoRaw)
		if err != nil {
			continue
		}
		if strings.EqualFold(plistString(info, "VirtualOrPhysical"), "Virtual") {
			continue
		}
		dev := &DiskDevice{
			Name:  name,
			Model: cleanDiskText(plistString(info, "MediaName"), 160),
		}
		if dev.Model == "" {
			dev.Model = cleanDiskText(strings.TrimSuffix(plistString(info, "IORegistryEntryName"), " Media"), 160)
		}
		if total, ok := plistUint64(info, "TotalSize"); ok && total > 0 {
			dev.Total = total
		} else if size, ok := plistUint64(info, "Size"); ok && size > 0 {
			dev.Total = size
		}

		proto := strings.ToLower(plistString(info, "BusProtocol"))
		solidState, hasSolidState := plistBool(info, "SolidState")
		switch {
		case strings.Contains(proto, "nvme") || strings.Contains(proto, "apple fabric") || (strings.Contains(proto, "pci-express") && solidState):
			dev.Type = "NVMe"
		case hasSolidState && solidState:
			dev.Type = "SSD"
		case hasSolidState && !solidState:
			dev.Type = "HDD"
		}

		// Apple Silicon 在 diskutil info -plist 中直接暴露 NVMe SMART 字段（无需 root）。
		if smartDict, ok := info["SMARTDeviceSpecificKeysMayVaryNotGuaranteed"].(plistDict); ok {
			if hours, ok := plistUint64(smartDict, "POWER_ON_HOURS_0"); ok {
				v := hours
				dev.PowerOnHours = &v
			}
			if unitsRead, ok := plistUint64(smartDict, "DATA_UNITS_READ_0"); ok {
				v := mulUint64Saturating(unitsRead, nvmeDataUnitBytes)
				dev.ReadBytes = &v
			}
			if unitsWritten, ok := plistUint64(smartDict, "DATA_UNITS_WRITTEN_0"); ok {
				v := mulUint64Saturating(unitsWritten, nvmeDataUnitBytes)
				dev.WriteBytes = &v
			}
		}

		disksByName[name] = dev
	}

	if len(disksByName) == 0 {
		return nil
	}

	// 检测 "/" 对应的物理盘并标记 System: true。
	if rootRaw, err := runCommandWithTimeout(ctx, darwinDiskCmdTimeout, "/usr/sbin/diskutil", "info", "-plist", "/"); err == nil {
		if rootInfo, err := parsePlistDict(rootRaw); err == nil {
			for _, whole := range darwinExtractAPFSPhysicalWholeDisks(rootInfo) {
				if dev, ok := disksByName[whole]; ok {
					dev.System = true
				}
			}
		}
	}

	// 将挂载分区（含 APFS 合成容器）映射到物理盘以汇总 Used / Free / UsedPercent。
	containerCache := make(map[string][]string)
	resolveDarwinPhysical := func(devPath string) []string {
		whole := darwinWholeDiskName(devPath)
		if whole == "" {
			return nil
		}
		if _, ok := disksByName[whole]; ok {
			return []string{whole}
		}
		if cached, ok := containerCache[whole]; ok {
			return cached
		}
		raw, err := runCommandWithTimeout(ctx, darwinDiskCmdTimeout, "/usr/sbin/diskutil", "info", "-plist", whole)
		if err != nil {
			containerCache[whole] = nil
			return nil
		}
		info, err := parsePlistDict(raw)
		if err != nil {
			containerCache[whole] = nil
			return nil
		}
		resolved := make([]string, 0, 1)
		for _, phys := range darwinExtractAPFSPhysicalWholeDisks(info) {
			if _, ok := disksByName[phys]; ok {
				resolved = append(resolved, phys)
			}
		}
		containerCache[whole] = resolved
		return resolved
	}

	usedByDisk := make(map[string]uint64, len(disksByName))
	freeByDisk := make(map[string]uint64, len(disksByName))
	partTotalByDisk := make(map[string]uint64, len(disksByName))
	for _, part := range partitions {
		physDisks := resolveDarwinPhysical(part.Device)
		if len(physDisks) == 0 {
			continue
		}
		if filepath.Clean(strings.TrimSpace(part.Mountpoint)) == "/" {
			for _, d := range physDisks {
				if dev, ok := disksByName[d]; ok {
					dev.System = true
				}
			}
		}
		if len(physDisks) == 1 {
			d := physDisks[0]
			usedByDisk[d] += part.Used
			freeByDisk[d] += part.Free
			partTotalByDisk[d] += part.Total
		}
	}

	devices := make([]DiskDevice, 0, len(disksByName))
	for _, name := range wholeDisks {
		dev, ok := disksByName[name]
		if !ok {
			continue
		}
		if smartctlPath != "" {
			enrichDiskWithSmartctl(ctx, smartctlPath, "/dev/"+name, dev)
		}
		finalizeDiskUsage(dev, usedByDisk[name], freeByDisk[name], partTotalByDisk[name])
		applyDiskIOCountersFallback(dev, []string{name}, diskCounters, perDiskRates)
		devices = append(devices, *dev)
	}
	return devices
}

// ---------- Mounted Cloud / Network Drives (Unix) ----------

const remoteMountStatTimeout = 1500 * time.Millisecond

var mountURLCredsPattern = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)[^/@\s]+@`)

func sanitizeMountSourceLabel(source, fallback string) string {
	trimmed := strings.TrimSpace(source)
	if trimmed != "" {
		trimmed = mountURLCredsPattern.ReplaceAllString(trimmed, "$1")
		lower := strings.ToLower(trimmed)
		if lower == "fuse" || lower == "none" || strings.HasPrefix(lower, "/dev/fuse") ||
			strings.HasPrefix(lower, "/dev/macfuse") || strings.HasPrefix(lower, "/dev/osxfuse") {
			trimmed = ""
		}
	}
	if trimmed == "" {
		trimmed = strings.TrimSpace(fallback)
		if strings.HasPrefix(strings.ToLower(trimmed), "fuse.") {
			trimmed = strings.TrimSpace(trimmed[5:])
		}
	}
	return cleanDiskText(trimmed, 160)
}

func isLocalUnixBlockDevicePath(device string) bool {
	lower := strings.ToLower(strings.TrimSpace(device))
	if !strings.HasPrefix(lower, "/dev/") {
		return false
	}
	if strings.HasPrefix(lower, "/dev/fuse") || strings.HasPrefix(lower, "/dev/macfuse") || strings.HasPrefix(lower, "/dev/osxfuse") {
		return false
	}
	return true
}

func isSkippedRemoteMountpoint(mountpoint string) bool {
	cleaned := filepath.Clean(strings.TrimSpace(mountpoint))
	if cleaned == "" || cleaned == "." || cleaned == "none" || cleaned == "/" {
		return true
	}
	for _, prefix := range skipMountPrefixes {
		if cleaned == prefix || strings.HasPrefix(cleaned, prefix+"/") {
			return true
		}
	}
	for _, extra := range []string{"/var/lib/lxcfs", "/tmp/.mount_", "/private/var/vm"} {
		if cleaned == extra || strings.HasPrefix(cleaned, extra+"/") || strings.HasPrefix(cleaned, extra) && strings.HasSuffix(extra, "_") {
			return true
		}
	}
	return false
}

func classifyMountedRemoteFilesystem(device, mountpoint, fstype string) (diskType string, model string, ok bool) {
	if isSkippedRemoteMountpoint(mountpoint) {
		return "", "", false
	}
	if isLocalUnixBlockDevicePath(device) {
		return "", "", false
	}
	fs := strings.ToLower(strings.TrimSpace(fstype))
	devLower := strings.ToLower(strings.TrimSpace(device))
	if fs == "" {
		return "", "", false
	}

	switch fs {
	case "fuseblk", "fuse.ntfs-3g", "fuse.ntfs", "fuse.exfat", "fusectl",
		"fuse.lxcfs", "lxcfs", "fuse.portal", "fuse.gvfsd-fuse",
		"fuse-overlayfs", "fuse.fuse-overlayfs", "fuse.snapfuse",
		"fuse.appimage", "fuse.cryfs", "autofs", "proc", "sysfs",
		"tmpfs", "devtmpfs", "overlay", "squashfs", "zfs", "apfs",
		"ext2", "ext3", "ext4", "xfs", "btrfs", "vfat", "msdos",
		"exfat", "ntfs", "ufs", "devfs", "fdescfs", "nullfs",
		"iso9660", "udf", "ramfs", "cgroup", "cgroup2", "bpf", "nsfs",
		"securityfs", "pstore", "debugfs", "tracefs", "hugetlbfs", "configfs",
		"mqueue", "devpts", "binfmt_misc", "rpc_pipefs", "devicefs":
		return "", "", false
	}

	cloudKeywords := []string{
		"rclone", "s3fs", "goofys", "geesefs", "ossfs", "cosfs", "obsfs", "bosfs",
		"juicefs", "clouddrive", "alist", "openlist", "raidrive", "davfs", "webdav",
		"onedrive", "gdrive", "dropbox", "pcloud", "seadrive", "pikpak",
		"aliyundrive", "quark", "115", "winfsp", "dokan",
	}
	combined := fs + " " + devLower
	for _, kw := range cloudKeywords {
		if strings.Contains(combined, kw) {
			return "Cloud", sanitizeMountSourceLabel(device, fstype), true
		}
	}

	switch fs {
	case "cifs", "smbfs", "smb", "smb2", "smb3", "nfs", "nfs4", "sshfs", "fuse.sshfs", "ceph", "cephfs", "glusterfs":
		return "Network", sanitizeMountSourceLabel(device, fstype), true
	case "fuse.mergerfs", "mergerfs":
		return "FUSE", sanitizeMountSourceLabel(device, fstype), true
	}

	if fs == "fuse" || fs == "macfuse" || fs == "osxfuse" || fs == "fuse-t" || strings.HasPrefix(fs, "fuse.") {
		// Remote "remote:path" syntax (e.g. rclone mount remote: /mnt/cloud) -> Cloud.
		if idx := strings.IndexByte(devLower, ':'); idx > 0 && !strings.HasPrefix(devLower, "/") {
			return "Cloud", sanitizeMountSourceLabel(device, fstype), true
		}
		if fs == "macfuse" || fs == "osxfuse" || fs == "fuse-t" {
			return "Cloud", sanitizeMountSourceLabel(device, fstype), true
		}
		return "FUSE", sanitizeMountSourceLabel(device, fstype), true
	}

	return "", "", false
}

type remoteMountInFlight struct {
	done     chan struct{}
	timedOut bool
	usage    *disk.UsageStat
	err      error
}

var (
	inFlightRemoteMountMu    sync.Mutex
	inFlightRemoteMountStats = make(map[string]*remoteMountInFlight)
	remoteMountUsageStat     = defaultRemoteMountUsageStat
)

func defaultRemoteMountUsageStat(path string) (*disk.UsageStat, error) {
	u, err := statFilesystemUsage(path)
	if err != nil {
		return nil, err
	}
	return &disk.UsageStat{
		Path:        path,
		Fstype:      u.Fstype,
		Total:       u.Total,
		Free:        u.Free,
		Used:        u.Used,
		UsedPercent: u.UsedPercent,
	}, nil
}

func statRemoteMountUsageWithTimeout(ctx context.Context, path string, timeout time.Duration) (*disk.UsageStat, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	inFlightRemoteMountMu.Lock()
	entry, busy := inFlightRemoteMountStats[path]
	if busy {
		if entry.timedOut {
			inFlightRemoteMountMu.Unlock()
			return nil, context.DeadlineExceeded
		}
		inFlightRemoteMountMu.Unlock()
	} else {
		entry = &remoteMountInFlight{done: make(chan struct{})}
		inFlightRemoteMountStats[path] = entry
		inFlightRemoteMountMu.Unlock()

		go func() {
			defer func() {
				inFlightRemoteMountMu.Lock()
				if inFlightRemoteMountStats[path] == entry {
					delete(inFlightRemoteMountStats, path)
				}
				inFlightRemoteMountMu.Unlock()
				close(entry.done)
			}()
			entry.usage, entry.err = remoteMountUsageStat(path)
		}()
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-entry.done:
		if entry.usage != nil {
			copied := *entry.usage
			return &copied, entry.err
		}
		return nil, entry.err
	case <-timer.C:
		inFlightRemoteMountMu.Lock()
		entry.timedOut = true
		inFlightRemoteMountMu.Unlock()
		return nil, context.DeadlineExceeded
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func collectMountedRemoteDiskDevices(ctx context.Context, hostRoot string) []DiskDevice {
	var candidates []mountCandidate
	trimmedRoot := strings.TrimSpace(hostRoot)
	if trimmedRoot != "" && isDir(trimmedRoot) {
		if mounts, err := readHostMounts(trimmedRoot); err == nil {
			for _, m := range mounts {
				candidates = append(candidates, mountCandidate{
					Device:     m.Device,
					Mountpoint: m.Mountpoint,
					Fstype:     m.Fstype,
					StatPath:   resolveHostMountPath(trimmedRoot, m.Mountpoint),
					ReadOnly:   m.ReadOnly,
				})
			}
		}
	} else if runtime.GOOS == "linux" {
		if mounts, err := readHostMounts("/"); err == nil && len(mounts) > 0 {
			for _, m := range mounts {
				candidates = append(candidates, mountCandidate{
					Device:     m.Device,
					Mountpoint: m.Mountpoint,
					Fstype:     m.Fstype,
					StatPath:   m.Mountpoint,
					ReadOnly:   m.ReadOnly,
				})
			}
		}
	}
	if len(candidates) == 0 {
		if parts, err := disk.Partitions(true); err == nil {
			for _, p := range parts {
				candidates = append(candidates, mountCandidate{
					Device:     p.Device,
					Mountpoint: p.Mountpoint,
					Fstype:     p.Fstype,
					StatPath:   p.Mountpoint,
				})
			}
		}
	}

	seen := make(map[string]struct{}, len(candidates))
	var devices []DiskDevice
	for _, c := range candidates {
		if ctx != nil && ctx.Err() != nil {
			break
		}
		diskType, model, ok := classifyMountedRemoteFilesystem(c.Device, c.Mountpoint, c.Fstype)
		if !ok {
			continue
		}
		mp := filepath.Clean(strings.TrimSpace(c.Mountpoint))
		if _, dup := seen[mp]; dup {
			continue
		}
		seen[mp] = struct{}{}

		usage, err := statRemoteMountUsageWithTimeout(ctx, c.StatPath, remoteMountStatTimeout)
		if err != nil || usage == nil || (usage.Total == 0 && usage.Used == 0) {
			continue
		}
		used := usage.Used
		if usage.Total > 0 && used > usage.Total {
			used = usage.Total
		}
		free := usage.Free
		if usage.Total >= used && (free == 0 || free > usage.Total) {
			free = usage.Total - used
		}
		devices = append(devices, DiskDevice{
			Name:        mp,
			Model:       model,
			Type:        diskType,
			System:      false,
			Total:       usage.Total,
			Used:        used,
			Free:        free,
			UsedPercent: clampPercent(percentOf(used, usage.Total)),
		})
	}
	return devices
}

func normalizeMountpointKey(mp string) string {
	s := strings.TrimSpace(mp)
	if s == "" {
		return ""
	}
	if len(s) >= 2 && s[1] == ':' {
		s = strings.ReplaceAll(s, "/", `\`)
		s = strings.TrimRight(s, `\`)
		return strings.ToUpper(s)
	}
	return filepath.Clean(s)
}

func mergeMountedRemotePartitions(local, remote []DiskPartition) []DiskPartition {
	if len(remote) == 0 {
		return local
	}
	seen := make(map[string]struct{}, len(local)+len(remote))
	out := make([]DiskPartition, 0, len(local)+len(remote))
	for _, p := range local {
		if key := normalizeMountpointKey(p.Mountpoint); key != "" {
			seen[key] = struct{}{}
		}
		out = append(out, p)
	}
	for _, r := range remote {
		if r.Total == 0 && r.Used == 0 {
			continue
		}
		key := normalizeMountpointKey(r.Mountpoint)
		if key == "" {
			continue
		}
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, r)
	}
	return out
}

func (c *Collector) sampleMountedRemotePartitionsAt(now time.Time) []DiskPartition {
	c.remoteDiskMu.Lock()
	if c.remoteDiskAt.IsZero() && !c.remoteDiskRefreshing {
		c.remoteDiskRefreshing = true
		c.remoteDiskMu.Unlock()

		ctx, cancel := context.WithTimeout(context.Background(), 1200*time.Millisecond)
		parts, ok := collectRemoteDiskPartitions(ctx, c.hostRoot)
		cancel()

		c.remoteDiskMu.Lock()
		if ok {
			c.remoteDiskCache = parts
		}
		c.remoteDiskAt = now
		c.remoteDiskRefreshing = false
		res := append([]DiskPartition(nil), c.remoteDiskCache...)
		c.remoteDiskMu.Unlock()
		return res
	}

	needAsync := !c.remoteDiskRefreshing && !c.remoteDiskAt.IsZero() && now.Sub(c.remoteDiskAt) >= remoteDiskRefreshInterval
	if needAsync {
		c.remoteDiskRefreshing = true
	}
	res := append([]DiskPartition(nil), c.remoteDiskCache...)
	c.remoteDiskMu.Unlock()

	if needAsync {
		hostRoot := c.hostRoot
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			parts, ok := collectRemoteDiskPartitions(ctx, hostRoot)
			cancel()

			c.remoteDiskMu.Lock()
			if ok {
				c.remoteDiskCache = parts
			}
			c.remoteDiskAt = time.Now()
			c.remoteDiskRefreshing = false
			c.remoteDiskMu.Unlock()
		}()
	}
	return res
}

func collectRemoteDiskPartitions(ctx context.Context, hostRoot string) ([]DiskPartition, bool) {
	switch runtime.GOOS {
	case "linux", "darwin", "freebsd":
		devs := collectMountedRemoteDiskDevices(ctx, hostRoot)
		parts := make([]DiskPartition, 0, len(devs))
		for _, d := range devs {
			if d.Total == 0 && d.Used == 0 {
				continue
			}
			devName := d.Model
			if devName == "" {
				devName = d.Name
			}
			parts = append(parts, DiskPartition{
				Device:      devName,
				Mountpoint:  d.Name,
				Fstype:      strings.ToLower(d.Type),
				Total:       d.Total,
				Used:        d.Used,
				Free:        d.Free,
				UsedPercent: d.UsedPercent,
			})
		}
		return parts, ctx.Err() == nil
	case "windows":
		return collectWindowsMountedRemotePartitions(ctx)
	default:
		return nil, true
	}
}

const windowsMountedOnlyQueryScript = `$ErrorActionPreference = 'SilentlyContinue';
$physLetters = @{};
foreach ($p in @(Get-Partition)) {
  if ($p.DriveLetter) { $physLetters[([string]$p.DriveLetter).ToUpper()] = $true }
};
foreach ($pd in @(Get-CimInstance Win32_PerfRawData_PerfDisk_PhysicalDisk)) {
  if (-not $pd.Name -or $pd.Name -eq '_Total') { continue }
  $tokens = @(([string]$pd.Name -split '\s+') | Where-Object { $_ });
  for ($i = 1; $i -lt $tokens.Count; $i++) {
    if ($tokens[$i] -match '^([A-Za-z]):$') { $physLetters[$Matches[1].ToUpper()] = $true }
  }
};
$mountMap = @{};
foreach ($d in @([System.IO.DriveInfo]::GetDrives())) {
  try {
    if (-not $d.IsReady) { continue }
    $dt = [int]$d.DriveType;
    if ($dt -eq 5 -or $dt -eq 6 -or $dt -eq 1) { continue }
    $l = ($d.Name -replace '[^A-Za-z]','').ToUpper();
    if (-not $l -or $physLetters.ContainsKey($l)) { continue }
    if ($d.TotalSize -le 0) { continue }
    $key = $l + ':';
    $mountMap[$key] = @{
      Name = $key
      VolumeName = [string]$d.VolumeLabel
      FileSystem = [string]$d.DriveFormat
      ProviderName = ''
      DriveType = $dt
      Total = [uint64]$d.TotalSize
      Free = [uint64]$d.TotalFreeSpace
    };
  } catch {}
};
foreach ($ld in @(Get-CimInstance Win32_LogicalDisk)) {
  $dt = [int]$ld.DriveType;
  if ($dt -ne 2 -and $dt -ne 3 -and $dt -ne 4) { continue }
  $l = ([string]$ld.DeviceID -replace '[^A-Za-z]','').ToUpper();
  if (-not $l -or $physLetters.ContainsKey($l)) { continue }
  if (-not $ld.Size -or [uint64]$ld.Size -le 0) { continue }
  $key = $l + ':';
  if ($mountMap.ContainsKey($key)) {
    if ($ld.ProviderName) { $mountMap[$key].ProviderName = [string]$ld.ProviderName }
    if (-not $mountMap[$key].VolumeName -and $ld.VolumeName) { $mountMap[$key].VolumeName = [string]$ld.VolumeName }
    if (-not $mountMap[$key].FileSystem -and $ld.FileSystem) { $mountMap[$key].FileSystem = [string]$ld.FileSystem }
    if ($dt -eq 4) { $mountMap[$key].DriveType = 4 }
  } else {
    $mountMap[$key] = @{
      Name = $key
      VolumeName = [string]$ld.VolumeName
      FileSystem = [string]$ld.FileSystem
      ProviderName = [string]$ld.ProviderName
      DriveType = $dt
      Total = [uint64]$ld.Size
      Free = [uint64]$ld.FreeSpace
    };
  }
};
foreach ($md in @(Get-CimInstance Win32_MappedLogicalDisk)) {
  $l = ([string]$md.DeviceID -replace '[^A-Za-z]','').ToUpper();
  if (-not $l -or $physLetters.ContainsKey($l)) { continue }
  if (-not $md.Size -or [uint64]$md.Size -le 0) { continue }
  $key = $l + ':';
  if ($mountMap.ContainsKey($key)) {
    if ($md.ProviderName -and -not $mountMap[$key].ProviderName) { $mountMap[$key].ProviderName = [string]$md.ProviderName }
  } else {
    $mountMap[$key] = @{
      Name = $key
      VolumeName = [string]$md.VolumeName
      FileSystem = [string]$md.FileSystem
      ProviderName = [string]$md.ProviderName
      DriveType = 4
      Total = [uint64]$md.Size
      Free = [uint64]$md.FreeSpace
    };
  }
};
foreach ($wv in @(Get-CimInstance Win32_Volume)) {
  if ($wv.DriveLetter -or -not $wv.Name -or -not $wv.Capacity -or [uint64]$wv.Capacity -le 0) { continue }
  $vName = ([string]$wv.Name).TrimEnd('\');
  if ($vName -notmatch '^[A-Za-z]:\\.+') { continue }
  $vFS = [string]$wv.FileSystem;
  if ($vFS -notmatch '(?i)winfsp|dokan|fuse|rclone') { continue }
  if (-not $mountMap.ContainsKey($vName)) {
    $mountMap[$vName] = @{
      Name = $vName
      VolumeName = [string]$wv.Label
      FileSystem = $vFS
      ProviderName = ''
      DriveType = 3
      Total = [uint64]$wv.Capacity
      Free = [uint64]$wv.FreeSpace
    };
  }
};
$cloudMarker = '(?i)winfsp|dokan|fuse|rclone|clouddrive|alist|openlist|raidrive|webdav|davfs|juicefs|pcloud|seadrive|mountain duck';
$mounted = @($mountMap.Values | Where-Object {
  $_.DriveType -eq 4 -or
  (([string]$_.FileSystem + ' ' + [string]$_.VolumeName + ' ' + [string]$_.ProviderName) -match $cloudMarker)
} | ForEach-Object { [PSCustomObject]$_ });
ConvertTo-Json -InputObject $mounted -Depth 3 -Compress`

func collectWindowsMountedRemotePartitions(ctx context.Context) ([]DiskPartition, bool) {
	shell := "powershell.exe"
	if _, err := exec.LookPath(shell); err != nil {
		if pwsh, pwshErr := exec.LookPath("pwsh"); pwshErr == nil {
			shell = pwsh
		}
	}
	raw, err := runCommandWithTimeout(ctx, 3500*time.Millisecond, shell, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", windowsPowerShellUTF8Prefix+windowsMountedOnlyQueryScript)
	if err != nil {
		return nil, false
	}
	mounted, err := unmarshalWindowsPayloadSlice[windowsMountedDrivePayload](raw)
	if err != nil {
		return nil, false
	}
	parts := make([]DiskPartition, 0, len(mounted))
	for _, m := range mounted {
		name := cleanDiskText(m.Name, 64)
		if name == "" || m.Total == 0 || !isWindowsMountedRemoteDrive(m) {
			continue
		}
		free := m.Free
		if free > m.Total {
			free = m.Total
		}
		used := m.Total - free
		diskType, model := classifyWindowsMountedDrive(m)
		devName := model
		if devName == "" {
			devName = name
		}
		parts = append(parts, DiskPartition{
			Device:      devName,
			Mountpoint:  name,
			Fstype:      strings.ToLower(diskType),
			Total:       m.Total,
			Used:        used,
			Free:        free,
			UsedPercent: clampPercent(percentOf(used, m.Total)),
		})
	}
	return parts, true
}

// ---------- Windows ----------

type windowsPhysicalDiskPayload struct {
	DeviceID       string   `json:"DeviceId"`
	FriendlyName   string   `json:"FriendlyName"`
	BusType        string   `json:"BusType"`
	MediaType      string   `json:"MediaType"`
	Size           uint64   `json:"Size"`
	Used           uint64   `json:"Used"`
	Free           uint64   `json:"Free"`
	PartTotal      uint64   `json:"PartTotal"`
	System         bool     `json:"System"`
	DriveLetters   []string `json:"DriveLetters"`
	PerfReadBytes  uint64   `json:"PerfReadBytes"`
	PerfWriteBytes uint64   `json:"PerfWriteBytes"`
	HasPerfIO      bool     `json:"HasPerfIO"`
	Spanned        bool     `json:"Spanned"`
}

type windowsMountedDrivePayload struct {
	Name         string `json:"Name"`
	VolumeName   string `json:"VolumeName"`
	FileSystem   string `json:"FileSystem"`
	ProviderName string `json:"ProviderName"`
	DriveType    int    `json:"DriveType"`
	Total        uint64 `json:"Total"`
	Free         uint64 `json:"Free"`
}

type windowsDiskQueryPayload struct {
	PhysicalDisks []windowsPhysicalDiskPayload `json:"PhysicalDisks"`
	MountedDrives []windowsMountedDrivePayload `json:"MountedDrives"`
}

const windowsDiskQueryScript = `$ErrorActionPreference = 'SilentlyContinue';
$sysLetter = ($env:SystemDrive -replace '[^A-Za-z]','').ToUpper();
$parts = @(Get-Partition);
$vols = @{};
foreach ($v in @(Get-Volume)) {
  if ($v.DriveLetter) { $vols[([string]$v.DriveLetter).ToUpper()] = $v }
};
$perfMap = @{};
$letterDiskSets = @{};
foreach ($p in $parts) {
  if ($p.DriveLetter) {
    $l = ([string]$p.DriveLetter).ToUpper();
    if (-not $letterDiskSets.ContainsKey($l)) { $letterDiskSets[$l] = @{} }
    $letterDiskSets[$l][[string]$p.DiskNumber] = $true;
  }
};
foreach ($pd in @(Get-CimInstance Win32_PerfRawData_PerfDisk_PhysicalDisk)) {
  if (-not $pd.Name -or $pd.Name -eq '_Total') { continue }
  $tokens = @(([string]$pd.Name -split '\s+') | Where-Object { $_ });
  if ($tokens.Count -eq 0) { continue }
  $dId = $tokens[0];
  $pLetters = @();
  for ($i = 1; $i -lt $tokens.Count; $i++) {
    if ($tokens[$i] -match '^([A-Za-z]):$') {
      $l = $Matches[1].ToUpper();
      $pLetters += $l;
      if (-not $letterDiskSets.ContainsKey($l)) { $letterDiskSets[$l] = @{} }
      $letterDiskSets[$l][$dId] = $true;
    }
  }
  $perfMap[$dId] = @{
    Read = [uint64]$pd.DiskReadBytesPerSec
    Write = [uint64]$pd.DiskWriteBytesPerSec
    Letters = $pLetters
  };
};
$physLetters = @{};
$res = @(Get-PhysicalDisk | ForEach-Object {
  $id = [string]$_.DeviceId;
  $dParts = @($parts | Where-Object { [string]$_.DiskNumber -eq $id });
  $isSys = $false;
  $isSpanned = $false;
  [uint64]$used = 0; [uint64]$free = 0; [uint64]$partTotal = 0;
  $letterSeen = @{};
  $letters = @();
  foreach ($p in $dParts) {
    if ($p.DriveLetter) {
      $l = ([string]$p.DriveLetter).ToUpper();
      if (-not $letterSeen.ContainsKey($l)) { $letterSeen[$l] = $true; $letters += $l }
    }
  };
  $hasPerf = $false;
  [uint64]$perfRead = 0; [uint64]$perfWrite = 0;
  if ($perfMap.ContainsKey($id)) {
    $hasPerf = $true;
    $perfRead = $perfMap[$id].Read;
    $perfWrite = $perfMap[$id].Write;
    foreach ($l in $perfMap[$id].Letters) {
      if (-not $letterSeen.ContainsKey($l)) { $letterSeen[$l] = $true; $letters += $l }
    }
  };
  foreach ($l in $letters) {
    $physLetters[$l] = $true;
    if ($l -eq $sysLetter) { $isSys = $true }
    $diskCount = 1;
    if ($letterDiskSets.ContainsKey($l)) { $diskCount = $letterDiskSets[$l].Count }
    if ($diskCount -gt 1) {
      $isSpanned = $true;
    } elseif ($vols.ContainsKey($l)) {
      $vol = $vols[$l];
      if ($vol.Size -gt 0) {
        $partTotal += [uint64]$vol.Size;
        $free += [uint64]$vol.SizeRemaining;
        if ($vol.Size -ge $vol.SizeRemaining) { $used += [uint64]($vol.Size - $vol.SizeRemaining) }
      }
    }
  };
  [PSCustomObject]@{
    DeviceId = $id
    FriendlyName = [string]$_.FriendlyName
    BusType = [string]$_.BusType
    MediaType = [string]$_.MediaType
    Size = [uint64]$_.Size
    Used = $used
    Free = $free
    PartTotal = $partTotal
    System = $isSys
    DriveLetters = $letters
    PerfReadBytes = $perfRead
    PerfWriteBytes = $perfWrite
    HasPerfIO = $hasPerf
    Spanned = $isSpanned
  }
});
$mountMap = @{};
foreach ($d in @([System.IO.DriveInfo]::GetDrives())) {
  try {
    if (-not $d.IsReady) { continue }
    $dt = [int]$d.DriveType;
    if ($dt -eq 5 -or $dt -eq 6 -or $dt -eq 1) { continue }
    $l = ($d.Name -replace '[^A-Za-z]','').ToUpper();
    if (-not $l -or $physLetters.ContainsKey($l)) { continue }
    if ($d.TotalSize -le 0) { continue }
    $key = $l + ':';
    $mountMap[$key] = @{
      Name = $key
      VolumeName = [string]$d.VolumeLabel
      FileSystem = [string]$d.DriveFormat
      ProviderName = ''
      DriveType = $dt
      Total = [uint64]$d.TotalSize
      Free = [uint64]$d.TotalFreeSpace
    };
  } catch {}
};
foreach ($ld in @(Get-CimInstance Win32_LogicalDisk)) {
  $dt = [int]$ld.DriveType;
  if ($dt -ne 2 -and $dt -ne 3 -and $dt -ne 4) { continue }
  $l = ([string]$ld.DeviceID -replace '[^A-Za-z]','').ToUpper();
  if (-not $l -or $physLetters.ContainsKey($l)) { continue }
  if (-not $ld.Size -or [uint64]$ld.Size -le 0) { continue }
  $key = $l + ':';
  if ($mountMap.ContainsKey($key)) {
    if ($ld.ProviderName) { $mountMap[$key].ProviderName = [string]$ld.ProviderName }
    if (-not $mountMap[$key].VolumeName -and $ld.VolumeName) { $mountMap[$key].VolumeName = [string]$ld.VolumeName }
    if (-not $mountMap[$key].FileSystem -and $ld.FileSystem) { $mountMap[$key].FileSystem = [string]$ld.FileSystem }
    if ($dt -eq 4) { $mountMap[$key].DriveType = 4 }
  } else {
    $mountMap[$key] = @{
      Name = $key
      VolumeName = [string]$ld.VolumeName
      FileSystem = [string]$ld.FileSystem
      ProviderName = [string]$ld.ProviderName
      DriveType = $dt
      Total = [uint64]$ld.Size
      Free = [uint64]$ld.FreeSpace
    };
  }
};
foreach ($md in @(Get-CimInstance Win32_MappedLogicalDisk)) {
  $l = ([string]$md.DeviceID -replace '[^A-Za-z]','').ToUpper();
  if (-not $l -or $physLetters.ContainsKey($l)) { continue }
  if (-not $md.Size -or [uint64]$md.Size -le 0) { continue }
  $key = $l + ':';
  if ($mountMap.ContainsKey($key)) {
    if ($md.ProviderName -and -not $mountMap[$key].ProviderName) { $mountMap[$key].ProviderName = [string]$md.ProviderName }
  } else {
    $mountMap[$key] = @{
      Name = $key
      VolumeName = [string]$md.VolumeName
      FileSystem = [string]$md.FileSystem
      ProviderName = [string]$md.ProviderName
      DriveType = 4
      Total = [uint64]$md.Size
      Free = [uint64]$md.FreeSpace
    };
  }
};
foreach ($wv in @(Get-CimInstance Win32_Volume)) {
  if ($wv.DriveLetter -or -not $wv.Name -or -not $wv.Capacity -or [uint64]$wv.Capacity -le 0) { continue }
  $vName = ([string]$wv.Name).TrimEnd('\');
  if ($vName -notmatch '^[A-Za-z]:\\.+') { continue }
  $vFS = [string]$wv.FileSystem;
  if ($vFS -notmatch '(?i)winfsp|dokan|fuse|rclone') { continue }
  if (-not $mountMap.ContainsKey($vName)) {
    $mountMap[$vName] = @{
      Name = $vName
      VolumeName = [string]$wv.Label
      FileSystem = $vFS
      ProviderName = ''
      DriveType = 3
      Total = [uint64]$wv.Capacity
      Free = [uint64]$wv.FreeSpace
    };
  }
};
$cloudMarker = '(?i)winfsp|dokan|fuse|rclone|clouddrive|alist|openlist|raidrive|webdav|davfs|juicefs|pcloud|seadrive|mountain duck';
$mounted = @($mountMap.Values | Where-Object {
  $_.DriveType -eq 4 -or
  (([string]$_.FileSystem + ' ' + [string]$_.VolumeName + ' ' + [string]$_.ProviderName) -match $cloudMarker)
} | ForEach-Object { [PSCustomObject]$_ });
[PSCustomObject]@{
  PhysicalDisks = $res
  MountedDrives = $mounted
} | ConvertTo-Json -Depth 4 -Compress`

func unmarshalWindowsPayloadSlice[T any](raw json.RawMessage) ([]T, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return nil, nil
	}
	if trimmed[0] == '[' {
		var list []T
		if err := json.Unmarshal(trimmed, &list); err != nil {
			return nil, err
		}
		return list, nil
	}
	var single T
	if err := json.Unmarshal(trimmed, &single); err != nil {
		return nil, err
	}
	return []T{single}, nil
}

func parseWindowsDiskQueryJSON(raw []byte) (windowsDiskQueryPayload, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return windowsDiskQueryPayload{}, nil
	}
	if trimmed[0] == '[' {
		phys, err := unmarshalWindowsPayloadSlice[windowsPhysicalDiskPayload](trimmed)
		if err != nil {
			return windowsDiskQueryPayload{}, err
		}
		return windowsDiskQueryPayload{PhysicalDisks: phys}, nil
	}
	var envelope struct {
		PhysicalDisks json.RawMessage `json:"PhysicalDisks"`
		MountedDrives json.RawMessage `json:"MountedDrives"`
	}
	if err := json.Unmarshal(trimmed, &envelope); err == nil && (len(bytes.TrimSpace(envelope.PhysicalDisks)) > 0 || len(bytes.TrimSpace(envelope.MountedDrives)) > 0) {
		phys, err := unmarshalWindowsPayloadSlice[windowsPhysicalDiskPayload](envelope.PhysicalDisks)
		if err != nil {
			return windowsDiskQueryPayload{}, err
		}
		mounted, err := unmarshalWindowsPayloadSlice[windowsMountedDrivePayload](envelope.MountedDrives)
		if err != nil {
			return windowsDiskQueryPayload{}, err
		}
		return windowsDiskQueryPayload{
			PhysicalDisks: phys,
			MountedDrives: mounted,
		}, nil
	}
	var single windowsPhysicalDiskPayload
	if err := json.Unmarshal(trimmed, &single); err != nil {
		return windowsDiskQueryPayload{}, err
	}
	return windowsDiskQueryPayload{PhysicalDisks: []windowsPhysicalDiskPayload{single}}, nil
}

func parseWindowsPhysicalDisksJSON(raw []byte) ([]windowsPhysicalDiskPayload, error) {
	parsed, err := parseWindowsDiskQueryJSON(raw)
	if err != nil {
		return nil, err
	}
	return parsed.PhysicalDisks, nil
}

var windowsCloudDriveMarkerKeywords = []string{
	"winfsp", "dokan", "fuse", "rclone", "clouddrive", "alist", "openlist",
	"raidrive", "webdav", "davfs", "juicefs", "pcloud", "seadrive", "mountain duck",
}

func isWindowsMountedRemoteDrive(item windowsMountedDrivePayload) bool {
	if item.DriveType == 4 {
		return true
	}
	if item.DriveType != 2 && item.DriveType != 3 {
		return false
	}
	combined := strings.ToLower(strings.Join([]string{item.FileSystem, item.VolumeName, item.ProviderName}, " "))
	for _, kw := range windowsCloudDriveMarkerKeywords {
		if strings.Contains(combined, kw) {
			return true
		}
	}
	return false
}

func classifyWindowsMountedDrive(item windowsMountedDrivePayload) (diskType string, model string) {
	combined := strings.ToLower(strings.Join([]string{item.FileSystem, item.VolumeName, item.ProviderName}, " "))
	cloudKeywords := []string{
		"winfsp", "dokan", "rclone", "clouddrive", "alist", "openlist", "raidrive",
		"webdav", "davfs", "onedrive", "gdrive", "google", "dropbox", "s3", "oss",
		"cos", "juicefs", "pcloud", "seadrive", "mountain duck", "pikpak", "aliyundrive",
	}
	isCloud := false
	for _, kw := range cloudKeywords {
		if strings.Contains(combined, kw) {
			isCloud = true
			break
		}
	}
	if isCloud || item.DriveType != 4 {
		diskType = "Cloud"
	} else {
		diskType = "Network"
	}

	var parts []string
	if prov := sanitizeMountSourceLabel(item.ProviderName, ""); prov != "" {
		parts = append(parts, prov)
	}
	if vol := cleanDiskText(item.VolumeName, 96); vol != "" {
		if len(parts) == 0 || !strings.Contains(strings.ToLower(parts[0]), strings.ToLower(vol)) {
			parts = append(parts, vol)
		}
	}
	if fs := cleanDiskText(item.FileSystem, 32); fs != "" {
		if len(parts) == 0 || !strings.Contains(strings.ToLower(strings.Join(parts, " ")), strings.ToLower(fs)) {
			parts = append(parts, fs)
		}
	}
	model = cleanDiskText(strings.Join(parts, " · "), 160)
	return diskType, model
}

func resolveWindowsDiskType(busType, mediaType string) string {
	bus := strings.ToLower(strings.TrimSpace(busType))
	media := strings.ToLower(strings.TrimSpace(mediaType))
	if bus == "17" || strings.Contains(bus, "nvme") {
		return "NVMe"
	}
	switch media {
	case "4", "ssd":
		return "SSD"
	case "3", "hdd":
		return "HDD"
	}
	return ""
}

func buildWindowsDiskDevices(
	ctx context.Context,
	query windowsDiskQueryPayload,
	diskCounters map[string]disk.IOCountersStat,
	perDiskRates map[string][2]float64,
	smartctlPath string,
) []DiskDevice {
	devices := make([]DiskDevice, 0, len(query.PhysicalDisks)+len(query.MountedDrives))
	for _, item := range query.PhysicalDisks {
		id := strings.TrimSpace(item.DeviceID)
		if id == "" {
			continue
		}
		dev := DiskDevice{
			Name:   "PhysicalDrive" + id,
			Model:  cleanDiskText(item.FriendlyName, 160),
			Type:   resolveWindowsDiskType(item.BusType, item.MediaType),
			System: item.System,
			Total:  item.Size,
		}
		if smartctlPath != "" {
			enrichDiskWithSmartctl(ctx, smartctlPath, "/dev/pd"+id, &dev)
		}
		if !item.Spanned {
			finalizeDiskUsage(&dev, item.Used, item.Free, item.PartTotal)
		}
		if item.HasPerfIO {
			if dev.ReadBytes == nil {
				v := item.PerfReadBytes
				dev.ReadBytes = &v
			}
			if dev.WriteBytes == nil {
				v := item.PerfWriteBytes
				dev.WriteBytes = &v
			}
		}

		keys := []string{dev.Name}
		if !item.Spanned {
			for _, letter := range item.DriveLetters {
				l := strings.ToUpper(strings.TrimSpace(letter))
				if l != "" {
					keys = append(keys, l+":")
				}
			}
		}
		applyDiskIOCountersFallback(&dev, keys, diskCounters, perDiskRates)
		devices = append(devices, dev)
	}

	seenMounted := make(map[string]struct{}, len(query.MountedDrives))
	for _, m := range query.MountedDrives {
		name := cleanDiskText(m.Name, 64)
		if name == "" || m.Total == 0 || !isWindowsMountedRemoteDrive(m) {
			continue
		}
		key := strings.ToUpper(name)
		if _, dup := seenMounted[key]; dup {
			continue
		}
		seenMounted[key] = struct{}{}

		free := m.Free
		if free > m.Total {
			free = m.Total
		}
		used := m.Total - free
		diskType, model := classifyWindowsMountedDrive(m)
		devices = append(devices, DiskDevice{
			Name:        name,
			Model:       model,
			Type:        diskType,
			System:      false,
			Total:       m.Total,
			Used:        used,
			Free:        free,
			UsedPercent: clampPercent(percentOf(used, m.Total)),
		})
	}
	return devices
}

func collectWindowsDiskDevices(
	ctx context.Context,
	diskCounters map[string]disk.IOCountersStat,
	perDiskRates map[string][2]float64,
	smartctlPath string,
) []DiskDevice {
	shell := "powershell.exe"
	if _, err := exec.LookPath(shell); err != nil {
		if pwsh, pwshErr := exec.LookPath("pwsh"); pwshErr == nil {
			shell = pwsh
		}
	}
	raw, err := runCommandWithTimeout(ctx, windowsDiskCmdTimeout, shell, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", windowsPowerShellUTF8Prefix+windowsDiskQueryScript)
	if err != nil {
		return nil
	}
	parsed, err := parseWindowsDiskQueryJSON(raw)
	if err != nil || (len(parsed.PhysicalDisks) == 0 && len(parsed.MountedDrives) == 0) {
		return nil
	}
	return buildWindowsDiskDevices(ctx, parsed, diskCounters, perDiskRates, smartctlPath)
}

// ---------- FreeBSD ----------

var freeBSDPartitionSuffixPattern = regexp.MustCompile(`^([a-zA-Z]+\d+)(?:p\d+|s\d+[a-z]?|\.[a-zA-Z0-9_-]+)+$`)

func freeBSDPhysicalDiskName(dev string) string {
	base := filepath.Base(strings.TrimSpace(dev))
	if m := freeBSDPartitionSuffixPattern.FindStringSubmatch(base); m != nil {
		return m[1]
	}
	return base
}

func isIgnoredFreeBSDDisk(name string) bool {
	name = strings.TrimSpace(name)
	if name == "" {
		return true
	}
	for _, prefix := range []string{"cd", "md", "pass", "ses"} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

type freeBSDGeomInfo struct {
	Model        string
	MediaSize    uint64
	RotationRate *int
}

func parseFreeBSDGeomDiskList(raw string) map[string]freeBSDGeomInfo {
	result := make(map[string]freeBSDGeomInfo)
	var currentName string
	var current freeBSDGeomInfo
	flush := func() {
		if currentName != "" {
			result[currentName] = current
		}
		currentName = ""
		current = freeBSDGeomInfo{}
	}

	scanner := bufio.NewScanner(strings.NewReader(raw))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "Geom name:") {
			flush()
			currentName = strings.TrimSpace(strings.TrimPrefix(line, "Geom name:"))
			continue
		}
		if currentName == "" {
			continue
		}
		// 严格不解析 ident: 字段（含序列号）。
		if strings.HasPrefix(line, "Mediasize:") {
			fields := strings.Fields(strings.TrimPrefix(line, "Mediasize:"))
			if len(fields) > 0 {
				if sz, err := strconv.ParseUint(fields[0], 10, 64); err == nil {
					current.MediaSize = sz
				}
			}
		} else if strings.HasPrefix(line, "descr:") {
			current.Model = cleanDiskText(strings.TrimPrefix(line, "descr:"), 160)
		} else if strings.HasPrefix(line, "rotationrate:") {
			val := strings.TrimSpace(strings.TrimPrefix(line, "rotationrate:"))
			if rate, err := strconv.Atoi(val); err == nil && rate >= 0 {
				r := rate
				current.RotationRate = &r
			}
		}
	}
	flush()
	return result
}

func parseFreeBSDLabelMap(raw string) map[string]string {
	labels := make(map[string]string)
	scanner := bufio.NewScanner(strings.NewReader(raw))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 3 || fields[0] == "Name" {
			continue
		}
		labels[fields[0]] = fields[len(fields)-1]
	}
	return labels
}

func collectFreeBSDDiskDevices(
	ctx context.Context,
	partitions []DiskPartition,
	diskCounters map[string]disk.IOCountersStat,
	perDiskRates map[string][2]float64,
	smartctlPath string,
) []DiskDevice {
	var diskNames []string
	if out, err := runCommandWithTimeout(ctx, freebsdDiskCmdTimeout, "sysctl", "-n", "kern.disks"); err == nil {
		for _, field := range strings.Fields(string(out)) {
			if !isIgnoredFreeBSDDisk(field) {
				diskNames = append(diskNames, field)
			}
		}
	}
	if len(diskNames) == 0 {
		return nil
	}

	var geomMap map[string]freeBSDGeomInfo
	if out, err := runCommandWithTimeout(ctx, freebsdDiskCmdTimeout, "geom", "disk", "list"); err == nil {
		geomMap = parseFreeBSDGeomDiskList(string(out))
	}

	disksByName := make(map[string]*DiskDevice, len(diskNames))
	for _, name := range diskNames {
		dev := &DiskDevice{Name: name}
		if strings.HasPrefix(name, "nda") || strings.HasPrefix(name, "nvd") {
			dev.Type = "NVMe"
		}
		if g, ok := geomMap[name]; ok {
			dev.Model = g.Model
			dev.Total = g.MediaSize
			if dev.Type == "" && g.RotationRate != nil {
				if *g.RotationRate == 0 {
					dev.Type = "SSD"
				} else {
					dev.Type = "HDD"
				}
			}
		}
		disksByName[name] = dev
	}

	var labelMap map[string]string
	resolveFreeBSDPhys := func(part DiskPartition) []string {
		dev := strings.TrimSpace(part.Device)
		if strings.HasPrefix(dev, "/dev/") {
			rel := strings.TrimPrefix(dev, "/dev/")
			if phys := freeBSDPhysicalDiskName(rel); phys != "" {
				if _, ok := disksByName[phys]; ok {
					return []string{phys}
				}
			}
			if labelMap == nil {
				if out, err := runCommandWithTimeout(ctx, freebsdDiskCmdTimeout, "glabel", "status"); err == nil {
					labelMap = parseFreeBSDLabelMap(string(out))
				} else {
					labelMap = map[string]string{}
				}
			}
			if provider, ok := labelMap[rel]; ok {
				if phys := freeBSDPhysicalDiskName(provider); phys != "" {
					if _, ok := disksByName[phys]; ok {
						return []string{phys}
					}
				}
			}
		}
		if strings.EqualFold(part.Fstype, "zfs") && dev != "" {
			pool := strings.SplitN(strings.TrimPrefix(dev, "zfs:"), "/", 2)[0]
			if pool != "" {
				if out, err := runCommandWithTimeout(ctx, freebsdDiskCmdTimeout, "zpool", "status", pool); err == nil {
					seen := make(map[string]struct{})
					var matched []string
					for _, token := range strings.Fields(string(out)) {
						phys := freeBSDPhysicalDiskName(token)
						if _, ok := disksByName[phys]; ok {
							if _, dup := seen[phys]; !dup {
								seen[phys] = struct{}{}
								matched = append(matched, phys)
							}
						}
					}
					return matched
				}
			}
		}
		return nil
	}

	usedByDisk := make(map[string]uint64, len(disksByName))
	freeByDisk := make(map[string]uint64, len(disksByName))
	partTotalByDisk := make(map[string]uint64, len(disksByName))
	for _, part := range partitions {
		physDisks := resolveFreeBSDPhys(part)
		if len(physDisks) == 0 {
			continue
		}
		if filepath.Clean(strings.TrimSpace(part.Mountpoint)) == "/" {
			for _, d := range physDisks {
				if dev, ok := disksByName[d]; ok {
					dev.System = true
				}
			}
		}
		if len(physDisks) == 1 {
			d := physDisks[0]
			usedByDisk[d] += part.Used
			freeByDisk[d] += part.Free
			partTotalByDisk[d] += part.Total
		}
	}

	sort.Strings(diskNames)
	devices := make([]DiskDevice, 0, len(diskNames))
	for _, name := range diskNames {
		dev := disksByName[name]
		if smartctlPath != "" {
			enrichDiskWithSmartctl(ctx, smartctlPath, "/dev/"+name, dev)
		}
		finalizeDiskUsage(dev, usedByDisk[name], freeByDisk[name], partTotalByDisk[name])
		applyDiskIOCountersFallback(dev, []string{name}, diskCounters, perDiskRates)
		devices = append(devices, *dev)
	}
	return devices
}
