package metrics

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"encoding/xml"
	"io"
	"maps"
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
	"unicode/utf16"

	"cyber_monitor/internal/cmdutil"

	"github.com/shirou/gopsutil/v4/disk"
)

const (
	maxDiskDevices        = 64
	smartctlDeviceTimeout = 4 * time.Second
	darwinDiskCmdTimeout  = 4 * time.Second
	windowsDiskCmdTimeout = 15 * time.Second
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
	diskCounters, _ := readLocalDiskIOCounters(c.snapshotWindowsPhysDriveKeys())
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
		devices = c.collectWindowsDiskDevices(ctx, diskCounters, perDiskRates, smartctlPath)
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
	if ctx.Err() == nil {
		c.syncRemoteDiskCacheFromDetails(extractMountedRemoteDiskDevices(devices), len(devices) > 0, time.Now())
	}
	return devices, primaryType
}

func extractMountedRemoteDiskDevices(devices []DiskDevice) []DiskDevice {
	var remote []DiskDevice
	for _, dev := range devices {
		if isMountedRemoteDiskType(dev.Type) {
			remote = append(remote, dev)
		}
	}
	return remote
}

func (c *Collector) syncRemoteDiskCacheFromDetails(remoteDevs []DiskDevice, hasAnyDevice bool, now time.Time) {
	if c == nil {
		return
	}
	c.remoteDiskMu.Lock()
	defer c.remoteDiskMu.Unlock()
	c.diskDetailsCollectedOnce = true
	if hasAnyDevice || c.remoteDiskAt.IsZero() {
		c.remoteDiskGen++
		c.remoteDiskDevices = cloneDiskDevicesLocal(remoteDevs)
		c.remoteDiskCache = remoteDiskDevicesToPartitions(remoteDevs)
		c.remoteDiskAt = now
	}
}

// HasCollectedDiskDetails 报告本 Collector 是否实际完成过一次 CollectDiskDetails 采集。
func (c *Collector) HasCollectedDiskDetails() bool {
	if c == nil {
		return false
	}
	c.remoteDiskMu.RLock()
	defer c.remoteDiskMu.RUnlock()
	return c.diskDetailsCollectedOnce
}

// MountedRemoteDiskDevices 返回最近一次周期采集到的挂载云盘/网络盘/程序挂载本地盘列表副本。
func (c *Collector) MountedRemoteDiskDevices() ([]DiskDevice, bool) {
	if c == nil {
		return nil, false
	}
	c.remoteDiskMu.RLock()
	defer c.remoteDiskMu.RUnlock()
	if c.remoteDiskAt.IsZero() {
		return nil, false
	}
	return cloneDiskDevicesLocal(c.remoteDiskDevices), true
}

func cloneDiskDevicesLocal(src []DiskDevice) []DiskDevice {
	if len(src) == 0 {
		return nil
	}
	copied := make([]DiskDevice, len(src))
	for i, item := range src {
		if item.PowerOnHours != nil {
			v := *item.PowerOnHours
			item.PowerOnHours = &v
		}
		if item.ReadBytes != nil {
			v := *item.ReadBytes
			item.ReadBytes = &v
		}
		if item.WriteBytes != nil {
			v := *item.WriteBytes
			item.WriteBytes = &v
		}
		copied[i] = item
	}
	return copied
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
					MajorMinor: mount.MajorMinor,
					StatPath:   resolveHostMountPath(hostRoot, mount.Mountpoint),
					ReadOnly:   mount.ReadOnly,
				})
			}
			if usage := collectPartitionUsageCached(candidates, hostRoot, mountDirCache, blockTotalCache); len(usage) > 0 {
				return usage
			}
		}
	}

	partitions, _ := disk.Partitions(false)
	if len(partitions) == 0 {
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

// IsMountedRemoteDiskType 判断 DiskDevice.Type 是否属于挂载云盘/网络盘/FUSE 类型。
func IsMountedRemoteDiskType(diskType string) bool {
	return isMountedRemoteDiskType(diskType)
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

// SortDiskDevices 按「系统盘优先、本地物理盘次之、挂载云盘/网络盘最后，同组按名称升序」排序。
func SortDiskDevices(devices []DiskDevice) {
	sortDiskDevices(devices)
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

// NormalizeDiskMediaType 仅返回规范化的物理磁盘介质类型（NVMe / SSD / HDD）；
// Cloud / Network / FUSE 等非物理介质返回空串，确保不覆盖节点系统盘介质类型。
func NormalizeDiskMediaType(raw string) string {
	return normalizeDiskMediaType(raw)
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

type smartctlSCSIDirectionCounter struct {
	TotalBytesProcessed *uint64         `json:"total_bytes_processed"`
	GigabytesProcessed  json.RawMessage `json:"gigabytes_processed"`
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
	ATADeviceStatistics *struct {
		Pages []struct {
			Number int    `json:"number"`
			Name   string `json:"name"`
			Table  []struct {
				Name  string  `json:"name"`
				Value *uint64 `json:"value"`
				Flags *struct {
					Valid *bool `json:"valid"`
				} `json:"flags"`
			} `json:"table"`
		} `json:"pages"`
	} `json:"ata_device_statistics"`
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
	SCSIErrorCounterLog *struct {
		Read  *smartctlSCSIDirectionCounter `json:"read"`
		Write *smartctlSCSIDirectionCounter `json:"write"`
	} `json:"scsi_error_counter_log"`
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
	cmd := exec.CommandContext(cmdCtx, smartctlPath, "--json=c", "-n", "standby", "-x", devPath)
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

	blockSize := payload.LogicalBlockSize
	if blockSize == 0 {
		blockSize = defaultLogicalBlkSize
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

	// ATA GP Log 0x04 (Device Statistics，由 smartctl -x 输出)：现代 SATA HDD/SSD 的标准 64 位终身扇区读写统计。
	if payload.ATADeviceStatistics != nil {
		for _, page := range payload.ATADeviceStatistics.Pages {
			for _, entry := range page.Table {
				if entry.Value == nil {
					continue
				}
				if entry.Flags != nil && entry.Flags.Valid != nil && !*entry.Flags.Valid {
					continue
				}
				switch strings.ToLower(strings.TrimSpace(entry.Name)) {
				case "logical sectors written":
					if info.WriteBytes == nil {
						v := mulUint64Saturating(*entry.Value, blockSize)
						info.WriteBytes = &v
					}
				case "logical sectors read":
					if info.ReadBytes == nil {
						v := mulUint64Saturating(*entry.Value, blockSize)
						info.ReadBytes = &v
					}
				case "power-on hours":
					if info.PowerOnHours == nil {
						v := *entry.Value
						info.PowerOnHours = &v
					}
				}
			}
		}
	}

	if payload.ATASmartAttributes != nil {
		for _, attr := range payload.ATASmartAttributes.Table {
			if attr.ID == 9 {
				if info.PowerOnHours == nil {
					if hours, ok := parseATAPowerOnHours(attr.Raw.Value, attr.Raw.String); ok {
						info.PowerOnHours = &hours
					}
				}
				continue
			}
			if isWrite, bytesVal, ok := parseATASmartIOBytes(attr.ID, attr.Name, attr.Raw.Value, attr.Raw.String, blockSize); ok {
				if isWrite {
					if info.WriteBytes == nil {
						v := bytesVal
						info.WriteBytes = &v
					}
				} else if info.ReadBytes == nil {
					v := bytesVal
					info.ReadBytes = &v
				}
			}
		}
	}

	if payload.SCSIErrorCounterLog != nil {
		if info.ReadBytes == nil {
			if v, ok := parseSmartctlSCSIDirectionBytes(payload.SCSIErrorCounterLog.Read); ok {
				info.ReadBytes = &v
			}
		}
		if info.WriteBytes == nil {
			if v, ok := parseSmartctlSCSIDirectionBytes(payload.SCSIErrorCounterLog.Write); ok {
				info.WriteBytes = &v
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

var smartctlRawSizeHintPattern = regexp.MustCompile(`[\(\[]\s*([0-9]+(?:\.[0-9]+)?)\s*(kib|mib|gib|tib|pib|kb|mb|gb|tb|pb)\s*[\)\]]`)

func parseSmartctlRawSizeHintBytes(rawStr string) (uint64, bool) {
	m := smartctlRawSizeHintPattern.FindStringSubmatch(strings.ToLower(strings.TrimSpace(rawStr)))
	if len(m) != 3 {
		return 0, false
	}
	num, err := strconv.ParseFloat(m[1], 64)
	if err != nil || math.IsNaN(num) || math.IsInf(num, 0) || num < 0 {
		return 0, false
	}
	var scale float64
	switch m[2] {
	case "kb":
		scale = 1e3
	case "mb":
		scale = 1e6
	case "gb":
		scale = 1e9
	case "tb":
		scale = 1e12
	case "pb":
		scale = 1e15
	case "kib":
		scale = 1024
	case "mib":
		scale = 1024 * 1024
	case "gib":
		scale = 1024 * 1024 * 1024
	case "tib":
		scale = 1024 * 1024 * 1024 * 1024
	case "pib":
		scale = 1024 * 1024 * 1024 * 1024 * 1024
	default:
		return 0, false
	}
	bytesFloat := num * scale
	if math.IsNaN(bytesFloat) || math.IsInf(bytesFloat, 0) || bytesFloat >= float64(math.MaxUint64) {
		return math.MaxUint64, true
	}
	return uint64(math.Round(bytesFloat)), true
}

func parseATASmartIOBytes(attrID int, attrName string, rawVal uint64, rawStr string, blockSize uint64) (isWrite bool, bytesVal uint64, ok bool) {
	lower := strings.ToLower(strings.TrimSpace(attrName))
	for _, reject := range []string{"temp", "error", "wear", "life", "remain", "erase", "program_page", "fail", "retry"} {
		if strings.Contains(lower, reject) {
			return false, 0, false
		}
	}
	switch attrID {
	case 241:
		if strings.Contains(lower, "read") && !strings.Contains(lower, "writ") {
			return false, 0, false
		}
		isWrite = true
	case 242:
		if strings.Contains(lower, "writ") && !strings.Contains(lower, "read") {
			return false, 0, false
		}
		isWrite = false
	case 246:
		switch {
		case strings.Contains(lower, "lba") && strings.Contains(lower, "writ"),
			strings.Contains(lower, "host_writ"),
			strings.Contains(lower, "total_writ"):
			isWrite = true
		case strings.Contains(lower, "lba") && strings.Contains(lower, "read"),
			strings.Contains(lower, "host_read"),
			strings.Contains(lower, "total_read"):
			isWrite = false
		default:
			return false, 0, false
		}
	default:
		return false, 0, false
	}

	const (
		kib = uint64(1024)
		mib = 1024 * kib
		gib = 1024 * mib
	)
	switch {
	case strings.Contains(lower, "32mib"):
		return isWrite, mulUint64Saturating(rawVal, 32*mib), true
	case strings.Contains(lower, "64kib"), strings.Contains(lower, "65536"):
		return isWrite, mulUint64Saturating(rawVal, 64*kib), true
	case strings.Contains(lower, "gib"), strings.HasSuffix(lower, "_gb"):
		return isWrite, mulUint64Saturating(rawVal, gib), true
	case strings.Contains(lower, "mib"), strings.HasSuffix(lower, "_mb"):
		return isWrite, mulUint64Saturating(rawVal, mib), true
	}

	unit := blockSize
	if unit == 0 || strings.Contains(lower, "lba") {
		unit = defaultLogicalBlkSize
	}
	baseBytes := mulUint64Saturating(rawVal, unit)
	// 部分 SATA SSD 在 drivedb 中虽名为 Total_LBAs_Written，实际以 32MiB/65536 扇区计数，
	// smartctl 会在 raw.string 附带换算值（如 "10000 [327 GB]"），显著大于扇区估算时优先采用。
	if hintBytes, hasHint := parseSmartctlRawSizeHintBytes(rawStr); hasHint && rawVal > 0 && hintBytes > mulUint64Saturating(baseBytes, 16) {
		return isWrite, hintBytes, true
	}
	return isWrite, baseBytes, true
}

func parseSmartctlSCSIDirectionBytes(counter *smartctlSCSIDirectionCounter) (uint64, bool) {
	if counter == nil {
		return 0, false
	}
	if counter.TotalBytesProcessed != nil {
		return *counter.TotalBytesProcessed, true
	}
	trimmed := bytes.TrimSpace(counter.GigabytesProcessed)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return 0, false
	}
	var gb float64
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return 0, false
		}
		parsed, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
		if err != nil {
			return 0, false
		}
		gb = parsed
	} else {
		if err := json.Unmarshal(trimmed, &gb); err != nil {
			return 0, false
		}
	}
	if math.IsNaN(gb) || math.IsInf(gb, 0) || gb < 0 {
		return 0, false
	}
	bytesFloat := gb * 1e9
	if math.IsInf(bytesFloat, 0) || bytesFloat >= float64(math.MaxUint64) {
		return math.MaxUint64, true
	}
	return uint64(math.Round(bytesFloat)), true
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
	if !hasSystem {
		mountRoot := strings.TrimSpace(hostRoot)
		if mountRoot == "" {
			mountRoot = "/"
		}
		if mounts, err := readHostMounts(mountRoot); err == nil {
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
		if strings.EqualFold(plistString(info, "VirtualOrPhysical"), "Virtual") ||
			strings.EqualFold(plistString(info, "BusProtocol"), "Disk Image") {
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
	for _, extra := range []string{
		"/var/lib/lxcfs",
		"/tmp/.mount_",
		"/private/var/vm",
		"/private/var/run",
		"/mnt/wsl",
		"/mnt/wslg",
		"/var/lib/orbstack",
		"/Library/Containers",
		"/Volumes/.timemachine",
		"/Volumes/com.apple.TimeMachine",
		"/Volumes/com.apple.TimeMachine.localsnapshots",
	} {
		if cleaned == extra || strings.HasPrefix(cleaned, extra+"/") || (strings.HasPrefix(cleaned, extra) && strings.HasSuffix(extra, "_")) {
			return true
		}
	}
	return false
}

// isLocalVirtualContainerMount 识别从宿主机总硬盘划出、或本地目录叠加/加密/共享的虚拟挂载
// （如 macOS OrbStack 容器共享盘 /Users/<user>/OrbStack、VM 共享目录、本地加密/union/mergerfs FUSE 等），
// 避免被误识别为独立新硬盘并重复计入节点总磁盘容量。
func isLocalVirtualContainerMount(device, mountpoint, fstype string) bool {
	fs := strings.ToLower(strings.TrimSpace(fstype))
	devLower := strings.ToLower(strings.TrimSpace(device))
	cleaned := filepath.Clean(strings.TrimSpace(mountpoint))

	if devLower == "orbstack" ||
		strings.HasPrefix(devLower, "orbstack:") ||
		strings.HasSuffix(devLower, ":/orbstack") ||
		strings.Contains(devLower, ":/orbstack/") ||
		strings.Contains(fs, "orbstack") {
		return true
	}
	parts := strings.Split(strings.TrimPrefix(strings.ToLower(cleaned), "/"), "/")
	if len(parts) >= 3 && (parts[0] == "users" || parts[0] == "home") && parts[2] == "orbstack" {
		return true
	}

	switch fs {
	case "virtiofs", "fuse.virtiofs", "9p", "fuse.9p",
		"vboxsf", "fuse.vboxsf", "vmhgfs", "fuse.vmhgfs-fuse",
		"prl_fs", "fuse.prl_fs", "hgfs", "drvfs", "fuse.drvfs",
		"plan9", "fuse.plan9", "osxfs", "grpcfuse", "fuse.grpcfuse",
		"fuse.gocryptfs", "gocryptfs", "fuse.encfs", "encfs",
		"fuse.ecryptfs", "ecryptfs", "fuse.securefs", "securefs",
		"fuse.bindfs", "bindfs", "fuse.squashfuse", "squashfuse",
		"fuse.archivemount", "archivemount", "fuse.rofs", "rofs",
		"fuse.overlayfs", "fuse.unionfs", "fuse.unionfs-fuse", "unionfs-fuse",
		"fuse.mergerfs", "mergerfs", "fuse.mhddfs", "mhddfs",
		"fuse.gvfs", "fuse.kio-fuse", "fuse.dconf", "fuse.doc",
		"fuse.ifuse", "fuse.mtpfs", "fuse.jmtpfs", "fuse.simple-mtpfs",
		"fuse.gphotofs", "fuse.obexfs":
		return true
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
	if isLocalVirtualContainerMount(device, mountpoint, fstype) {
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
		"iso9660", "udf", "cdfs", "ramfs", "cgroup", "cgroup2", "bpf", "nsfs",
		"securityfs", "pstore", "debugfs", "tracefs", "hugetlbfs", "configfs",
		"mqueue", "devpts", "binfmt_misc", "rpc_pipefs", "devicefs":
		return "", "", false
	}

	cloudKeywords := []string{
		"rclone", "s3fs", "goofys", "geesefs", "ossfs", "cosfs", "obsfs", "bosfs",
		"juicefs", "clouddrive", "cloudfs", "alist", "openlist", "raidrive", "davfs", "webdav",
		"onedrive", "gdrive", "dropbox", "pcloud", "seadrive", "pikpak",
		"aliyundrive", "quark", "115pan", "115drive", "115cloud", "115open", "115网盘", "115云",
		"123pan", "winfsp", "dokan",
	}
	combined := fs + " " + devLower
	for _, kw := range cloudKeywords {
		if strings.Contains(combined, kw) {
			return "Cloud", sanitizeMountSourceLabel(device, fstype), true
		}
	}
	if containsBoundedCloudToken(combined, "115", true) {
		return "Cloud", sanitizeMountSourceLabel(device, fstype), true
	}

	switch fs {
	case "cifs", "smbfs", "smb", "smb2", "smb3", "nfs", "nfs4", "sshfs", "fuse.sshfs", "ceph", "cephfs", "glusterfs":
		return "Network", sanitizeMountSourceLabel(device, fstype), true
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
		statFn := remoteMountUsageStat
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
			entry.usage, entry.err = statFn(path)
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
		if parts, _ := disk.Partitions(true); len(parts) > 0 {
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

	type remoteTarget struct {
		mp       string
		statPath string
		diskType string
		model    string
	}
	seen := make(map[string]struct{}, len(candidates))
	targets := make([]remoteTarget, 0, len(candidates))
	for _, c := range candidates {
		diskType, model, ok := classifyMountedRemoteFilesystem(c.Device, c.Mountpoint, c.Fstype)
		if !ok {
			continue
		}
		mp := filepath.Clean(strings.TrimSpace(c.Mountpoint))
		if _, dup := seen[mp]; dup {
			continue
		}
		seen[mp] = struct{}{}
		targets = append(targets, remoteTarget{
			mp:       mp,
			statPath: c.StatPath,
			diskType: diskType,
			model:    model,
		})
	}
	if len(targets) == 0 {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}

	// 并发 stat 远端/云盘挂载点，避免单个失联 NFS/SMB 挂载阻塞排在其后的健康云盘。
	results := make([]DiskDevice, len(targets))
	valid := make([]bool, len(targets))
	workers := len(targets)
	if workers > 8 {
		workers = 8
	}
	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup
	for i, target := range targets {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		go func(idx int, t remoteTarget) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-sem }()

			usage, err := statRemoteMountUsageWithTimeout(ctx, t.statPath, remoteMountStatTimeout)
			if err != nil || usage == nil || (usage.Total == 0 && usage.Used == 0) {
				return
			}
			used := usage.Used
			if usage.Total > 0 && used > usage.Total {
				used = usage.Total
			}
			free := usage.Free
			if usage.Total >= used && (free == 0 || free > usage.Total) {
				free = usage.Total - used
			}
			results[idx] = DiskDevice{
				Name:        t.mp,
				Model:       t.model,
				Type:        t.diskType,
				System:      false,
				Total:       usage.Total,
				Used:        used,
				Free:        free,
				UsedPercent: clampPercent(percentOf(used, usage.Total)),
			}
			valid[idx] = true
		}(i, target)
	}
	wg.Wait()

	devices := make([]DiskDevice, 0, len(targets))
	for i := range results {
		if valid[i] {
			devices = append(devices, results[i])
		}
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

func (c *Collector) snapshotWindowsPhysDriveKeys() map[string]struct{} {
	keys, _, _ := c.snapshotWindowsPhysDriveState()
	return keys
}

func (c *Collector) snapshotWindowsPhysDriveKeysWithGen() (map[string]struct{}, uint64) {
	keys, _, gen := c.snapshotWindowsPhysDriveState()
	return keys, gen
}

func (c *Collector) snapshotWindowsPhysDriveState() (map[string]struct{}, bool, uint64) {
	if c == nil {
		return nil, false, 0
	}
	c.remoteDiskMu.RLock()
	defer c.remoteDiskMu.RUnlock()
	gen := c.windowsPhysKeysGen
	auth := c.windowsPhysInventoryAuthoritative
	if len(c.windowsPhysDriveKeys) == 0 {
		return nil, auth, gen
	}
	copied := make(map[string]struct{}, len(c.windowsPhysDriveKeys))
	for k := range c.windowsPhysDriveKeys {
		copied[k] = struct{}{}
	}
	return copied, auth, gen
}

func (c *Collector) setWindowsPhysDriveKeys(query windowsDiskQueryPayload) {
	if c == nil {
		return
	}
	keys := make(map[string]struct{}, len(query.PhysicalDisks)*2+len(query.PhysicalAccessPaths))
	for _, pd := range query.PhysicalDisks {
		for _, letter := range pd.DriveLetters {
			l := strings.ToUpper(strings.TrimSpace(letter))
			if len(l) == 1 && l[0] >= 'A' && l[0] <= 'Z' {
				keys[l+":"] = struct{}{}
			}
		}
	}
	for _, ap := range query.PhysicalAccessPaths {
		if k := normalizeMountpointKey(ap); k != "" {
			keys[k] = struct{}{}
		}
	}
	authoritative := query.HasAuthoritativePhysicalInventory && len(keys) > 0
	c.remoteDiskMu.Lock()
	if !maps.Equal(c.windowsPhysDriveKeys, keys) || c.windowsPhysInventoryAuthoritative != authoritative {
		c.windowsPhysDriveKeys = keys
		c.windowsPhysInventoryAuthoritative = authoritative
		c.windowsPhysKeysGen++
	}
	c.remoteDiskMu.Unlock()
}

func (c *Collector) sampleMountedRemotePartitionsAt(now time.Time) []DiskPartition {
	c.remoteDiskMu.Lock()
	if c.remoteDiskAt.IsZero() && !c.remoteDiskRefreshing {
		c.remoteDiskRefreshing = true
		startGen := c.remoteDiskGen
		c.remoteDiskMu.Unlock()

		ctx, cancel := context.WithTimeout(context.Background(), 1200*time.Millisecond)
		physKeys, physAuth, _ := c.snapshotWindowsPhysDriveState()
		parts, devs, ok := collectRemoteDiskData(ctx, c.hostRoot, physKeys, physAuth)
		cancel()

		c.remoteDiskMu.Lock()
		if c.remoteDiskGen != startGen {
			// CollectDiskDetails 在快速探测期间已写入更新鲜的远端挂载缓存，直接沿用避免回退。
			c.remoteDiskRefreshing = false
			res := append([]DiskPartition(nil), c.remoteDiskCache...)
			c.remoteDiskMu.Unlock()
			return res
		}
		if ok || len(parts) > 0 || len(devs) > 0 {
			c.remoteDiskCache = parts
			c.remoteDiskDevices = cloneDiskDevicesLocal(devs)
		}
		if ok {
			c.remoteDiskAt = now
			c.remoteDiskRefreshing = false
			res := append([]DiskPartition(nil), c.remoteDiskCache...)
			c.remoteDiskMu.Unlock()
			return res
		}
		// 首次 1.2s 快速探测若因慢云盘/失联挂载超时，立即转入 4s 后台补采，不再空等 30s。
		bgGen := c.remoteDiskGen
		res := append([]DiskPartition(nil), c.remoteDiskCache...)
		c.remoteDiskMu.Unlock()

		hostRoot := c.hostRoot
		go func() {
			defer func() {
				if rec := recover(); rec != nil {
					c.remoteDiskMu.Lock()
					c.remoteDiskRefreshing = false
					c.remoteDiskMu.Unlock()
				}
			}()
			bgCtx, bgCancel := context.WithTimeout(context.Background(), 4*time.Second)
			bgPhysKeys, bgPhysAuth, _ := c.snapshotWindowsPhysDriveState()
			bgParts, bgDevs, bgOK := collectRemoteDiskData(bgCtx, hostRoot, bgPhysKeys, bgPhysAuth)
			bgCancel()

			c.remoteDiskMu.Lock()
			if c.remoteDiskGen == bgGen {
				if bgOK || len(bgParts) > 0 || len(bgDevs) > 0 {
					c.remoteDiskCache = bgParts
					c.remoteDiskDevices = cloneDiskDevicesLocal(bgDevs)
				}
				c.remoteDiskAt = time.Now()
			}
			c.remoteDiskRefreshing = false
			c.remoteDiskMu.Unlock()
		}()
		return res
	}

	needAsync := !c.remoteDiskRefreshing && !c.remoteDiskAt.IsZero() && now.Sub(c.remoteDiskAt) >= remoteDiskRefreshInterval
	var asyncGen uint64
	if needAsync {
		c.remoteDiskRefreshing = true
		asyncGen = c.remoteDiskGen
	}
	res := append([]DiskPartition(nil), c.remoteDiskCache...)
	c.remoteDiskMu.Unlock()

	if needAsync {
		hostRoot := c.hostRoot
		go func() {
			defer func() {
				if rec := recover(); rec != nil {
					c.remoteDiskMu.Lock()
					c.remoteDiskRefreshing = false
					c.remoteDiskMu.Unlock()
				}
			}()
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			asyncPhysKeys, asyncPhysAuth, _ := c.snapshotWindowsPhysDriveState()
			parts, devs, ok := collectRemoteDiskData(ctx, hostRoot, asyncPhysKeys, asyncPhysAuth)
			cancel()

			c.remoteDiskMu.Lock()
			if c.remoteDiskGen == asyncGen {
				if ok || len(parts) > 0 || len(devs) > 0 {
					c.remoteDiskCache = parts
					c.remoteDiskDevices = cloneDiskDevicesLocal(devs)
				}
				c.remoteDiskAt = time.Now()
			}
			c.remoteDiskRefreshing = false
			c.remoteDiskMu.Unlock()
		}()
	}
	return res
}

func collectRemoteDiskData(ctx context.Context, hostRoot string, windowsPhysDriveKeys map[string]struct{}, authoritativePhysInventory bool) ([]DiskPartition, []DiskDevice, bool) {
	switch runtime.GOOS {
	case "linux", "darwin", "freebsd":
		devs := collectMountedRemoteDiskDevices(ctx, hostRoot)
		sortDiskDevices(devs)
		sanitizeDiskDevices(&devs)
		parts := remoteDiskDevicesToPartitions(devs)
		return parts, devs, ctx.Err() == nil
	case "windows":
		scanned := scanWindowsLogicalDrives(ctx)
		parts, devs := collectWindowsMountedRemotePartitionsWithInventory(scanned, windowsPhysDriveKeys, authoritativePhysInventory)
		sortDiskDevices(devs)
		sanitizeDiskDevices(&devs)
		return parts, devs, ctx.Err() == nil
	default:
		return nil, nil, true
	}
}

func remoteDiskDevicesToPartitions(devs []DiskDevice) []DiskPartition {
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
	return parts
}

// ---------- Windows ----------

type windowsLogicalDriveInfo struct {
	Name               string
	VolumeName         string
	FileSystem         string
	ProviderName       string
	DosDevice          string
	DriveType          int
	Total              uint64
	Free               uint64
	HasPhysicalDiskNum bool
	PhysicalDiskNum    uint32
	PhysicalDiskNums   []uint32
}

// windowsStringSlice 兼容 PowerShell 5.1 ConvertTo-Json 将单元素数组展平为字符串或 null 的情况。
type windowsStringSlice []string

func (s *windowsStringSlice) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		*s = nil
		return nil
	}
	if trimmed[0] == '[' {
		var list []string
		if err := json.Unmarshal(trimmed, &list); err != nil {
			return err
		}
		*s = list
		return nil
	}
	var single string
	if err := json.Unmarshal(trimmed, &single); err != nil {
		return err
	}
	if strings.TrimSpace(single) == "" {
		*s = nil
		return nil
	}
	*s = []string{single}
	return nil
}

type windowsPhysicalDiskPayload struct {
	DeviceID       string             `json:"DeviceId"`
	FriendlyName   string             `json:"FriendlyName"`
	BusType        string             `json:"BusType"`
	MediaType      string             `json:"MediaType"`
	Size           uint64             `json:"Size"`
	Used           uint64             `json:"Used"`
	Free           uint64             `json:"Free"`
	PartTotal      uint64             `json:"PartTotal"`
	System         bool               `json:"System"`
	DriveLetters   windowsStringSlice `json:"DriveLetters"`
	PerfReadBytes  uint64             `json:"PerfReadBytes"`
	PerfWriteBytes uint64             `json:"PerfWriteBytes"`
	HasPerfIO      bool               `json:"HasPerfIO"`
	Spanned        bool               `json:"Spanned"`
}

type windowsMountedDrivePayload struct {
	Name         string `json:"Name"`
	VolumeName   string `json:"VolumeName"`
	FileSystem   string `json:"FileSystem"`
	ProviderName string `json:"ProviderName"`
	DosDevice    string `json:"DosDevice,omitempty"`
	DriveType    int    `json:"DriveType"`
	Total        uint64 `json:"Total"`
	Free         uint64 `json:"Free"`
}

type windowsDiskQueryPayload struct {
	PhysicalDisks                     []windowsPhysicalDiskPayload `json:"PhysicalDisks"`
	MountedDrives                     []windowsMountedDrivePayload `json:"MountedDrives"`
	PhysicalAccessPaths               []string                     `json:"PhysicalAccessPaths,omitempty"`
	HasAuthoritativePhysicalInventory bool                         `json:"-"`
}

const windowsDiskQueryScript = `$ErrorActionPreference = 'SilentlyContinue';
$sysLetter = ($env:SystemDrive -replace '[^A-Za-z]','').ToUpper();
$parts = @(Get-Partition);
$vols = @{};
foreach ($v in @(Get-Volume)) {
  if ($v.DriveLetter) {
    $l = ([string]$v.DriveLetter -replace '[^A-Za-z]','').ToUpper();
    if ($l.Length -eq 1) { $vols[$l] = $v }
  }
};
$logicalMap = @{};
foreach ($ld in @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=2 OR DriveType=3')) {
  $l = ([string]$ld.DeviceID -replace '[^A-Za-z]','').ToUpper();
  if ($l.Length -eq 1 -and $ld.Size -and [uint64]$ld.Size -gt 0) {
    [uint64]$ldFree = 0;
    if ($ld.FreeSpace) { $ldFree = [uint64]$ld.FreeSpace }
    $logicalMap[$l] = @{ Size = [uint64]$ld.Size; Free = $ldFree }
  }
};
$perfMap = @{};
$letterDiskSets = @{};
$accessPaths = @();
foreach ($p in $parts) {
  if ($p.DriveLetter) {
    $l = ([string]$p.DriveLetter -replace '[^A-Za-z]','').ToUpper();
    if ($l.Length -eq 1) {
      if (-not $letterDiskSets.ContainsKey($l)) { $letterDiskSets[$l] = @{} }
      $letterDiskSets[$l][[string]$p.DiskNumber] = $true;
    }
  }
  foreach ($ap in @($p.AccessPaths)) {
    $apStr = ([string]$ap).TrimEnd('\');
    if ($apStr -match '^[A-Za-z]:\\.+') { $accessPaths += $apStr }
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
$res = @();
$seenDiskIds = @{};
foreach ($diskObj in @(Get-PhysicalDisk)) {
  $id = [string]$diskObj.DeviceId;
  if (-not $id) { continue }
  $seenDiskIds[$id] = $true;
  $dParts = @($parts | Where-Object { [string]$_.DiskNumber -eq $id });
  $isSys = $false;
  $isSpanned = $false;
  [uint64]$used = 0; [uint64]$free = 0; [uint64]$partTotal = 0;
  $letterSeen = @{};
  $letters = @();
  foreach ($p in $dParts) {
    if ($p.DriveLetter) {
      $l = ([string]$p.DriveLetter -replace '[^A-Za-z]','').ToUpper();
      if ($l.Length -eq 1 -and -not $letterSeen.ContainsKey($l)) { $letterSeen[$l] = $true; $letters += $l }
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
    if ($l -eq $sysLetter) { $isSys = $true }
    $diskCount = 1;
    if ($letterDiskSets.ContainsKey($l)) { $diskCount = $letterDiskSets[$l].Count }
    if ($diskCount -gt 1) {
      $isSpanned = $true;
    } elseif ($vols.ContainsKey($l) -and $vols[$l].Size -gt 0) {
      $vol = $vols[$l];
      $partTotal += [uint64]$vol.Size;
      $free += [uint64]$vol.SizeRemaining;
      if ($vol.Size -ge $vol.SizeRemaining) { $used += [uint64]($vol.Size - $vol.SizeRemaining) }
    } elseif ($logicalMap.ContainsKey($l)) {
      $lm = $logicalMap[$l];
      $partTotal += $lm.Size;
      $free += $lm.Free;
      if ($lm.Size -ge $lm.Free) { $used += ($lm.Size - $lm.Free) }
    }
  };
  [uint64]$diskSize = 0;
  if ($diskObj.Size) { $diskSize = [uint64]$diskObj.Size }
  if ($diskSize -eq 0 -and $letters.Count -eq 0) { continue }
  $res += [PSCustomObject]@{
    DeviceId = $id
    FriendlyName = [string]$diskObj.FriendlyName
    BusType = [string]$diskObj.BusType
    MediaType = [string]$diskObj.MediaType
    Size = $diskSize
    Used = $used
    Free = $free
    PartTotal = $partTotal
    System = $isSys
    DriveLetters = @($letters)
    PerfReadBytes = $perfRead
    PerfWriteBytes = $perfWrite
    HasPerfIO = $hasPerf
    Spanned = $isSpanned
  }
};
foreach ($dd in @(Get-CimInstance Win32_DiskDrive)) {
  if ($null -eq $dd.Index) { continue }
  $id = [string]$dd.Index;
  if ($seenDiskIds.ContainsKey($id)) { continue }
  $seenDiskIds[$id] = $true;
  $isSys = $false;
  $isSpanned = $false;
  [uint64]$used = 0; [uint64]$free = 0; [uint64]$partTotal = 0;
  $letterSeen = @{};
  $letters = @();
  foreach ($wp in @(Get-CimAssociatedInstance -InputObject $dd -ResultClassName Win32_DiskPartition)) {
    foreach ($wld in @(Get-CimAssociatedInstance -InputObject $wp -ResultClassName Win32_LogicalDisk)) {
      $l = ([string]$wld.DeviceID -replace '[^A-Za-z]','').ToUpper();
      if ($l.Length -eq 1 -and -not $letterSeen.ContainsKey($l)) { $letterSeen[$l] = $true; $letters += $l }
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
    if ($l -eq $sysLetter) { $isSys = $true }
    $diskCount = 1;
    if ($letterDiskSets.ContainsKey($l)) { $diskCount = $letterDiskSets[$l].Count }
    if ($diskCount -gt 1) {
      $isSpanned = $true;
    } elseif ($logicalMap.ContainsKey($l)) {
      $lm = $logicalMap[$l];
      $partTotal += $lm.Size;
      $free += $lm.Free;
      if ($lm.Size -ge $lm.Free) { $used += ($lm.Size - $lm.Free) }
    }
  };
  [uint64]$ddSize = 0;
  if ($dd.Size) { $ddSize = [uint64]$dd.Size }
  if ($ddSize -eq 0 -and $letters.Count -eq 0) { continue }
  $res += [PSCustomObject]@{
    DeviceId = $id
    FriendlyName = [string]$dd.Model
    BusType = [string]$dd.InterfaceType
    MediaType = [string]$dd.MediaType
    Size = $ddSize
    Used = $used
    Free = $free
    PartTotal = $partTotal
    System = $isSys
    DriveLetters = @($letters)
    PerfReadBytes = $perfRead
    PerfWriteBytes = $perfWrite
    HasPerfIO = $hasPerf
    Spanned = $isSpanned
  }
};
[PSCustomObject]@{
  PhysicalDisks = @($res)
  PhysicalAccessPaths = @($accessPaths)
} | ConvertTo-Json -Depth 4 -Compress`

func unmarshalWindowsPayloadSlice[T any](raw json.RawMessage) ([]T, error) {
	trimmed := bytes.TrimSpace(bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF}))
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
	trimmed := bytes.TrimSpace(bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF}))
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
		PhysicalDisks       json.RawMessage `json:"PhysicalDisks"`
		MountedDrives       json.RawMessage `json:"MountedDrives"`
		PhysicalAccessPaths json.RawMessage `json:"PhysicalAccessPaths"`
	}
	if err := json.Unmarshal(trimmed, &envelope); err == nil &&
		(len(bytes.TrimSpace(envelope.PhysicalDisks)) > 0 ||
			len(bytes.TrimSpace(envelope.MountedDrives)) > 0 ||
			len(bytes.TrimSpace(envelope.PhysicalAccessPaths)) > 0) {
		phys, err := unmarshalWindowsPayloadSlice[windowsPhysicalDiskPayload](envelope.PhysicalDisks)
		if err != nil {
			return windowsDiskQueryPayload{}, err
		}
		mounted, err := unmarshalWindowsPayloadSlice[windowsMountedDrivePayload](envelope.MountedDrives)
		if err != nil {
			return windowsDiskQueryPayload{}, err
		}
		accessPaths, err := unmarshalWindowsPayloadSlice[string](envelope.PhysicalAccessPaths)
		if err != nil {
			return windowsDiskQueryPayload{}, err
		}
		return windowsDiskQueryPayload{
			PhysicalDisks:       phys,
			MountedDrives:       mounted,
			PhysicalAccessPaths: accessPaths,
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
	"winfsp", "dokan", "fuse", "rclone", "clouddrive", "cloudfs", "cbfs", "eldos",
	"alist", "openlist", "raidrive", "webdav", "davfs", "s3fs", "s3mount", "ossfs", "cosfs",
	"juicefs", "pcloud", "seadrive", "mountain duck", "googledrive", "google drive",
	"onedrive", "dropbox", "cryptomator", "expandrive", "netdrive", "webdrive",
	"nextcloud", "owncloud", "pikpak", "aliyundrive", "quark", "115pan", "115drive",
	"115cloud", "115open", "115网盘", "115云", "123pan", "baidu",
}

func isASCIIAlphaNum(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

// containsBoundedCloudToken 对短关键字（如 "115"、"s3"、"oss"、"cos"）做词边界匹配，
// 避免误命中 IP 段（192.168.1.115）、卷名/设备名（HarddiskVolume115 / Backup115）或普通共享名（boss / macos / nas3）。
func containsBoundedCloudToken(lowerText, token string, disallowAdjacentDot bool) bool {
	if token == "" || len(lowerText) < len(token) {
		return false
	}
	for offset := 0; offset <= len(lowerText)-len(token); {
		idx := strings.Index(lowerText[offset:], token)
		if idx < 0 {
			return false
		}
		start := offset + idx
		end := start + len(token)
		leftOK := start == 0 || (!isASCIIAlphaNum(lowerText[start-1]) && (!disallowAdjacentDot || lowerText[start-1] != '.'))
		rightOK := end == len(lowerText) || (!isASCIIAlphaNum(lowerText[end]) && (!disallowAdjacentDot || lowerText[end] != '.'))
		if leftOK && rightOK {
			return true
		}
		offset = start + 1
	}
	return false
}

func decodeUTF16LEBytes(raw []byte) string {
	n := len(raw) / 2
	if n == 0 {
		return ""
	}
	u16 := make([]uint16, 0, n)
	for i := 0; i+1 < len(raw); i += 2 {
		v := uint16(raw[i]) | uint16(raw[i+1])<<8
		if v == 0 {
			break
		}
		u16 = append(u16, v)
	}
	if len(u16) == 0 {
		return ""
	}
	return string(utf16.Decode(u16))
}

func parseWindowsLogonLUID(name string) (uint32, uint32, bool) {
	trimmed := strings.TrimSpace(name)
	hiStr, loStr, ok := strings.Cut(trimmed, "-")
	if !ok || len(hiStr) == 0 || len(hiStr) > 8 || len(loStr) == 0 || len(loStr) > 8 {
		return 0, 0, false
	}
	isHex := func(s string) bool {
		for i := 0; i < len(s); i++ {
			c := s[i]
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
				return false
			}
		}
		return true
	}
	if !isHex(hiStr) || !isHex(loStr) {
		return 0, 0, false
	}
	hi, err := strconv.ParseUint(hiStr, 16, 32)
	if err != nil {
		return 0, 0, false
	}
	lo, err := strconv.ParseUint(loStr, 16, 32)
	if err != nil {
		return 0, 0, false
	}
	return uint32(hi), uint32(lo), true
}

func isWindowsLogonLUIDName(name string) bool {
	_, _, ok := parseWindowsLogonLUID(name)
	return ok
}

func isWindowsShadowCopyDosDevice(dosDevice string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(dosDevice)), `\device\harddiskvolumeshadowcopy`)
}

func isWindowsDynamicOrShadowDosDevice(dosDevice string) bool {
	dos := strings.ToLower(strings.TrimSpace(dosDevice))
	return strings.HasPrefix(dos, `\device\harddiskdmvolumes`) ||
		strings.HasPrefix(dos, `\device\harddiskvolumeshadowcopy`)
}

func isWindowsPhysicalVolumeSubpathAlias(lowerDos string) bool {
	rest, ok := strings.CutPrefix(lowerDos, `\device\harddiskvolume`)
	if !ok {
		return false
	}
	i := 0
	for i < len(rest) && rest[i] >= '0' && rest[i] <= '9' {
		i++
	}
	return i > 0 && i < len(rest) && rest[i] == '\\'
}

func isWindowsPhysicalHarddiskDosDevice(dosDevice string) bool {
	dos := strings.ToLower(strings.TrimSpace(dosDevice))
	if strings.HasPrefix(dos, `\device\harddiskdmvolumes`) ||
		strings.HasPrefix(dos, `\device\harddiskvolumeshadowcopy`) {
		return true
	}
	if rest, ok := strings.CutPrefix(dos, `\device\harddiskvolume`); ok {
		i := 0
		for i < len(rest) && rest[i] >= '0' && rest[i] <= '9' {
			i++
		}
		return i > 0 && i == len(rest)
	}
	if rest, ok := strings.CutPrefix(dos, `\device\harddisk`); ok {
		return len(rest) > 0 && rest[0] >= '0' && rest[0] <= '9'
	}
	return false
}

func isWindowsLocalPhysicalCandidate(mountKey, dosDevice string, physDriveKeys map[string]struct{}) bool {
	if isWindowsSubstOrSystemDosDevice(dosDevice) || isWindowsShadowCopyDosDevice(dosDevice) {
		return false
	}
	if key := normalizeMountpointKey(mountKey); key != "" && len(physDriveKeys) > 0 {
		if _, owned := physDriveKeys[key]; owned {
			return true
		}
	}
	return isWindowsPhysicalHarddiskDosDevice(dosDevice)
}

func inferWindowsDriveTypeFromDosDevice(dosDevice string) int {
	dos := strings.ToLower(strings.TrimSpace(dosDevice))
	if strings.HasPrefix(dos, `\device\lanmanredirector`) ||
		strings.HasPrefix(dos, `\device\mup`) ||
		strings.HasPrefix(dos, `\device\webdavredirector`) ||
		strings.HasPrefix(dos, `\device\winfsp.net`) ||
		strings.HasPrefix(dos, `\??\unc\`) ||
		strings.HasPrefix(dos, `\global??\unc\`) {
		return 4 // DRIVE_REMOTE
	}
	return 3 // DRIVE_FIXED
}

func extractWindowsUNCFromDosDevice(dosDevice string) string {
	trimmed := strings.TrimSpace(dosDevice)
	if trimmed == "" {
		return ""
	}
	lower := strings.ToLower(trimmed)
	for _, uncPrefix := range []string{`\??\unc\`, `\global??\unc\`} {
		if strings.HasPrefix(lower, uncPrefix) {
			rest := strings.TrimLeft(trimmed[len(uncPrefix):], `\`)
			if rest != "" {
				return `\\` + rest
			}
			return ""
		}
	}
	for _, prefix := range []string{
		`\device\lanmanredirector\`,
		`\device\webdavredirector\`,
		`\device\mup\`,
		`\device\winfsp.net\`,
	} {
		if strings.HasPrefix(lower, prefix) {
			rest := trimmed[len(prefix):]
			// 循环剥离 NT redirector 的 ";LanmanRedirector\"、";X:<LogonLUID>\" 等前导会话段，
			// 还原标准 UNC 路径 \\server\share，避免内部 LUID 泄露到公开展示字段。
			for strings.HasPrefix(rest, ";") {
				idx := strings.IndexByte(rest, '\\')
				if idx < 0 {
					return ""
				}
				rest = strings.TrimLeft(rest[idx+1:], `\`)
			}
			rest = strings.TrimLeft(rest, `\`)
			if rest != "" {
				return `\\` + rest
			}
			return ""
		}
	}
	return ""
}

func isWindowsSubstOrSystemDosDevice(dosDevice string) bool {
	dos := strings.ToLower(strings.TrimSpace(dosDevice))
	if dos == "" {
		return false
	}
	// subst / DefineDosDevice 创建的本地盘符或物理卷子目录别名（\??\C:\...、\GLOBAL??\C:\...、
	// \Device\HarddiskVolume3\Users\...）绝不视为独立磁盘；
	// 注意放行 \??\UNC\... 与 \??\Volume{...}（部分 WebDAV/云盘/WinFsp/Dokan 驱动使用这些前缀）。
	for _, prefix := range []string{`\??\`, `\global??\`} {
		if rest, ok := strings.CutPrefix(dos, prefix); ok {
			if len(rest) >= 2 && rest[0] >= 'a' && rest[0] <= 'z' && rest[1] == ':' {
				return true
			}
		}
	}
	if isWindowsPhysicalVolumeSubpathAlias(dos) {
		return true
	}
	for _, prefix := range []string{`\device\cdrom`, `\device\floppy`, `\device\ramdisk`, `\device\ramdrv`} {
		if strings.HasPrefix(dos, prefix) {
			return true
		}
	}
	return false
}

// parseWindowsVolumeDiskExtents 按 Win32 VOLUME_DISK_EXTENTS 内存布局（在 x86/x64/ARM64 上均为
// 4B NumberOfDiskExtents + 4B 对齐填充 + N * 24B DISK_EXTENT，每项前 4B 为 DiskNumber）
// 解析卷对应的物理盘编号列表并去重，同时返回 NumberOfDiskExtents 便于 ERROR_MORE_DATA 扩容重试。
func parseWindowsVolumeDiskExtents(buf []byte, bytesReturned uint32) (diskNums []uint32, neededCount uint32, ok bool) {
	if len(buf) < 4 {
		return nil, 0, false
	}
	neededCount = binary.LittleEndian.Uint32(buf[0:4])
	if neededCount == 0 {
		return nil, 0, false
	}
	limit := len(buf)
	if int(bytesReturned) < limit {
		limit = int(bytesReturned)
	}
	const (
		headerSize = 8
		extentSize = 24
	)
	if limit < headerSize+extentSize {
		return nil, neededCount, false
	}
	avail := (limit - headerSize) / extentSize
	if int(neededCount) > avail {
		return nil, neededCount, false
	}
	seen := make(map[uint32]struct{}, neededCount)
	diskNums = make([]uint32, 0, neededCount)
	for i := 0; i < int(neededCount); i++ {
		off := headerSize + i*extentSize
		num := binary.LittleEndian.Uint32(buf[off : off+4])
		if _, dup := seen[num]; dup {
			continue
		}
		seen[num] = struct{}{}
		diskNums = append(diskNums, num)
	}
	return diskNums, neededCount, len(diskNums) > 0
}

func effectiveWindowsPhysicalDiskNums(drive windowsLogicalDriveInfo) []uint32 {
	if len(drive.PhysicalDiskNums) > 0 {
		seen := make(map[uint32]struct{}, len(drive.PhysicalDiskNums))
		out := make([]uint32, 0, len(drive.PhysicalDiskNums))
		for _, n := range drive.PhysicalDiskNums {
			if _, dup := seen[n]; dup {
				continue
			}
			seen[n] = struct{}{}
			out = append(out, n)
		}
		return out
	}
	if drive.HasPhysicalDiskNum {
		return []uint32{drive.PhysicalDiskNum}
	}
	return nil
}

func isWindowsDriveBackedByPhysicalDisk(drive windowsLogicalDriveInfo) bool {
	nums := effectiveWindowsPhysicalDiskNums(drive)
	if len(nums) == 0 {
		return false
	}
	if len(nums) >= 2 {
		// 跨越 2 块及以上不同物理盘的卷必为跨区卷/带区卷/镜像卷/RAID，虚拟盘驱动（Dokan/WinFsp/ImDisk）不会返回多块物理盘。
		return !hasWindowsCloudDriveMarker(windowsMountedDrivePayload{
			VolumeName:   drive.VolumeName,
			FileSystem:   drive.FileSystem,
			ProviderName: drive.ProviderName,
			DosDevice:    drive.DosDevice,
		})
	}
	dos := strings.TrimSpace(drive.DosDevice)
	return dos == "" || isWindowsPhysicalHarddiskDosDevice(dos)
}

func hasWindowsCloudDriveMarker(item windowsMountedDrivePayload) bool {
	combined := strings.ToLower(strings.Join([]string{item.FileSystem, item.VolumeName, item.ProviderName, item.DosDevice}, " "))
	for _, kw := range windowsCloudDriveMarkerKeywords {
		if strings.Contains(combined, kw) {
			return true
		}
	}
	return containsBoundedCloudToken(combined, "115", true)
}

func hasWindowsMountedDriveCapacityOrVolumeInfo(item windowsMountedDrivePayload) bool {
	if item.Total > 0 {
		return true
	}
	// 无配额云盘/WebDAV/FUSE 挂载的 GetDiskFreeSpaceExW 可能成功但返回 Total==0；
	// 仅当存在有效卷标或文件系统且非物理/空可移动盘槽位时允许在 DiskDetails 中展示（不计入 stats.Disk）。
	if strings.TrimSpace(item.VolumeName) == "" && strings.TrimSpace(item.FileSystem) == "" {
		return false
	}
	if isWindowsPhysicalHarddiskDosDevice(item.DosDevice) {
		return false
	}
	if item.DriveType == 2 && strings.TrimSpace(item.DosDevice) == "" && !hasWindowsCloudDriveMarker(item) {
		return false
	}
	return true
}

func isWindowsMountedRemoteDrive(item windowsMountedDrivePayload) bool {
	if isWindowsSubstOrSystemDosDevice(item.DosDevice) || isWindowsDynamicOrShadowDosDevice(item.DosDevice) {
		return false
	}
	if item.DriveType == 4 {
		return true
	}
	dos := strings.ToLower(strings.TrimSpace(item.DosDevice))
	// 严禁把任何 Windows 内核块卷/跨区卷/动态卷/存储空间（\Device\HarddiskVolume<N>、\Device\HarddiskDmVolumes\...）
	// 误判为云盘，除非卷标/文件系统明确包含云盘特征。
	if isWindowsPhysicalHarddiskDosDevice(dos) {
		return hasWindowsCloudDriveMarker(item)
	}
	if item.DriveType == 0 {
		// DRIVE_UNKNOWN 仅在存在明确非物理盘/非 subst 内核 DosDevice 时视为虚拟挂载盘。
		return dos != ""
	}
	if item.DriveType != 2 && item.DriveType != 3 {
		return false
	}
	// 有明确内核 DosDevice 且非物理硬盘/非 subst（例如 WinFsp/Dokan \Device\Volume{...}、
	// CloudFS、CBFS、GoogleDriveFS、ImDisk、\??\UNC\... 等程序挂载本地盘）直接识别，不依赖关键字。
	if dos != "" {
		return true
	}
	return hasWindowsCloudDriveMarker(item)
}

func classifyWindowsMountedDrive(item windowsMountedDrivePayload) (diskType string, model string) {
	combined := strings.ToLower(strings.Join([]string{item.FileSystem, item.VolumeName, item.ProviderName, item.DosDevice}, " "))
	cloudKeywords := []string{
		"winfsp", "dokan", "rclone", "clouddrive", "cloudfs", "cbfs", "eldos",
		"alist", "openlist", "raidrive", "webdav", "davfs", "onedrive", "gdrive",
		"google", "dropbox", "s3fs", "s3mount", "ossfs", "cosfs", "juicefs", "pcloud", "seadrive",
		"mountain duck", "pikpak", "aliyundrive", "quark", "115pan", "115drive", "115cloud",
		"115open", "115网盘", "115云", "123pan",
		"cryptomator", "expandrive", "netdrive", "webdrive", "nextcloud", "owncloud",
	}
	isCloud := false
	for _, kw := range cloudKeywords {
		if strings.Contains(combined, kw) {
			isCloud = true
			break
		}
	}
	if !isCloud {
		isCloud = containsBoundedCloudToken(combined, "115", true) ||
			containsBoundedCloudToken(combined, "s3", false) ||
			containsBoundedCloudToken(combined, "oss", false) ||
			containsBoundedCloudToken(combined, "cos", false)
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

func windowsSystemDriveLetter() string {
	raw := strings.TrimSpace(os.Getenv("SystemDrive"))
	for i := 0; i < len(raw); i++ {
		ch := raw[i]
		if ch >= 'a' && ch <= 'z' {
			return string(ch - 'a' + 'A')
		}
		if ch >= 'A' && ch <= 'Z' {
			return string(ch)
		}
	}
	return "C"
}

func collectWindowsMountedRemotePartitionsFromDrives(scanned []windowsLogicalDriveInfo) ([]DiskPartition, []DiskDevice) {
	return collectWindowsMountedRemotePartitionsWithInventory(scanned, nil, false)
}

func collectWindowsMountedRemotePartitionsExcluding(scanned []windowsLogicalDriveInfo, excludedKeys map[string]struct{}) ([]DiskPartition, []DiskDevice) {
	return collectWindowsMountedRemotePartitionsWithInventory(scanned, excludedKeys, len(excludedKeys) > 0)
}

func collectWindowsMountedRemotePartitionsWithInventory(scanned []windowsLogicalDriveInfo, excludedKeys map[string]struct{}, authoritativePhysInventory bool) ([]DiskPartition, []DiskDevice) {
	if len(scanned) == 0 {
		return nil, nil
	}
	seen := make(map[string]struct{}, len(scanned))
	devs := make([]DiskDevice, 0, len(scanned))
	for _, drive := range scanned {
		if isWindowsDriveBackedByPhysicalDisk(drive) ||
			isWindowsSubstOrSystemDosDevice(drive.DosDevice) ||
			isWindowsDynamicOrShadowDosDevice(drive.DosDevice) {
			continue
		}
		name := cleanDiskText(drive.Name, 64)
		if name == "" {
			continue
		}
		key := normalizeMountpointKey(name)
		if key == "" {
			continue
		}
		if _, excluded := excludedKeys[key]; excluded {
			continue
		}
		if _, dup := seen[key]; dup {
			continue
		}
		item := windowsMountedDrivePayload{
			Name:         name,
			VolumeName:   drive.VolumeName,
			FileSystem:   drive.FileSystem,
			ProviderName: drive.ProviderName,
			DosDevice:    drive.DosDevice,
			DriveType:    drive.DriveType,
			Total:        drive.Total,
			Free:         drive.Free,
		}
		if !hasWindowsMountedDriveCapacityOrVolumeInfo(item) || !isWindowsMountedRemoteDrive(item) {
			continue
		}
		seen[key] = struct{}{}

		free := item.Free
		if free > item.Total {
			free = item.Total
		}
		used := item.Total - free
		diskType, model := classifyWindowsMountedDrive(item)
		devs = append(devs, DiskDevice{
			Name:        name,
			Model:       model,
			Type:        diskType,
			System:      false,
			Total:       item.Total,
			Used:        used,
			Free:        free,
			UsedPercent: clampPercent(percentOf(used, item.Total)),
		})
	}
	return remoteDiskDevicesToPartitions(devs), devs
}

func containsFold(items []string, target string) bool {
	for _, item := range items {
		if strings.EqualFold(strings.TrimSpace(item), target) {
			return true
		}
	}
	return false
}

// reconcileWindowsDiskQuery 将 PowerShell 物理盘查询结果与原生 Win32 逻辑盘扫描结果合并：
// 1) 保留物理盘元数据（型号/NVMe/SSD/HDD/SMART/PerfDisk IO），补全 PowerShell 缺失或失败时的物理盘；
// 2) 将所有非物理盘、非 subst 的程序挂载本地盘与网络盘合并进 MountedDrives，确保点击硬盘详情可见。
func reconcileWindowsDiskQuery(query windowsDiskQueryPayload, scanned []windowsLogicalDriveInfo, sysDriveLetter string) windowsDiskQueryPayload {
	hadPhysInventory := query.HasAuthoritativePhysicalInventory || len(query.PhysicalDisks) > 0
	query.HasAuthoritativePhysicalInventory = hadPhysInventory
	if len(scanned) == 0 {
		return query
	}
	sysLetter := strings.ToUpper(strings.TrimSpace(sysDriveLetter))
	if len(sysLetter) > 1 {
		sysLetter = sysLetter[:1]
	}

	physDiskIdxByID := make(map[string]int, len(query.PhysicalDisks))
	physDiskHadUsage := make(map[string]bool, len(query.PhysicalDisks))
	synthesizedPhysDisk := make(map[string]bool)
	physLetters := make(map[string]struct{}, len(query.PhysicalDisks)*2)
	for i := range query.PhysicalDisks {
		id := strings.TrimSpace(query.PhysicalDisks[i].DeviceID)
		if id != "" {
			physDiskIdxByID[id] = i
			physDiskHadUsage[id] = query.PhysicalDisks[i].PartTotal > 0 || query.PhysicalDisks[i].Used > 0 || query.PhysicalDisks[i].Free > 0
		}
		for _, letter := range query.PhysicalDisks[i].DriveLetters {
			l := strings.ToUpper(strings.TrimSpace(letter))
			if len(l) == 1 && l[0] >= 'A' && l[0] <= 'Z' {
				physLetters[l] = struct{}{}
			}
		}
	}

	physAccessPaths := make(map[string]struct{}, len(query.PhysicalAccessPaths))
	for _, ap := range query.PhysicalAccessPaths {
		if key := normalizeMountpointKey(ap); key != "" {
			physAccessPaths[key] = struct{}{}
		}
	}

	mountedIdxByKey := make(map[string]int, len(query.MountedDrives))
	for i := range query.MountedDrives {
		if key := normalizeMountpointKey(query.MountedDrives[i].Name); key != "" {
			mountedIdxByKey[key] = i
		}
	}

	for _, drive := range scanned {
		if isWindowsSubstOrSystemDosDevice(drive.DosDevice) || isWindowsShadowCopyDosDevice(drive.DosDevice) {
			continue
		}
		key := normalizeMountpointKey(drive.Name)
		if key == "" {
			continue
		}
		free := drive.Free
		if free > drive.Total {
			free = drive.Total
		}
		used := drive.Total - free

		isDriveLetter := len(key) == 2 && key[1] == ':' && key[0] >= 'A' && key[0] <= 'Z'
		letter := ""
		if isDriveLetter {
			letter = key[:1]
		}
		physNums := effectiveWindowsPhysicalDiskNums(drive)
		backedByPhysDisk := isWindowsDriveBackedByPhysicalDisk(drive)

		// 跨区卷 / 带区卷 / 镜像卷 / RAID-5（IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS 返回 >=2 块不同物理盘）：
		// 即使 PowerShell Get-Partition 未返回动态磁盘盘符或仅部分匹配，也同步把全部成员物理盘标记为 Spanned，
		// 并将盘符/挂载路径归属到物理盘清单，彻底避免跨区卷落入 MountedDrives 被识别为云盘。
		if backedByPhysDisk && len(physNums) >= 2 {
			for _, diskNum := range physNums {
				physID := strconv.FormatUint(uint64(diskNum), 10)
				if idx, ok := physDiskIdxByID[physID]; ok {
					pd := &query.PhysicalDisks[idx]
					pd.Spanned = true
					pd.Used = 0
					pd.Free = 0
					pd.PartTotal = 0
					if isDriveLetter {
						if !containsFold(pd.DriveLetters, letter) {
							pd.DriveLetters = append(pd.DriveLetters, letter)
						}
						if letter == sysLetter {
							pd.System = true
						}
					}
				} else if drive.Total > 0 {
					physDiskIdxByID[physID] = len(query.PhysicalDisks)
					synthesizedPhysDisk[physID] = true
					var letters windowsStringSlice
					if isDriveLetter {
						letters = windowsStringSlice{letter}
					}
					query.PhysicalDisks = append(query.PhysicalDisks, windowsPhysicalDiskPayload{
						DeviceID:     physID,
						System:       isDriveLetter && letter == sysLetter,
						DriveLetters: letters,
						Spanned:      true,
					})
				}
			}
			if isDriveLetter {
				physLetters[letter] = struct{}{}
			} else if _, exists := physAccessPaths[key]; !exists {
				physAccessPaths[key] = struct{}{}
				query.PhysicalAccessPaths = append(query.PhysicalAccessPaths, drive.Name)
			}
			continue
		}

		if isDriveLetter {
			if _, owned := physLetters[letter]; owned {
				continue
			}
			if backedByPhysDisk {
				if drive.Total == 0 {
					continue
				}
				physID := strconv.FormatUint(uint64(physNums[0]), 10)
				if idx, ok := physDiskIdxByID[physID]; ok {
					pd := &query.PhysicalDisks[idx]
					if !containsFold(pd.DriveLetters, letter) {
						pd.DriveLetters = append(pd.DriveLetters, letter)
					}
					if letter == sysLetter {
						pd.System = true
					}
					if synthesizedPhysDisk[physID] {
						pd.Size += drive.Total
						pd.PartTotal += drive.Total
						pd.Free += free
						pd.Used += used
					} else if !pd.Spanned && !physDiskHadUsage[physID] {
						pd.PartTotal += drive.Total
						pd.Free += free
						pd.Used += used
					}
				} else {
					physDiskIdxByID[physID] = len(query.PhysicalDisks)
					synthesizedPhysDisk[physID] = true
					query.PhysicalDisks = append(query.PhysicalDisks, windowsPhysicalDiskPayload{
						DeviceID:     physID,
						Size:         drive.Total,
						Used:         used,
						Free:         free,
						PartTotal:    drive.Total,
						System:       letter == sysLetter,
						DriveLetters: windowsStringSlice{letter},
					})
				}
				physLetters[letter] = struct{}{}
				continue
			}
		} else {
			if _, owned := physAccessPaths[key]; owned {
				continue
			}
			if backedByPhysDisk {
				physAccessPaths[key] = struct{}{}
				query.PhysicalAccessPaths = append(query.PhysicalAccessPaths, drive.Name)
				continue
			}
		}

		if isWindowsDynamicOrShadowDosDevice(drive.DosDevice) {
			continue
		}
		candidate := windowsMountedDrivePayload{
			Name:         drive.Name,
			VolumeName:   drive.VolumeName,
			FileSystem:   drive.FileSystem,
			ProviderName: drive.ProviderName,
			DosDevice:    drive.DosDevice,
			DriveType:    drive.DriveType,
			Total:        drive.Total,
			Free:         free,
		}
		if !hasWindowsMountedDriveCapacityOrVolumeInfo(candidate) || !isWindowsMountedRemoteDrive(candidate) {
			continue
		}
		if idx, exists := mountedIdxByKey[key]; exists {
			existing := &query.MountedDrives[idx]
			if existing.DosDevice == "" {
				existing.DosDevice = candidate.DosDevice
			}
			if existing.ProviderName == "" {
				existing.ProviderName = candidate.ProviderName
			}
			if existing.VolumeName == "" {
				existing.VolumeName = candidate.VolumeName
			}
			if existing.FileSystem == "" {
				existing.FileSystem = candidate.FileSystem
			}
			if existing.Total == 0 && candidate.Total > 0 {
				existing.Total = candidate.Total
				existing.Free = candidate.Free
			}
			continue
		}
		mountedIdxByKey[key] = len(query.MountedDrives)
		query.MountedDrives = append(query.MountedDrives, candidate)
	}

	return query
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
			if dev.ReadBytes == nil || *dev.ReadBytes < item.PerfReadBytes {
				v := item.PerfReadBytes
				dev.ReadBytes = &v
			}
			if dev.WriteBytes == nil || *dev.WriteBytes < item.PerfWriteBytes {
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
		if name == "" || !hasWindowsMountedDriveCapacityOrVolumeInfo(m) || !isWindowsMountedRemoteDrive(m) {
			continue
		}
		key := normalizeMountpointKey(name)
		if key == "" {
			continue
		}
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

func (c *Collector) collectWindowsDiskDevices(
	ctx context.Context,
	diskCounters map[string]disk.IOCountersStat,
	perDiskRates map[string][2]float64,
	smartctlPath string,
) []DiskDevice {
	var parsed windowsDiskQueryPayload
	shell := resolveWindowsPowerShell()
	encoded := encodePowerShellCommand(windowsPowerShellUTF8Prefix + windowsDiskQueryScript)
	if raw, err := runCommandWithTimeout(ctx, windowsDiskCmdTimeout, shell, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encoded); err == nil {
		if q, parseErr := parseWindowsDiskQueryJSON(raw); parseErr == nil {
			parsed = q
		}
	}
	scanned := scanWindowsLogicalDrives(ctx)
	parsed = reconcileWindowsDiskQuery(parsed, scanned, windowsSystemDriveLetter())
	c.setWindowsPhysDriveKeys(parsed)
	if len(parsed.PhysicalDisks) == 0 && len(parsed.MountedDrives) == 0 {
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
