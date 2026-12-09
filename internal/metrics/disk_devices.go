package metrics

import (
	"bytes"
	"cmp"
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
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf16"

	"cyber_monitor/internal/cmdutil"

	"github.com/shirou/gopsutil/v4/disk"
)

const (
	maxDiskDevices         = 64
	smartctlDeviceTimeout  = 4 * time.Second
	darwinDiskCmdTimeout   = 4 * time.Second
	windowsDiskCmdTimeout  = 15 * time.Second
	freebsdDiskCmdTimeout  = 4 * time.Second
	remoteMountStatTimeout = 1500 * time.Millisecond
	nvmeDataUnitBytes      = 512000
	defaultLogicalBlkSize  = 512
	winShadowDosPrefix     = `\device\harddiskvolumeshadowcopy`
)

var (
	lookupSmartctlPath = func() string {
		return findExecutable("smartctl", pick(runtime.GOOS == "windows", []string{`C:\Program Files\smartmontools\bin\smartctl.exe`, `C:\Program Files (x86)\smartmontools\bin\smartctl.exe`}, []string{"/usr/sbin/smartctl", "/sbin/smartctl", "/usr/local/sbin/smartctl", "/usr/local/bin/smartctl", "/opt/homebrew/sbin/smartctl", "/opt/homebrew/bin/smartctl"})...)
	}
	runSmartctlJSON = func(ctx context.Context, smartctlPath, devPath string) ([]byte, error) {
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
		return pick(cmdCtx.Err() != nil, []byte(nil), stdout.Bytes()), cmp.Or(cmdCtx.Err(), err)
	}
	remoteMountUsageStat          = defaultRemoteMountUsageStat
	inFlightRemoteMountMu         sync.Mutex
	inFlightRemoteMountStats      = make(map[string]*inFlightSlot[*disk.UsageStat])
	smartctlRawSizeHintPattern    = regexp.MustCompile(`[\(\[]\s*([0-9]+(?:\.[0-9]+)?)\s*(kib|mib|gib|tib|pib|kb|mb|gb|tb|pb)\s*[\)\]]`)
	darwinPartitionSuffixPattern  = regexp.MustCompile(`^(disk\d+)(?:s\d+)+$`)
	freeBSDPartitionSuffixPattern = regexp.MustCompile(`^([a-zA-Z]+\d+)(?:p\d+|s\d+[a-z]?|\.[a-zA-Z0-9_-]+)+$`)
	mountURLCredsPattern          = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)[^/@\s]+@`)
	smartSizeScales               = map[string]float64{"kb": 1e3, "mb": 1e6, "gb": 1e9, "tb": 1e12, "pb": 1e15, "kib": 1 << 10, "mib": 1 << 20, "gib": 1 << 30, "tib": 1 << 40, "pib": 1 << 50}
	diskMediaTypes                = map[string]string{"NVME": "NVMe", "SSD": "SSD", "HDD": "HDD"}
	diskMediaRank                 = map[string]int{"HDD": 1, "SSD": 2, "NVMe": 3}
	baseCloudKeywords             = []string{"rclone", "s3fs", "ossfs", "cosfs", "juicefs", "clouddrive", "cloudfs", "alist", "openlist", "raidrive", "davfs", "webdav", "onedrive", "gdrive", "dropbox", "pcloud", "seadrive", "pikpak", "aliyundrive", "quark", "115pan", "115drive", "115cloud", "115open", "115网盘", "115云", "123pan", "winfsp", "dokan"}
	unixCloudKeywords             = append(slices.Clone(baseCloudKeywords), "goofys", "geesefs", "obsfs", "bosfs")
	windowsCloudDriveMarkers      = append(slices.Clone(baseCloudKeywords), "fuse", "cbfs", "eldos", "s3mount", "mountain duck", "googledrive", "google drive", "cryptomator", "expandrive", "netdrive", "webdrive", "nextcloud", "owncloud", "baidu")
	windowsClassifyCloudKWs       = append(slices.Clone(baseCloudKeywords), "cbfs", "eldos", "google", "s3mount", "mountain duck", "cryptomator", "expandrive", "netdrive", "webdrive", "nextcloud", "owncloud")
	localVirtualMountFS           = makeStringSet("virtiofs fuse.virtiofs 9p fuse.9p vboxsf fuse.vboxsf vmhgfs fuse.vmhgfs-fuse prl_fs fuse.prl_fs hgfs drvfs fuse.drvfs plan9 fuse.plan9 osxfs grpcfuse fuse.grpcfuse fuse.gocryptfs gocryptfs fuse.encfs encfs fuse.ecryptfs ecryptfs fuse.securefs securefs fuse.bindfs bindfs fuse.squashfuse squashfuse fuse.archivemount archivemount fuse.rofs rofs fuse.overlayfs fuse.unionfs fuse.unionfs-fuse unionfs-fuse fuse.mergerfs mergerfs fuse.mhddfs mhddfs fuse.gvfs fuse.kio-fuse fuse.dconf fuse.doc fuse.ifuse fuse.mtpfs fuse.jmtpfs fuse.simple-mtpfs fuse.gphotofs fuse.obexfs")
	nonRemoteFS                   = makeStringSet("fuseblk fuse.ntfs-3g fuse.ntfs fuse.exfat fusectl fuse.lxcfs lxcfs fuse.portal fuse.gvfsd-fuse fuse-overlayfs fuse.fuse-overlayfs fuse.snapfuse fuse.appimage fuse.cryfs autofs proc sysfs tmpfs devtmpfs overlay squashfs zfs apfs ext2 ext3 ext4 xfs btrfs vfat msdos exfat ntfs ufs devfs fdescfs nullfs iso9660 udf cdfs ramfs cgroup cgroup2 bpf nsfs securityfs pstore debugfs tracefs hugetlbfs configfs mqueue devpts binfmt_misc rpc_pipefs devicefs")
	networkRemoteFS               = makeStringSet("cifs smbfs smb smb2 smb3 nfs nfs4 sshfs fuse.sshfs ceph cephfs glusterfs")
	extraSkippedRemoteMPs         = []string{"/var/lib/lxcfs", "/tmp/.mount_", "/private/var/vm", "/private/var/run", "/mnt/wsl", "/mnt/wslg", "/var/lib/orbstack", "/Library/Containers", "/Volumes/.timemachine", "/Volumes/com.apple.TimeMachine", "/Volumes/com.apple.TimeMachine.localsnapshots"}
)

type inFlightSlot[T any] struct {
	done     chan struct{}
	timedOut bool
	val      T
	err      error
}

func runInFlight[T any](ctx context.Context, mu *sync.Mutex, table map[string]*inFlightSlot[T], key string, timeout time.Duration, fn func() (T, error)) (T, error) {
	var zero T
	ctx = cmp.Or(ctx, context.Background())
	if ctx.Err() != nil {
		return zero, ctx.Err()
	}
	mu.Lock()
	entry, busy := table[key]
	timedOut := busy && entry.timedOut
	if !busy {
		entry = &inFlightSlot[T]{done: make(chan struct{})}
		table[key] = entry
	}
	mu.Unlock()
	if timedOut {
		return zero, context.DeadlineExceeded
	}
	if !busy {
		go func() {
			defer close(entry.done)
			entry.val, entry.err = fn()
			mu.Lock()
			if table[key] == entry {
				delete(table, key)
			}
			mu.Unlock()
		}()
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-entry.done:
		return entry.val, entry.err
	case <-timer.C:
		mu.Lock()
		entry.timedOut = true
		mu.Unlock()
		return zero, context.DeadlineExceeded
	case <-ctx.Done():
		return zero, ctx.Err()
	}
}
func makeStringSet(spaceSep string) map[string]struct{} {
	fields := strings.Fields(spaceSep)
	m := make(map[string]struct{}, len(fields))
	for _, f := range fields {
		m[f] = struct{}{}
	}
	return m
}
func leadingDigits(s string) int {
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	return i
}
func parseWinDriveLetter(raw string) (string, bool) {
	if t := strings.ToUpper(strings.TrimSpace(raw)); len(t) >= 2 && t[1] == ':' && t[0] >= 'A' && t[0] <= 'Z' {
		return t[:2], true
	}
	return "", false
}
func stripDevSuffix(dev string, re *regexp.Regexp) string {
	base := filepath.Base(strings.TrimSpace(dev))
	if m := re.FindStringSubmatch(base); m != nil {
		return m[1]
	}
	return base
}
func cleanDiskText(raw string, maxLen int) string { return cleanCompactText(raw, maxLen) }
func sanitizeDiskDevices(devices *[]DiskDevice) {
	if devices == nil || len(*devices) == 0 {
		return
	}
	list := (*devices)[:min(len(*devices), maxDiskDevices)]
	for i := range list {
		d := &list[i]
		d.Name, d.Model, d.Type = cleanDiskText(d.Name, 64), cleanDiskText(d.Model, 160), cleanDiskText(d.Type, 32)
		d.UsedPercent, d.ReadBytesPerSec, d.WriteBytesPerSec = clampPercent(d.UsedPercent), finiteNonNegative(d.ReadBytesPerSec), finiteNonNegative(d.WriteBytesPerSec)
	}
	*devices = list
}
func (c *Collector) recordPerDiskIORates(now time.Time, counters map[string]disk.IOCountersStat) {
	if len(counters) == 0 {
		return
	}
	c.diskIOMu.Lock()
	defer c.diskIOMu.Unlock()
	if delta := now.Sub(c.prevPerDiskIOTime).Seconds(); !c.prevPerDiskIOTime.IsZero() && len(c.prevPerDiskIO) > 0 && delta > 0 {
		rates := make(map[string][2]float64, len(counters))
		for name, cur := range counters {
			if prev, ok := c.prevPerDiskIO[name]; ok {
				rates[name] = [2]float64{finiteNonNegative(float64(diffUint64(cur.ReadBytes, prev.ReadBytes)) / delta), finiteNonNegative(float64(diffUint64(cur.WriteBytes, prev.WriteBytes)) / delta)}
			}
		}
		c.perDiskRates = rates
	}
	c.prevPerDiskIO, c.prevPerDiskIOTime = maps.Clone(counters), now
}
func (c *Collector) CollectDiskDetails(ctx context.Context) ([]DiskDevice, string) {
	ctx = cmp.Or(ctx, context.Background())
	diskCounters, _ := readLocalDiskIOCounters(c.snapshotWindowsPhysDriveKeys())
	c.diskIOMu.Lock()
	perDiskRates := pick(len(c.perDiskRates) == 0, map[string][2]float64(nil), maps.Clone(c.perDiskRates))
	c.diskIOMu.Unlock()
	smartctlPath := lookupSmartctlPath()
	var devices []DiskDevice
	if runtime.GOOS == "windows" {
		devices = c.collectWindowsDiskDevices(ctx, diskCounters, perDiskRates, smartctlPath)
	} else {
		usage := c.collectDiskUsageIsolated()
		switch runtime.GOOS {
		case "linux":
			devices = enumerateLinuxDiskDevices(ctx, c.hostRoot, usage, diskCounters, perDiskRates, smartctlPath)
		case "darwin":
			devices = collectDarwinDiskDevices(ctx, usage, diskCounters, perDiskRates, smartctlPath)
		case "freebsd":
			devices = collectFreeBSDDiskDevices(ctx, usage, diskCounters, perDiskRates, smartctlPath)
		}
		if runtime.GOOS == "linux" || runtime.GOOS == "darwin" || runtime.GOOS == "freebsd" {
			devices = append(devices, collectMountedRemoteDiskDevices(ctx, pick(runtime.GOOS == "linux", c.hostRoot, ""))...)
		}
	}
	sortDiskDevices(devices)
	sanitizeDiskDevices(&devices)
	primaryType := resolvePrimaryDiskType(devices)
	if pt := strings.TrimSpace(primaryType); pt != "" {
		c.staticInfoMu.Lock()
		c.staticInfo.DiskType = pt
		c.staticInfoMu.Unlock()
	}
	if ctx.Err() == nil {
		var remote []DiskDevice
		for _, dev := range devices {
			if isMountedRemoteDiskType(dev.Type) {
				remote = append(remote, dev)
			}
		}
		c.syncRemoteDiskCacheFromDetails(remote, len(devices) > 0, time.Now())
	}
	return devices, primaryType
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
		c.remoteDiskDevices, c.remoteDiskCache, c.remoteDiskAt = cloneDiskDevicesLocal(remoteDevs), remoteDiskDevicesToPartitions(remoteDevs), now
	}
}
func (c *Collector) HasCollectedDiskDetails() bool {
	if c == nil {
		return false
	}
	c.remoteDiskMu.RLock()
	defer c.remoteDiskMu.RUnlock()
	return c.diskDetailsCollectedOnce
}
func (c *Collector) MountedRemoteDiskDevices() ([]DiskDevice, bool) {
	if c == nil {
		return nil, false
	}
	c.remoteDiskMu.RLock()
	defer c.remoteDiskMu.RUnlock()
	return pick(c.remoteDiskAt.IsZero(), []DiskDevice(nil), cloneDiskDevicesLocal(c.remoteDiskDevices)), !c.remoteDiskAt.IsZero()
}
func cloneDiskDevicesLocal(src []DiskDevice) []DiskDevice {
	if len(src) == 0 {
		return nil
	}
	copied := slices.Clone(src)
	for i := range copied {
		d := &copied[i]
		d.PowerOnHours, d.ReadBytes, d.WriteBytes = clonePtr(d.PowerOnHours), clonePtr(d.ReadBytes), clonePtr(d.WriteBytes)
	}
	return copied
}
func (c *Collector) collectDiskUsageIsolated() []DiskPartition {
	dirCache, blkCache := make(map[string]bool), make(map[string]uint64)
	if hostRoot := strings.TrimSpace(c.hostRoot); hostRoot != "" && isDir(hostRoot) {
		if mounts, err := readHostMounts(hostRoot); err == nil && len(mounts) > 0 {
			if usage := collectPartitionUsageCached(hostMountsToCandidates(mounts, hostRoot), hostRoot, dirCache, blkCache); len(usage) > 0 {
				return usage
			}
		}
	}
	if parts, _ := disk.Partitions(false); len(parts) > 0 {
		return collectPartitionUsageCached(partitionsToCandidates(parts), strings.TrimSpace(c.hostRoot), dirCache, blkCache)
	}
	return nil
}
func isMountedRemoteDiskType(diskType string) bool {
	return slices.Contains([]string{"cloud", "network", "fuse"}, trimLower(diskType))
}
func IsMountedRemoteDiskType(diskType string) bool { return isMountedRemoteDiskType(diskType) }
func sortDiskDevices(devices []DiskDevice) {
	slices.SortStableFunc(devices, func(a, b DiskDevice) int {
		if a.System != b.System {
			return pick(a.System, -1, 1)
		}
		if ar, br := isMountedRemoteDiskType(a.Type), isMountedRemoteDiskType(b.Type); ar != br {
			return pick(ar, 1, -1)
		}
		return cmp.Compare(a.Name, b.Name)
	})
}
func SortDiskDevices(devices []DiskDevice) { sortDiskDevices(devices) }
func resolvePrimaryDiskType(devices []DiskDevice) string {
	var sysTypes, allTypes []string
	for _, dev := range devices {
		if dt := normalizeDiskMediaType(dev.Type); dt != "" {
			allTypes = append(allTypes, dt)
			if dev.System {
				sysTypes = append(sysTypes, dt)
			}
		}
	}
	return cmp.Or(pickHighestDiskType(sysTypes), pickHighestDiskType(allTypes))
}
func pickHighestDiskType(types []string) string {
	rank := 0
	for _, t := range types {
		rank = max(rank, diskMediaRank[normalizeDiskMediaType(t)])
	}
	return [4]string{"", "HDD", "SSD", "NVMe"}[rank]
}
func normalizeDiskMediaType(raw string) string {
	return diskMediaTypes[strings.ToUpper(strings.TrimSpace(raw))]
}
func NormalizeDiskMediaType(raw string) string { return normalizeDiskMediaType(raw) }

type (
	smartctlInfo struct {
		Model, Type                         string
		Capacity                            uint64
		PowerOnHours, ReadBytes, WriteBytes *uint64
	}
	smartctlSCSIDirectionCounter struct {
		TotalBytesProcessed *uint64         `json:"total_bytes_processed"`
		GigabytesProcessed  json.RawMessage `json:"gigabytes_processed"`
	}
	smartctlJSONPayload struct {
		Device            struct{ Type, Protocol string }
		ModelName         string                   `json:"model_name"`
		SCSIModelName     string                   `json:"scsi_model_name"`
		LogicalBlockSize  uint64                   `json:"logical_block_size"`
		UserCapacity      struct{ Bytes uint64 }   `json:"user_capacity"`
		NVMeTotalCapacity uint64                   `json:"nvme_total_capacity"`
		RotationRate      *int                     `json:"rotation_rate"`
		PowerOnTime       *struct{ Hours *uint64 } `json:"power_on_time"`
		NVMeSmartLog      *struct {
			PowerOnHours     *uint64 `json:"power_on_hours"`
			DataUnitsRead    *uint64 `json:"data_units_read"`
			DataUnitsWritten *uint64 `json:"data_units_written"`
		} `json:"nvme_smart_health_information_log"`
		ATADeviceStatistics *struct {
			Pages []struct {
				Table []struct {
					Name  string
					Value *uint64
					Flags *struct{ Valid *bool }
				}
			}
		} `json:"ata_device_statistics"`
		ATASmartAttributes *struct {
			Table []struct {
				ID   int
				Name string
				Raw  struct {
					Value  uint64
					String string
				}
			}
		} `json:"ata_smart_attributes"`
		SCSIErrorCounterLog *struct{ Read, Write *smartctlSCSIDirectionCounter } `json:"scsi_error_counter_log"`
	}
)

func enrichDiskWithSmartctl(ctx context.Context, smartctlPath, devPath string, dev *DiskDevice) {
	if smartctlPath == "" || devPath == "" || dev == nil || (ctx != nil && ctx.Err() != nil) {
		return
	}
	raw, _ := runSmartctlJSON(ctx, smartctlPath, devPath)
	if info, ok := parseSmartctlJSON(bytes.TrimSpace(raw)); ok {
		dev.Model, dev.Total = cmp.Or(info.Model, dev.Model), cmp.Or(dev.Total, info.Capacity)
		if info.Type != "" && (dev.Type != "NVMe" || info.Type == "NVMe") {
			dev.Type = info.Type
		}
		dev.PowerOnHours, dev.ReadBytes, dev.WriteBytes = cmp.Or(clonePtr(info.PowerOnHours), dev.PowerOnHours), cmp.Or(clonePtr(info.ReadBytes), dev.ReadBytes), cmp.Or(clonePtr(info.WriteBytes), dev.WriteBytes)
	}
}
func setU64IfNil(dst **uint64, v uint64) {
	if *dst == nil {
		*dst = &v
	}
}
func setU64Ptr(dst **uint64, src *uint64, mult uint64) {
	if *dst == nil && src != nil {
		setU64IfNil(dst, mulUint64Saturating(*src, mult))
	}
}
func scaleFloatToUint64(v, scale float64) (uint64, bool) {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0, false
	}
	bf := v * scale
	if math.IsNaN(bf) || math.IsInf(bf, 0) || bf >= float64(math.MaxUint64) {
		return math.MaxUint64, true
	}
	return uint64(math.Round(bf)), true
}
func mulUint64Saturating(a, b uint64) uint64 {
	return pick(a > 0 && b > math.MaxUint64/a, math.MaxUint64, a*b)
}
func parseSmartctlJSON(raw []byte) (smartctlInfo, bool) {
	var p smartctlJSONPayload
	if len(raw) == 0 || json.Unmarshal(raw, &p) != nil {
		return smartctlInfo{}, false
	}
	info := smartctlInfo{Model: cmp.Or(cleanDiskText(p.ModelName, 160), cleanDiskText(p.SCSIModelName, 160)), Capacity: cmp.Or(p.UserCapacity.Bytes, p.NVMeTotalCapacity)}
	if strings.Contains(strings.ToLower(p.Device.Protocol+" "+p.Device.Type), "nvme") || p.NVMeSmartLog != nil || p.NVMeTotalCapacity > 0 {
		info.Type = "NVMe"
	} else if p.RotationRate != nil {
		info.Type = pick(*p.RotationRate > 0, "HDD", "SSD")
	}
	if p.PowerOnTime != nil {
		setU64Ptr(&info.PowerOnHours, p.PowerOnTime.Hours, 1)
	}
	blockSize := cmp.Or(p.LogicalBlockSize, uint64(defaultLogicalBlkSize))
	if nl := p.NVMeSmartLog; nl != nil {
		setU64Ptr(&info.PowerOnHours, nl.PowerOnHours, 1)
		setU64Ptr(&info.ReadBytes, nl.DataUnitsRead, nvmeDataUnitBytes)
		setU64Ptr(&info.WriteBytes, nl.DataUnitsWritten, nvmeDataUnitBytes)
	}
	if p.ATADeviceStatistics != nil {
		for _, page := range p.ATADeviceStatistics.Pages {
			for _, e := range page.Table {
				if e.Value == nil || (e.Flags != nil && e.Flags.Valid != nil && !*e.Flags.Valid) {
					continue
				}
				switch trimLower(e.Name) {
				case "logical sectors written":
					setU64Ptr(&info.WriteBytes, e.Value, blockSize)
				case "logical sectors read":
					setU64Ptr(&info.ReadBytes, e.Value, blockSize)
				case "power-on hours":
					setU64Ptr(&info.PowerOnHours, e.Value, 1)
				}
			}
		}
	}
	if p.ATASmartAttributes != nil {
		for _, a := range p.ATASmartAttributes.Table {
			if a.ID == 9 {
				h := a.Raw.Value
				if t := strings.TrimSpace(a.Raw.String); len(t) > 0 {
					if n := leadingDigits(t); n > 0 {
						if parsed, err := strconv.ParseUint(t[:n], 10, 64); err == nil {
							h = parsed
						}
					}
				}
				setU64IfNil(&info.PowerOnHours, h)
			} else if isW, b, ok := parseATASmartIOBytes(a.ID, a.Name, a.Raw.Value, a.Raw.String, blockSize); ok {
				setU64IfNil(pick(isW, &info.WriteBytes, &info.ReadBytes), b)
			}
		}
	}
	if scsi := p.SCSIErrorCounterLog; scsi != nil {
		if v, ok := parseSmartctlSCSIDirectionBytes(scsi.Read); ok {
			setU64IfNil(&info.ReadBytes, v)
		}
		if v, ok := parseSmartctlSCSIDirectionBytes(scsi.Write); ok {
			setU64IfNil(&info.WriteBytes, v)
		}
	}
	return info, true
}
func parseATASmartIOBytes(attrID int, attrName string, rawVal uint64, rawStr string, blockSize uint64) (isWrite bool, bytesVal uint64, ok bool) {
	lower := trimLower(attrName)
	if anyContains(lower, "temp", "error", "wear", "life", "remain", "erase", "program_page", "fail", "retry") {
		return false, 0, false
	}
	switch {
	case attrID == 241 && !(strings.Contains(lower, "read") && !strings.Contains(lower, "writ")):
		isWrite = true
	case attrID == 242 && !(strings.Contains(lower, "writ") && !strings.Contains(lower, "read")):
	case attrID == 246 && ((strings.Contains(lower, "lba") && strings.Contains(lower, "writ")) || anyContains(lower, "host_writ", "total_writ")):
		isWrite = true
	case attrID == 246 && ((strings.Contains(lower, "lba") && strings.Contains(lower, "read")) || anyContains(lower, "host_read", "total_read")):
	default:
		return false, 0, false
	}
	switch {
	case strings.Contains(lower, "32mib"):
		return isWrite, mulUint64Saturating(rawVal, 32<<20), true
	case anyContains(lower, "64kib", "65536"):
		return isWrite, mulUint64Saturating(rawVal, 64<<10), true
	case strings.Contains(lower, "gib") || strings.HasSuffix(lower, "_gb"):
		return isWrite, mulUint64Saturating(rawVal, 1<<30), true
	case strings.Contains(lower, "mib") || strings.HasSuffix(lower, "_mb"):
		return isWrite, mulUint64Saturating(rawVal, 1<<20), true
	}
	baseBytes := mulUint64Saturating(rawVal, pick(blockSize == 0 || strings.Contains(lower, "lba"), uint64(defaultLogicalBlkSize), blockSize))
	if m := smartctlRawSizeHintPattern.FindStringSubmatch(trimLower(rawStr)); len(m) == 3 {
		if num, err := strconv.ParseFloat(m[1], 64); err == nil && hasKey(smartSizeScales, m[2]) {
			if hint, ok := scaleFloatToUint64(num, smartSizeScales[m[2]]); ok && rawVal > 0 && hint > mulUint64Saturating(baseBytes, 16) {
				return isWrite, hint, true
			}
		}
	}
	return isWrite, baseBytes, true
}
func parseSmartctlSCSIDirectionBytes(c *smartctlSCSIDirectionCounter) (uint64, bool) {
	if c == nil {
		return 0, false
	}
	if c.TotalBytesProcessed != nil {
		return *c.TotalBytesProcessed, true
	}
	trimmed := bytes.TrimSpace(c.GigabytesProcessed)
	s := string(trimmed)
	if len(trimmed) == 0 || s == "null" || (trimmed[0] == '"' && json.Unmarshal(trimmed, &s) != nil) {
		return 0, false
	}
	if gb, err := strconv.ParseFloat(strings.TrimSpace(s), 64); err == nil {
		return scaleFloatToUint64(gb, 1e9)
	}
	return 0, false
}
func applyDiskIOCountersFallback(dev *DiskDevice, counterKeys []string, counters map[string]disk.IOCountersStat, rates map[string][2]float64) {
	if dev == nil || len(counterKeys) == 0 {
		return
	}
	seen, matched := make(map[string]struct{}, len(counterKeys)), false
	var readSum, writeSum uint64
	var readRate, writeRate float64
	for _, key := range counterKeys {
		if key == "" || !markSeen(seen, key) {
			continue
		}
		if stat, ok := counters[key]; ok {
			readSum, writeSum, matched = readSum+stat.ReadBytes, writeSum+stat.WriteBytes, true
		}
		if rate, ok := rates[key]; ok {
			readRate, writeRate = readRate+rate[0], writeRate+rate[1]
		}
	}
	if matched {
		setU64IfNil(&dev.ReadBytes, readSum)
		setU64IfNil(&dev.WriteBytes, writeSum)
	}
	if len(rates) > 0 {
		dev.ReadBytesPerSec, dev.WriteBytesPerSec = finiteNonNegative(readRate), finiteNonNegative(writeRate)
	}
}
func aggregateDiskPartitions(partitions []DiskPartition, disksByName map[string]*DiskDevice, resolve func(DiskPartition) []string) (usedBy, freeBy, totalBy map[string]uint64) {
	usedBy, freeBy, totalBy = make(map[string]uint64, len(disksByName)), make(map[string]uint64, len(disksByName)), make(map[string]uint64, len(disksByName))
	for _, part := range partitions {
		phys := resolve(part)
		if filepath.Clean(strings.TrimSpace(part.Mountpoint)) == "/" {
			for _, d := range phys {
				if dev := disksByName[d]; dev != nil {
					dev.System = true
				}
			}
		}
		if len(phys) == 1 {
			d := phys[0]
			usedBy[d], freeBy[d], totalBy[d] = usedBy[d]+part.Used, freeBy[d]+part.Free, totalBy[d]+part.Total
		}
	}
	return usedBy, freeBy, totalBy
}
func finalizeDiskUsage(dev *DiskDevice, used, free, partTotal uint64) {
	if dev == nil || (used == 0 && free == 0 && partTotal == 0) {
		return
	}
	if dev.Total = cmp.Or(dev.Total, partTotal); dev.Total > 0 {
		used = min(used, dev.Total)
		dev.UsedPercent = clampPercent(percentOf(used, dev.Total))
	}
	dev.Used = used
	if free > 0 && (dev.Total == 0 || free <= dev.Total) {
		dev.Free = free
	} else if dev.Total >= used {
		dev.Free = dev.Total - used
	}
}
func finalizeDiskList(ctx context.Context, names []string, disksByName map[string]*DiskDevice, usedBy, freeBy, totalBy map[string]uint64, diskCounters map[string]disk.IOCountersStat, perDiskRates map[string][2]float64, smartctlPath string, devPathFn func(string) string) []DiskDevice {
	devices := make([]DiskDevice, 0, len(names))
	for _, name := range names {
		if dev := disksByName[name]; dev != nil {
			if smartctlPath != "" {
				enrichDiskWithSmartctl(ctx, smartctlPath, devPathFn(name), dev)
			}
			finalizeDiskUsage(dev, usedBy[name], freeBy[name], totalBy[name])
			applyDiskIOCountersFallback(dev, []string{name}, diskCounters, perDiskRates)
			devices = append(devices, *dev)
		}
	}
	return devices
}
func isIgnoredLinuxBlockDevice(name string) bool {
	return strings.TrimSpace(name) == "" || anyPrefix(strings.TrimSpace(name), "loop", "ram", "zram", "dm-", "md", "sr", "fd", "nbd")
}
func listLinuxPhysicalBlockSet(hostRoot string) map[string]struct{} {
	set := make(map[string]struct{})
	for _, n := range readDirNames(hostSysPath(hostRoot, "block")) {
		if !isIgnoredLinuxBlockDevice(n) {
			set[n] = struct{}{}
		}
	}
	return pick(len(set) == 0, map[string]struct{}(nil), set)
}
func linuxBlockDiskType(hostRoot, block string) string {
	if block = strings.TrimSpace(block); block == "" || isIgnoredLinuxBlockDevice(block) {
		return ""
	}
	if strings.HasPrefix(block, "nvme") {
		return "NVMe"
	}
	rot, ok := readRotational(hostRoot, block)
	return pick(ok, pick(rot == 0, "SSD", "HDD"), "")
}
func resolveLinuxDMNameToBlock(hostRoot, dmName string) string {
	if dmName = strings.TrimSpace(dmName); dmName != "" {
		for _, name := range readDirNames(hostSysPath(hostRoot, "block")) {
			if strings.HasPrefix(name, "dm-") && readTrimmed(hostSysPath(hostRoot, "block", name, "dm", "name"), 256) == dmName {
				return name
			}
		}
	}
	return ""
}
func resolveLinuxDeviceToBlockName(device, hostRoot string) string {
	dev := strings.TrimSpace(device)
	if !strings.HasPrefix(dev, "/dev/") {
		return ""
	}
	candidate := pick(strings.TrimSpace(hostRoot) != "", filepath.Join(strings.TrimSpace(hostRoot), strings.TrimPrefix(dev, "/")), dev)
	if resolved, err := filepath.EvalSymlinks(candidate); err == nil && resolved != "" {
		if base := filepath.Base(resolved); base != "" && base != "." && base != "/" {
			return base
		}
	}
	rel := strings.TrimPrefix(dev, "/dev/")
	if dmName, ok := strings.CutPrefix(rel, "mapper/"); ok {
		if dm := resolveLinuxDMNameToBlock(hostRoot, dmName); dm != "" {
			return dm
		}
	}
	if p := strings.Split(rel, "/"); len(p) == 2 && p[0] != "" && p[1] != "" {
		return cmp.Or(resolveLinuxDMNameToBlock(hostRoot, strings.ReplaceAll(p[0], "-", "--")+"-"+strings.ReplaceAll(p[1], "-", "--")), filepath.Base(dev))
	}
	return filepath.Base(dev)
}
func resolveLinuxPhysicalDisks(device, hostRoot string, physicalSet map[string]struct{}) []string {
	start := resolveLinuxDeviceToBlockName(device, hostRoot)
	if start == "" {
		return nil
	}
	visited, found := make(map[string]struct{}), make(map[string]struct{})
	var walk func(string)
	walk = func(blk string) {
		if blk = strings.TrimSpace(blk); blk == "" || !markSeen(visited, blk) {
			return
		}
		if pick(len(physicalSet) > 0, hasKey(physicalSet, blk), !isIgnoredLinuxBlockDevice(blk) && pathExists(hostSysPath(hostRoot, "block", blk))) {
			found[blk] = struct{}{}
			return
		}
		slaves := readDirNames(hostSysPath(hostRoot, "class", "block", blk, "slaves"))
		if len(slaves) == 0 {
			slaves = readDirNames(hostSysPath(hostRoot, "block", blk, "slaves"))
		}
		if len(slaves) > 0 {
			for _, s := range slaves {
				walk(s)
			}
			return
		}
		if parent := blockDeviceName("/dev/" + blk); parent != "" && parent != blk {
			walk(parent)
		}
	}
	walk(start)
	return pick(len(found) == 0, []string(nil), slices.Sorted(maps.Keys(found)))
}
func enumerateLinuxDiskDevices(ctx context.Context, hostRoot string, partitions []DiskPartition, diskCounters map[string]disk.IOCountersStat, perDiskRates map[string][2]float64, smartctlPath string) []DiskDevice {
	entries := readDirNames(hostSysPath(hostRoot, "block"))
	physicalSet, disksByName, names := make(map[string]struct{}, len(entries)), make(map[string]*DiskDevice, len(entries)), make([]string, 0, len(entries))
	for _, name := range entries {
		sectors, hasSize := readSysfsUint64(hostSysPath(hostRoot, "block", name, "size"))
		if isIgnoredLinuxBlockDevice(name) || (hasSize && sectors == 0) {
			continue
		}
		model := cmp.Or(cleanDiskText(readSmallTextFile(hostSysPath(hostRoot, "block", name, "device", "model"), 512), 160), cleanDiskText(readSmallTextFile(hostSysPath(hostRoot, "block", name, "device", "name"), 512), 160))
		physicalSet[name], names, disksByName[name] = struct{}{}, append(names, name), &DiskDevice{Name: name, Model: model, Type: linuxBlockDiskType(hostRoot, name), Total: sectors * 512}
	}
	if len(disksByName) == 0 {
		return nil
	}
	usedBy, freeBy, totalBy := aggregateDiskPartitions(partitions, disksByName, func(p DiskPartition) []string {
		return resolveLinuxPhysicalDisks(p.Device, hostRoot, physicalSet)
	})
	if !slices.ContainsFunc(names, func(n string) bool { return disksByName[n].System }) {
		if mounts, err := readHostMounts(cmp.Or(strings.TrimSpace(hostRoot), "/")); err == nil {
			for _, m := range mounts {
				if filepath.Clean(strings.TrimSpace(m.Mountpoint)) == "/" {
					for _, d := range resolveLinuxPhysicalDisks(m.Device, hostRoot, physicalSet) {
						if dev := disksByName[d]; dev != nil {
							dev.System = true
						}
					}
				}
			}
		}
	}
	slices.Sort(names)
	return finalizeDiskList(ctx, names, disksByName, usedBy, freeBy, totalBy, diskCounters, perDiskRates, smartctlPath, func(name string) string {
		for _, p := range [2]string{filepath.Join("/dev", name), pick(strings.TrimSpace(hostRoot) != "", filepath.Join(strings.TrimSpace(hostRoot), "dev", name), "")} {
			if p != "" && pathExists(p) {
				return p
			}
		}
		return ""
	})
}
func runCommandWithTimeout(ctx context.Context, timeout time.Duration, name string, args ...string) ([]byte, error) {
	cmdCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(cmdCtx, name, args...)
	cmdutil.HideWindow(cmd)
	out, err := cmd.Output()
	if err != nil {
		return out, cmp.Or(cmdCtx.Err(), err)
	}
	return out, nil
}

type plistDict map[string]any

func parsePlistDict(raw []byte) (plistDict, error) {
	dec := xml.NewDecoder(bytes.NewReader(raw))
	for {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		if start, ok := tok.(xml.StartElement); ok && start.Name.Local == "dict" {
			v, err := decodePlistNode(dec, start)
			d, _ := v.(plistDict)
			return d, err
		}
	}
}
func decodePlistNode(dec *xml.Decoder, start xml.StartElement) (any, error) {
	switch tag := start.Name.Local; tag {
	case "dict", "array":
		dict, key := make(plistDict), ""
		var items []any
		for {
			tok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			switch el := tok.(type) {
			case xml.StartElement:
				if tag == "dict" && el.Name.Local == "key" {
					if err := dec.DecodeElement(&key, &el); err != nil {
						return nil, err
					}
					continue
				}
				v, err := decodePlistNode(dec, el)
				if err != nil {
					return nil, err
				}
				if tag == "dict" && key != "" {
					dict[key], key = v, ""
				} else if tag == "array" {
					items = append(items, v)
				}
			case xml.EndElement:
				if el.Name.Local == tag {
					return pick[any](tag == "dict", dict, items), nil
				}
			}
		}
	case "string", "integer":
		var s string
		if err := dec.DecodeElement(&s, &start); err != nil {
			return nil, err
		}
		if tag == "integer" {
			if u, err := strconv.ParseUint(strings.TrimSpace(s), 10, 64); err == nil {
				return u, nil
			}
			if i, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64); err == nil {
				return i, nil
			}
		}
		return s, nil
	case "true", "false":
		return tag == "true", dec.Skip()
	default:
		err := dec.Skip()
		return nil, pick(err == io.EOF, nil, err)
	}
}
func plistString(d plistDict, key string) string {
	s, _ := d[key].(string)
	return strings.TrimSpace(s)
}
func plistUint64(d plistDict, key string) (uint64, bool) {
	switch v := d[key].(type) {
	case uint64:
		return v, true
	case int64:
		return uint64(max(v, 0)), v >= 0
	}
	return 0, false
}
func darwinExtractAPFSPhysicalWholeDisks(info plistDict) []string {
	seen := make(map[string]struct{})
	var out []string
	if stores, ok := info["APFSPhysicalStores"].([]any); ok {
		for _, item := range stores {
			if sub, ok := item.(plistDict); ok {
				if w := stripDevSuffix(plistString(sub, "APFSPhysicalStore"), darwinPartitionSuffixPattern); w != "" && markSeen(seen, w) {
					out = append(out, w)
				}
			}
		}
	}
	if parent := stripDevSuffix(plistString(info, "ParentWholeDisk"), darwinPartitionSuffixPattern); len(out) == 0 && parent != "" {
		out = append(out, parent)
	}
	return out
}
func readDarwinDiskutilPlist(ctx context.Context, args ...string) (plistDict, bool) {
	raw, err := runCommandWithTimeout(ctx, darwinDiskCmdTimeout, "/usr/sbin/diskutil", args...)
	if err != nil {
		return nil, false
	}
	d, err := parsePlistDict(raw)
	return d, err == nil
}
func collectDarwinDiskDevices(ctx context.Context, partitions []DiskPartition, diskCounters map[string]disk.IOCountersStat, perDiskRates map[string][2]float64, smartctlPath string) []DiskDevice {
	listDict, ok := readDarwinDiskutilPlist(ctx, "list", "-plist", "physical")
	if !ok {
		return nil
	}
	arr, _ := listDict["WholeDisks"].([]any)
	wholeDisks, disksByName := make([]string, 0, len(arr)), make(map[string]*DiskDevice, len(arr))
	for _, it := range arr {
		name, ok := it.(string)
		if name = strings.TrimSpace(name); !ok || name == "" {
			continue
		}
		wholeDisks = append(wholeDisks, name)
		info, ok := readDarwinDiskutilPlist(ctx, "info", "-plist", name)
		if !ok || strings.EqualFold(plistString(info, "VirtualOrPhysical"), "Virtual") || strings.EqualFold(plistString(info, "BusProtocol"), "Disk Image") {
			continue
		}
		t1, _ := plistUint64(info, "TotalSize")
		t2, _ := plistUint64(info, "Size")
		dev := &DiskDevice{Name: name, Total: cmp.Or(t1, t2), Model: cmp.Or(cleanDiskText(plistString(info, "MediaName"), 160), cleanDiskText(strings.TrimSuffix(plistString(info, "IORegistryEntryName"), " Media"), 160))}
		proto := strings.ToLower(plistString(info, "BusProtocol"))
		solid, hasSolid := info["SolidState"].(bool)
		if anyContains(proto, "nvme", "apple fabric") || (strings.Contains(proto, "pci-express") && solid) {
			dev.Type = "NVMe"
		} else if hasSolid {
			dev.Type = pick(solid, "SSD", "HDD")
		}
		if smart, ok := info["SMARTDeviceSpecificKeysMayVaryNotGuaranteed"].(plistDict); ok {
			dsts, mults := [3]**uint64{&dev.PowerOnHours, &dev.ReadBytes, &dev.WriteBytes}, [3]uint64{1, nvmeDataUnitBytes, nvmeDataUnitBytes}
			for i, k := range [3]string{"POWER_ON_HOURS_0", "DATA_UNITS_READ_0", "DATA_UNITS_WRITTEN_0"} {
				if v, ok := plistUint64(smart, k); ok {
					setU64IfNil(dsts[i], mulUint64Saturating(v, mults[i]))
				}
			}
		}
		disksByName[name] = dev
	}
	if len(disksByName) == 0 {
		return nil
	}
	if rootInfo, ok := readDarwinDiskutilPlist(ctx, "info", "-plist", "/"); ok {
		for _, w := range darwinExtractAPFSPhysicalWholeDisks(rootInfo) {
			if dev := disksByName[w]; dev != nil {
				dev.System = true
			}
		}
	}
	containerCache := make(map[string][]string)
	usedBy, freeBy, totalBy := aggregateDiskPartitions(partitions, disksByName, func(p DiskPartition) []string {
		whole := stripDevSuffix(p.Device, darwinPartitionSuffixPattern)
		if whole == "" || disksByName[whole] != nil {
			return pick(whole == "", nil, []string{whole})
		}
		if cached, ok := containerCache[whole]; ok {
			return cached
		}
		var resolved []string
		if info, ok := readDarwinDiskutilPlist(ctx, "info", "-plist", whole); ok {
			for _, phys := range darwinExtractAPFSPhysicalWholeDisks(info) {
				if disksByName[phys] != nil {
					resolved = append(resolved, phys)
				}
			}
		}
		containerCache[whole] = resolved
		return resolved
	})
	return finalizeDiskList(ctx, wholeDisks, disksByName, usedBy, freeBy, totalBy, diskCounters, perDiskRates, smartctlPath, func(name string) string { return "/dev/" + name })
}
func sanitizeMountSourceLabel(source, fallback string) string {
	t := mountURLCredsPattern.ReplaceAllString(strings.TrimSpace(source), "$1")
	if l := strings.ToLower(t); l == "fuse" || l == "none" || anyPrefix(l, "/dev/fuse", "/dev/macfuse", "/dev/osxfuse") {
		t = ""
	}
	if t == "" {
		if t = strings.TrimSpace(fallback); strings.HasPrefix(strings.ToLower(t), "fuse.") {
			t = strings.TrimSpace(t[5:])
		}
	}
	return cleanDiskText(t, 160)
}
func isLocalVirtualContainerMount(device, mountpoint, fstype string) bool {
	fs, devLower := trimLower(fstype), trimLower(device)
	if devLower == "orbstack" || strings.HasPrefix(devLower, "orbstack:") || strings.HasSuffix(devLower, ":/orbstack") || strings.Contains(devLower, ":/orbstack/") || strings.Contains(fs, "orbstack") {
		return true
	}
	parts := strings.Split(strings.TrimPrefix(strings.ToLower(filepath.Clean(strings.TrimSpace(mountpoint))), "/"), "/")
	return (len(parts) >= 3 && (parts[0] == "users" || parts[0] == "home") && parts[2] == "orbstack") || hasKey(localVirtualMountFS, fs)
}
func classifyMountedRemoteFilesystem(device, mountpoint, fstype string) (diskType, model string, ok bool) {
	devLower, fs, mp := trimLower(device), trimLower(fstype), filepath.Clean(strings.TrimSpace(mountpoint))
	isLocalBlk := strings.HasPrefix(devLower, "/dev/") && !anyPrefix(devLower, "/dev/fuse", "/dev/macfuse", "/dev/osxfuse")
	skippedMP := mp == "" || mp == "." || mp == "none" || mp == "/" ||
		slices.ContainsFunc(skipMountPrefixes, func(p string) bool { return mp == p || strings.HasPrefix(mp, p+"/") }) ||
		slices.ContainsFunc(extraSkippedRemoteMPs, func(ex string) bool {
			return mp == ex || strings.HasPrefix(mp, ex+"/") || (strings.HasSuffix(ex, "_") && strings.HasPrefix(mp, ex))
		})
	if fs == "" || hasKey(nonRemoteFS, fs) || skippedMP || isLocalBlk || isLocalVirtualContainerMount(device, mountpoint, fstype) {
		return "", "", false
	}
	label := sanitizeMountSourceLabel(device, fstype)
	if combined := fs + " " + devLower; anyContains(combined, unixCloudKeywords...) || containsBoundedCloudToken(combined, "115", true) {
		return "Cloud", label, true
	}
	if hasKey(networkRemoteFS, fs) {
		return "Network", label, true
	}
	if fs == "fuse" || fs == "macfuse" || fs == "osxfuse" || fs == "fuse-t" || strings.HasPrefix(fs, "fuse.") {
		return pick((strings.IndexByte(devLower, ':') > 0 && !strings.HasPrefix(devLower, "/")) || fs == "macfuse" || fs == "osxfuse" || fs == "fuse-t", "Cloud", "FUSE"), label, true
	}
	return "", "", false
}
func defaultRemoteMountUsageStat(path string) (*disk.UsageStat, error) {
	u, err := statFilesystemUsage(path)
	if err != nil {
		return nil, err
	}
	return &disk.UsageStat{Path: path, Fstype: u.Fstype, Total: u.Total, Free: u.Free, Used: u.Used, UsedPercent: u.UsedPercent}, nil
}
func statRemoteMountUsageWithTimeout(ctx context.Context, path string, timeout time.Duration) (*disk.UsageStat, error) {
	statFn := remoteMountUsageStat
	u, err := runInFlight(ctx, &inFlightRemoteMountMu, inFlightRemoteMountStats, path, timeout, func() (*disk.UsageStat, error) { return statFn(path) })
	return clonePtr(u), err
}
func collectMountedRemoteDiskDevices(ctx context.Context, hostRoot string) []DiskDevice {
	var candidates []mountCandidate
	root := strings.TrimSpace(hostRoot)
	hasRoot := root != "" && isDir(root)
	if mountRoot := pick(hasRoot, root, pick(runtime.GOOS == "linux", "/", "")); mountRoot != "" {
		if mounts, err := readHostMounts(mountRoot); err == nil && len(mounts) > 0 {
			candidates = hostMountsToCandidates(mounts, pick(hasRoot, root, ""))
		}
	}
	if len(candidates) == 0 {
		if parts, _ := disk.Partitions(true); len(parts) > 0 {
			candidates = partitionsToCandidates(parts)
		}
	}
	type remoteTarget struct{ mp, statPath, diskType, model string }
	seen, targets := make(map[string]struct{}, len(candidates)), make([]remoteTarget, 0, len(candidates))
	for _, c := range candidates {
		if dt, model, ok := classifyMountedRemoteFilesystem(c.Device, c.Mountpoint, c.Fstype); ok {
			if mp := filepath.Clean(strings.TrimSpace(c.Mountpoint)); markSeen(seen, mp) {
				targets = append(targets, remoteTarget{mp, c.StatPath, dt, model})
			}
		}
	}
	return runBounded(ctx, targets, 8, func(callCtx context.Context, t remoteTarget) (DiskDevice, bool) {
		u, err := statRemoteMountUsageWithTimeout(callCtx, t.statPath, remoteMountStatTimeout)
		if err != nil || u == nil || (u.Total == 0 && u.Used == 0) {
			return DiskDevice{}, false
		}
		dev := DiskDevice{Name: t.mp, Model: t.model, Type: t.diskType, Total: u.Total}
		finalizeDiskUsage(&dev, u.Used, u.Free, u.Total)
		return dev, true
	})
}
func normalizeMountpointKey(mp string) string {
	s := strings.TrimSpace(mp)
	if len(s) >= 2 && s[1] == ':' {
		return strings.ToUpper(strings.TrimRight(strings.ReplaceAll(s, "/", `\`), `\`))
	}
	return pick(s == "", "", filepath.Clean(s))
}
func mergeMountedRemotePartitions(local, remote []DiskPartition) []DiskPartition {
	if len(remote) == 0 {
		return local
	}
	seen, out := make(map[string]struct{}, len(local)+len(remote)), append(make([]DiskPartition, 0, len(local)+len(remote)), local...)
	for _, p := range local {
		if k := normalizeMountpointKey(p.Mountpoint); k != "" {
			seen[k] = struct{}{}
		}
	}
	for _, r := range remote {
		if k := normalizeMountpointKey(r.Mountpoint); k != "" && (r.Total > 0 || r.Used > 0) && markSeen(seen, k) {
			out = append(out, r)
		}
	}
	return out
}
func (c *Collector) snapshotWindowsPhysDriveKeys() map[string]struct{} {
	keys, _, _ := c.snapshotWindowsPhysDriveState()
	return keys
}
func (c *Collector) snapshotWindowsPhysDriveState() (map[string]struct{}, bool, uint64) {
	if c == nil {
		return nil, false, 0
	}
	c.remoteDiskMu.RLock()
	defer c.remoteDiskMu.RUnlock()
	return pick(len(c.windowsPhysDriveKeys) == 0, map[string]struct{}(nil), maps.Clone(c.windowsPhysDriveKeys)), c.windowsPhysInventoryAuthoritative, c.windowsPhysKeysGen
}
func (c *Collector) setWindowsPhysDriveKeys(query windowsDiskQueryPayload) {
	if c == nil {
		return
	}
	keys := make(map[string]struct{}, len(query.PhysicalDisks)*2+len(query.PhysicalAccessPaths))
	for _, pd := range query.PhysicalDisks {
		for _, letter := range pd.DriveLetters {
			if l := strings.ToUpper(strings.TrimSpace(letter)); len(l) == 1 && l[0] >= 'A' && l[0] <= 'Z' {
				keys[l+":"] = struct{}{}
			}
		}
	}
	for _, ap := range query.PhysicalAccessPaths {
		if k := normalizeMountpointKey(ap); k != "" {
			keys[k] = struct{}{}
		}
	}
	auth := query.HasAuthoritativePhysicalInventory && len(keys) > 0
	c.remoteDiskMu.Lock()
	if !maps.Equal(c.windowsPhysDriveKeys, keys) || c.windowsPhysInventoryAuthoritative != auth {
		c.windowsPhysDriveKeys, c.windowsPhysInventoryAuthoritative = keys, auth
		c.windowsPhysKeysGen++
	}
	c.remoteDiskMu.Unlock()
}
func (c *Collector) fetchRemoteDiskData(timeout time.Duration) ([]DiskPartition, []DiskDevice, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	physKeys, physAuth, _ := c.snapshotWindowsPhysDriveState()
	var parts []DiskPartition
	var devs []DiskDevice
	switch runtime.GOOS {
	case "linux", "darwin", "freebsd":
		devs = collectMountedRemoteDiskDevices(ctx, c.hostRoot)
	case "windows":
		parts, devs = collectWindowsMountedRemotePartitionsWithInventory(scanWindowsLogicalDrives(ctx), physKeys, physAuth)
	default:
		return nil, nil, true
	}
	sortDiskDevices(devs)
	sanitizeDiskDevices(&devs)
	if runtime.GOOS != "windows" {
		parts = remoteDiskDevicesToPartitions(devs)
	}
	return parts, devs, ctx.Err() == nil
}
func (c *Collector) startAsyncRemoteDiskRefresh(gen uint64) {
	go func() {
		defer func() {
			if recover() != nil {
				c.remoteDiskMu.Lock()
				c.remoteDiskRefreshing = false
				c.remoteDiskMu.Unlock()
			}
		}()
		parts, devs, ok := c.fetchRemoteDiskData(4 * time.Second)
		c.remoteDiskMu.Lock()
		if c.remoteDiskGen == gen {
			if ok || len(parts) > 0 || len(devs) > 0 {
				c.remoteDiskCache, c.remoteDiskDevices = parts, cloneDiskDevicesLocal(devs)
			}
			c.remoteDiskAt = time.Now()
		}
		c.remoteDiskRefreshing = false
		c.remoteDiskMu.Unlock()
	}()
}
func (c *Collector) sampleMountedRemotePartitionsAt(now time.Time) []DiskPartition {
	c.remoteDiskMu.Lock()
	if c.remoteDiskAt.IsZero() && !c.remoteDiskRefreshing {
		c.remoteDiskRefreshing = true
		startGen := c.remoteDiskGen
		c.remoteDiskMu.Unlock()
		parts, devs, ok := c.fetchRemoteDiskData(1200 * time.Millisecond)
		c.remoteDiskMu.Lock()
		if c.remoteDiskGen == startGen {
			if ok || len(parts) > 0 || len(devs) > 0 {
				c.remoteDiskCache, c.remoteDiskDevices = parts, cloneDiskDevicesLocal(devs)
			}
			if ok {
				c.remoteDiskAt = now
			}
		}
		done, bgGen, res := c.remoteDiskGen != startGen || ok, c.remoteDiskGen, slices.Clone(c.remoteDiskCache)
		c.remoteDiskRefreshing = !done
		c.remoteDiskMu.Unlock()
		if !done {
			c.startAsyncRemoteDiskRefresh(bgGen)
		}
		return res
	}
	needAsync, asyncGen := !c.remoteDiskRefreshing && !c.remoteDiskAt.IsZero() && now.Sub(c.remoteDiskAt) >= remoteDiskRefreshInterval, c.remoteDiskGen
	c.remoteDiskRefreshing = c.remoteDiskRefreshing || needAsync
	res := slices.Clone(c.remoteDiskCache)
	c.remoteDiskMu.Unlock()
	if needAsync {
		c.startAsyncRemoteDiskRefresh(asyncGen)
	}
	return res
}
func remoteDiskDevicesToPartitions(devs []DiskDevice) []DiskPartition {
	parts := make([]DiskPartition, 0, len(devs))
	for _, d := range devs {
		if d.Total > 0 || d.Used > 0 {
			parts = append(parts, DiskPartition{cmp.Or(d.Model, d.Name), d.Name, strings.ToLower(d.Type), d.Total, d.Used, d.Free, d.UsedPercent})
		}
	}
	return parts
}

type (
	windowsLogicalDriveInfo struct {
		Name, VolumeName, FileSystem, ProviderName, DosDevice string
		DriveType                                             int
		Total, Free                                           uint64
		HasPhysicalDiskNum                                    bool
		PhysicalDiskNum                                       uint32
		PhysicalDiskNums                                      []uint32
	}
	windowsStringSlice         []string
	windowsPhysicalDiskPayload struct {
		DeviceID, FriendlyName, BusType, MediaType                 string
		Size, Used, Free, PartTotal, PerfReadBytes, PerfWriteBytes uint64
		System, HasPerfIO, Spanned                                 bool
		DriveLetters                                               windowsStringSlice
	}
	windowsMountedDrivePayload struct {
		Name, VolumeName, FileSystem, ProviderName, DosDevice string
		DriveType                                             int
		Total, Free                                           uint64
	}
	windowsDiskQueryPayload struct {
		PhysicalDisks                     []windowsPhysicalDiskPayload
		MountedDrives                     []windowsMountedDrivePayload
		PhysicalAccessPaths               []string
		HasAuthoritativePhysicalInventory bool `json:"-"`
	}
)

func (s *windowsStringSlice) UnmarshalJSON(data []byte) error {
	list, err := unmarshalWindowsPayloadSlice[string](data)
	if err != nil {
		return err
	}
	*s = pick(len(list) == 1 && strings.TrimSpace(list[0]) == "", nil, list)
	return nil
}

const windowsDiskQueryScript = `$ErrorActionPreference = 'SilentlyContinue'; $sysLetter = ($env:SystemDrive -replace '[^A-Za-z]','').ToUpper(); $parts = @(Get-Partition); $vols = @{}; $logicalMap = @{}; $perfMap = @{}; $letterDiskSets = @{}; $accessPaths = @(); $res = @(); $seenDiskIds = @{};
foreach ($v in @(Get-Volume)) { if ($v.DriveLetter) { $l = ([string]$v.DriveLetter -replace '[^A-Za-z]','').ToUpper(); if ($l.Length -eq 1) { $vols[$l] = $v } } };
foreach ($ld in @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=2 OR DriveType=3')) { $l = ([string]$ld.DeviceID -replace '[^A-Za-z]','').ToUpper(); if ($l.Length -eq 1 -and $ld.Size -and [uint64]$ld.Size -gt 0) { [uint64]$f = 0; if ($ld.FreeSpace) { $f = [uint64]$ld.FreeSpace }; $logicalMap[$l] = @{ Size = [uint64]$ld.Size; Free = $f } } };
foreach ($p in $parts) { if ($p.DriveLetter) { $l = ([string]$p.DriveLetter -replace '[^A-Za-z]','').ToUpper(); if ($l.Length -eq 1) { if (-not $letterDiskSets.ContainsKey($l)) { $letterDiskSets[$l] = @{} }; $letterDiskSets[$l][[string]$p.DiskNumber] = $true } }; foreach ($ap in @($p.AccessPaths)) { $apStr = ([string]$ap).TrimEnd('\'); if ($apStr -match '^[A-Za-z]:\\.+') { $accessPaths += $apStr } } };
foreach ($pd in @(Get-CimInstance Win32_PerfRawData_PerfDisk_PhysicalDisk)) { if (-not $pd.Name -or $pd.Name -eq '_Total') { continue }; $tokens = @(([string]$pd.Name -split '\s+') | Where-Object { $_ }); if ($tokens.Count -eq 0) { continue }; $dId = $tokens[0]; $pLetters = @(); for ($i = 1; $i -lt $tokens.Count; $i++) { if ($tokens[$i] -match '^([A-Za-z]):$') { $l = $Matches[1].ToUpper(); $pLetters += $l; if (-not $letterDiskSets.ContainsKey($l)) { $letterDiskSets[$l] = @{} }; $letterDiskSets[$l][$dId] = $true } }; $perfMap[$dId] = @{ Read = [uint64]$pd.DiskReadBytesPerSec; Write = [uint64]$pd.DiskWriteBytesPerSec; Letters = $pLetters } };
function Add-DiskRec($id, $name, $bus, $media, [uint64]$sz, $rawLetters, $useVols) { if (-not $id -or $seenDiskIds.ContainsKey($id)) { return }; $seenDiskIds[$id] = $true; $isSys = $false; $isSpanned = $false; [uint64]$used = 0; [uint64]$free = 0; [uint64]$partTotal = 0; $letterSeen = @{}; $letters = @(); foreach ($l in $rawLetters) { if ($l.Length -eq 1 -and -not $letterSeen.ContainsKey($l)) { $letterSeen[$l] = $true; $letters += $l } }; $hasPerf = $false; [uint64]$perfRead = 0; [uint64]$perfWrite = 0; if ($perfMap.ContainsKey($id)) { $hasPerf = $true; $perfRead = $perfMap[$id].Read; $perfWrite = $perfMap[$id].Write; foreach ($l in $perfMap[$id].Letters) { if (-not $letterSeen.ContainsKey($l)) { $letterSeen[$l] = $true; $letters += $l } } }; foreach ($l in $letters) { if ($l -eq $sysLetter) { $isSys = $true }; $dc = 1; if ($letterDiskSets.ContainsKey($l)) { $dc = $letterDiskSets[$l].Count }; if ($dc -gt 1) { $isSpanned = $true } elseif ($useVols -and $vols.ContainsKey($l) -and $vols[$l].Size -gt 0) { $v = $vols[$l]; $partTotal += [uint64]$v.Size; $free += [uint64]$v.SizeRemaining; if ($v.Size -ge $v.SizeRemaining) { $used += [uint64]($v.Size - $v.SizeRemaining) } } elseif ($logicalMap.ContainsKey($l)) { $lm = $logicalMap[$l]; $partTotal += $lm.Size; $free += $lm.Free; if ($lm.Size -ge $lm.Free) { $used += ($lm.Size - $lm.Free) } } }; if ($sz -eq 0 -and $letters.Count -eq 0) { return }; $script:res += [PSCustomObject]@{ DeviceId = $id; FriendlyName = [string]$name; BusType = [string]$bus; MediaType = [string]$media; Size = $sz; Used = $used; Free = $free; PartTotal = $partTotal; System = $isSys; DriveLetters = @($letters); PerfReadBytes = $perfRead; PerfWriteBytes = $perfWrite; HasPerfIO = $hasPerf; Spanned = $isSpanned } };
foreach ($d in @(Get-PhysicalDisk)) { $id = [string]$d.DeviceId; $ls = @(); foreach ($p in @($parts | Where-Object { [string]$_.DiskNumber -eq $id })) { if ($p.DriveLetter) { $ls += ([string]$p.DriveLetter -replace '[^A-Za-z]','').ToUpper() } }; [uint64]$sz = 0; if ($d.Size) { $sz = [uint64]$d.Size }; Add-DiskRec $id $d.FriendlyName $d.BusType $d.MediaType $sz $ls $true };
foreach ($dd in @(Get-CimInstance Win32_DiskDrive)) { if ($null -eq $dd.Index) { continue }; $ls = @(); foreach ($wp in @(Get-CimAssociatedInstance -InputObject $dd -ResultClassName Win32_DiskPartition)) { foreach ($wld in @(Get-CimAssociatedInstance -InputObject $wp -ResultClassName Win32_LogicalDisk)) { $ls += ([string]$wld.DeviceID -replace '[^A-Za-z]','').ToUpper() } }; [uint64]$sz = 0; if ($dd.Size) { $sz = [uint64]$dd.Size }; Add-DiskRec ([string]$dd.Index) $dd.Model $dd.InterfaceType $dd.MediaType $sz $ls $false };
[PSCustomObject]@{ PhysicalDisks = @($res); PhysicalAccessPaths = @($accessPaths) } | ConvertTo-Json -Depth 4 -Compress`

func unmarshalWindowsPayloadSlice[T any](raw json.RawMessage) ([]T, error) {
	trimmed := bytes.TrimSpace(bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF}))
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return nil, nil
	}
	if trimmed[0] == '[' {
		var list []T
		return list, json.Unmarshal(trimmed, &list)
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
	var env struct {
		PhysicalDisks, MountedDrives, PhysicalAccessPaths json.RawMessage
	}
	if trimmed[0] == '{' && json.Unmarshal(trimmed, &env) == nil && (len(bytes.TrimSpace(env.PhysicalDisks)) > 0 || len(bytes.TrimSpace(env.MountedDrives)) > 0 || len(bytes.TrimSpace(env.PhysicalAccessPaths)) > 0) {
		phys, e1 := unmarshalWindowsPayloadSlice[windowsPhysicalDiskPayload](env.PhysicalDisks)
		mounted, e2 := unmarshalWindowsPayloadSlice[windowsMountedDrivePayload](env.MountedDrives)
		ap, e3 := unmarshalWindowsPayloadSlice[string](env.PhysicalAccessPaths)
		if err := cmp.Or(e1, e2, e3); err != nil {
			return windowsDiskQueryPayload{}, err
		}
		return windowsDiskQueryPayload{PhysicalDisks: phys, MountedDrives: mounted, PhysicalAccessPaths: ap}, nil
	}
	phys, err := unmarshalWindowsPayloadSlice[windowsPhysicalDiskPayload](trimmed)
	return windowsDiskQueryPayload{PhysicalDisks: phys}, err
}
func parseWindowsPhysicalDisksJSON(raw []byte) ([]windowsPhysicalDiskPayload, error) {
	parsed, err := parseWindowsDiskQueryJSON(raw)
	return parsed.PhysicalDisks, err
}
func isASCIIAlphaNum(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}
func containsBoundedCloudToken(lowerText, token string, disallowDot bool) bool {
	for off := 0; token != "" && off <= len(lowerText)-len(token); {
		idx := strings.Index(lowerText[off:], token)
		if idx < 0 {
			return false
		}
		start, end := off+idx, off+idx+len(token)
		if (start == 0 || (!isASCIIAlphaNum(lowerText[start-1]) && (!disallowDot || lowerText[start-1] != '.'))) &&
			(end == len(lowerText) || (!isASCIIAlphaNum(lowerText[end]) && (!disallowDot || lowerText[end] != '.'))) {
			return true
		}
		off = start + 1
	}
	return false
}
func decodeUTF16LEBytes(raw []byte) string {
	u16 := make([]uint16, 0, len(raw)/2)
	for i := 0; i+1 < len(raw); i += 2 {
		if v := uint16(raw[i]) | uint16(raw[i+1])<<8; v == 0 {
			break
		} else {
			u16 = append(u16, v)
		}
	}
	return pick(len(u16) == 0, "", string(utf16.Decode(u16)))
}
func parseWindowsLogonLUID(name string) (uint32, uint32, bool) {
	hiStr, loStr, ok := strings.Cut(strings.TrimSpace(name), "-")
	if !ok || len(hiStr) == 0 || len(hiStr) > 8 || len(loStr) == 0 || len(loStr) > 8 {
		return 0, 0, false
	}
	hi, e1 := strconv.ParseUint(hiStr, 16, 32)
	lo, e2 := strconv.ParseUint(loStr, 16, 32)
	return uint32(hi), uint32(lo), e1 == nil && e2 == nil
}
func isWindowsLogonLUIDName(name string) bool {
	_, _, ok := parseWindowsLogonLUID(name)
	return ok
}
func isWindowsDynamicOrShadowDosDevice(dosDevice string) bool {
	return anyPrefix(trimLower(dosDevice), `\device\harddiskdmvolumes`, winShadowDosPrefix)
}
func isSkippedWinDos(dos string) bool {
	return isWindowsSubstOrSystemDosDevice(dos) || strings.HasPrefix(trimLower(dos), winShadowDosPrefix)
}
func isWindowsPhysicalHarddiskDosDevice(dosDevice string) bool {
	dos := trimLower(dosDevice)
	if anyPrefix(dos, `\device\harddiskdmvolumes`, winShadowDosPrefix) {
		return true
	}
	if rest, ok := strings.CutPrefix(dos, `\device\harddiskvolume`); ok {
		return len(rest) > 0 && leadingDigits(rest) == len(rest)
	}
	rest, ok := strings.CutPrefix(dos, `\device\harddisk`)
	return ok && leadingDigits(rest) > 0
}
func isWindowsLocalPhysicalCandidate(mountKey, dosDevice string, physDriveKeys map[string]struct{}) bool {
	return !isSkippedWinDos(dosDevice) && (hasKey(physDriveKeys, normalizeMountpointKey(mountKey)) || isWindowsPhysicalHarddiskDosDevice(dosDevice))
}
func inferWindowsDriveTypeFromDosDevice(dosDevice string) int {
	return pick(anyPrefix(trimLower(dosDevice), `\device\lanmanredirector`, `\device\mup`, `\device\webdavredirector`, `\device\winfsp.net`, `\??\unc\`, `\global??\unc\`), 4, 3)
}
func extractWindowsUNCFromDosDevice(dosDevice string) string {
	trimmed, lower := strings.TrimSpace(dosDevice), trimLower(dosDevice)
	for _, p := range []string{`\??\unc\`, `\global??\unc\`, `\device\lanmanredirector\`, `\device\webdavredirector\`, `\device\mup\`, `\device\winfsp.net\`} {
		if !strings.HasPrefix(lower, p) {
			continue
		}
		rest := trimmed[len(p):]
		for strings.HasPrefix(p, `\device\`) && strings.HasPrefix(rest, ";") {
			_, after, ok := strings.Cut(rest, `\`)
			if !ok {
				return ""
			}
			rest = strings.TrimLeft(after, `\`)
		}
		rest = strings.TrimLeft(rest, `\`)
		return pick(rest != "", `\\`+rest, "")
	}
	return ""
}
func isWindowsSubstOrSystemDosDevice(dosDevice string) bool {
	dos := trimLower(dosDevice)
	for _, p := range []string{`\??\`, `\global??\`} {
		if rest, ok := strings.CutPrefix(dos, p); ok && len(rest) >= 2 && rest[0] >= 'a' && rest[0] <= 'z' && rest[1] == ':' {
			return true
		}
	}
	if rest, ok := strings.CutPrefix(dos, `\device\harddiskvolume`); ok {
		if n := leadingDigits(rest); n > 0 && n < len(rest) && rest[n] == '\\' {
			return true
		}
	}
	return anyPrefix(dos, `\device\cdrom`, `\device\floppy`, `\device\ramdisk`, `\device\ramdrv`)
}
func parseWindowsVolumeDiskExtents(buf []byte, bytesReturned uint32) (diskNums []uint32, neededCount uint32, ok bool) {
	if len(buf) < 4 {
		return nil, 0, false
	}
	neededCount, limit := binary.LittleEndian.Uint32(buf[0:4]), min(len(buf), int(bytesReturned))
	if neededCount == 0 || limit < 32 || int(neededCount) > (limit-8)/24 {
		return nil, neededCount, false
	}
	seen, diskNums := make(map[uint32]struct{}, neededCount), make([]uint32, 0, neededCount)
	for i := range int(neededCount) {
		if num := binary.LittleEndian.Uint32(buf[8+i*24:]); markSeen(seen, num) {
			diskNums = append(diskNums, num)
		}
	}
	return diskNums, neededCount, len(diskNums) > 0
}
func effectiveWindowsPhysicalDiskNums(drive windowsLogicalDriveInfo) []uint32 {
	if len(drive.PhysicalDiskNums) > 0 {
		seen, out := make(map[uint32]struct{}, len(drive.PhysicalDiskNums)), make([]uint32, 0, len(drive.PhysicalDiskNums))
		for _, n := range drive.PhysicalDiskNums {
			if markSeen(seen, n) {
				out = append(out, n)
			}
		}
		return out
	}
	return pick(drive.HasPhysicalDiskNum, []uint32{drive.PhysicalDiskNum}, nil)
}
func isWindowsDriveBackedByPhysicalDisk(drive windowsLogicalDriveInfo) bool {
	nums := effectiveWindowsPhysicalDiskNums(drive)
	if len(nums) >= 2 {
		return !hasWindowsCloudDriveMarker(windowsMountedDrivePayload{VolumeName: drive.VolumeName, FileSystem: drive.FileSystem, ProviderName: drive.ProviderName, DosDevice: drive.DosDevice})
	}
	return len(nums) == 1 && (strings.TrimSpace(drive.DosDevice) == "" || isWindowsPhysicalHarddiskDosDevice(drive.DosDevice))
}
func hasWindowsCloudDriveMarker(item windowsMountedDrivePayload) bool {
	combined := strings.ToLower(item.FileSystem + " " + item.VolumeName + " " + item.ProviderName + " " + item.DosDevice)
	return anyContains(combined, windowsCloudDriveMarkers...) || containsBoundedCloudToken(combined, "115", true)
}
func hasWindowsMountedDriveCapacityOrVolumeInfo(item windowsMountedDrivePayload) bool {
	return item.Total > 0 || ((strings.TrimSpace(item.VolumeName) != "" || strings.TrimSpace(item.FileSystem) != "") &&
		!isWindowsPhysicalHarddiskDosDevice(item.DosDevice) &&
		!(item.DriveType == 2 && strings.TrimSpace(item.DosDevice) == "" && !hasWindowsCloudDriveMarker(item)))
}
func isWindowsMountedRemoteDrive(item windowsMountedDrivePayload) bool {
	if isWindowsSubstOrSystemDosDevice(item.DosDevice) || isWindowsDynamicOrShadowDosDevice(item.DosDevice) {
		return false
	}
	if dos := trimLower(item.DosDevice); item.DriveType == 4 {
		return true
	} else if isWindowsPhysicalHarddiskDosDevice(dos) {
		return hasWindowsCloudDriveMarker(item)
	} else {
		return (item.DriveType == 0 && dos != "") || ((item.DriveType == 2 || item.DriveType == 3) && (dos != "" || hasWindowsCloudDriveMarker(item)))
	}
}
func classifyWindowsMountedDrive(item windowsMountedDrivePayload) (diskType, model string) {
	combined := strings.ToLower(item.FileSystem + " " + item.VolumeName + " " + item.ProviderName + " " + item.DosDevice)
	isCloud := anyContains(combined, windowsClassifyCloudKWs...) || containsBoundedCloudToken(combined, "115", true) ||
		containsBoundedCloudToken(combined, "s3", false) || containsBoundedCloudToken(combined, "oss", false) || containsBoundedCloudToken(combined, "cos", false)
	var parts []string
	for _, seg := range [3]string{sanitizeMountSourceLabel(item.ProviderName, ""), cleanDiskText(item.VolumeName, 96), cleanDiskText(item.FileSystem, 32)} {
		if seg != "" && !strings.Contains(strings.ToLower(strings.Join(parts, " ")), strings.ToLower(seg)) {
			parts = append(parts, seg)
		}
	}
	return pick(isCloud || item.DriveType != 4, "Cloud", "Network"), cleanDiskText(strings.Join(parts, " · "), 160)
}
func windowsMountedDriveToDevice(m windowsMountedDrivePayload) (DiskDevice, string, bool) {
	name, free := cleanDiskText(m.Name, 64), min(m.Free, m.Total)
	key := normalizeMountpointKey(name)
	if name == "" || key == "" || !hasWindowsMountedDriveCapacityOrVolumeInfo(m) || !isWindowsMountedRemoteDrive(m) {
		return DiskDevice{}, "", false
	}
	dt, model := classifyWindowsMountedDrive(m)
	return DiskDevice{Name: name, Model: model, Type: dt, Total: m.Total, Used: m.Total - free, Free: free, UsedPercent: clampPercent(percentOf(m.Total-free, m.Total))}, key, true
}
func collectWindowsMountedRemotePartitionsFromDrives(scanned []windowsLogicalDriveInfo) ([]DiskPartition, []DiskDevice) {
	return collectWindowsMountedRemotePartitionsWithInventory(scanned, nil, false)
}
func collectWindowsMountedRemotePartitionsExcluding(scanned []windowsLogicalDriveInfo, excludedKeys map[string]struct{}) ([]DiskPartition, []DiskDevice) {
	return collectWindowsMountedRemotePartitionsWithInventory(scanned, excludedKeys, len(excludedKeys) > 0)
}
func collectWindowsMountedRemotePartitionsWithInventory(scanned []windowsLogicalDriveInfo, excludedKeys map[string]struct{}, _ bool) ([]DiskPartition, []DiskDevice) {
	if len(scanned) == 0 {
		return nil, nil
	}
	seen, devs := make(map[string]struct{}, len(scanned)), make([]DiskDevice, 0, len(scanned))
	for _, d := range scanned {
		if isWindowsDriveBackedByPhysicalDisk(d) || isWindowsSubstOrSystemDosDevice(d.DosDevice) || isWindowsDynamicOrShadowDosDevice(d.DosDevice) {
			continue
		}
		if dev, key, ok := windowsMountedDriveToDevice(windowsMountedDrivePayload{d.Name, d.VolumeName, d.FileSystem, d.ProviderName, d.DosDevice, d.DriveType, d.Total, d.Free}); ok && !hasKey(excludedKeys, key) && markSeen(seen, key) {
			devs = append(devs, dev)
		}
	}
	return remoteDiskDevicesToPartitions(devs), devs
}
func reconcileWindowsDiskQuery(query windowsDiskQueryPayload, scanned []windowsLogicalDriveInfo, sysDriveLetter string) windowsDiskQueryPayload {
	query.HasAuthoritativePhysicalInventory = query.HasAuthoritativePhysicalInventory || len(query.PhysicalDisks) > 0
	if len(scanned) == 0 {
		return query
	}
	sysLetter := strings.ToUpper(strings.TrimSpace(sysDriveLetter))
	sysLetter = sysLetter[:min(len(sysLetter), 1)]
	physIdx, physHadUsage, synthPhys := make(map[string]int, len(query.PhysicalDisks)), make(map[string]bool, len(query.PhysicalDisks)), make(map[string]bool)
	physLetters, physAccess, mountedIdx := make(map[string]struct{}, len(query.PhysicalDisks)*2), make(map[string]struct{}, len(query.PhysicalAccessPaths)), make(map[string]int, len(query.MountedDrives))
	for i := range query.PhysicalDisks {
		pd := &query.PhysicalDisks[i]
		if id := strings.TrimSpace(pd.DeviceID); id != "" {
			physIdx[id], physHadUsage[id] = i, pd.PartTotal > 0 || pd.Used > 0 || pd.Free > 0
		}
		for _, l := range pd.DriveLetters {
			if l = strings.ToUpper(strings.TrimSpace(l)); len(l) == 1 && l[0] >= 'A' && l[0] <= 'Z' {
				physLetters[l] = struct{}{}
			}
		}
	}
	for _, ap := range query.PhysicalAccessPaths {
		if k := normalizeMountpointKey(ap); k != "" {
			physAccess[k] = struct{}{}
		}
	}
	for i := range query.MountedDrives {
		if k := normalizeMountpointKey(query.MountedDrives[i].Name); k != "" {
			mountedIdx[k] = i
		}
	}
	upsertPhys := func(pid, letter string, spanned bool, total, used, free uint64) {
		idx, ok := physIdx[pid]
		if !ok {
			if total == 0 {
				return
			}
			physIdx[pid], synthPhys[pid], idx = len(query.PhysicalDisks), true, len(query.PhysicalDisks)
			query.PhysicalDisks = append(query.PhysicalDisks, windowsPhysicalDiskPayload{DeviceID: pid, Spanned: spanned})
		}
		pd := &query.PhysicalDisks[idx]
		if letter != "" {
			if !slices.ContainsFunc(pd.DriveLetters, func(s string) bool { return strings.EqualFold(strings.TrimSpace(s), letter) }) {
				pd.DriveLetters = append(pd.DriveLetters, letter)
			}
			pd.System = pd.System || letter == sysLetter
		}
		if spanned {
			pd.Spanned, pd.Used, pd.Free, pd.PartTotal = true, 0, 0, 0
		} else if synthPhys[pid] {
			pd.Size, pd.PartTotal, pd.Free, pd.Used = pd.Size+total, pd.PartTotal+total, pd.Free+free, pd.Used+used
		} else if !pd.Spanned && !physHadUsage[pid] {
			pd.PartTotal, pd.Free, pd.Used = pd.PartTotal+total, pd.Free+free, pd.Used+used
		}
	}
	for _, drive := range scanned {
		key := normalizeMountpointKey(drive.Name)
		if isSkippedWinDos(drive.DosDevice) || key == "" {
			continue
		}
		free, isLetter := min(drive.Free, drive.Total), len(key) == 2 && key[1] == ':' && key[0] >= 'A' && key[0] <= 'Z'
		used, letter := drive.Total-free, pick(isLetter, key[:1], "")
		physNums, backed := effectiveWindowsPhysicalDiskNums(drive), isWindowsDriveBackedByPhysicalDisk(drive)
		if backed {
			if len(physNums) >= 2 {
				for _, num := range physNums {
					upsertPhys(strconv.FormatUint(uint64(num), 10), letter, true, drive.Total, used, free)
				}
			} else if (isLetter && hasKey(physLetters, letter)) || (!isLetter && hasKey(physAccess, key)) {
				continue
			} else if isLetter && drive.Total > 0 {
				upsertPhys(strconv.FormatUint(uint64(physNums[0]), 10), letter, false, drive.Total, used, free)
			}
			if isLetter && (len(physNums) >= 2 || drive.Total > 0) {
				physLetters[letter] = struct{}{}
			} else if !isLetter && markSeen(physAccess, key) {
				query.PhysicalAccessPaths = append(query.PhysicalAccessPaths, drive.Name)
			}
			continue
		}
		if (isLetter && hasKey(physLetters, letter)) || (!isLetter && hasKey(physAccess, key)) {
			continue
		}
		cand := windowsMountedDrivePayload{drive.Name, drive.VolumeName, drive.FileSystem, drive.ProviderName, drive.DosDevice, drive.DriveType, drive.Total, free}
		if isWindowsDynamicOrShadowDosDevice(drive.DosDevice) || !hasWindowsMountedDriveCapacityOrVolumeInfo(cand) || !isWindowsMountedRemoteDrive(cand) {
			continue
		}
		if idx, exists := mountedIdx[key]; exists {
			ex := &query.MountedDrives[idx]
			ex.DosDevice, ex.ProviderName, ex.VolumeName, ex.FileSystem = cmp.Or(ex.DosDevice, cand.DosDevice), cmp.Or(ex.ProviderName, cand.ProviderName), cmp.Or(ex.VolumeName, cand.VolumeName), cmp.Or(ex.FileSystem, cand.FileSystem)
			if ex.Total == 0 && cand.Total > 0 {
				ex.Total, ex.Free = cand.Total, cand.Free
			}
			continue
		}
		mountedIdx[key], query.MountedDrives = len(query.MountedDrives), append(query.MountedDrives, cand)
	}
	return query
}
func resolveWindowsDiskType(busType, mediaType string) string {
	bus := trimLower(busType)
	return pick(bus == "17" || strings.Contains(bus, "nvme"), "NVMe", map[string]string{"4": "SSD", "ssd": "SSD", "3": "HDD", "hdd": "HDD"}[trimLower(mediaType)])
}
func buildWindowsDiskDevices(ctx context.Context, query windowsDiskQueryPayload, diskCounters map[string]disk.IOCountersStat, perDiskRates map[string][2]float64, smartctlPath string) []DiskDevice {
	devices := make([]DiskDevice, 0, len(query.PhysicalDisks)+len(query.MountedDrives))
	for _, item := range query.PhysicalDisks {
		id := strings.TrimSpace(item.DeviceID)
		if id == "" {
			continue
		}
		dev := DiskDevice{Name: "PhysicalDrive" + id, Model: cleanDiskText(item.FriendlyName, 160), Type: resolveWindowsDiskType(item.BusType, item.MediaType), System: item.System, Total: item.Size}
		if smartctlPath != "" {
			enrichDiskWithSmartctl(ctx, smartctlPath, "/dev/pd"+id, &dev)
		}
		if !item.Spanned {
			finalizeDiskUsage(&dev, item.Used, item.Free, item.PartTotal)
		}
		if item.HasPerfIO {
			if dev.ReadBytes == nil || *dev.ReadBytes < item.PerfReadBytes {
				dev.ReadBytes = new(item.PerfReadBytes)
			}
			if dev.WriteBytes == nil || *dev.WriteBytes < item.PerfWriteBytes {
				dev.WriteBytes = new(item.PerfWriteBytes)
			}
		}
		keys := []string{dev.Name}
		if !item.Spanned {
			for _, l := range item.DriveLetters {
				if l = strings.ToUpper(strings.TrimSpace(l)); l != "" {
					keys = append(keys, l+":")
				}
			}
		}
		applyDiskIOCountersFallback(&dev, keys, diskCounters, perDiskRates)
		devices = append(devices, dev)
	}
	seenMounted := make(map[string]struct{}, len(query.MountedDrives))
	for _, m := range query.MountedDrives {
		if dev, key, ok := windowsMountedDriveToDevice(m); ok && markSeen(seenMounted, key) {
			devices = append(devices, dev)
		}
	}
	return devices
}
func (c *Collector) collectWindowsDiskDevices(ctx context.Context, diskCounters map[string]disk.IOCountersStat, perDiskRates map[string][2]float64, smartctlPath string) []DiskDevice {
	var parsed windowsDiskQueryPayload
	if raw, err := runPowerShellJSON(ctx, windowsDiskCmdTimeout, windowsDiskQueryScript); err == nil {
		if q, err := parseWindowsDiskQueryJSON(raw); err == nil {
			parsed = q
		}
	}
	sysDrive := "C"
	if env := strings.TrimSpace(os.Getenv("SystemDrive")); len(env) > 0 && ((env[0] >= 'a' && env[0] <= 'z') || (env[0] >= 'A' && env[0] <= 'Z')) {
		sysDrive = strings.ToUpper(env[:1])
	}
	parsed = reconcileWindowsDiskQuery(parsed, scanWindowsLogicalDrives(ctx), sysDrive)
	c.setWindowsPhysDriveKeys(parsed)
	if len(parsed.PhysicalDisks) == 0 && len(parsed.MountedDrives) == 0 {
		return nil
	}
	return buildWindowsDiskDevices(ctx, parsed, diskCounters, perDiskRates, smartctlPath)
}

type freeBSDGeomInfo struct {
	Model        string
	MediaSize    uint64
	RotationRate *int
}

func parseFreeBSDGeomDiskList(raw string) map[string]freeBSDGeomInfo {
	result, curName, cur := make(map[string]freeBSDGeomInfo), "", freeBSDGeomInfo{}
	flush := func() {
		if curName != "" {
			result[curName], curName, cur = cur, "", freeBSDGeomInfo{}
		}
	}
	for line := range strings.SplitSeq(raw, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok {
			continue
		}
		if k == "Geom name" {
			flush()
			curName = strings.TrimSpace(v)
		} else if curName != "" {
			switch k {
			case "Mediasize":
				if fs := strings.Fields(v); len(fs) > 0 {
					if sz, err := strconv.ParseUint(fs[0], 10, 64); err == nil {
						cur.MediaSize = sz
					}
				}
			case "descr":
				cur.Model = cleanDiskText(v, 160)
			case "rotationrate":
				if rate, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && rate >= 0 {
					cur.RotationRate = &rate
				}
			}
		}
	}
	flush()
	return result
}
func collectFreeBSDDiskDevices(ctx context.Context, partitions []DiskPartition, diskCounters map[string]disk.IOCountersStat, perDiskRates map[string][2]float64, smartctlPath string) []DiskDevice {
	out, err := runCommandWithTimeout(ctx, freebsdDiskCmdTimeout, "sysctl", "-n", "kern.disks")
	if err != nil {
		return nil
	}
	var diskNames []string
	for _, f := range strings.Fields(string(out)) {
		if !anyPrefix(strings.TrimSpace(f), "cd", "md", "pass", "ses") {
			diskNames = append(diskNames, f)
		}
	}
	if len(diskNames) == 0 {
		return nil
	}
	geomOut, _ := runCommandWithTimeout(ctx, freebsdDiskCmdTimeout, "geom", "disk", "list")
	geomMap := parseFreeBSDGeomDiskList(string(geomOut))
	disksByName := make(map[string]*DiskDevice, len(diskNames))
	for _, name := range diskNames {
		dev := &DiskDevice{Name: name, Type: pick(anyPrefix(name, "nda", "nvd"), "NVMe", "")}
		if g, ok := geomMap[name]; ok {
			dev.Model, dev.Total = g.Model, g.MediaSize
			if dev.Type == "" && g.RotationRate != nil {
				dev.Type = pick(*g.RotationRate == 0, "SSD", "HDD")
			}
		}
		disksByName[name] = dev
	}
	var labelMap map[string]string
	usedBy, freeBy, totalBy := aggregateDiskPartitions(partitions, disksByName, func(part DiskPartition) []string {
		dev := strings.TrimSpace(part.Device)
		if rel, ok := strings.CutPrefix(dev, "/dev/"); ok {
			if phys := stripDevSuffix(rel, freeBSDPartitionSuffixPattern); disksByName[phys] != nil {
				return []string{phys}
			}
			if labelMap == nil {
				labelMap = map[string]string{}
				if out, err := runCommandWithTimeout(ctx, freebsdDiskCmdTimeout, "glabel", "status"); err == nil {
					for line := range strings.SplitSeq(string(out), "\n") {
						if fs := strings.Fields(line); len(fs) >= 3 && fs[0] != "Name" {
							labelMap[fs[0]] = fs[len(fs)-1]
						}
					}
				}
			}
			if phys := stripDevSuffix(labelMap[rel], freeBSDPartitionSuffixPattern); disksByName[phys] != nil {
				return []string{phys}
			}
		}
		if pool, _, _ := strings.Cut(strings.TrimPrefix(dev, "zfs:"), "/"); strings.EqualFold(part.Fstype, "zfs") && pool != "" {
			if out, err := runCommandWithTimeout(ctx, freebsdDiskCmdTimeout, "zpool", "status", pool); err == nil {
				seen := make(map[string]struct{})
				var matched []string
				for _, tok := range strings.Fields(string(out)) {
					if phys := stripDevSuffix(tok, freeBSDPartitionSuffixPattern); disksByName[phys] != nil && markSeen(seen, phys) {
						matched = append(matched, phys)
					}
				}
				return matched
			}
		}
		return nil
	})
	slices.Sort(diskNames)
	return finalizeDiskList(ctx, diskNames, disksByName, usedBy, freeBy, totalBy, diskCounters, perDiskRates, smartctlPath, func(name string) string { return "/dev/" + name })
}
