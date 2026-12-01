package metrics

import (
	"bufio"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/netip"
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

	"cyber_monitor/internal/cmdutil"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/host"
	"github.com/shirou/gopsutil/v4/load"
	"github.com/shirou/gopsutil/v4/mem"
	gnet "github.com/shirou/gopsutil/v4/net"
)

type CPUInfo struct {
	UsagePercent float64 `json:"usage_percent"`
	Load1        float64 `json:"load1"`
	Load5        float64 `json:"load5"`
	Load15       float64 `json:"load15"`
	Model        string  `json:"model,omitempty"`
	Cores        int     `json:"cores,omitempty"`
}

type MemInfo struct {
	Total       uint64  `json:"total"`
	Used        uint64  `json:"used"`
	Free        uint64  `json:"free"`
	UsedPercent float64 `json:"used_percent"`
}

type DiskPartition struct {
	Device      string  `json:"device"`
	Mountpoint  string  `json:"mountpoint"`
	Fstype      string  `json:"fstype"`
	Total       uint64  `json:"total"`
	Used        uint64  `json:"used"`
	Free        uint64  `json:"free"`
	UsedPercent float64 `json:"used_percent"`
}

type DiskDevice struct {
	Name             string  `json:"name"`
	Model            string  `json:"model,omitempty"`
	Type             string  `json:"type,omitempty"`
	System           bool    `json:"system,omitempty"`
	Total            uint64  `json:"total,omitempty"`
	Used             uint64  `json:"used,omitempty"`
	Free             uint64  `json:"free,omitempty"`
	UsedPercent      float64 `json:"used_percent,omitempty"`
	PowerOnHours     *uint64 `json:"power_on_hours,omitempty"`
	ReadBytes        *uint64 `json:"read_bytes,omitempty"`
	WriteBytes       *uint64 `json:"write_bytes,omitempty"`
	ReadBytesPerSec  float64 `json:"read_bytes_per_sec,omitempty"`
	WriteBytesPerSec float64 `json:"write_bytes_per_sec,omitempty"`
}

type DiskIO struct {
	ReadBytes        uint64  `json:"read_bytes"`
	WriteBytes       uint64  `json:"write_bytes"`
	ReadBytesPerSec  float64 `json:"read_bytes_per_sec"`
	WriteBytesPerSec float64 `json:"write_bytes_per_sec"`
}

type NetworkIO struct {
	BytesSent     uint64  `json:"bytes_sent"`
	BytesRecv     uint64  `json:"bytes_recv"`
	TxBytesPerSec float64 `json:"tx_bytes_per_sec"`
	RxBytesPerSec float64 `json:"rx_bytes_per_sec"`
}

type GPUInfo struct {
	Index                    int      `json:"index"`
	ID                       string   `json:"id,omitempty"`
	Name                     string   `json:"name,omitempty"`
	Vendor                   string   `json:"vendor,omitempty"`
	DriverVersion            string   `json:"driver_version,omitempty"`
	DriverDate               string   `json:"driver_date,omitempty"`
	DirectXVersion           string   `json:"directx_version,omitempty"`
	UtilizationPercent       float64  `json:"utilization_percent"`
	Engine3DPercent          *float64 `json:"engine_3d_percent,omitempty"`
	EngineCopyPercent        *float64 `json:"engine_copy_percent,omitempty"`
	EngineVideoEncodePercent *float64 `json:"engine_video_encode_percent,omitempty"`
	EngineVideoDecodePercent *float64 `json:"engine_video_decode_percent,omitempty"`
	MemoryTotal              uint64   `json:"memory_total"`
	MemoryUsed               uint64   `json:"memory_used"`
	MemoryFree               uint64   `json:"memory_free"`
	MemoryUsedPercent        float64  `json:"memory_used_percent"`
	SharedMemoryTotal        uint64   `json:"shared_memory_total,omitempty"`
	SharedMemoryUsed         uint64   `json:"shared_memory_used,omitempty"`
	TemperatureC             float64  `json:"temperature_c,omitempty"`
	PowerW                   float64  `json:"power_w,omitempty"`
}

type NetworkTestConfig struct {
	Name        string `json:"name"`
	Type        string `json:"type"`
	Host        string `json:"host"`
	Port        int    `json:"port,omitempty"`
	IntervalSec int    `json:"interval_sec,omitempty"`
	PublicOnly  bool   `json:"-"`
}

type NetworkTestResult struct {
	Name       string   `json:"name"`
	Type       string   `json:"type"`
	Host       string   `json:"host"`
	Port       int      `json:"port,omitempty"`
	LatencyMs  *float64 `json:"latency_ms,omitempty"`
	PacketLoss float64  `json:"packet_loss"`
	Status     string   `json:"status"`
	Error      string   `json:"error,omitempty"`
	CheckedAt  int64    `json:"checked_at"`
}

type NodeStats struct {
	NodeID               string              `json:"node_id"`
	NodeName             string              `json:"node_name"`
	NodeAlias            string              `json:"node_alias,omitempty"`
	NodeGroup            string              `json:"node_group,omitempty"`
	Hostname             string              `json:"hostname"`
	PublicIPv4           string              `json:"public_ipv4,omitempty"`
	PublicIPv6           string              `json:"public_ipv6,omitempty"`
	OS                   string              `json:"os,omitempty"`
	Arch                 string              `json:"arch,omitempty"`
	Virtualization       string              `json:"virtualization,omitempty"`
	StaticInfo           bool                `json:"static_info,omitempty"`
	StaticUpdatedAt      int64               `json:"static_updated_at,omitempty"`
	DeployMode           string              `json:"deploy_mode,omitempty"`
	DockerManagedUpdate  bool                `json:"docker_managed_update,omitempty"`
	AgentVersion         string              `json:"agent_version,omitempty"`
	AgentUpdateDisabled  bool                `json:"agent_update_disabled,omitempty"`
	AgentUpdateInsecure  bool                `json:"agent_update_insecure,omitempty"`
	AgentRemoteUpdate    bool                `json:"agent_remote_update,omitempty"`
	UptimeSec            uint64              `json:"uptime_sec"`
	Timestamp            int64               `json:"timestamp"`
	NetSpeedMbps         float64             `json:"net_speed_mbps,omitempty"`
	CPU                  CPUInfo             `json:"cpu"`
	Memory               MemInfo             `json:"memory"`
	Disk                 []DiskPartition     `json:"disk"`
	DiskType             string              `json:"disk_type,omitempty"`
	DiskIO               DiskIO              `json:"disk_io"`
	DiskDetails          []DiskDevice        `json:"disk_details,omitempty"`
	DiskDetailsCollected bool                `json:"disk_details_collected,omitempty"`
	DiskDetailsUpdatedAt int64               `json:"disk_details_updated_at,omitempty"`
	Network              NetworkIO           `json:"network"`
	GPU                  []GPUInfo           `json:"gpu,omitempty"`
	GPUCollected         bool                `json:"gpu_collected,omitempty"`
	ProcessCount         int                 `json:"process_count,omitempty"`
	TCPConns             int                 `json:"tcp_conns,omitempty"`
	UDPConns             int                 `json:"udp_conns,omitempty"`
	NetworkTestsChanged  bool                `json:"network_tests_changed,omitempty"`
	NetworkTests         []NetworkTestResult `json:"network_tests,omitempty"`
}

type publicIPFamily string

const (
	defaultStaticInfoRefreshInterval = 30 * time.Minute
	defaultPublicIPRefreshInterval   = 10 * time.Minute
	defaultPublicIPRetryInterval     = time.Minute
	defaultPublicIPLookupTimeout     = 2 * time.Second

	nvidiaSMIPathRefreshInterval = 60 * time.Second
	gpuSampleRefreshInterval     = 5 * time.Second
	netFilterRefreshInterval     = 10 * time.Second
	netSpeedRefreshInterval      = 10 * time.Second
	hostHostnameRefreshInterval  = 60 * time.Second
	hostProcsRefreshInterval     = 30 * time.Second
	hostMountsRefreshInterval    = 10 * time.Second
	partitionsRefreshInterval    = 10 * time.Second
	remoteDiskRefreshInterval    = 30 * time.Second

	publicIPv4Family publicIPFamily = "ipv4"
	publicIPv6Family publicIPFamily = "ipv6"
)

var defaultPublicIPv4Endpoints = []string{
	"https://api-ipv4.ip.sb/ip",
	"https://api64.ipify.org",
	"https://api.ipify.org",
	"https://icanhazip.com",
	"https://ipinfo.io/ip",
}

var defaultPublicIPv6Endpoints = []string{
	"https://api-ipv6.ip.sb/ip",
	"https://api64.ipify.org",
	"https://icanhazip.com",
	"https://6.ipinfo.io/ip",
}

type publicIPLookupFunc func(context.Context, publicIPFamily) (string, error)

type publicIPInfo struct {
	IPv4      string
	IPv6      string
	checkedAt time.Time
}

type collectorStaticInfo struct {
	CPUModel       string
	Cores          int
	Arch           string
	OS             string
	DiskType       string
	Virtualization string
}

type Collector struct {
	nodeID     string
	nodeName   string
	hostRoot   string
	netIfaces  map[string]struct{}
	prevNet    *gnet.IOCountersStat
	prevDisk   *disk.IOCountersStat
	prevTime   time.Time
	prevTCP    int
	prevUDP    int
	prevConnAt time.Time

	resolvedNetFilter    map[string]struct{}
	resolvedNetFilterAt  time.Time
	netSpeedMbps         float64
	netSpeedSampledAt    time.Time
	hostHostname         string
	hostHostnameAt       time.Time
	hostMounts           []hostMount
	hostMountsAt         time.Time
	gpuMu                sync.Mutex
	nvidiaSMIPath        string
	nvidiaSMIPathAt      time.Time
	gpuSample            []GPUInfo
	gpuSampleStatic      bool
	gpuSampleAt          time.Time
	gpuSampleOK          bool
	gpuRefreshing        bool
	gpuPendingStatic     bool
	winGPUAdapters       []windowsGPUStaticAdapter
	winGPUAdaptersAt     time.Time
	winGPUChecked        bool
	winGPUDynamic        map[int]*windowsGPUDynamicAgg
	winGPUDynamicAt      time.Time
	bootTime             uint64
	bootTimeOK           bool
	hostProcs            int
	hostHostnameFallback string
	hostIdentityAt       time.Time
	sourceWarningsShown  map[string]struct{}
	sourceWarningsMu     sync.Mutex

	partitionsCache          []disk.PartitionStat
	partitionsCachedAt       time.Time
	partitionsPhysKeysGen    uint64
	remoteDiskMu             sync.RWMutex
	remoteDiskCache          []DiskPartition
	remoteDiskDevices        []DiskDevice
	remoteDiskAt             time.Time
	remoteDiskGen            uint64
	remoteDiskRefreshing     bool
	diskDetailsCollectedOnce          bool
	windowsPhysDriveKeys              map[string]struct{}
	windowsPhysInventoryAuthoritative bool
	windowsPhysKeysGen                uint64

	publicIPs               publicIPInfo
	publicIPRefreshInterval time.Duration
	publicIPLookup          publicIPLookupFunc
	publicIPsMu             sync.Mutex
	publicIPRefreshRunning  bool

	blockPartitionAttr   map[string]bool
	blockDeviceTotal     map[string]uint64
	mountpointIsDir      map[string]bool
	mountpointDirCacheAt time.Time

	diskIOMu          sync.Mutex
	prevPerDiskIO     map[string]disk.IOCountersStat
	prevPerDiskIOTime time.Time
	perDiskRates      map[string][2]float64

	staticInfoMu              sync.RWMutex
	staticInfo                collectorStaticInfo
	staticInfoInitialized     bool
	staticInfoUpdatedAt       time.Time
	staticInfoRefreshInterval time.Duration
}

func NewCollector(nodeID, nodeName, hostRoot string, netIfaces []string) *Collector {
	filter := make(map[string]struct{})
	for _, iface := range netIfaces {
		name := normalizeInterfaceName(iface)
		if name == "" {
			continue
		}
		filter[name] = struct{}{}
	}
	hostRoot = strings.TrimSpace(hostRoot)
	if hostRoot != "" && !isDir(filepath.Join(hostRoot, "proc")) && !isDir(filepath.Join(hostRoot, "sys")) {
		hostRoot = ""
	}
	collector := &Collector{
		nodeID:                    nodeID,
		nodeName:                  nodeName,
		hostRoot:                  hostRoot,
		netIfaces:                 filter,
		publicIPRefreshInterval:   defaultPublicIPRefreshInterval,
		publicIPLookup:            newPublicIPLookup(defaultPublicIPLookupTimeout),
		staticInfoRefreshInterval: defaultStaticInfoRefreshInterval,
		blockPartitionAttr:        make(map[string]bool),
		blockDeviceTotal:          make(map[string]uint64),
		mountpointIsDir:           make(map[string]bool),
	}
	_, _ = cpu.Percent(0, false)
	return collector
}

func (c *Collector) Collect() NodeStats {
	now := time.Now()

	cpuPercents, err := cpu.Percent(0, false)
	c.warnOnce("cpu.Percent", err)
	usage := 0.0
	if len(cpuPercents) > 0 {
		usage = cpuPercents[0]
	}

	loadAvg, err := load.Avg()
	c.warnOnce("load.Avg", err)
	memStat := c.collectMemoryStat()
	var partitions []disk.PartitionStat
	physDriveKeys, physDriveKeysGen := c.snapshotWindowsPhysDriveKeysWithGen()
	if strings.TrimSpace(c.hostRoot) == "" {
		if c.partitionsCachedAt.IsZero() ||
			now.Sub(c.partitionsCachedAt) >= partitionsRefreshInterval ||
			physDriveKeysGen != c.partitionsPhysKeysGen {
			list, err := listLocalPartitions(physDriveKeys)
			if err != nil {
				c.warnOnce("disk.Partitions", err)
			}
			// gopsutil 的 disk.Partitions 可能将单卷告警包装为非 nil *disk.Warnings 并同时返回有效分区列表；
			// 只要拿到有效分区就不应丢弃。
			if err == nil || len(list) > 0 {
				c.partitionsCache = list
				c.partitionsCachedAt = now
				c.partitionsPhysKeysGen = physDriveKeysGen
			}
		}
		partitions = c.partitionsCache
	}
	staticInfoRefreshed := c.refreshStaticInfoAt(now, partitions)

	diskUsage := c.collectDiskUsage(now, partitions)

	diskCounters, err := readLocalDiskIOCounters(physDriveKeys)
	c.warnOnce("disk.IOCounters", err)
	var diskRead, diskWrite uint64
	if len(diskCounters) == 0 && c.prevDisk != nil {
		// 磁盘 I/O 计数器瞬时返回空（无论是否伴随错误）时沿用上次累计值，避免归零后下一秒计算速率暴涨。
		diskRead = c.prevDisk.ReadBytes
		diskWrite = c.prevDisk.WriteBytes
	} else {
		diskRead, diskWrite = sumDiskIOBytesWithCache(diskCounters, c.hostRoot, c.blockPartitionAttr, c.readBlockDeviceSlaves)
	}
	c.recordPerDiskIORates(now, diskCounters)

	netCounters, err := c.readNetIOCounters()
	c.warnOnce("net.IOCounters", err)
	netFilter := c.resolveNetFilterAt(now, netCounters)
	var netStat gnet.IOCountersStat
	if (err != nil || len(netCounters) == 0) && c.prevNet != nil {
		// 网卡计数器瞬时读取失败或返回空切片时沿用上次累计值，避免上报 0/0 触发服务端流量回绕误算。
		netStat = *c.prevNet
	} else {
		netStat = sumNetCounters(netCounters, netFilter)
	}

	hostname, uptime, processCount := c.sampleHostIdentityAt(now)
	if hostName := c.readHostHostnameAt(now); hostName != "" {
		hostname = hostName
	}
	tcpConns, udpConns := c.sampleConnectionCountsAt(now)

	netSpeedMbps := c.collectNetSpeedMbpsAt(now, netFilter, netCounters)
	publicIPs := c.currentPublicIPs(now)
	gpuStats, gpuSampled := c.collectGPUStatsAt(now, staticInfoRefreshed, nil)
	loadStat := valueOrZero(loadAvg)
	memoryStat := valueOrZero(memStat)
	staticSnapshot, staticUpdatedAt := c.snapshotStaticInfo()
	stats := NodeStats{
		NodeID:          c.nodeID,
		NodeName:        c.nodeName,
		Hostname:        hostname,
		PublicIPv4:      publicIPs.IPv4,
		PublicIPv6:      publicIPs.IPv6,
		StaticInfo:      staticInfoRefreshed,
		StaticUpdatedAt: staticUpdatedAt.Unix(),
		UptimeSec:       uptime,
		Timestamp:       now.Unix(),
		NetSpeedMbps:    netSpeedMbps,
		CPU: CPUInfo{
			UsagePercent: usage,
			Load1:        loadStat.Load1,
			Load5:        loadStat.Load5,
			Load15:       loadStat.Load15,
		},
		Memory: MemInfo{
			Total:       memoryStat.Total,
			Used:        memoryStat.Used,
			Free:        memoryStat.Free,
			UsedPercent: memoryStat.UsedPercent,
		},
		Disk: diskUsage,
		DiskIO: DiskIO{
			ReadBytes:  diskRead,
			WriteBytes: diskWrite,
		},
		Network: NetworkIO{
			BytesSent: netStat.BytesSent,
			BytesRecv: netStat.BytesRecv,
		},
		ProcessCount: processCount,
		TCPConns:     tcpConns,
		UDPConns:     udpConns,
		GPU:          gpuStats,
		GPUCollected: gpuSampled,
	}
	stats.OS = staticSnapshot.OS
	stats.Arch = staticSnapshot.Arch
	stats.Virtualization = staticSnapshot.Virtualization
	stats.CPU.Model = staticSnapshot.CPUModel
	stats.CPU.Cores = staticSnapshot.Cores
	stats.DiskType = staticSnapshot.DiskType

	if !c.prevTime.IsZero() && c.prevNet != nil && c.prevDisk != nil {
		delta := now.Sub(c.prevTime).Seconds()
		if delta > 0 {
			txDelta := diffUint64(netStat.BytesSent, c.prevNet.BytesSent)
			rxDelta := diffUint64(netStat.BytesRecv, c.prevNet.BytesRecv)
			readDelta := diffUint64(diskRead, c.prevDisk.ReadBytes)
			writeDelta := diffUint64(diskWrite, c.prevDisk.WriteBytes)
			stats.Network.TxBytesPerSec = float64(txDelta) / delta
			stats.Network.RxBytesPerSec = float64(rxDelta) / delta
			stats.DiskIO.ReadBytesPerSec = float64(readDelta) / delta
			stats.DiskIO.WriteBytesPerSec = float64(writeDelta) / delta
		}
	}

	c.prevTime = now
	c.prevNet = &netStat
	c.prevDisk = &disk.IOCountersStat{ReadBytes: diskRead, WriteBytes: diskWrite}
	SanitizeNodeStats(&stats)

	return stats
}

func SanitizeNodeStats(stats *NodeStats) {
	if stats == nil {
		return
	}
	stats.NetSpeedMbps = finiteNonNegative(stats.NetSpeedMbps)
	stats.CPU.UsagePercent = clampPercent(stats.CPU.UsagePercent)
	stats.CPU.Load1 = finiteNonNegative(stats.CPU.Load1)
	stats.CPU.Load5 = finiteNonNegative(stats.CPU.Load5)
	stats.CPU.Load15 = finiteNonNegative(stats.CPU.Load15)
	stats.Memory.UsedPercent = clampPercent(stats.Memory.UsedPercent)
	stats.DiskIO.ReadBytesPerSec = finiteNonNegative(stats.DiskIO.ReadBytesPerSec)
	stats.DiskIO.WriteBytesPerSec = finiteNonNegative(stats.DiskIO.WriteBytesPerSec)
	stats.Network.TxBytesPerSec = finiteNonNegative(stats.Network.TxBytesPerSec)
	stats.Network.RxBytesPerSec = finiteNonNegative(stats.Network.RxBytesPerSec)
	for i := range stats.Disk {
		stats.Disk[i].UsedPercent = clampPercent(stats.Disk[i].UsedPercent)
	}
	sanitizeDiskDevices(&stats.DiskDetails)
	for i := range stats.GPU {
		stats.GPU[i].UtilizationPercent = clampPercent(stats.GPU[i].UtilizationPercent)
		stats.GPU[i].Engine3DPercent = sanitizeOptionalPercentPtr(stats.GPU[i].Engine3DPercent)
		stats.GPU[i].EngineCopyPercent = sanitizeOptionalPercentPtr(stats.GPU[i].EngineCopyPercent)
		stats.GPU[i].EngineVideoEncodePercent = sanitizeOptionalPercentPtr(stats.GPU[i].EngineVideoEncodePercent)
		stats.GPU[i].EngineVideoDecodePercent = sanitizeOptionalPercentPtr(stats.GPU[i].EngineVideoDecodePercent)
		stats.GPU[i].MemoryUsedPercent = clampPercent(stats.GPU[i].MemoryUsedPercent)
		stats.GPU[i].TemperatureC = finiteNonNegative(stats.GPU[i].TemperatureC)
		stats.GPU[i].PowerW = finiteNonNegative(stats.GPU[i].PowerW)
	}
	for i := range stats.NetworkTests {
		stats.NetworkTests[i].PacketLoss = clampPercent(stats.NetworkTests[i].PacketLoss)
		if latency := stats.NetworkTests[i].LatencyMs; latency != nil {
			value := finiteNonNegative(*latency)
			stats.NetworkTests[i].LatencyMs = &value
		}
	}
}

func finiteOrZero(value float64) float64 {
	if math.IsNaN(value) || math.IsInf(value, 0) {
		return 0
	}
	return value
}

func finiteNonNegative(value float64) float64 {
	value = finiteOrZero(value)
	if value < 0 {
		return 0
	}
	return value
}

func (c *Collector) sampleHostIdentityAt(now time.Time) (string, uint64, int) {
	refreshIdentity := c.hostProcs <= 0 || c.hostIdentityAt.IsZero() || now.Sub(c.hostIdentityAt) >= hostProcsRefreshInterval
	if !c.bootTimeOK || refreshIdentity {
		if bt, err := host.BootTime(); err == nil && bt > 0 {
			// 周期刷新时忽略 ±2s 以内的取整抖动（macOS/Windows 的 now-uptime 换算常有 ±1s 摆动），
			// 仅在真正发生 NTP 校时跳变时更新 bootTime，避免 UptimeSec 周期性倒退 1s 误触发流量回绕判定。
			if !c.bootTimeOK || absDiffUint64(bt, c.bootTime) >= 3 {
				c.bootTime = bt
				c.bootTimeOK = true
			}
		} else if !c.bootTimeOK {
			c.warnOnce("host.BootTime", err)
		}
	}
	var uptime uint64
	if c.bootTimeOK {
		if secs := now.Unix() - int64(c.bootTime); secs > 0 {
			uptime = uint64(secs)
		}
	}
	if refreshIdentity {
		if hostInfo, err := host.Info(); err == nil && hostInfo != nil {
			c.hostProcs = int(hostInfo.Procs)
			c.hostHostnameFallback = hostInfo.Hostname
			c.hostIdentityAt = now
		} else {
			c.warnOnce("host.Info", err)
		}
	}
	return c.hostHostnameFallback, uptime, c.hostProcs
}

// ForceStaticRefresh 标记静态信息与 GPU 静态字段在下次 Collect() 时强制重新采集并随样本上报。
func (c *Collector) ForceStaticRefresh() {
	if c == nil {
		return
	}
	c.staticInfoMu.Lock()
	c.staticInfoInitialized = false
	c.staticInfoMu.Unlock()

	c.gpuMu.Lock()
	c.gpuSampleStatic = false
	c.gpuPendingStatic = true
	c.gpuMu.Unlock()
}

func (c *Collector) snapshotStaticInfo() (collectorStaticInfo, time.Time) {
	c.staticInfoMu.RLock()
	defer c.staticInfoMu.RUnlock()
	return c.staticInfo, c.staticInfoUpdatedAt
}

func (c *Collector) setStaticDiskType(diskType string) {
	diskType = strings.TrimSpace(diskType)
	if diskType == "" {
		return
	}
	c.staticInfoMu.Lock()
	c.staticInfo.DiskType = diskType
	c.staticInfoMu.Unlock()
}

func (c *Collector) refreshStaticInfoAt(now time.Time, partitions []disk.PartitionStat) bool {
	interval := c.staticInfoRefreshInterval
	if interval <= 0 {
		interval = defaultStaticInfoRefreshInterval
	}
	c.staticInfoMu.RLock()
	initialized := c.staticInfoInitialized
	updatedAt := c.staticInfoUpdatedAt
	prevDiskType := c.staticInfo.DiskType
	c.staticInfoMu.RUnlock()
	if initialized && now.Sub(updatedAt) < interval {
		return false
	}
	if partitions == nil && strings.TrimSpace(c.hostRoot) == "" && runtime.GOOS != "windows" {
		var err error
		partitions, err = listLocalPartitions(nil)
		c.warnOnce("disk.Partitions", err)
	}
	diskType := detectDiskType(partitions, c.hostRoot)
	if diskType == "" {
		diskType = prevDiskType
	}
	next := collectorStaticInfo{
		Arch:     detectArch(),
		DiskType: diskType,
	}
	next.CPUModel, next.Cores = readHostCPUInfo(c.hostRoot)
	if next.CPUModel == "" {
		cpuInfos, _ := cpu.Info()
		if len(cpuInfos) > 0 {
			next.CPUModel = strings.TrimSpace(cpuInfos[0].ModelName)
		}
	}
	if next.Cores <= 0 {
		if coreCount, err := cpu.Counts(true); err == nil && coreCount > 0 {
			next.Cores = coreCount
		}
	}
	hostInfo, _ := host.Info()
	if hostInfo != nil {
		next.OS = normalizeOSLabel(hostInfo.Platform, hostInfo.PlatformVersion)
		if normalized := normalizeArch(hostInfo.KernelArch); normalized != "" {
			next.Arch = normalized
		}
	}
	if hostOS := readHostOSRelease(c.hostRoot); hostOS != "" {
		next.OS = normalizeOSLabel(hostOS, "")
	}
	next.Virtualization = detectVirtualization(c.hostRoot, hostInfo)
	c.staticInfoMu.Lock()
	if next.DiskType == "" && c.staticInfo.DiskType != "" {
		next.DiskType = c.staticInfo.DiskType
	}
	c.staticInfo = next
	c.staticInfoInitialized = true
	c.staticInfoUpdatedAt = now
	c.staticInfoMu.Unlock()
	return true
}

// sampleConnectionCountsAt 每 5 秒刷新一次 TCP / UDP 连接数，其余 tick 复用上次结果。
func (c *Collector) sampleConnectionCountsAt(now time.Time) (int, int) {
	if c.prevConnAt.IsZero() || now.Sub(c.prevConnAt) >= 5*time.Second {
		if tcp, udp, ok := readConnectionCounts(c.hostRoot); ok {
			c.prevTCP, c.prevUDP = tcp, udp
		}
		c.prevConnAt = now
	}
	return c.prevTCP, c.prevUDP
}

func (c *Collector) warnOnce(source string, err error) {
	if err == nil {
		return
	}
	c.sourceWarningsMu.Lock()
	defer c.sourceWarningsMu.Unlock()
	if c.sourceWarningsShown == nil {
		c.sourceWarningsShown = make(map[string]struct{})
	}
	if _, shown := c.sourceWarningsShown[source]; shown {
		return
	}
	c.sourceWarningsShown[source] = struct{}{}
	log.Printf("指标源 %s 采集失败: %v", source, err)
}

func (c *Collector) readNetIOCounters() ([]gnet.IOCountersStat, error) {
	if root := strings.TrimSpace(c.hostRoot); root != "" {
		pid1NetDev := filepath.Join(root, "proc", "1", "net", "dev")
		if counters, err := gnet.IOCountersByFile(true, pid1NetDev); err == nil && len(counters) > 0 {
			return counters, nil
		}
	}
	return gnet.IOCounters(true)
}

func (c *Collector) resolveNetFilterAt(now time.Time, netCounters []gnet.IOCountersStat) map[string]struct{} {
	if len(c.netIfaces) > 0 {
		return c.netIfaces
	}
	if !c.resolvedNetFilterAt.IsZero() && now.Sub(c.resolvedNetFilterAt) < netFilterRefreshInterval {
		return c.resolvedNetFilter
	}
	if len(netCounters) > 0 {
		var ifindexMap map[int]string
		var ifindexOnce sync.Once
		readLower := func(name string) string {
			return c.readInterfaceLowerNameWithIndex(name, func() map[int]string {
				ifindexOnce.Do(func() {
					ifindexMap = c.buildInterfaceIfindexMap()
				})
				return ifindexMap
			})
		}
		c.resolvedNetFilter = buildDefaultInterfaceFilter(netCounters, c.readInterfaceMasterName, c.isAggregatingMaster, readLower)
		c.resolvedNetFilterAt = now
	}
	return c.resolvedNetFilter
}

func (c *Collector) collectNetSpeedMbpsAt(now time.Time, filter map[string]struct{}, netCounters []gnet.IOCountersStat) float64 {
	if !c.netSpeedSampledAt.IsZero() && now.Sub(c.netSpeedSampledAt) < netSpeedRefreshInterval {
		return c.netSpeedMbps
	}
	c.netSpeedMbps = collectNetSpeedMbps(c.hostRoot, filter, netCounters)
	c.netSpeedSampledAt = now
	return c.netSpeedMbps
}

func (c *Collector) readHostHostnameAt(now time.Time) string {
	if c.hostHostnameAt.IsZero() || now.Sub(c.hostHostnameAt) >= hostHostnameRefreshInterval {
		c.hostHostname = readHostHostname(c.hostRoot)
		c.hostHostnameAt = now
	}
	return c.hostHostname
}

func (c *Collector) currentPublicIPs(now time.Time) publicIPInfo {
	c.publicIPsMu.Lock()
	defer c.publicIPsMu.Unlock()
	refreshInterval := c.publicIPRefreshInterval
	if refreshInterval <= 0 {
		refreshInterval = defaultPublicIPRefreshInterval
	}
	retryInterval := refreshInterval
	if c.publicIPs.IPv4 == "" && c.publicIPs.IPv6 == "" && retryInterval > defaultPublicIPRetryInterval {
		retryInterval = defaultPublicIPRetryInterval
	}
	if !c.publicIPs.checkedAt.IsZero() && now.Sub(c.publicIPs.checkedAt) < retryInterval {
		return c.publicIPs
	}
	if c.publicIPLookup == nil {
		c.publicIPs.checkedAt = now
		return c.publicIPs
	}
	if c.publicIPRefreshRunning {
		return c.publicIPs
	}
	c.publicIPRefreshRunning = true
	go c.refreshPublicIPs()
	return c.publicIPs
}

func (c *Collector) refreshPublicIPs() {
	defer func() {
		c.publicIPsMu.Lock()
		c.publicIPRefreshRunning = false
		c.publicIPsMu.Unlock()
	}()
	ctx, cancel := context.WithTimeout(context.Background(), publicIPLookupTotalBudget(defaultPublicIPLookupTimeout))
	defer cancel()
	type lookupResult struct {
		family publicIPFamily
		ip     string
	}

	familiesToCheck := []publicIPFamily{publicIPv4Family, publicIPv6Family}
	results := make(chan lookupResult, len(familiesToCheck))
	for _, family := range familiesToCheck {
		go func(family publicIPFamily) {
			normalized, err := c.lookupPublicIPAt(ctx, family)
			if err != nil {
				c.warnOnce("publicIP."+string(family), err)
			}
			if err != nil || normalized == "" {
				results <- lookupResult{family: family}
				return
			}
			results <- lookupResult{family: family, ip: normalized}
		}(family)
	}

	next := publicIPInfo{checkedAt: time.Now()}
	for range len(familiesToCheck) {
		result := <-results
		switch result.family {
		case publicIPv4Family:
			next.IPv4 = result.ip
		case publicIPv6Family:
			next.IPv6 = result.ip
		}
	}
	c.publicIPsMu.Lock()
	defer c.publicIPsMu.Unlock()
	if next.IPv4 == "" {
		next.IPv4 = c.publicIPs.IPv4
	}
	if next.IPv6 == "" {
		next.IPv6 = c.publicIPs.IPv6
	}
	c.publicIPs = next
}

func (c *Collector) lookupPublicIPAt(ctx context.Context, family publicIPFamily) (string, error) {
	if c == nil || c.publicIPLookup == nil {
		return "", nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	value, err := c.publicIPLookup(ctx, family)
	if err != nil {
		return "", err
	}
	return normalizePublicIPAddress(family, value), nil
}

func newPublicIPLookup(timeout time.Duration) publicIPLookupFunc {
	if timeout <= 0 {
		timeout = defaultPublicIPLookupTimeout
	}
	return func(ctx context.Context, family publicIPFamily) (string, error) {
		return lookupPublicIPAddress(ctx, family, timeout, defaultPublicIPEndpointsForFamily(family))
	}
}

func defaultPublicIPEndpointsForFamily(family publicIPFamily) []string {
	switch family {
	case publicIPv6Family:
		return defaultPublicIPv6Endpoints
	default:
		return defaultPublicIPv4Endpoints
	}
}

func publicIPLookupTotalBudget(perEndpoint time.Duration) time.Duration {
	maxEndpoints := len(defaultPublicIPv4Endpoints)
	if n := len(defaultPublicIPv6Endpoints); n > maxEndpoints {
		maxEndpoints = n
	}
	return perEndpoint * time.Duration(maxEndpoints)
}

func lookupPublicIPAddress(
	ctx context.Context,
	family publicIPFamily,
	timeout time.Duration,
	endpoints []string,
) (string, error) {
	if len(endpoints) == 0 {
		return "", nil
	}
	if timeout <= 0 {
		timeout = defaultPublicIPLookupTimeout
	}
	network := "tcp4"
	if family == publicIPv6Family {
		network = "tcp6"
	}

	dialer := &net.Dialer{Timeout: timeout}
	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: func(callCtx context.Context, _, addr string) (net.Conn, error) {
			return dialer.DialContext(callCtx, network, addr)
		},
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		DisableKeepAlives:     true,
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Timeout:   timeout,
		Transport: transport,
	}
	baseCtx := ctx
	if baseCtx == nil {
		baseCtx = context.Background()
	}

	var lastErr error
	for _, endpoint := range endpoints {
		reqCtx, cancel := context.WithTimeout(baseCtx, timeout)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
		if err != nil {
			cancel()
			continue
		}
		req.Header.Set("User-Agent", "CyberMonitor-Agent")

		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			cancel()
			continue
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 512))
		resp.Body.Close()
		cancel()
		if err != nil {
			lastErr = err
			continue
		}
		if resp.StatusCode >= http.StatusMultipleChoices {
			lastErr = fmt.Errorf("endpoint %s: HTTP %d", endpoint, resp.StatusCode)
			continue
		}
		if normalized := extractPublicIPAddress(family, string(body)); normalized != "" {
			return normalized, nil
		}
		lastErr = fmt.Errorf("endpoint %s: 响应无法解析为公网 IP", endpoint)
	}
	return "", lastErr
}

func extractPublicIPAddress(family publicIPFamily, raw string) string {
	if normalized := normalizePublicIPAddress(family, raw); normalized != "" {
		return normalized
	}

	var payload struct {
		IP string `json:"ip"`
	}
	if err := json.Unmarshal([]byte(raw), &payload); err != nil {
		return ""
	}
	return normalizePublicIPAddress(family, payload.IP)
}

func normalizePublicIPAddress(family publicIPFamily, raw string) string {
	value := strings.TrimSpace(raw)
	if value == "" {
		return ""
	}
	addr, err := netip.ParseAddr(value)
	if err != nil {
		return ""
	}
	switch family {
	case publicIPv4Family:
		if !addr.Is4() {
			return ""
		}
	case publicIPv6Family:
		if !addr.Is6() || addr.Is4In6() {
			return ""
		}
	default:
		return ""
	}
	return addr.String()
}

func (c *Collector) collectMemoryStat() *mem.VirtualMemoryStat {
	memStat, err := mem.VirtualMemory()
	c.warnOnce("mem.VirtualMemory", err)
	return memStat
}

func valueOrZero[T any](val *T) *T {
	if val == nil {
		var zero T
		return &zero
	}
	return val
}

func diffUint64(current, prev uint64) uint64 {
	if current >= prev {
		return current - prev
	}
	return 0
}

func sumNetCounters(stats []gnet.IOCountersStat, filter map[string]struct{}) gnet.IOCountersStat {
	var total gnet.IOCountersStat
	for _, stat := range stats {
		if !shouldCollectInterface(stat.Name, filter) {
			continue
		}
		total.BytesSent += stat.BytesSent
		total.BytesRecv += stat.BytesRecv
	}
	return total
}

func shouldCollectInterface(name string, filter map[string]struct{}) bool {
	normalized := normalizeInterfaceName(name)
	if normalized == "" {
		return false
	}
	if len(filter) > 0 {
		_, ok := filter[normalized]
		return ok
	}
	return !isVirtualInterface(normalized)
}

func buildDefaultInterfaceFilter(
	stats []gnet.IOCountersStat,
	readMaster func(string) string,
	isAggregatingMaster func(string) bool,
	readLower func(string) string,
) map[string]struct{} {
	if len(stats) == 0 {
		return nil
	}
	known := make(map[string]struct{}, len(stats))
	for _, stat := range stats {
		if name := normalizeInterfaceName(stat.Name); name != "" {
			known[name] = struct{}{}
		}
	}
	resolved := make(map[string]struct{}, len(stats))
	for _, stat := range stats {
		if shouldIgnoreDefaultInterface(stat.Name, readMaster, isAggregatingMaster, readLower, known) {
			continue
		}
		name := normalizeInterfaceName(stat.Name)
		if name == "" {
			continue
		}
		resolved[name] = struct{}{}
	}
	if len(resolved) == 0 {
		return nil
	}
	return resolved
}

func shouldIgnoreDefaultInterface(
	name string,
	readMaster func(string) string,
	isAggregatingMaster func(string) bool,
	readLower func(string) string,
	knownInterfaces map[string]struct{},
) bool {
	normalized := normalizeInterfaceName(name)
	if normalized == "" {
		return true
	}
	if isVirtualInterface(normalized) {
		return true
	}
	if readMaster != nil && len(knownInterfaces) > 0 {
		master := normalizeInterfaceName(readMaster(name))
		if master != "" && !isVirtualInterface(master) {
			if _, inCounters := knownInterfaces[master]; inCounters && isAggregatingMaster != nil && isAggregatingMaster(master) {
				return true
			}
		}
	}
	if readLower != nil && len(knownInterfaces) > 0 {
		lower := normalizeInterfaceName(readLower(name))
		if lower != "" {
			if _, inCounters := knownInterfaces[lower]; inCounters {
				return true
			}
		}
	}
	return false
}

func (c *Collector) isAggregatingMaster(master string) bool {
	if runtime.GOOS != "linux" || master == "" {
		return false
	}
	base := hostSysPath(c.hostRoot, "class", "net", canonicalInterfaceName(master))
	for _, marker := range []string{"bridge", "bonding"} {
		if info, err := os.Stat(filepath.Join(base, marker)); err == nil && info.IsDir() {
			return true
		}
	}
	return false
}

func absDiffUint64(a, b uint64) uint64 {
	if a >= b {
		return a - b
	}
	return b - a
}

func isIndexedInterfaceName(lower, prefix string) bool {
	if len(lower) <= len(prefix) || !strings.HasPrefix(lower, prefix) {
		return false
	}
	for i := len(prefix); i < len(lower); i++ {
		if lower[i] < '0' || lower[i] > '9' {
			return false
		}
	}
	return true
}

func isVirtualInterface(name string) bool {
	lower := normalizeInterfaceName(name)
	if lower == "lo" || isIndexedInterfaceName(lower, "lo") {
		return true
	}
	// macOS / BSD 虚拟隧道与内部 P2P 虚口（nan0 / gif0 / stf0），以及 Linux IP 隧道（sit0 / gre0 / ip6tnl0 / tunl0）。
	if isIndexedInterfaceName(lower, "nan") ||
		isIndexedInterfaceName(lower, "gif") ||
		isIndexedInterfaceName(lower, "stf") ||
		isIndexedInterfaceName(lower, "sit") ||
		isIndexedInterfaceName(lower, "gre") ||
		isIndexedInterfaceName(lower, "gretap") ||
		isIndexedInterfaceName(lower, "ip6tnl") ||
		isIndexedInterfaceName(lower, "ip6gre") ||
		isIndexedInterfaceName(lower, "tunl") {
		return true
	}
	virtualPrefixes := []string{
		"loopback", "docker", "veth", "br-", "virbr", "vmnet", "vmenet",
		"vnet", "utun", "tun", "tap", "wg", "wireguard", "wintun", "tailscale",
		"zt", "zerotier", "vboxnet", "ham", "bridge", "awdl", "llw",
		"cni", "flannel", "cali", "cilium", "podman", "kube-ipvs", "weave",
		"vxlan", "genev", "ovs-system", "ovs-", "fwbr", "fwpr", "fwln",
		"macvtap", "ipvtap",
		"lxcbr", "lxdbr", "incusbr", "dummy", "ifb",
		"vethernet", "vmware network adapter", "virtualbox host-only",
		"npcap loopback", "tap-windows",
		"local area connection*", "本地连接*", "isatap", "teredo", "6to4",
	}
	for _, prefix := range virtualPrefixes {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return false
}

func normalizeInterfaceName(name string) string {
	return strings.ToLower(canonicalInterfaceName(name))
}

func canonicalInterfaceName(name string) string {
	trimmed := strings.TrimSpace(name)
	if idx := strings.Index(trimmed, "@"); idx > 0 {
		return trimmed[:idx]
	}
	return trimmed
}

func hostSysPath(hostRoot string, rel ...string) string {
	root := strings.TrimSpace(hostRoot)
	if root == "" {
		root = "/"
	}
	return filepath.Join(append([]string{root, "sys"}, rel...)...)
}

func (c *Collector) readInterfaceMasterName(name string) string {
	if runtime.GOOS != "linux" {
		return ""
	}
	ifaceName := canonicalInterfaceName(name)
	if ifaceName == "" {
		return ""
	}
	target, err := os.Readlink(hostSysPath(c.hostRoot, "class", "net", ifaceName, "master"))
	if err != nil {
		return ""
	}
	return filepath.Base(target)
}

// readInterfaceLowerName 返回叠加设备（VLAN/macvlan 等子接口）的下层设备名。
// 判定完全基于 sysfs 的 iflink/ifindex 关系，与接口命名无关：iflink != ifindex
// 说明该接口挂在下层设备之上。物理口与聚合主口（bridge/bond）自身 iflink == ifindex，
// 返回 ""。非 Linux 一律返回 ""。
func (c *Collector) readInterfaceLowerName(name string) string {
	return c.readInterfaceLowerNameWithIndex(name, c.buildInterfaceIfindexMap)
}

func (c *Collector) readInterfaceLowerNameWithIndex(name string, getIndexMap func() map[int]string) string {
	if runtime.GOOS != "linux" {
		return ""
	}
	ifaceName := canonicalInterfaceName(name)
	if ifaceName == "" {
		return ""
	}
	base := hostSysPath(c.hostRoot, "class", "net", ifaceName)
	iflink, iflinkErr := readSysfsInt(filepath.Join(base, "iflink"))
	ifindex, ifindexErr := readSysfsInt(filepath.Join(base, "ifindex"))
	if iflinkErr == nil && ifindexErr == nil {
		if iflink == ifindex {
			return ""
		}
		if getIndexMap != nil {
			if parent := getIndexMap()[iflink]; parent != "" {
				return parent
			}
		}
	}
	// 兜底：内核 >= 4.11 提供的 lower_<parent> 符号链接。
	return readInterfaceLowerLinkName(base)
}

// buildInterfaceIfindexMap 一次性扫描 /sys/class/net 建立 ifindex -> 接口名索引，避免 O(N^2) 目录遍历。
func (c *Collector) buildInterfaceIfindexMap() map[int]string {
	dir := hostSysPath(c.hostRoot, "class", "net")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	indexMap := make(map[int]string, len(entries))
	for _, entry := range entries {
		raw, err := readSysfsInt(filepath.Join(dir, entry.Name(), "ifindex"))
		if err != nil {
			continue
		}
		indexMap[raw] = entry.Name()
	}
	return indexMap
}

// readInterfaceLowerLinkName 从 lower_<parent> 符号链接解析下层设备名。
func readInterfaceLowerLinkName(dir string) string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return ""
	}
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), "lower_") {
			continue
		}
		target, err := os.Readlink(filepath.Join(dir, entry.Name()))
		if err != nil {
			continue
		}
		return filepath.Base(target)
	}
	return ""
}

func readSysfsInt(path string) (int, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(strings.TrimSpace(string(raw)))
}

func collectNetSpeedMbps(hostRoot string, filter map[string]struct{}, netCounters []gnet.IOCountersStat) float64 {
	if runtime.GOOS != "linux" {
		return 0
	}
	maxSpeed := 0.0
	for _, stat := range netCounters {
		if !shouldCollectInterface(stat.Name, filter) {
			continue
		}
		if speed := readInterfaceSpeedMbps(hostRoot, stat.Name); speed > maxSpeed {
			maxSpeed = speed
		}
	}
	return maxSpeed
}

func readInterfaceSpeedMbps(hostRoot, name string) float64 {
	if name == "" {
		return 0
	}
	raw, err := os.ReadFile(hostSysPath(hostRoot, "class", "net", canonicalInterfaceName(name), "speed"))
	if err != nil {
		return 0
	}
	return parseSpeedMbps(string(raw))
}

func parseSpeedMbps(raw string) float64 {
	parsed, err := strconv.ParseFloat(strings.TrimSpace(raw), 64)
	if err != nil || math.IsNaN(parsed) || math.IsInf(parsed, 0) || parsed <= 0 {
		return 0
	}
	return parsed
}

func sumDiskIOBytesWithCache(counters map[string]disk.IOCountersStat, hostRoot string, partitionAttr map[string]bool, readSlaves func(string) []string) (uint64, uint64) {
	var read, write uint64
	for name, stat := range counters {
		if isVirtualBlockDevice(name, hostRoot, partitionAttr) {
			continue
		}
		if isPartitionOfCountedDisk(name, counters) {
			continue
		}
		if isAggregatingBlockDevice(name, counters, readSlaves) {
			continue
		}
		read += stat.ReadBytes
		write += stat.WriteBytes
	}
	return read, write
}

// isAggregatingBlockDevice 判断 name 是否为「叠加块设备」——即其底层成员整盘
// 同时出现在本次 counters 中。dm-*（LVM/LUKS）与 md*（MD RAID）自身与其底层整盘
// 都会被 /proc/diskstats 计入，直接相加会把吞吐放大约 2~3 倍。方向与网卡侧相反：
// 保留物理盘、丢弃聚合设备（sda+dm-0 → 只计 sda；sdb+sdc+md0 → 只计 sdb 与 sdc）。
//
// 仅当能读到非空 slaves 且其全部成员都在 counters 中时才排除；slaves 为空、读取失败
// （容器无 /sys）或成员不全在 counters 中时一律保守返回 false（照常计入），避免误删
// 真实物理盘或孤立的叠加设备（例如 counters 只有 dm-0 时必须计 dm-0）。
func isAggregatingBlockDevice(name string, counters map[string]disk.IOCountersStat, readSlaves func(string) []string) bool {
	if readSlaves == nil || len(counters) == 0 {
		return false
	}
	slaves := readSlaves(name)
	if len(slaves) == 0 {
		return false
	}
	for _, slave := range slaves {
		if _, exists := counters[slave]; !exists {
			return false
		}
	}
	return true
}

func isPartitionOfCountedDisk(name string, counters map[string]disk.IOCountersStat) bool {
	i := len(name)
	for i > 0 && name[i-1] >= '0' && name[i-1] <= '9' {
		i--
	}
	if i == 0 || i == len(name) {
		return false
	}
	switch name[i-1] {
	case 'p', 's': // p 分隔样式：nvme0n1p1 / mmcblk0p1
		if _, exists := counters[name[:i-1]]; exists {
			return true
		}
	}
	// ponytail: 数字结尾样式（sda1/vda3/xvda2）靠“基名在 counters 中”判别，
	// md12+md126 这类多位数设备族同名碰撞会误判，容器无 /sys 场景几乎不遇，
	// 遇到时需读 sysfs 分区属性。
	_, exists := counters[name[:i]]
	return exists
}

func isVirtualBlockDevice(name, hostRoot string, partitionAttr map[string]bool) bool {
	if runtime.GOOS != "linux" {
		return false
	}
	normalized := strings.TrimSpace(name)
	if strings.HasPrefix(normalized, "loop") || strings.HasPrefix(normalized, "ram") || strings.HasPrefix(normalized, "zram") {
		return true
	}
	if isPartition, ok := partitionAttr[normalized]; ok {
		return isPartition
	}
	_, err := os.Stat(hostSysPath(hostRoot, "class", "block", normalized, "partition"))
	isPartition := err == nil
	partitionAttr[normalized] = isPartition
	return isPartition
}

// readBlockDeviceSlaves 返回叠加块设备（dm-*/md* 等）在 sysfs 下的底层成员设备名。
// dm（LVM/LUKS）与 md（MD RAID）的成员会出现在 class/block/<name>/slaves 下。
// 目录不存在、读取失败或非 Linux 时一律返回 nil——调用方据此保守处理，不排除任何设备，
// 从而在容器无 /sys 场景下避免误删真实物理盘。注入该函数即可让测试脱离宿主机 /sys。
func (c *Collector) readBlockDeviceSlaves(name string) []string {
	if runtime.GOOS != "linux" {
		return nil
	}
	deviceName := strings.TrimSpace(name)
	if deviceName == "" {
		return nil
	}
	entries, err := os.ReadDir(hostSysPath(c.hostRoot, "class", "block", deviceName, "slaves"))
	if err != nil {
		return nil
	}
	slaves := make([]string, 0, len(entries))
	for _, entry := range entries {
		if slave := strings.TrimSpace(entry.Name()); slave != "" {
			slaves = append(slaves, slave)
		}
	}
	return slaves
}

func (c *Collector) collectDiskUsage(now time.Time, partitions []disk.PartitionStat) []DiskPartition {
	if c.mountpointIsDir == nil {
		c.mountpointIsDir = make(map[string]bool)
	}
	if c.blockDeviceTotal == nil {
		c.blockDeviceTotal = make(map[string]uint64)
	}
	if c.mountpointDirCacheAt.IsZero() || now.Sub(c.mountpointDirCacheAt) >= partitionsRefreshInterval {
		// 周期清理目录存在性负缓存与块设备容量缓存，确保后续新挂载分区与在线扩容可及时生效。
		clear(c.mountpointIsDir)
		clear(c.blockDeviceTotal)
		c.mountpointDirCacheAt = now
	}
	var local []DiskPartition
	if hostUsage := c.collectHostDiskUsage(now); len(hostUsage) > 0 {
		local = hostUsage
	} else if hostRoot := strings.TrimSpace(c.hostRoot); hostRoot != "" && isDir(hostRoot) {
		if usageStat, err := statFilesystemUsage(hostRoot); err == nil {
			local = []DiskPartition{
				{
					Device:      "host-root",
					Mountpoint:  "/",
					Fstype:      usageStat.Fstype,
					Total:       usageStat.Total,
					Used:        usageStat.Used,
					Free:        usageStat.Free,
					UsedPercent: usageStat.UsedPercent,
				},
			}
		}
	} else {
		candidates := make([]mountCandidate, 0, len(partitions))
		for _, p := range partitions {
			candidates = append(candidates, mountCandidate{
				Device:     p.Device,
				Mountpoint: p.Mountpoint,
				Fstype:     p.Fstype,
				StatPath:   p.Mountpoint,
				ReadOnly:   slices.Contains(p.Opts, "ro"),
			})
		}
		local = collectPartitionUsageCached(candidates, c.hostRoot, c.mountpointIsDir, c.blockDeviceTotal)
	}

	remote := c.sampleMountedRemotePartitionsAt(now)
	return mergeMountedRemotePartitions(local, remote)
}

type filesystemUsage struct {
	Total       uint64
	Used        uint64
	Free        uint64
	UsedPercent float64
	Fstype      string
}

type hostMount struct {
	Device     string
	Mountpoint string
	Fstype     string
	MajorMinor string
	ReadOnly   bool
}

type mountCandidate struct {
	Device     string
	Mountpoint string
	Fstype     string
	MajorMinor string
	StatPath   string
	ReadOnly   bool
}

func (c *Collector) collectHostDiskUsage(now time.Time) []DiskPartition {
	hostRoot := strings.TrimSpace(c.hostRoot)
	if hostRoot == "" || !isDir(hostRoot) {
		return nil
	}

	mounts, err := c.readHostMountsAt(now)
	if err != nil || len(mounts) == 0 {
		return nil
	}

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
	return collectPartitionUsageCached(candidates, hostRoot, c.mountpointIsDir, c.blockDeviceTotal)
}

func (c *Collector) readHostMountsAt(now time.Time) ([]hostMount, error) {
	if !c.hostMountsAt.IsZero() && now.Sub(c.hostMountsAt) < hostMountsRefreshInterval {
		return c.hostMounts, nil
	}
	mounts, err := readHostMounts(c.hostRoot)
	if err != nil {
		return nil, err
	}
	c.hostMounts = mounts
	c.hostMountsAt = now
	return mounts, nil
}

var apfsContainerDevicePattern = regexp.MustCompile(`^(/dev/disk\d+)(?:s\d+)+$`)

func sharedPoolDeviceKey(fstype, device string) (key string, isZFS bool) {
	fs := strings.ToLower(strings.TrimSpace(fstype))
	switch fs {
	case "apfs":
		if match := apfsContainerDevicePattern.FindStringSubmatch(device); match != nil {
			return match[1], false
		}
	case "zfs":
		if device != "" && !strings.HasPrefix(device, "/") {
			pool := strings.SplitN(device, "/", 2)[0]
			if pool != "" {
				return "zfs:" + pool, true
			}
		}
	}
	return device, false
}

// partitionDedupeKey returns (dedupeKey, displayDevice, isZFS).
// For shared-pool filesystems (APFS, ZFS), displayDevice is the pool/container identifier.
// For real block devices, kernel major:minor (when major != 0) or resolved symlinked block
// names deduplicate bind mounts and /dev/root vs /dev/nvme0n1p1 or /dev/mapper/* vs /dev/dm-*.
func partitionDedupeKey(fstype, device, majorMinor, hostRoot string) (dedupeKey, displayDevice string, isZFS bool) {
	poolKey, zfs := sharedPoolDeviceKey(fstype, device)
	if zfs || poolKey != device {
		return poolKey, poolKey, zfs
	}
	if mm := strings.TrimSpace(majorMinor); mm != "" {
		if major, _, ok := strings.Cut(mm, ":"); ok && major != "" && major != "0" {
			return "devmm:" + mm, device, false
		}
	}
	if strings.HasPrefix(device, "/dev/") && (runtime.GOOS == "linux" || strings.TrimSpace(hostRoot) != "") {
		if blk := resolveLinuxDeviceToBlockName(device, hostRoot); blk != "" {
			return "devblk:" + blk, device, false
		}
	}
	return device, device, false
}

func collectPartitionUsageCached(candidates []mountCandidate, hostRoot string, mountpointDirCache map[string]bool, blockTotalCache map[string]uint64) []DiskPartition {
	seenMountpoints := make(map[string]struct{})
	seenDevices := make(map[string]struct{})
	seenZFSDatasets := make(map[string]struct{})
	sharedPoolEntryIndex := make(map[string]int)
	diskUsage := make([]DiskPartition, 0, len(candidates))
	for _, candidate := range candidates {
		device := strings.TrimSpace(candidate.Device)
		if device == "" {
			continue
		}
		cleanedMountpoint := filepath.Clean(strings.TrimSpace(candidate.Mountpoint))
		statPath := strings.TrimSpace(candidate.StatPath)
		if statPath == "" {
			statPath = candidate.Mountpoint
		}
		if shouldSkipPartition(disk.PartitionStat{
			Device:     device,
			Mountpoint: candidate.Mountpoint,
			Fstype:     candidate.Fstype,
		}, statPath, mountpointDirCache) {
			continue
		}
		// B-06：只读挂载（ISO、只读镜像卷等）不参与总硬盘口径；只读的根分区
		// 仍保留（系统盘本身可能被以 ro 挂载）。
		if candidate.ReadOnly && cleanedMountpoint != "/" {
			continue
		}
		if _, exists := seenMountpoints[cleanedMountpoint]; exists {
			continue
		}
		deviceKey, displayDevice, isZFS := partitionDedupeKey(candidate.Fstype, device, candidate.MajorMinor, hostRoot)
		if device != "none" {
			if _, exists := seenDevices[deviceKey]; exists {
				if index, ok := sharedPoolEntryIndex[deviceKey]; ok {
					if isZFS {
						if _, dupDataset := seenZFSDatasets[device]; !dupDataset {
							if usageStat, err := statFilesystemUsage(statPath); err == nil {
								seenMountpoints[cleanedMountpoint] = struct{}{}
								seenZFSDatasets[device] = struct{}{}
								entry := &diskUsage[index]
								entry.Used += usageStat.Used
								if usageStat.Free > entry.Free {
									entry.Free = usageStat.Free
								}
								entry.Total = entry.Used + entry.Free
								entry.UsedPercent = percentOf(entry.Used, entry.Total)
							}
						}
					}
					if cleanedMountpoint == "/" && diskUsage[index].Mountpoint != "/" {
						diskUsage[index].Device = displayDevice
						diskUsage[index].Mountpoint = cleanedMountpoint
					}
				}
				continue
			}
		}

		usageStat, err := statFilesystemUsage(statPath)
		if err != nil {
			continue
		}
		seenMountpoints[cleanedMountpoint] = struct{}{}
		if device != "none" {
			seenDevices[deviceKey] = struct{}{}
			if isZFS {
				seenZFSDatasets[device] = struct{}{}
			}
		}
		if candidate.Fstype != "" {
			usageStat.Fstype = candidate.Fstype
		}
		if isZFS {
			usageStat.Total = usageStat.Used + usageStat.Free
			usageStat.UsedPercent = percentOf(usageStat.Used, usageStat.Total)
		} else {
			total := resolvePartitionTotalCached(device, hostRoot, usageStat.Total, blockTotalCache)
			// 多盘 Btrfs 池等场景下 statfs 总容量会大于单块成员设备容量，需保留 statfs 总量避免腰斩。
			if usageStat.Used > total || usageStat.Total > total {
				total = usageStat.Total
			} else if total != usageStat.Total {
				usageStat.UsedPercent = percentOf(usageStat.Used, total)
			}
			usageStat.Total = total
		}

		if device != "none" {
			sharedPoolEntryIndex[deviceKey] = len(diskUsage)
		}
		diskUsage = append(diskUsage, DiskPartition{
			Device:      displayDevice,
			Mountpoint:  candidate.Mountpoint,
			Fstype:      usageStat.Fstype,
			Total:       usageStat.Total,
			Used:        usageStat.Used,
			Free:        usageStat.Free,
			UsedPercent: usageStat.UsedPercent,
		})
	}
	return diskUsage
}

func resolvePartitionTotalCached(device, hostRoot string, statTotal uint64, totalCache map[string]uint64) (total uint64) {
	if sysfsBlockName(device) == "" {
		return statTotal
	}
	if totalCache != nil {
		if cached, ok := totalCache[device]; ok {
			return cached
		}
	}
	defer func() {
		if totalCache != nil {
			totalCache[device] = total
		}
	}()
	if size := readBlockDeviceSizeBytes(hostRoot, sysfsBlockName(device)); size > 0 {
		return size
	}
	if root := strings.TrimSpace(hostRoot); root != "" && strings.HasPrefix(device, "/dev/") {
		if resolved, err := filepath.EvalSymlinks(filepath.Join(root, strings.TrimPrefix(device, "/"))); err == nil && resolved != "" {
			if base := filepath.Base(resolved); base != "" && base != "." && base != "/" {
				if size := readBlockDeviceSizeBytes(hostRoot, base); size > 0 {
					return size
				}
			}
		}
	}
	if resolved, err := filepath.EvalSymlinks(device); err == nil {
		if name := sysfsBlockName(resolved); name != "" {
			if size := readBlockDeviceSizeBytes(hostRoot, name); size > 0 {
				return size
			}
		}
	}
	return statTotal
}

func sysfsBlockName(device string) string {
	device = strings.TrimSpace(device)
	if !strings.HasPrefix(device, "/dev/") {
		return ""
	}
	name := strings.Trim(strings.TrimPrefix(device, "/dev/"), "/")
	if name == "" {
		return ""
	}
	return name
}

func readBlockDeviceSizeBytes(hostRoot, name string) uint64 {
	data, err := os.ReadFile(hostSysPath(hostRoot, "class", "block", name, "size"))
	if err != nil {
		return 0
	}
	sectors, err := strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64)
	if err != nil {
		return 0
	}
	return sectors * 512
}

var skipMountPrefixes = []string{
	"/proc",
	"/sys",
	"/dev",
	"/run",
	"/run/user",
	"/run/credentials",
	"/var/run",
	"/etc",
	"/snap",
	"/var/snap",
	"/var/lib/docker",
	"/var/lib/containerd",
	"/var/lib/containers",
	"/var/lib/kubelet",
	"/var/lib/flatpak",
	// B-06：macOS 只读镜像卷与系统卷（根分区已代表整个 APFS 容器，由
	// apfsContainerDevice 去重，跳过 /System/Volumes/* 不会少算用户数据）。
	"/Library/Developer/CoreSimulator",
	"/System/Volumes",
	"/private/var/run",
	"/Volumes/.timemachine",
	"/Volumes/com.apple.TimeMachine",
	"/Volumes/com.apple.TimeMachine.localsnapshots",
}

var skipFilesystems = map[string]struct{}{
	"proc":        {},
	"procfs":      {},
	"linprocfs":   {},
	"sysfs":       {},
	"linsysfs":    {},
	"tmpfs":       {},
	"devtmpfs":    {},
	"devfs":       {},
	"squashfs":    {},
	"erofs":       {},
	"cramfs":      {},
	"overlay":     {},
	"overlayfs":   {},
	"unionfs":     {},
	"aufs":        {},
	"ramfs":       {},
	"autofs":      {},
	"autofs4":     {},
	"securityfs":  {},
	"selinuxfs":   {},
	"efivarfs":    {},
	"pstore":      {},
	"hugetlbfs":   {},
	"configfs":    {},
	"cgroup":      {},
	"cgroup2":     {},
	"devpts":      {},
	"mqueue":      {},
	"debugfs":     {},
	"tracefs":     {},
	"fusectl":     {},
	"binfmt_misc": {},
	"rpc_pipefs":  {},
	"nsfs":        {},
	"bpf":         {},
	"lxcfs":       {},
	"nfs":         {},
	"nfs4":        {},
	"cifs":        {},
	"smbfs":       {},
	"smb":         {},
	"smb2":        {},
	"smb3":        {},
	"fuse":        {},
	"macfuse":     {},
	"osxfuse":     {},
	"fuse-t":      {},
	"rclone":      {},
	"webdav":      {},
	"davfs":       {},
	"9p":          {},
	"virtiofs":    {},
	"afs":         {},
	"ceph":        {},
	"cephfs":      {},
	"glusterfs":   {},
	"lustre":      {},
	"gfs":         {},
	"gfs2":        {},
	"ocfs2":       {},
	"beegfs":      {},
	"sshfs":       {},
	"fdescfs":     {},
	// B-06：虚拟 / 只读文件系统（devicefs 挂载在 CoreDevice 下、nullfs、
	// iso9660 与 udf 光盘镜像）不参与「服务器总硬盘」口径。
	"devicefs": {},
	"nullfs":   {},
	"iso9660":  {},
	"udf":      {},
	"cdfs":     {},
	"vboxsf":   {},
	"vmhgfs":   {},
	"prl_fs":   {},
}

func shouldSkipPartition(p disk.PartitionStat, statPath string, mountpointDirCache map[string]bool) bool {
	if p.Mountpoint == "" || p.Mountpoint == "none" {
		return true
	}
	if isWindowsSkippedPartition(p.Mountpoint) {
		return true
	}
	mountpoint := filepath.Clean(strings.TrimSpace(p.Mountpoint))
	for _, prefix := range skipMountPrefixes {
		if mountpoint == prefix || strings.HasPrefix(mountpoint, prefix+"/") {
			return true
		}
	}
	fstype := strings.ToLower(p.Fstype)
	if _, ok := skipFilesystems[fstype]; ok && mountpoint != "/" {
		return true
	}
	if strings.HasPrefix(fstype, "fuse.") {
		return true
	}
	if mountpoint != "/" && isLocalVirtualContainerMount(p.Device, p.Mountpoint, p.Fstype) {
		return true
	}
	checkPath := strings.TrimSpace(statPath)
	if checkPath == "" {
		checkPath = p.Mountpoint
	}
	if runtime.GOOS == "windows" && len(checkPath) == 2 && checkPath[1] == ':' {
		checkPath += `\`
	}
	if mountpointDirCache != nil {
		if isDir, ok := mountpointDirCache[checkPath]; ok {
			return !isDir
		}
	}
	info, err := os.Stat(checkPath)
	if err != nil || !info.IsDir() {
		if mountpointDirCache != nil {
			mountpointDirCache[checkPath] = false
		}
		return true
	}
	if mountpointDirCache != nil {
		mountpointDirCache[checkPath] = true
	}
	return false
}

func isDir(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

func percentOf(used, total uint64) float64 {
	if total == 0 {
		return 0
	}
	return (float64(used) / float64(total)) * 100
}

func resolveHostMountPath(hostRoot, mountpoint string) string {
	cleaned := filepath.Clean("/" + strings.TrimSpace(strings.TrimPrefix(mountpoint, "/")))
	if cleaned == "/" {
		return hostRoot
	}
	return filepath.Join(hostRoot, strings.TrimPrefix(cleaned, "/"))
}

func readHostMounts(hostRoot string) ([]hostMount, error) {
	paths := []string{
		filepath.Join(hostRoot, "proc", "1", "mountinfo"),
		filepath.Join(hostRoot, "proc", "self", "mountinfo"),
		filepath.Join(hostRoot, "proc", "mounts"),
	}
	var lastErr error
	for _, path := range paths {
		mounts, err := readMountFile(path)
		if err == nil && len(mounts) > 0 {
			return mounts, nil
		}
		if err != nil {
			lastErr = err
		}
	}
	return nil, lastErr
}

func readMountFile(path string) ([]hostMount, error) {
	if strings.HasSuffix(path, "mountinfo") {
		return parseMountInfoFile(path)
	}
	return parseProcMountsFile(path)
}

// mountOptionsReadOnly 判断挂载选项字段（逗号分隔，如 "rw,relatime"）中是否
// 含精确的 ro token；避免命中 rootcontext= 这类前缀。
func mountOptionsReadOnly(options string) bool {
	for _, opt := range strings.Split(options, ",") {
		if strings.TrimSpace(opt) == "ro" {
			return true
		}
	}
	return false
}

func parseMountInfoFile(path string) ([]hostMount, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	mounts := make([]hostMount, 0)
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 0, 16*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, " - ", 2)
		if len(parts) != 2 {
			continue
		}
		left := strings.Fields(parts[0])
		right := strings.Fields(parts[1])
		if len(left) < 5 || len(right) < 2 {
			continue
		}
		mount := hostMount{
			Device:     decodeMountField(right[1]),
			Mountpoint: decodeMountField(left[4]),
			Fstype:     decodeMountField(right[0]),
			MajorMinor: strings.TrimSpace(left[2]),
		}
		// B-06：第 6 列为挂载选项（rw / ro,relatime …），从中识别只读挂载。
		if len(left) >= 6 {
			mount.ReadOnly = mountOptionsReadOnly(decodeMountField(left[5]))
		}
		mounts = append(mounts, mount)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return mounts, nil
}

func parseProcMountsFile(path string) ([]hostMount, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	mounts := make([]hostMount, 0)
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 0, 16*1024), 1024*1024)
	for scanner.Scan() {
		fields := strings.Fields(strings.TrimSpace(scanner.Text()))
		if len(fields) < 3 {
			continue
		}
		mount := hostMount{
			Device:     decodeMountField(fields[0]),
			Mountpoint: decodeMountField(fields[1]),
			Fstype:     decodeMountField(fields[2]),
		}
		// B-06：第 4 列为挂载选项（rw / ro,relatime …），从中识别只读挂载。
		if len(fields) >= 4 {
			mount.ReadOnly = mountOptionsReadOnly(decodeMountField(fields[3]))
		}
		mounts = append(mounts, mount)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return mounts, nil
}

func decodeMountField(value string) string {
	if !strings.ContainsRune(value, '\\') {
		return value
	}
	var builder strings.Builder
	builder.Grow(len(value))
	for i := 0; i < len(value); i++ {
		if value[i] == '\\' && i+3 < len(value) && isOctalDigit(value[i+1]) && isOctalDigit(value[i+2]) && isOctalDigit(value[i+3]) {
			decoded, err := strconv.ParseUint(value[i+1:i+4], 8, 8)
			if err == nil {
				builder.WriteByte(byte(decoded))
				i += 3
				continue
			}
		}
		builder.WriteByte(value[i])
	}
	return builder.String()
}

func isOctalDigit(value byte) bool {
	return value >= '0' && value <= '7'
}

func readHostOSRelease(hostRoot string) string {
	if hostRoot == "" {
		return ""
	}
	file, err := openHostRootFile(hostRoot, filepath.Join("etc", "os-release"))
	if err != nil {
		file, err = openHostRootFile(hostRoot, filepath.Join("usr", "lib", "os-release"))
	}
	if err != nil {
		return ""
	}
	defer file.Close()

	var name, version, pretty string
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "PRETTY_NAME=") {
			pretty = strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), "\"")
		} else if strings.HasPrefix(line, "NAME=") {
			name = strings.Trim(strings.TrimPrefix(line, "NAME="), "\"")
		} else if strings.HasPrefix(line, "VERSION=") {
			version = strings.Trim(strings.TrimPrefix(line, "VERSION="), "\"")
		}
	}
	if pretty != "" {
		return pretty
	}
	if name != "" && version != "" {
		return name + " " + version
	}
	return name
}

func openHostRootFile(hostRoot, relativePath string) (*os.File, error) {
	root := filepath.Clean(strings.TrimSpace(hostRoot))
	if root == "" || root == "." {
		return nil, os.ErrNotExist
	}
	path := filepath.Join(root, filepath.Clean(relativePath))
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		target, err := os.Readlink(path)
		if err != nil {
			return nil, err
		}
		if filepath.IsAbs(target) {
			path = filepath.Join(root, strings.TrimPrefix(filepath.Clean(target), string(filepath.Separator)))
		} else {
			path = filepath.Join(filepath.Dir(path), target)
		}
	}
	path = filepath.Clean(path)
	relative, err := filepath.Rel(root, path)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return nil, os.ErrPermission
	}
	return os.Open(path)
}

func readHostCPUInfo(hostRoot string) (string, int) {
	root := strings.TrimSpace(hostRoot)
	if root == "" {
		return "", 0
	}
	file, err := os.Open(filepath.Join(root, "proc", "cpuinfo"))
	if err != nil {
		return "", 0
	}
	defer file.Close()

	model := ""
	hardware := ""
	cores := 0
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		key, value, ok := strings.Cut(scanner.Text(), ":")
		if !ok {
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		value = strings.Join(strings.Fields(value), " ")
		switch key {
		case "processor":
			cores++
		case "model name", "cpu model":
			if model == "" && value != "" {
				model = value
			}
		case "hardware":
			if hardware == "" && value != "" {
				hardware = value
			}
		}
	}
	if model == "" {
		model = hardware
	}
	return model, cores
}

func readHostHostname(hostRoot string) string {
	if hostRoot == "" {
		return ""
	}
	path := filepath.Join(hostRoot, "etc", "hostname")
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func normalizeArch(value string) string {
	arch := strings.ToLower(strings.TrimSpace(value))
	if arch == "" {
		return ""
	}
	switch arch {
	case "x86_64", "x64", "amd64":
		return "amd64"
	case "i386", "i686", "x86":
		return "386"
	case "aarch64", "arm64":
		return "arm64"
	case "armv7l", "armv6l", "arm":
		return "arm"
	default:
		return arch
	}
}

func normalizeOSLabel(platform, version string) string {
	name := strings.TrimSpace(platform)
	if name == "" {
		return ""
	}
	lower := strings.ToLower(name)
	if lower == "darwin" || lower == "macos" || lower == "mac os" || lower == "osx" || lower == "os x" {
		if strings.TrimSpace(version) != "" {
			return "macOS " + strings.TrimSpace(version)
		}
		return "macOS"
	}
	if strings.TrimSpace(version) != "" && !strings.Contains(name, version) {
		return name + " " + strings.TrimSpace(version)
	}
	return name
}

func detectArch() string {
	arch := runtime.GOARCH
	if runtime.GOOS != "windows" {
		return arch
	}
	procArch := strings.ToUpper(strings.TrimSpace(os.Getenv("PROCESSOR_ARCHITECTURE")))
	procArchAlt := strings.ToUpper(strings.TrimSpace(os.Getenv("PROCESSOR_ARCHITEW6432")))
	if procArch == "ARM64" || procArchAlt == "ARM64" {
		return "arm64"
	}
	if procArch == "AMD64" || procArchAlt == "AMD64" {
		return "amd64"
	}
	if procArch == "X86" || procArchAlt == "X86" {
		return "386"
	}
	if strings.HasPrefix(procArch, "ARM") || strings.HasPrefix(procArchAlt, "ARM") {
		return "arm"
	}
	return arch
}

func detectDiskType(partitions []disk.PartitionStat, hostRoot string) string {
	// 优先采用系统盘（挂载 "/" 的物理盘）的介质类型；仅当无法映射系统盘时再回退全盘 NVMe > SSD > HDD。
	candidates := make([]disk.PartitionStat, 0, len(partitions))
	candidates = append(candidates, partitions...)
	if strings.TrimSpace(hostRoot) != "" {
		if mounts, err := readHostMounts(hostRoot); err == nil {
			for _, m := range mounts {
				candidates = append(candidates, disk.PartitionStat{
					Device:     m.Device,
					Mountpoint: m.Mountpoint,
					Fstype:     m.Fstype,
				})
			}
		}
	}

	physicalSet := listLinuxPhysicalBlockSet(hostRoot)
	var rootTypes []string
	var allTypes []string
	for _, part := range candidates {
		dev := strings.TrimSpace(part.Device)
		if !strings.HasPrefix(dev, "/dev/") {
			continue
		}
		blocks := resolveLinuxPhysicalDisks(dev, hostRoot, physicalSet)
		if len(blocks) == 0 {
			if block := blockDeviceName(dev); block != "" && !isIgnoredLinuxBlockDevice(block) {
				blocks = []string{block}
			}
		}
		for _, block := range blocks {
			diskType := linuxBlockDiskType(hostRoot, block)
			if diskType == "" {
				continue
			}
			allTypes = append(allTypes, diskType)
			if filepath.Clean(strings.TrimSpace(part.Mountpoint)) == "/" {
				rootTypes = append(rootTypes, diskType)
			}
		}
	}
	if bestRoot := pickHighestDiskType(rootTypes); bestRoot != "" {
		return bestRoot
	}
	if bestAll := pickHighestDiskType(allTypes); bestAll != "" {
		return bestAll
	}
	sysSSD, sysHDD, sysNVMe := detectDiskTypeFromSysfs(hostRoot)
	if sysNVMe {
		return "NVMe"
	}
	if sysSSD {
		return "SSD"
	}
	if sysHDD {
		return "HDD"
	}
	return ""
}

func detectDiskTypeFromSysfs(hostRoot string) (bool, bool, bool) {
	root := strings.TrimSpace(hostRoot)
	if root == "" {
		root = "/"
	}
	sysBlock := filepath.Join(root, "sys", "block")
	entries, err := os.ReadDir(sysBlock)
	if err != nil {
		return false, false, false
	}
	hasSSD := false
	hasHDD := false
	hasNVMe := false
	for _, entry := range entries {
		name := entry.Name()
		if name == "" {
			continue
		}
		if strings.HasPrefix(name, "loop") || strings.HasPrefix(name, "ram") || strings.HasPrefix(name, "sr") {
			continue
		}
		if strings.HasPrefix(name, "nvme") {
			hasNVMe = true
			continue
		}
		rotational, ok := readRotational(hostRoot, name)
		if !ok {
			continue
		}
		if rotational == 0 {
			hasSSD = true
		} else {
			hasHDD = true
		}
	}
	return hasSSD, hasHDD, hasNVMe
}

func blockDeviceName(device string) string {
	base := filepath.Base(strings.TrimSpace(device))
	if base == "" {
		return ""
	}
	if strings.HasPrefix(base, "nvme") || strings.HasPrefix(base, "mmcblk") {
		if idx := strings.LastIndex(base, "p"); idx > 0 {
			return base[:idx]
		}
		return base
	}
	return strings.TrimRightFunc(base, func(r rune) bool {
		return r >= '0' && r <= '9'
	})
}

func readRotational(hostRoot, device string) (int, bool) {
	root := strings.TrimSpace(hostRoot)
	if root == "" {
		root = "/"
	}
	path := filepath.Join(root, "sys", "block", device, "queue", "rotational")
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	value, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil {
		return 0, false
	}
	return value, true
}

var lookupNVIDIASMIPath = defaultLookupNVIDIASMIPath

func defaultLookupNVIDIASMIPath() string {
	if path, err := exec.LookPath("nvidia-smi"); err == nil && strings.TrimSpace(path) != "" {
		return path
	}
	if runtime.GOOS == "windows" {
		candidates := []string{
			filepath.Join(os.Getenv("SystemRoot"), "System32", "nvidia-smi.exe"),
			filepath.Join(os.Getenv("ProgramFiles"), "NVIDIA Corporation", "NVSMI", "nvidia-smi.exe"),
		}
		for _, candidate := range candidates {
			if candidate != "" && pathExists(candidate) {
				return candidate
			}
		}
		return ""
	}
	if runtime.GOOS == "linux" && pathExists("/usr/bin/nvidia-smi") {
		return "/usr/bin/nvidia-smi"
	}
	return ""
}

type gpuSampler func(path string, includeStatic bool) ([]GPUInfo, error)

func (c *Collector) refreshNVIDIASMIPathAt(now time.Time) string {
	if c.nvidiaSMIPathAt.IsZero() || now.Sub(c.nvidiaSMIPathAt) >= nvidiaSMIPathRefreshInterval {
		c.nvidiaSMIPath = lookupNVIDIASMIPath()
		c.nvidiaSMIPathAt = now
	}
	return c.nvidiaSMIPath
}

func cloneGPUInfos(src []GPUInfo) []GPUInfo {
	if src == nil {
		return nil
	}
	copied := make([]GPUInfo, len(src))
	for i, item := range src {
		if item.Engine3DPercent != nil {
			v := *item.Engine3DPercent
			item.Engine3DPercent = &v
		}
		if item.EngineCopyPercent != nil {
			v := *item.EngineCopyPercent
			item.EngineCopyPercent = &v
		}
		if item.EngineVideoEncodePercent != nil {
			v := *item.EngineVideoEncodePercent
			item.EngineVideoEncodePercent = &v
		}
		if item.EngineVideoDecodePercent != nil {
			v := *item.EngineVideoDecodePercent
			item.EngineVideoDecodePercent = &v
		}
		copied[i] = item
	}
	return copied
}

func mergeGPUStaticFields(next, prev []GPUInfo) []GPUInfo {
	if len(next) == 0 || len(prev) == 0 {
		return next
	}
	merged := cloneGPUInfos(next)
	prevByID := make(map[string]GPUInfo, len(prev))
	prevByIndex := make(map[int]GPUInfo, len(prev))
	for _, p := range prev {
		if id := strings.TrimSpace(p.ID); id != "" {
			prevByID[id] = p
		}
		prevByIndex[p.Index] = p
	}
	for i := range merged {
		var prior GPUInfo
		var found bool
		if id := strings.TrimSpace(merged[i].ID); id != "" {
			prior, found = prevByID[id]
		}
		if !found {
			prior, found = prevByIndex[merged[i].Index]
		}
		if !found {
			continue
		}
		if merged[i].ID == "" {
			merged[i].ID = prior.ID
		}
		if merged[i].Name == "" {
			merged[i].Name = prior.Name
		}
		if merged[i].Vendor == "" {
			merged[i].Vendor = prior.Vendor
		}
		if merged[i].DriverVersion == "" {
			merged[i].DriverVersion = prior.DriverVersion
		}
		if merged[i].DriverDate == "" {
			merged[i].DriverDate = prior.DriverDate
		}
		if merged[i].DirectXVersion == "" {
			merged[i].DirectXVersion = prior.DirectXVersion
		}
		if merged[i].SharedMemoryTotal == 0 {
			merged[i].SharedMemoryTotal = prior.SharedMemoryTotal
		}
	}
	return merged
}

func (c *Collector) collectGPUStatsAt(
	now time.Time,
	includeStatic bool,
	sampler gpuSampler,
) ([]GPUInfo, bool) {
	c.gpuMu.Lock()
	effectiveIncludeStatic := includeStatic || c.gpuPendingStatic
	fresh := !c.gpuSampleAt.IsZero() && now.Sub(c.gpuSampleAt) < gpuSampleRefreshInterval
	if fresh && (!effectiveIncludeStatic || c.gpuSampleStatic) {
		res, ok := cloneGPUInfos(c.gpuSample), c.gpuSampleOK
		c.gpuMu.Unlock()
		return res, ok
	}

	if c.gpuSampleAt.IsZero() {
		if c.gpuRefreshing {
			if includeStatic {
				c.gpuPendingStatic = true
			}
			res, ok := cloneGPUInfos(c.gpuSample), c.gpuSampleOK
			c.gpuMu.Unlock()
			return res, ok
		}
		c.gpuRefreshing = true
		if effectiveIncludeStatic {
			c.gpuPendingStatic = false
		}
		c.gpuMu.Unlock()
		gpus, ok := c.executeGPUSample(now, effectiveIncludeStatic, sampler)
		return cloneGPUInfos(gpus), ok
	}

	if c.gpuRefreshing {
		if includeStatic {
			c.gpuPendingStatic = true
		}
		res, ok := cloneGPUInfos(c.gpuSample), c.gpuSampleOK
		c.gpuMu.Unlock()
		return res, ok
	}

	c.gpuRefreshing = true
	if effectiveIncludeStatic {
		c.gpuPendingStatic = false
	}
	res, ok := cloneGPUInfos(c.gpuSample), c.gpuSampleOK
	c.gpuMu.Unlock()

	go func() {
		c.executeGPUSample(time.Now(), effectiveIncludeStatic, sampler)
	}()
	return res, ok
}

func (c *Collector) executeGPUSample(
	now time.Time,
	includeStatic bool,
	sampler gpuSampler,
) ([]GPUInfo, bool) {
	finished := false
	defer func() {
		if !finished {
			c.gpuMu.Lock()
			c.gpuRefreshing = false
			c.gpuMu.Unlock()
		}
	}()

	var (
		lastGPUs []GPUInfo
		lastOK   bool
	)
	sampleTime := now
	wantStatic := includeStatic
	for {
		var (
			gpus []GPUInfo
			err  error
		)
		if sampler != nil {
			gpus, err = sampler(c.nvidiaSMIPath, wantStatic)
		} else {
			switch runtime.GOOS {
			case "darwin":
				gpus, err = runDarwinGPUSample("", wantStatic)
			case "windows":
				nvidiaPath := c.refreshNVIDIASMIPathAt(sampleTime)
				gpus, err = c.collectWindowsGPUs(sampleTime, nvidiaPath, wantStatic)
			case "linux":
				nvidiaPath := c.refreshNVIDIASMIPathAt(sampleTime)
				gpus, err = collectLinuxGPUs(c.hostRoot, nvidiaPath, wantStatic, runNVIDIAGPUSample)
			default:
				nvidiaPath := c.refreshNVIDIASMIPathAt(sampleTime)
				if nvidiaPath != "" {
					gpus, err = runNVIDIAGPUSample(nvidiaPath, wantStatic)
				}
			}
		}

		c.gpuMu.Lock()
		if err != nil {
			c.warnOnce("gpu", err)
			c.gpuSample = nil
			c.gpuSampleStatic = false
			c.gpuSampleAt = sampleTime
			c.gpuSampleOK = false
			lastGPUs, lastOK = nil, false
		} else {
			if !wantStatic {
				gpus = mergeGPUStaticFields(gpus, c.gpuSample)
			}
			c.gpuSample = gpus
			c.gpuSampleStatic = wantStatic
			c.gpuSampleAt = sampleTime
			c.gpuSampleOK = true
			lastGPUs, lastOK = gpus, true
		}

		if c.gpuPendingStatic {
			c.gpuPendingStatic = false
			c.gpuMu.Unlock()
			sampleTime = time.Now()
			wantStatic = true
			continue
		}
		c.gpuRefreshing = false
		finished = true
		c.gpuMu.Unlock()
		return lastGPUs, lastOK
	}
}

func collectLinuxGPUs(hostRoot, nvidiaPath string, includeStatic bool, nvSampler gpuSampler) ([]GPUInfo, error) {
	if nvidiaPath != "" && nvSampler != nil {
		if nvGPUs, err := nvSampler(nvidiaPath, includeStatic); err == nil {
			// nvidia-smi 已提供精确 NVIDIA 指标；仅合并 AMD/Intel sysfs 卡以支持混合显卡主机。
			sysGPUs, _ := collectLinuxSysfsGPUsWithOptions(hostRoot, includeStatic, false)
			if len(sysGPUs) == 0 {
				return nvGPUs, nil
			}
			merged := make([]GPUInfo, 0, len(nvGPUs)+len(sysGPUs))
			merged = append(merged, nvGPUs...)
			for _, card := range sysGPUs {
				card.Index = len(merged)
				merged = append(merged, card)
			}
			return merged, nil
		}
	}
	return collectLinuxSysfsGPUsWithOptions(hostRoot, includeStatic, true)
}

func runNVIDIAGPUSample(path string, includeStatic bool) ([]GPUInfo, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(
		ctx,
		path,
		"--query-gpu=index,uuid,name,driver_version,utilization.gpu,utilization.encoder,utilization.decoder,memory.total,memory.used,memory.free,temperature.gpu,power.draw",
		"--format=csv,noheader,nounits",
	)
	cmdutil.HideWindow(cmd)
	output, err := cmd.Output()
	if err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("采样失败: %w", ctx.Err())
		}
		// 兼容不支持 utilization.encoder/decoder 的旧版驱动，回退 10 列查询。
		ctxFallback, cancelFallback := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancelFallback()
		fallbackCmd := exec.CommandContext(
			ctxFallback,
			path,
			"--query-gpu=index,uuid,name,driver_version,utilization.gpu,memory.total,memory.used,memory.free,temperature.gpu,power.draw",
			"--format=csv,noheader,nounits",
		)
		cmdutil.HideWindow(fallbackCmd)
		output, err = fallbackCmd.Output()
		if err != nil {
			return nil, fmt.Errorf("采样失败: %w", err)
		}
	}
	gpus, err := parseNVIDIAGPUStats(string(output), includeStatic)
	if err != nil {
		return nil, fmt.Errorf("输出解析失败: %w", err)
	}
	return gpus, nil
}

func parseNVIDIAGPUStats(raw string, includeStatic bool) ([]GPUInfo, error) {
	reader := csv.NewReader(strings.NewReader(raw))
	reader.TrimLeadingSpace = true
	reader.FieldsPerRecord = -1
	records, err := reader.ReadAll()
	if err != nil {
		return nil, err
	}
	gpus := make([]GPUInfo, 0, len(records))
	for _, record := range records {
		if len(record) < 10 {
			continue
		}
		index, ok := parseOptionalInt(record[0])
		if !ok {
			continue
		}
		var (
			encField, decField               string
			totalField, usedField, freeField string
			tempField, powerField            string
		)
		if len(record) >= 12 {
			encField = record[5]
			decField = record[6]
			totalField = record[7]
			usedField = record[8]
			freeField = record[9]
			tempField = record[10]
			powerField = record[11]
		} else {
			totalField = record[5]
			usedField = record[6]
			freeField = record[7]
			tempField = record[8]
			powerField = record[9]
		}
		totalMiB, _ := parseOptionalFloat(totalField)
		usedMiB, _ := parseOptionalFloat(usedField)
		freeMiB, _ := parseOptionalFloat(freeField)
		gpu := GPUInfo{
			Index:              index,
			ID:                 cleanGPUText(record[1], 128),
			UtilizationPercent: clampPercent(parseOptionalFloatZero(record[4])),
			MemoryTotal:        mibToBytes(totalMiB),
			MemoryUsed:         mibToBytes(usedMiB),
			MemoryFree:         mibToBytes(freeMiB),
			TemperatureC:       finiteNonNegative(parseOptionalFloatZero(tempField)),
			PowerW:             finiteNonNegative(parseOptionalFloatZero(powerField)),
		}
		if encVal, ok := parseOptionalFloat(encField); ok {
			v := clampPercent(encVal)
			gpu.EngineVideoEncodePercent = &v
		}
		if decVal, ok := parseOptionalFloat(decField); ok {
			v := clampPercent(decVal)
			gpu.EngineVideoDecodePercent = &v
		}
		if gpu.MemoryTotal > 0 {
			gpu.MemoryUsedPercent = clampPercent(float64(gpu.MemoryUsed) * 100 / float64(gpu.MemoryTotal))
		}
		if includeStatic {
			gpu.Name = cleanGPUText(record[2], 160)
			gpu.Vendor = "NVIDIA"
			gpu.DriverVersion = cleanGPUText(record[3], 64)
		}
		gpus = append(gpus, gpu)
	}
	return gpus, nil
}

// runDarwinGPUSample 通过 IOKit 读取 Apple GPU。macOS 没有 nvidia-smi，
// 但 IOAccelerator 节点在无需 root 的情况下就暴露了利用率与显存占用。
func runDarwinGPUSample(_ string, includeStatic bool) ([]GPUInfo, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/sbin/ioreg", "-r", "-d", "1", "-c", "IOAccelerator")
	cmdutil.HideWindow(cmd)
	output, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("采样失败: %w", err)
	}
	gpus, err := parseDarwinGPUStats(string(output), includeStatic)
	if err != nil {
		return nil, fmt.Errorf("输出解析失败: %w", err)
	}
	return gpus, nil
}

// parseDarwinGPUStats 解析 ioreg 文本输出。每个 "+-o " 开头的行为一个加速器节点，
// 节点属性以 key = value 形式跟随其后。统一内存机型没有独立显存，
// 因此只上报 MemoryUsed（"In use system memory"），MemoryTotal 保持 0 以免伪造容量。
func parseDarwinGPUStats(raw string, includeStatic bool) ([]GPUInfo, error) {
	var (
		gpus    []GPUInfo
		current *GPUInfo
	)
	flush := func() {
		if current == nil {
			return
		}
		current.Index = len(gpus)
		gpus = append(gpus, *current)
		current = nil
	}
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "+-o ") {
			flush()
			current = &GPUInfo{}
			continue
		}
		if current == nil {
			continue
		}
		key, value, ok := splitIORegProperty(trimmed)
		if !ok {
			continue
		}
		switch key {
		case "PerformanceStatistics":
			forEachIORegInlinePair(value, func(innerKey, innerValue string) {
				switch innerKey {
				case "Device Utilization %":
					current.UtilizationPercent = clampPercent(parseOptionalFloatZero(innerValue))
				case "Renderer Utilization %":
					if v, ok := parseOptionalFloat(innerValue); ok {
						clamped := clampPercent(v)
						current.Engine3DPercent = &clamped
					}
				case "In use system memory":
					current.MemoryUsed = uint64(math.Max(parseOptionalFloatZero(innerValue), 0))
				}
			})
		case "model":
			if includeStatic {
				current.Name = cleanGPUText(unquoteIORegValue(value), 160)
				current.Vendor = "Apple"
			}
		}
	}
	flush()
	return gpus, nil
}

// forEachIORegInlinePair 遍历 ioreg 内联字典 {"key"=value,...} 的键值对。
// 内联字典的写法没有 " = " 空格，因此不能复用 splitIORegProperty。
func forEachIORegInlinePair(raw string, visit func(key, value string)) {
	body := strings.TrimSpace(raw)
	body = strings.TrimPrefix(body, "{")
	body = strings.TrimSuffix(body, "}")
	for _, part := range strings.Split(body, ",") {
		eq := strings.Index(part, "=")
		if eq <= 0 {
			continue
		}
		key := unquoteIORegValue(part[:eq])
		if key == "" {
			continue
		}
		visit(key, strings.TrimSpace(part[eq+1:]))
	}
}

// splitIORegProperty 拆分 ioreg 的 "key" = value 行。返回的 value 保留原始形态，
// 由调用方按需去掉引号。PerformanceStatistics 这类嵌套字典不在此处理。
func splitIORegProperty(line string) (string, string, bool) {
	eq := strings.Index(line, " = ")
	if eq <= 0 {
		return "", "", false
	}
	key := unquoteIORegValue(strings.TrimSpace(line[:eq]))
	value := strings.TrimSpace(line[eq+3:])
	if key == "" || value == "" {
		return "", "", false
	}
	return key, value, true
}

func unquoteIORegValue(raw string) string {
	value := strings.TrimSpace(raw)
	if len(value) >= 2 && strings.HasPrefix(value, `"`) && strings.HasSuffix(value, `"`) {
		return value[1 : len(value)-1]
	}
	return value
}

func stripBracketPlaceholder(raw string) string {
	value := strings.TrimSpace(raw)
	if strings.HasPrefix(value, "[") && strings.HasSuffix(value, "]") && len(value) >= 2 {
		value = strings.TrimSpace(value[1 : len(value)-1])
	}
	return value
}

func isUnsupportedMetricText(raw string) bool {
	value := stripBracketPlaceholder(raw)
	return value == "" ||
		strings.EqualFold(value, "N/A") ||
		strings.Contains(strings.ToLower(value), "not supported")
}

func sanitizeOptionalPercentPtr(ptr *float64) *float64 {
	if ptr == nil {
		return nil
	}
	v := clampPercent(*ptr)
	return &v
}

func parseOptionalInt(raw string) (int, bool) {
	if isUnsupportedMetricText(raw) {
		return 0, false
	}
	parsed, err := strconv.Atoi(stripBracketPlaceholder(raw))
	if err != nil {
		return 0, false
	}
	return parsed, true
}

func parseOptionalFloatZero(raw string) float64 {
	value, ok := parseOptionalFloat(raw)
	if !ok {
		return 0
	}
	return value
}

func parseOptionalFloat(raw string) (float64, bool) {
	value := stripBracketPlaceholder(raw)
	value = strings.TrimSuffix(value, "%")
	value = strings.TrimSuffix(value, "W")
	value = strings.TrimSpace(value)
	if isUnsupportedMetricText(value) {
		return 0, false
	}
	parsed, err := strconv.ParseFloat(value, 64)
	if err != nil {
		return 0, false
	}
	return parsed, true
}

func mibToBytes(value float64) uint64 {
	if value <= 0 {
		return 0
	}
	return uint64(value * 1024 * 1024)
}

func clampPercent(value float64) float64 {
	switch {
	case math.IsNaN(value), math.IsInf(value, 0):
		return 0
	case value < 0:
		return 0
	case value > 100:
		return 100
	default:
		return value
	}
}

func cleanGPUText(raw string, maxLen int) string {
	if isUnsupportedMetricText(raw) {
		return ""
	}
	value := strings.TrimSpace(raw)
	value = strings.Join(strings.Fields(value), " ")
	if maxLen > 0 {
		runes := []rune(value)
		if len(runes) > maxLen {
			value = string(runes[:maxLen])
		}
	}
	return value
}
