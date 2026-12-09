package metrics

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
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

const (
	defaultStaticInfoRefreshInterval = 30 * time.Minute
	defaultPublicIPRefreshInterval   = 10 * time.Minute
	gpuSampleRefreshInterval         = 5 * time.Second
	partitionsRefreshInterval        = 10 * time.Second
	remoteDiskRefreshInterval        = 30 * time.Second
)

var (
	defaultPublicIPv4Endpoints = []string{"https://api-ipv4.ip.sb/ip", "https://api64.ipify.org", "https://api.ipify.org", "https://icanhazip.com", "https://ipinfo.io/ip"}
	defaultPublicIPv6Endpoints = []string{"https://api-ipv6.ip.sb/ip", "https://api64.ipify.org", "https://icanhazip.com", "https://6.ipinfo.io/ip"}
	apfsContainerDevicePattern = regexp.MustCompile(`^(/dev/disk\d+)(?:s\d+)+$`)
	lookupNVIDIASMIPath        = func() string {
		if runtime.GOOS == "windows" {
			return findExecutable("nvidia-smi", filepath.Join(os.Getenv("SystemRoot"), "System32", "nvidia-smi.exe"), filepath.Join(os.Getenv("ProgramFiles"), "NVIDIA Corporation", "NVSMI", "nvidia-smi.exe"))
		}
		return findExecutable("nvidia-smi", pick(runtime.GOOS == "linux", "/usr/bin/nvidia-smi", ""))
	}
	archAliases              = map[string]string{"x86_64": "amd64", "x64": "amd64", "i386": "386", "i686": "386", "x86": "386", "aarch64": "arm64", "armv7l": "arm", "armv6l": "arm"}
	winArchMap               = map[string]string{"ARM64": "arm64", "AMD64": "amd64", "X86": "386"}
	skipMountPrefixes        = []string{"/proc", "/sys", "/dev", "/run", "/run/user", "/run/credentials", "/var/run", "/etc", "/snap", "/var/snap", "/var/lib/docker", "/var/lib/containerd", "/var/lib/containers", "/var/lib/kubelet", "/var/lib/flatpak", "/Library/Developer/CoreSimulator", "/System/Volumes", "/private/var/run", "/Volumes/.timemachine", "/Volumes/com.apple.TimeMachine", "/Volumes/com.apple.TimeMachine.localsnapshots"}
	skipFilesystems          = makeStringSet("proc procfs linprocfs sysfs linsysfs tmpfs devtmpfs devfs squashfs erofs cramfs overlay overlayfs unionfs aufs ramfs autofs autofs4 securityfs selinuxfs efivarfs pstore hugetlbfs configfs cgroup cgroup2 devpts mqueue debugfs tracefs fusectl binfmt_misc rpc_pipefs nsfs bpf lxcfs nfs nfs4 cifs smbfs smb smb2 smb3 fuse macfuse osxfuse fuse-t rclone webdav davfs 9p virtiofs afs ceph cephfs glusterfs lustre gfs gfs2 ocfs2 beegfs sshfs fdescfs devicefs nullfs iso9660 udf cdfs vboxsf vmhgfs prl_fs")
	indexedVirtualPrefixes   = strings.Fields("nan gif stf sit gre gretap ip6tnl ip6gre tunl anpi ap xhc vhc ipsec enc pflog pfsync ppp")
	virtualInterfacePrefixes = []string{"loopback", "docker", "veth", "br-", "virbr", "vmnet", "vmenet", "vnet", "utun", "tun", "tap", "wg", "wireguard", "wintun", "tailscale", "zt", "zerotier", "vboxnet", "ham", "bridge", "awdl", "llw", "cni", "flannel", "cali", "cilium", "podman", "kube-ipvs", "weave", "vxlan", "genev", "ovs-system", "ovs-", "fwbr", "fwpr", "fwln", "macvtap", "ipvtap", "lxcbr", "lxdbr", "incusbr", "dummy", "ifb", "vethernet", "vmware network adapter", "virtualbox host-only", "npcap loopback", "tap-windows", "local area connection*", "本地连接*", "isatap", "teredo", "6to4", "pktap", "iptap", "mihomo", "singbox", "sb-tun", "clash", "netbird", "nebula"}
)

type (
	gpuSampler   func(path string, includeStatic bool) ([]GPUInfo, error)
	publicIPInfo struct {
		IPv4, IPv6 string
		checkedAt  time.Time
	}
	collectorStaticInfo struct {
		CPUModel, Arch, OS, DiskType, Virtualization string
		Cores                                        int
	}
	ttlCache[T any] struct {
		val T
		at  time.Time
	}
	filesystemUsage struct {
		Total, Used, Free uint64
		UsedPercent       float64
		Fstype            string
	}
	hostMount struct {
		Device, Mountpoint, Fstype, MajorMinor string
		ReadOnly                               bool
	}
	mountCandidate struct {
		Device, Mountpoint, Fstype, MajorMinor, StatPath string
		ReadOnly                                         bool
	}
	Collector struct {
		nodeID, nodeName, hostRoot, hostHostnameFallback                                                 string
		netIfaces, sourceWarningsShown, windowsPhysDriveKeys                                             map[string]struct{}
		prevPerNet                                                                                       map[string]gnet.IOCountersStat
		monotonicSent, monotonicRecv, bootTime, partitionsPhysKeysGen, remoteDiskGen, windowsPhysKeysGen uint64
		hostProcs                                                                                        int
		netInitialized, bootTimeOK, publicIPRefreshRunning, gpuSampleStatic, gpuSampleOK, gpuRefreshing  bool
		gpuPendingStatic, winGPUChecked, remoteDiskRefreshing, diskDetailsCollectedOnce                  bool
		windowsPhysInventoryAuthoritative, staticInfoInitialized                                         bool
		prevDisk                                                                                         *disk.IOCountersStat
		prevTime, gpuSampleAt, winGPUAdaptersAt, winGPUDynamicAt, hostIdentityAt                         time.Time
		partitionsCachedAt, remoteDiskAt, mountpointDirCacheAt, prevPerDiskIOTime, staticInfoUpdatedAt   time.Time
		connCountsCache                                                                                  ttlCache[[2]int]
		netFilterCache                                                                                   ttlCache[map[string]struct{}]
		netSpeedCache                                                                                    ttlCache[float64]
		hostHostnameCache                                                                                ttlCache[string]
		hostMountsCache                                                                                  ttlCache[[]hostMount]
		nvidiaSMICache                                                                                   ttlCache[string]
		gpuMu, sourceWarningsMu, publicIPsMu, diskIOMu                                                   sync.Mutex
		remoteDiskMu, staticInfoMu                                                                       sync.RWMutex
		gpuSample                                                                                        []GPUInfo
		winGPUAdapters                                                                                   []windowsGPUStaticAdapter
		winGPUDynamic                                                                                    map[int]*windowsGPUDynamicAgg
		partitionsCache                                                                                  []disk.PartitionStat
		remoteDiskCache                                                                                  []DiskPartition
		remoteDiskDevices                                                                                []DiskDevice
		publicIPs                                                                                        publicIPInfo
		publicIPRefreshInterval, staticInfoRefreshInterval                                               time.Duration
		publicIPLookup                                                                                   func(context.Context, bool) (string, error)
		blockPartitionAttr, mountpointIsDir                                                              map[string]bool
		blockDeviceTotal                                                                                 map[string]uint64
		prevPerDiskIO                                                                                    map[string]disk.IOCountersStat
		perDiskRates                                                                                     map[string][2]float64
		staticInfo                                                                                       collectorStaticInfo
	}
)

func (tc *ttlCache[T]) expired(now time.Time, ttl time.Duration) bool {
	return tc.at.IsZero() || now.Sub(tc.at) >= ttl
}
func (tc *ttlCache[T]) get(now time.Time, ttl time.Duration, load func() T) T {
	if tc.expired(now, ttl) {
		tc.val, tc.at = load(), now
	}
	return tc.val
}
func pick[T any](cond bool, a, b T) T {
	if cond {
		return a
	}
	return b
}
func hasKey[K comparable, V any](m map[K]V, k K) bool {
	_, ok := m[k]
	return ok
}
func markSeen[K comparable](m map[K]struct{}, k K) bool {
	if hasKey(m, k) {
		return false
	}
	m[k] = struct{}{}
	return true
}
func clonePtr[T any](p *T) *T {
	if p == nil {
		return nil
	}
	return new(*p)
}
func trimLower(s string) string { return strings.ToLower(strings.TrimSpace(s)) }
func readTrimmed(path string, maxBytes int64) string {
	return strings.TrimSpace(readSmallTextFile(path, maxBytes))
}
func anyContains(s string, subs ...string) bool {
	return slices.ContainsFunc(subs, func(sub string) bool { return strings.Contains(s, sub) })
}
func anyPrefix(s string, ps ...string) bool {
	return slices.ContainsFunc(ps, func(p string) bool { return strings.HasPrefix(s, p) })
}
func finiteNonNegative(v float64) float64 {
	return pick(math.IsNaN(v) || math.IsInf(v, 0) || v < 0, 0, v)
}
func clampPercent(v float64) float64 { return min(finiteNonNegative(v), 100) }
func findExecutable(name string, fallbacks ...string) string {
	if path, err := exec.LookPath(name); err == nil && strings.TrimSpace(path) != "" {
		return path
	}
	for _, c := range fallbacks {
		if info, err := os.Stat(c); c != "" && err == nil && !info.IsDir() {
			return c
		}
	}
	return ""
}
func readDirNames(dir string) []string {
	entries, _ := os.ReadDir(dir)
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		if n := strings.TrimSpace(e.Name()); n != "" {
			out = append(out, n)
		}
	}
	return out
}
func scanReaderLines(r io.Reader, fn func(string)) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 16*1024), 1024*1024)
	for sc.Scan() {
		fn(sc.Text())
	}
	return sc.Err()
}
func scanFileLines(path string, fn func(string)) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return scanReaderLines(f, fn)
}
func runBounded[T, R any](ctx context.Context, items []T, maxWorkers int, fn func(context.Context, T) (R, bool)) []R {
	if len(items) == 0 {
		return nil
	}
	ctx = cmp.Or(ctx, context.Background())
	results, valid, sem := make([]R, len(items)), make([]bool, len(items)), make(chan struct{}, min(len(items), max(maxWorkers, 1)))
	var wg sync.WaitGroup
	for i, item := range items {
		if ctx.Err() != nil {
			break
		}
		wg.Go(func() {
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
				results[i], valid[i] = fn(ctx, item)
			case <-ctx.Done():
			}
		})
	}
	wg.Wait()
	out := make([]R, 0, len(items))
	for i, ok := range valid {
		if ok {
			out = append(out, results[i])
		}
	}
	return out
}
func sanitizeFloatPtrInPlace(p *float64, fn func(float64) float64) *float64 {
	if p != nil {
		if v := fn(*p); v != *p {
			return new(v)
		}
	}
	return p
}
func cleanCompactText(raw string, maxLen int) string {
	if raw == "" {
		return ""
	}
	clean := raw[0] != ' ' && raw[len(raw)-1] != ' '
	for i, prevSpace := 0, false; clean && i < len(raw); i++ {
		b := raw[i]
		clean, prevSpace = b >= 0x20 && b < 0x7f && !(b == ' ' && prevSpace), b == ' '
	}
	if clean {
		if maxLen > 0 && len(raw) > maxLen {
			return raw[:maxLen]
		}
		return raw
	}
	value := strings.Join(strings.Fields(strings.TrimSpace(raw)), " ")
	if runes := []rune(value); maxLen > 0 && len(runes) > maxLen {
		return string(runes[:maxLen])
	}
	return value
}
func readLinkBase(path string) string {
	if target, err := os.Readlink(path); err == nil {
		return filepath.Base(target)
	}
	return ""
}
func NewCollector(nodeID, nodeName, hostRoot string, netIfaces []string) *Collector {
	filter := make(map[string]struct{})
	for _, iface := range netIfaces {
		if name := normalizeInterfaceName(iface); name != "" && !isLoopbackInterface(name) {
			filter[name] = struct{}{}
		}
	}
	if hostRoot = strings.TrimSpace(hostRoot); hostRoot != "" && !isDir(filepath.Join(hostRoot, "proc")) && !isDir(filepath.Join(hostRoot, "sys")) {
		hostRoot = ""
	}
	c := &Collector{
		nodeID: nodeID, nodeName: nodeName, hostRoot: hostRoot, netIfaces: filter,
		publicIPRefreshInterval: defaultPublicIPRefreshInterval, staticInfoRefreshInterval: defaultStaticInfoRefreshInterval,
		publicIPLookup:     func(ctx context.Context, ipv6 bool) (string, error) { return lookupPublicIP(ctx, ipv6, 2*time.Second) },
		blockPartitionAttr: make(map[string]bool), blockDeviceTotal: make(map[string]uint64), mountpointIsDir: make(map[string]bool),
	}
	_, _ = cpu.Percent(0, false)
	return c
}
func (c *Collector) Collect() NodeStats {
	now := time.Now()
	usage := 0.0
	if p, err := cpu.Percent(0, false); err != nil {
		c.warnOnce("cpu.Percent", err)
	} else if len(p) > 0 {
		usage = p[0]
	}
	loadAvg, err := load.Avg()
	c.warnOnce("load.Avg", err)
	memStat, err := mem.VirtualMemory()
	c.warnOnce("mem.VirtualMemory", err)
	loadAvg, memStat = cmp.Or(loadAvg, &load.AvgStat{}), cmp.Or(memStat, &mem.VirtualMemoryStat{})
	var partitions []disk.PartitionStat
	physDriveKeys, _, physDriveKeysGen := c.snapshotWindowsPhysDriveState()
	if strings.TrimSpace(c.hostRoot) == "" {
		if c.partitionsCachedAt.IsZero() || now.Sub(c.partitionsCachedAt) >= partitionsRefreshInterval || physDriveKeysGen != c.partitionsPhysKeysGen {
			list, err := listLocalPartitions(physDriveKeys)
			c.warnOnce("disk.Partitions", err)
			if err == nil || len(list) > 0 {
				c.partitionsCache, c.partitionsCachedAt, c.partitionsPhysKeysGen = list, now, physDriveKeysGen
			}
		}
		partitions = c.partitionsCache
	}
	staticRefreshed, diskUsage := c.refreshStaticInfoAt(now, partitions), c.collectDiskUsage(now, partitions)
	diskCounters, err := readLocalDiskIOCounters(physDriveKeys)
	c.warnOnce("disk.IOCounters", err)
	var diskRead, diskWrite uint64
	if len(diskCounters) == 0 && c.prevDisk != nil {
		diskRead, diskWrite = c.prevDisk.ReadBytes, c.prevDisk.WriteBytes
	} else {
		diskRead, diskWrite = sumDiskIOBytesWithCache(diskCounters, c.hostRoot, c.blockPartitionAttr, func(name string) []string {
			if runtime.GOOS != "linux" || strings.TrimSpace(name) == "" {
				return nil
			}
			return readDirNames(hostSysPath(c.hostRoot, "class", "block", strings.TrimSpace(name), "slaves"))
		})
	}
	c.recordPerDiskIORates(now, diskCounters)
	var netCounters []gnet.IOCountersStat
	if root := strings.TrimSpace(c.hostRoot); root != "" {
		netCounters, err = gnet.IOCountersByFile(true, filepath.Join(root, "proc", "1", "net", "dev"))
	}
	if len(netCounters) == 0 {
		netCounters, err = gnet.IOCounters(true)
	}
	c.warnOnce("net.IOCounters", err)
	netFilter := c.resolveNetFilterAt(now, netCounters)
	netSent, netRecv, txDelta, rxDelta := c.accumulateNetCounters(netCounters, err, netFilter)
	hostname, uptime, processCount := c.sampleHostIdentityAt(now)
	if c.hostRoot != "" {
		hostname = cmp.Or(c.hostHostnameCache.get(now, 60*time.Second, func() string { return readTrimmed(filepath.Join(c.hostRoot, "etc", "hostname"), 512) }), hostname)
	}
	if c.connCountsCache.expired(now, 5*time.Second) {
		if tcp, udp, ok := readConnectionCounts(c.hostRoot); ok {
			c.connCountsCache.val = [2]int{tcp, udp}
		}
		c.connCountsCache.at = now
	}
	netSpeedMbps, publicIPs := c.netSpeedCache.get(now, 10*time.Second, func() float64 { return collectNetSpeedMbps(c.hostRoot, netFilter, netCounters) }), c.currentPublicIPs(now)
	gpuStats, gpuSampled := c.collectGPUStatsAt(now, staticRefreshed, nil)
	c.staticInfoMu.RLock()
	staticSnap, staticUpdatedAt := c.staticInfo, c.staticInfoUpdatedAt
	c.staticInfoMu.RUnlock()
	stats := NodeStats{
		NodeID: c.nodeID, NodeName: c.nodeName, Hostname: hostname, PublicIPv4: publicIPs.IPv4, PublicIPv6: publicIPs.IPv6,
		OS: staticSnap.OS, Arch: staticSnap.Arch, Virtualization: staticSnap.Virtualization, StaticInfo: staticRefreshed, StaticUpdatedAt: staticUpdatedAt.Unix(),
		UptimeSec: uptime, Timestamp: now.Unix(), NetSpeedMbps: netSpeedMbps,
		CPU: CPUInfo{usage, loadAvg.Load1, loadAvg.Load5, loadAvg.Load15, staticSnap.CPUModel, staticSnap.Cores}, Memory: MemInfo{memStat.Total, memStat.Used, memStat.Free, memStat.UsedPercent},
		Disk: diskUsage, DiskType: staticSnap.DiskType, DiskIO: DiskIO{ReadBytes: diskRead, WriteBytes: diskWrite}, Network: NetworkIO{BytesSent: netSent, BytesRecv: netRecv},
		ProcessCount: processCount, TCPConns: c.connCountsCache.val[0], UDPConns: c.connCountsCache.val[1], GPU: gpuStats, GPUCollected: gpuSampled,
	}
	if delta := now.Sub(c.prevTime).Seconds(); !c.prevTime.IsZero() && delta > 0 {
		stats.Network.TxBytesPerSec, stats.Network.RxBytesPerSec = float64(txDelta)/delta, float64(rxDelta)/delta
		if c.prevDisk != nil {
			stats.DiskIO.ReadBytesPerSec, stats.DiskIO.WriteBytesPerSec = float64(diffUint64(diskRead, c.prevDisk.ReadBytes))/delta, float64(diffUint64(diskWrite, c.prevDisk.WriteBytes))/delta
		}
	}
	c.prevTime, c.prevDisk = now, &disk.IOCountersStat{ReadBytes: diskRead, WriteBytes: diskWrite}
	SanitizeNodeStats(&stats)
	return stats
}
func SanitizeNodeStats(stats *NodeStats) {
	if stats == nil {
		return
	}
	stats.NetSpeedMbps, stats.CPU.UsagePercent, stats.Memory.UsedPercent = finiteNonNegative(stats.NetSpeedMbps), clampPercent(stats.CPU.UsagePercent), clampPercent(stats.Memory.UsedPercent)
	stats.CPU.Load1, stats.CPU.Load5, stats.CPU.Load15 = finiteNonNegative(stats.CPU.Load1), finiteNonNegative(stats.CPU.Load5), finiteNonNegative(stats.CPU.Load15)
	stats.DiskIO.ReadBytesPerSec, stats.DiskIO.WriteBytesPerSec, stats.Network.TxBytesPerSec, stats.Network.RxBytesPerSec = finiteNonNegative(stats.DiskIO.ReadBytesPerSec), finiteNonNegative(stats.DiskIO.WriteBytesPerSec), finiteNonNegative(stats.Network.TxBytesPerSec), finiteNonNegative(stats.Network.RxBytesPerSec)
	for i := range stats.Disk {
		stats.Disk[i].UsedPercent = clampPercent(stats.Disk[i].UsedPercent)
	}
	sanitizeDiskDevices(&stats.DiskDetails)
	for i := range stats.GPU {
		g := &stats.GPU[i]
		g.UtilizationPercent, g.MemoryUsedPercent, g.TemperatureC, g.PowerW = clampPercent(g.UtilizationPercent), clampPercent(g.MemoryUsedPercent), finiteNonNegative(g.TemperatureC), finiteNonNegative(g.PowerW)
		g.Engine3DPercent, g.EngineCopyPercent, g.EngineVideoEncodePercent, g.EngineVideoDecodePercent = sanitizeFloatPtrInPlace(g.Engine3DPercent, clampPercent), sanitizeFloatPtrInPlace(g.EngineCopyPercent, clampPercent), sanitizeFloatPtrInPlace(g.EngineVideoEncodePercent, clampPercent), sanitizeFloatPtrInPlace(g.EngineVideoDecodePercent, clampPercent)
	}
	for i := range stats.NetworkTests {
		stats.NetworkTests[i].PacketLoss, stats.NetworkTests[i].LatencyMs = clampPercent(stats.NetworkTests[i].PacketLoss), sanitizeFloatPtrInPlace(stats.NetworkTests[i].LatencyMs, finiteNonNegative)
	}
}
func (c *Collector) sampleHostIdentityAt(now time.Time) (string, uint64, int) {
	refresh := c.hostProcs <= 0 || c.hostIdentityAt.IsZero() || now.Sub(c.hostIdentityAt) >= 30*time.Second
	if !c.bootTimeOK || refresh {
		if bt, err := host.BootTime(); err == nil && bt > 0 {
			if !c.bootTimeOK || diffUint64(bt, c.bootTime)+diffUint64(c.bootTime, bt) >= 3 {
				c.bootTime, c.bootTimeOK = bt, true
			}
		} else if !c.bootTimeOK {
			c.warnOnce("host.BootTime", err)
		}
	}
	if refresh {
		if info, err := host.Info(); err == nil && info != nil {
			c.hostProcs, c.hostHostnameFallback, c.hostIdentityAt = int(info.Procs), info.Hostname, now
		} else {
			c.warnOnce("host.Info", err)
		}
	}
	return c.hostHostnameFallback, pick(c.bootTimeOK && now.Unix() > int64(c.bootTime), uint64(max(now.Unix()-int64(c.bootTime), 0)), 0), c.hostProcs
}
func (c *Collector) ForceStaticRefresh() {
	if c != nil {
		c.staticInfoMu.Lock()
		c.staticInfoInitialized = false
		c.staticInfoMu.Unlock()
		c.gpuMu.Lock()
		c.gpuSampleStatic, c.gpuPendingStatic = false, true
		c.gpuMu.Unlock()
	}
}
func (c *Collector) refreshStaticInfoAt(now time.Time, partitions []disk.PartitionStat) bool {
	c.staticInfoMu.RLock()
	init, updatedAt, prevDiskType := c.staticInfoInitialized, c.staticInfoUpdatedAt, c.staticInfo.DiskType
	c.staticInfoMu.RUnlock()
	if init && now.Sub(updatedAt) < cmp.Or(c.staticInfoRefreshInterval, defaultStaticInfoRefreshInterval) {
		return false
	}
	if partitions == nil && strings.TrimSpace(c.hostRoot) == "" && runtime.GOOS != "windows" {
		var err error
		partitions, err = listLocalPartitions(nil)
		c.warnOnce("disk.Partitions", err)
	}
	next := collectorStaticInfo{Arch: detectArch(), DiskType: cmp.Or(detectDiskType(partitions, c.hostRoot), prevDiskType)}
	next.CPUModel, next.Cores = readHostCPUInfo(c.hostRoot)
	if next.CPUModel == "" {
		if infos, _ := cpu.Info(); len(infos) > 0 {
			next.CPUModel = strings.TrimSpace(infos[0].ModelName)
		}
	}
	if next.Cores <= 0 {
		if n, err := cpu.Counts(true); err == nil && n > 0 {
			next.Cores = n
		}
	}
	hostInfo, _ := host.Info()
	if hostInfo != nil {
		next.OS, next.Arch = normalizeOSLabel(hostInfo.Platform, hostInfo.PlatformVersion), cmp.Or(normalizeArch(hostInfo.KernelArch), next.Arch)
	}
	next.Virtualization = detectVirtualization(c.hostRoot, hostInfo)
	if hostOS := readHostOSRelease(c.hostRoot); hostOS != "" {
		next.OS = normalizeOSLabel(hostOS, "")
	}
	c.staticInfoMu.Lock()
	next.DiskType = cmp.Or(next.DiskType, c.staticInfo.DiskType)
	c.staticInfo, c.staticInfoInitialized, c.staticInfoUpdatedAt = next, true, now
	c.staticInfoMu.Unlock()
	return true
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
	if markSeen(c.sourceWarningsShown, source) {
		log.Printf("指标源 %s 采集失败: %v", source, err)
	}
}
func (c *Collector) currentPublicIPs(now time.Time) publicIPInfo {
	c.publicIPsMu.Lock()
	defer c.publicIPsMu.Unlock()
	interval := cmp.Or(c.publicIPRefreshInterval, defaultPublicIPRefreshInterval)
	if c.publicIPs.IPv4 == "" && c.publicIPs.IPv6 == "" {
		interval = min(interval, time.Minute)
	}
	if !c.publicIPs.checkedAt.IsZero() && now.Sub(c.publicIPs.checkedAt) < interval {
		return c.publicIPs
	}
	if c.publicIPLookup == nil {
		c.publicIPs.checkedAt = now
	} else if !c.publicIPRefreshRunning {
		c.publicIPRefreshRunning = true
		go c.refreshPublicIPs()
	}
	return c.publicIPs
}
func (c *Collector) refreshPublicIPs() {
	defer func() {
		c.publicIPsMu.Lock()
		c.publicIPRefreshRunning = false
		c.publicIPsMu.Unlock()
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second*time.Duration(max(len(defaultPublicIPv4Endpoints), len(defaultPublicIPv6Endpoints))))
	defer cancel()
	var wg sync.WaitGroup
	next := publicIPInfo{checkedAt: time.Now()}
	for i, dst := range [2]*string{&next.IPv4, &next.IPv6} {
		v6 := i == 1
		wg.Go(func() {
			if raw, err := c.publicIPLookup(ctx, v6); err != nil {
				c.warnOnce(pick(v6, "publicIP.ipv6", "publicIP.ipv4"), err)
			} else {
				*dst = normalizePublicIP(v6, raw)
			}
		})
	}
	wg.Wait()
	c.publicIPsMu.Lock()
	next.IPv4, next.IPv6 = cmp.Or(next.IPv4, c.publicIPs.IPv4), cmp.Or(next.IPv6, c.publicIPs.IPv6)
	c.publicIPs = next
	c.publicIPsMu.Unlock()
}
func lookupPublicIP(ctx context.Context, ipv6 bool, timeout time.Duration) (string, error) {
	endpoints, network, dialer := pick(ipv6, defaultPublicIPv6Endpoints, defaultPublicIPv4Endpoints), pick(ipv6, "tcp6", "tcp4"), &net.Dialer{Timeout: timeout}
	tr := &http.Transport{
		Proxy: http.ProxyFromEnvironment, DisableKeepAlives: true, TLSHandshakeTimeout: timeout, ResponseHeaderTimeout: timeout,
		DialContext: func(c context.Context, _, addr string) (net.Conn, error) { return dialer.DialContext(c, network, addr) },
	}
	defer tr.CloseIdleConnections()
	client, ctx := &http.Client{Timeout: timeout, Transport: tr}, cmp.Or(ctx, context.Background())
	var lastErr error
	for _, ep := range endpoints {
		reqCtx, cancel := context.WithTimeout(ctx, timeout)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, ep, nil)
		if err != nil {
			cancel()
			continue
		}
		req.Header.Set("User-Agent", "CyberMonitor-Agent")
		resp, err := client.Do(req)
		if err != nil {
			cancel()
			lastErr = err
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 512))
		resp.Body.Close()
		cancel()
		if readErr != nil || resp.StatusCode >= http.StatusMultipleChoices {
			lastErr = cmp.Or(readErr, fmt.Errorf("endpoint %s: HTTP %d", ep, resp.StatusCode))
			continue
		}
		var payload struct{ IP string }
		_ = json.Unmarshal(body, &payload)
		if ip := cmp.Or(normalizePublicIP(ipv6, string(body)), normalizePublicIP(ipv6, payload.IP)); ip != "" {
			return ip, nil
		}
		lastErr = fmt.Errorf("endpoint %s: 响应无法解析为公网 IP", ep)
	}
	return "", lastErr
}
func normalizePublicIP(ipv6 bool, raw string) string {
	if addr, err := netip.ParseAddr(strings.TrimSpace(raw)); err == nil && ((!ipv6 && addr.Is4()) || (ipv6 && addr.Is6() && !addr.Is4In6())) {
		return addr.String()
	}
	return ""
}
func diffUint64(cur, prev uint64) uint64     { return pick(cur >= prev, cur-prev, 0) }
func saturatingAddUint64(a, b uint64) uint64 { return pick(math.MaxUint64-a < b, math.MaxUint64, a+b) }
func interfaceCounterDelta(cur, prev uint64) uint64 {
	if cur >= prev {
		return cur - prev
	}
	return pick(prev >= uint64(3)<<30 && prev <= math.MaxUint32 && cur < uint64(1)<<30, (uint64(math.MaxUint32)+1-prev)+cur, 0)
}
func (c *Collector) accumulateNetCounters(netCounters []gnet.IOCountersStat, readErr error, netFilter map[string]struct{}) (sentTotal, recvTotal, txDelta, rxDelta uint64) {
	if readErr != nil || len(netCounters) == 0 {
		return pick(c.netInitialized, c.monotonicSent, 0), pick(c.netInitialized, c.monotonicRecv, 0), 0, 0
	}
	curPerNet := make(map[string]gnet.IOCountersStat, len(netCounters))
	for _, s := range netCounters {
		if name := normalizeInterfaceName(s.Name); name != "" && shouldCollectInterface(s.Name, netFilter) {
			ex := curPerNet[name]
			curPerNet[name] = gnet.IOCountersStat{Name: name, BytesSent: saturatingAddUint64(ex.BytesSent, s.BytesSent), BytesRecv: saturatingAddUint64(ex.BytesRecv, s.BytesRecv)}
		}
	}
	if !c.netInitialized {
		for _, cur := range curPerNet {
			c.monotonicSent, c.monotonicRecv = saturatingAddUint64(c.monotonicSent, cur.BytesSent), saturatingAddUint64(c.monotonicRecv, cur.BytesRecv)
		}
		c.prevPerNet, c.netInitialized = curPerNet, true
		return c.monotonicSent, c.monotonicRecv, 0, 0
	}
	for name, cur := range curPerNet {
		if prev, ok := c.prevPerNet[name]; ok {
			txDelta, rxDelta = saturatingAddUint64(txDelta, interfaceCounterDelta(cur.BytesSent, prev.BytesSent)), saturatingAddUint64(rxDelta, interfaceCounterDelta(cur.BytesRecv, prev.BytesRecv))
		}
	}
	c.monotonicSent, c.monotonicRecv, c.prevPerNet = saturatingAddUint64(c.monotonicSent, txDelta), saturatingAddUint64(c.monotonicRecv, rxDelta), curPerNet
	return c.monotonicSent, c.monotonicRecv, txDelta, rxDelta
}
func sumNetCounters(stats []gnet.IOCountersStat, filter map[string]struct{}) (total gnet.IOCountersStat) {
	for _, s := range stats {
		if shouldCollectInterface(s.Name, filter) {
			total.BytesSent, total.BytesRecv = total.BytesSent+s.BytesSent, total.BytesRecv+s.BytesRecv
		}
	}
	return total
}
func isIndexedInterfaceName(lower, prefix string) bool {
	rest, ok := strings.CutPrefix(lower, prefix)
	return ok && len(rest) > 0 && leadingDigits(rest) == len(rest)
}
func canonicalInterfaceName(name string) string {
	before, _, _ := strings.Cut(strings.TrimSpace(name), "@")
	return before
}
func normalizeInterfaceName(name string) string { return strings.ToLower(canonicalInterfaceName(name)) }
func isLoopbackInterface(name string) bool {
	l := normalizeInterfaceName(name)
	return l == "lo" || isIndexedInterfaceName(l, "lo") || anyPrefix(l, "loopback", "npcap loopback")
}
func isVirtualInterface(name string) bool {
	l := normalizeInterfaceName(name)
	return isLoopbackInterface(l) || l == "meta" || slices.ContainsFunc(indexedVirtualPrefixes, func(p string) bool { return isIndexedInterfaceName(l, p) }) || anyPrefix(l, virtualInterfacePrefixes...)
}
func shouldCollectInterface(name string, filter map[string]struct{}) bool {
	norm := normalizeInterfaceName(name)
	return norm != "" && !isLoopbackInterface(norm) && pick(len(filter) > 0, hasKey(filter, norm), !isVirtualInterface(norm))
}
func (c *Collector) resolveNetFilterAt(now time.Time, netCounters []gnet.IOCountersStat) map[string]struct{} {
	if len(c.netIfaces) > 0 {
		return c.netIfaces
	}
	if !c.netFilterCache.expired(now, 10*time.Second) || len(netCounters) == 0 {
		return c.netFilterCache.val
	}
	var ifindexMap map[int]string
	readMaster := func(name string) string {
		if base := c.linuxNetBase(name); base != "" {
			return readLinkBase(filepath.Join(base, "master"))
		}
		return ""
	}
	readLower := func(name string) string {
		base := c.linuxNetBase(name)
		if base == "" {
			return ""
		}
		iflink, e1 := readSysfsInt(filepath.Join(base, "iflink"))
		ifindex, e2 := readSysfsInt(filepath.Join(base, "ifindex"))
		if e1 == nil && e2 == nil {
			if iflink == ifindex {
				return ""
			}
			if ifindexMap == nil {
				dir := hostSysPath(c.hostRoot, "class", "net")
				ifindexMap = make(map[int]string)
				for _, n := range readDirNames(dir) {
					if raw, err := readSysfsInt(filepath.Join(dir, n, "ifindex")); err == nil {
						ifindexMap[raw] = n
					}
				}
			}
			if parent := ifindexMap[iflink]; parent != "" {
				return parent
			}
		}
		for _, n := range readDirNames(base) {
			if target := readLinkBase(filepath.Join(base, n)); strings.HasPrefix(n, "lower_") && target != "" {
				return target
			}
		}
		return ""
	}
	c.netFilterCache.val, c.netFilterCache.at = buildDefaultInterfaceFilterWithExclude(netCounters, readMaster, c.isAggregatingMaster, readLower, c.shouldExcludeLinuxInterface), now
	return c.netFilterCache.val
}
func buildDefaultInterfaceFilter(stats []gnet.IOCountersStat, readMaster func(string) string, isAggMaster func(string) bool, readLower func(string) string) map[string]struct{} {
	return buildDefaultInterfaceFilterWithExclude(stats, readMaster, isAggMaster, readLower, nil)
}
func buildDefaultInterfaceFilterWithExclude(stats []gnet.IOCountersStat, readMaster func(string) string, isAggMaster func(string) bool, readLower func(string) string, shouldExclude func(string, map[string]struct{}) bool) map[string]struct{} {
	if len(stats) == 0 {
		return nil
	}
	known, resolved := make(map[string]struct{}, len(stats)), make(map[string]struct{}, len(stats))
	for _, s := range stats {
		if n := normalizeInterfaceName(s.Name); n != "" {
			known[n] = struct{}{}
		}
	}
	for _, s := range stats {
		n := normalizeInterfaceName(s.Name)
		if n == "" || isVirtualInterface(n) || (shouldExclude != nil && shouldExclude(s.Name, known)) || (readLower != nil && hasKey(known, normalizeInterfaceName(readLower(s.Name)))) {
			continue
		}
		if readMaster != nil {
			if m := normalizeInterfaceName(readMaster(s.Name)); m != "" && !isVirtualInterface(m) && (shouldExclude == nil || !shouldExclude(m, known)) && hasKey(known, m) && isAggMaster != nil && isAggMaster(m) {
				continue
			}
		}
		resolved[n] = struct{}{}
	}
	return pick(len(resolved) == 0, map[string]struct{}(nil), resolved)
}
func hostSysPath(hostRoot string, rel ...string) string {
	return filepath.Join(append([]string{cmp.Or(strings.TrimSpace(hostRoot), "/"), "sys"}, rel...)...)
}
func (c *Collector) linuxNetBase(name string) string {
	if (runtime.GOOS != "linux" && strings.TrimSpace(c.hostRoot) == "") || canonicalInterfaceName(name) == "" {
		return ""
	}
	return hostSysPath(c.hostRoot, "class", "net", canonicalInterfaceName(name))
}
func (c *Collector) isAggregatingMaster(master string) bool {
	base := c.linuxNetBase(master)
	if base == "" {
		return false
	}
	dt := readSysfsUeventKey(filepath.Join(base, "uevent"), "DEVTYPE=")
	return isDir(filepath.Join(base, "bonding")) || isDir(filepath.Join(base, "team")) || dt == "team" || dt == "bond"
}
func (c *Collector) classifyLinuxKernelVirt(name string) (alwaysVirt, isVenet bool) {
	base := c.linuxNetBase(name)
	if base == "" {
		return canonicalInterfaceName(name) == "", false
	}
	if t, err := readSysfsInt(filepath.Join(base, "type")); err == nil {
		if slices.Contains([]int{772, 512, 768, 769, 776, 778, 823}, t) {
			return true, false
		}
		if t == 65534 {
			venet := strings.HasPrefix(normalizeInterfaceName(name), "venet")
			return !venet, venet
		}
	}
	dt := readSysfsUeventKey(filepath.Join(base, "uevent"), "DEVTYPE=")
	return pathExists(filepath.Join(base, "tun_flags")) || slices.Contains([]string{"wireguard", "vxlan", "geneve", "ppp", "ipip", "sit", "gre", "erspan"}, dt), false
}
func (c *Collector) shouldExcludeLinuxInterface(name string, known map[string]struct{}) bool {
	base := c.linuxNetBase(name)
	if base == "" {
		return false
	}
	hasOtherUplink := func(allowVenet bool) bool {
		selfNorm := normalizeInterfaceName(name)
		for other := range known {
			if norm := normalizeInterfaceName(other); norm != "" && norm != selfNorm && !isVirtualInterface(norm) {
				if av, iv := c.classifyLinuxKernelVirt(other); !av && (!iv || allowVenet) && !isDir(filepath.Join(c.linuxNetBase(other), "bridge")) {
					return true
				}
			}
		}
		return false
	}
	alwaysVirt, isVenet := c.classifyLinuxKernelVirt(name)
	return alwaysVirt || (isVenet && hasOtherUplink(false)) || (isDir(filepath.Join(base, "bridge")) && hasOtherUplink(true))
}
func readSysfsUeventKey(path, keyPrefix string) string {
	for line := range strings.SplitSeq(readSmallTextFile(path, 2048), "\n") {
		if val, ok := strings.CutPrefix(strings.TrimSpace(line), keyPrefix); ok {
			return trimLower(val)
		}
	}
	return ""
}
func readSysfsInt(path string) (int, error) { return strconv.Atoi(readTrimmed(path, 128)) }
func collectNetSpeedMbps(hostRoot string, filter map[string]struct{}, netCounters []gnet.IOCountersStat) (maxSpeed float64) {
	if runtime.GOOS != "linux" {
		return 0
	}
	for _, s := range netCounters {
		if s.Name != "" && shouldCollectInterface(s.Name, filter) {
			if v, ok := readSysfsFloat64(hostSysPath(hostRoot, "class", "net", canonicalInterfaceName(s.Name), "speed")); ok && !math.IsNaN(v) && !math.IsInf(v, 0) {
				maxSpeed = max(maxSpeed, v)
			}
		}
	}
	return maxSpeed
}

type (
	procNetKey [5]uint64
	procNetSet struct {
		keys []procNetKey
		cur  uint64
	}
)

var (
	procNetBufPool = sync.Pool{New: func() any { return new(make([]byte, 128*1024)) }}
	procNetSetPool = sync.Pool{New: func() any { return &procNetSet{keys: make([]procNetKey, 512)} }}
	hexLUT         = func() (t [256]byte) {
		for i := range t {
			t[i] = 0xFF
		}
		for i, c := range "0123456789abcdef0123456789ABCDEF" {
			t[c] = byte(i & 15)
		}
		return t
	}()
)

func procNetHash(k procNetKey) uint64 {
	h := (k[1] ^ k[3]*0x9e3779b97f4a7c15 ^ (k[4]&0xFFFFFFFFFFFF)*0xbf58476d1ce4e5b9 ^ k[0] ^ k[2]) * 0x94d049bb133111eb
	return h ^ (h >> 32)
}
func (s *procNetSet) grow() {
	nk, mask, cur := make([]procNetKey, len(s.keys)*2), uint64(len(s.keys)*2-1), s.cur
	for _, e := range s.keys {
		if e[4]>>48 == cur {
			idx := procNetHash(e) & mask
			for nk[idx][4]>>48 == cur {
				idx = (idx + 1) & mask
			}
			nk[idx] = e
		}
	}
	s.keys = nk
}
func (s *procNetSet) add(k procNetKey, count int) bool {
	if count*3 >= len(s.keys)*2 {
		s.grow()
	}
	cur, keys, mask := s.cur, s.keys, uint64(len(s.keys)-1)
	k[4] |= cur << 48
	for idx := procNetHash(k) & mask; ; idx = (idx + 1) & mask {
		if keys[idx] == k {
			return false
		}
		if keys[idx][4]>>48 != cur {
			keys[idx] = k
			return true
		}
	}
}
func parseHex4(b []byte) (uint64, bool) {
	d0, d1, d2, d3 := hexLUT[b[0]], hexLUT[b[1]], hexLUT[b[2]], hexLUT[b[3]]
	return uint64(d0)<<12 | uint64(d1)<<8 | uint64(d2)<<4 | uint64(d3), (d0|d1|d2|d3)&0x80 == 0
}
func parseHex8(b []byte) (uint64, bool) {
	hi, o1 := parseHex4(b[:4])
	lo, o2 := parseHex4(b[4:8])
	return hi<<16 | lo, o1 && o2
}
func parseIPv4ProcNet(f1, f2, f3 []byte) (procNetKey, bool) {
	if len(f1) != 13 || len(f2) != 13 || len(f3) != 2 || f1[8] != ':' || f2[8] != ':' {
		return procNetKey{}, false
	}
	la, o1 := parseHex8(f1[:8])
	lp, o2 := parseHex4(f1[9:13])
	ra, o3 := parseHex8(f2[:8])
	rp, o4 := parseHex4(f2[9:13])
	s0, s1 := hexLUT[f3[0]], hexLUT[f3[1]]
	return procNetKey{0, la, 0, ra, lp<<24 | rp<<8 | uint64(s0)<<4 | uint64(s1)}, o1 && o2 && o3 && o4 && (s0|s1)&0x80 == 0
}
func hasMoreFields(line []byte, i, need int) bool {
	for ln, more := len(line), 0; i < ln; {
		for i < ln && line[i] <= ' ' {
			i++
		}
		if i >= ln {
			return false
		}
		if more++; more == need {
			return true
		}
		for i < ln && line[i] > ' ' {
			i++
		}
	}
	return false
}
func parseProcNetLine(line []byte) (procNetKey, bool) {
	ln := len(line)
	if ln >= 76 {
		c := 0
		for c < 10 && line[c] != ':' {
			c++
		}
		if c > 0 && c < 10 && c+72 < ln && line[c+1] == ' ' && line[c+10] == ':' && line[c+15] == ' ' &&
			line[c+24] == ':' && line[c+29] == ' ' && line[c+32] == ' ' && line[c+41] == ':' &&
			line[c+50] == ' ' && line[c+53] == ':' && line[c+62] == ' ' && line[c+70] > ' ' && line[c+71] == ' ' && hasMoreFields(line, c+72, 3) {
			j := 0
			for j < c && line[j] <= ' ' {
				j++
			}
			for j < c && line[j] > ' ' {
				j++
			}
			if j == c && line[c-1] > ' ' {
				if key, ok := parseIPv4ProcNet(line[c+2:c+15], line[c+16:c+29], line[c+30:c+32]); ok {
					return key, true
				}
			}
		}
	}
	var fs [4][2]int
	i, fc := 0, 0
	for i < ln && fc < 4 {
		for i < ln && line[i] <= ' ' {
			i++
		}
		if i >= ln {
			break
		}
		start := i
		for i < ln && line[i] > ' ' {
			i++
		}
		fs[fc], fc = [2]int{start, i}, fc+1
	}
	if fc != 4 || !hasMoreFields(line, i, 6) {
		return procNetKey{}, false
	}
	f1, f2, f3 := line[fs[1][0]:fs[1][1]], line[fs[2][0]:fs[2][1]], line[fs[3][0]:fs[3][1]]
	if key, ok := parseIPv4ProcNet(f1, f2, f3); ok {
		return key, true
	}
	if len(f1) == 37 && len(f2) == 37 && len(f3) == 2 && f1[32] == ':' && f2[32] == ':' {
		s0, s1 := hexLUT[f3[0]], hexLUT[f3[1]]
		ok := (s0|s1)&0x80 == 0
		var h [4]uint64
		for idx, b := range [4][]byte{f1[:16], f1[16:32], f2[:16], f2[16:32]} {
			hi, o1 := parseHex8(b[:8])
			lo, o2 := parseHex8(b[8:16])
			h[idx], ok = hi<<32|lo, ok && o1 && o2
		}
		lp, o1 := parseHex4(f1[33:37])
		rp, o2 := parseHex4(f2[33:37])
		if ok && o1 && o2 {
			return procNetKey{h[0], h[1], h[2], h[3], 1<<40 | lp<<24 | rp<<8 | uint64(s0)<<4 | uint64(s1)}, true
		}
	}
	var h1, h2 uint64 = 14695981039346656037, 0xcbf29ce484222325
	for _, s := range [3][]byte{f1, f2, f3} {
		for _, c := range s {
			h1, h2 = (h1^uint64(c))*1099511628211, (h2*131+uint64(c))^(h2>>7)
		}
		h1, h2 = (h1^' ')*1099511628211, (h2*131+' ')^(h2>>7)
	}
	return procNetKey{h1, h2, uint64(len(f1)), uint64(len(f2)), 2<<40 | uint64(len(f3)&0xFFFF)}, true
}
func countProcNetReader(r io.Reader) int {
	bp, hs := procNetBufPool.Get().(*[]byte), procNetSetPool.Get().(*procNetSet)
	buf := *bp
	if hs.cur = (hs.cur + 1) & 0xFFFF; hs.cur == 0 {
		clear(hs.keys)
		hs.cur = 1
	}
	defer func() {
		if cap(buf) <= 1<<20 {
			*bp = buf
			procNetBufPool.Put(bp)
		}
		if len(hs.keys) <= 1<<18 {
			procNetSetPool.Put(hs)
		}
	}()
	firstLine, rem, total := true, 0, 0
	for {
		if rem == len(buf) {
			buf = append(make([]byte, 0, len(buf)*2), buf...)[:len(buf)*2]
		}
		n, err := r.Read(buf[rem:])
		data := buf[:rem+n]
		for len(data) > 0 {
			nl := bytes.IndexByte(data, '\n')
			var line []byte
			if nl >= 0 {
				line, data = data[:nl], data[nl+1:]
			} else if err != nil {
				line, data = data, nil
			} else {
				break
			}
			if firstLine {
				firstLine = false
			} else if k, ok := parseProcNetLine(line); ok && hs.add(k, total) {
				total++
			}
		}
		if rem = copy(buf, data); err != nil {
			break
		}
	}
	return total
}
func sumDiskIOBytesWithCache(counters map[string]disk.IOCountersStat, hostRoot string, partitionAttr map[string]bool, readSlaves func(string) []string) (read, write uint64) {
	for name, stat := range counters {
		if runtime.GOOS == "linux" {
			norm := strings.TrimSpace(name)
			if anyPrefix(norm, "loop", "ram", "zram") {
				continue
			}
			if _, ok := partitionAttr[norm]; !ok {
				partitionAttr[norm] = pathExists(hostSysPath(hostRoot, "class", "block", norm, "partition"))
			}
			if partitionAttr[norm] {
				continue
			}
		}
		i := len(name)
		for i > 0 && name[i-1] >= '0' && name[i-1] <= '9' {
			i--
		}
		var slaves []string
		if readSlaves != nil {
			slaves = readSlaves(name)
		}
		if (i > 0 && i < len(name) && (hasKey(counters, name[:i]) || ((name[i-1] == 'p' || name[i-1] == 's') && hasKey(counters, name[:i-1])))) ||
			(len(slaves) > 0 && !slices.ContainsFunc(slaves, func(s string) bool { return !hasKey(counters, s) })) {
			continue
		}
		read, write = read+stat.ReadBytes, write+stat.WriteBytes
	}
	return read, write
}
func hostMountsToCandidates(mounts []hostMount, hostRoot string) []mountCandidate {
	out := make([]mountCandidate, 0, len(mounts))
	for _, m := range mounts {
		sp := m.Mountpoint
		if hostRoot != "" {
			cleaned := filepath.Clean("/" + strings.TrimSpace(strings.TrimPrefix(m.Mountpoint, "/")))
			sp = pick(cleaned == "/", hostRoot, filepath.Join(hostRoot, strings.TrimPrefix(cleaned, "/")))
		}
		out = append(out, mountCandidate{m.Device, m.Mountpoint, m.Fstype, m.MajorMinor, sp, m.ReadOnly})
	}
	return out
}
func partitionsToCandidates(parts []disk.PartitionStat) []mountCandidate {
	out := make([]mountCandidate, 0, len(parts))
	for _, p := range parts {
		out = append(out, mountCandidate{p.Device, p.Mountpoint, p.Fstype, "", p.Mountpoint, slices.ContainsFunc(p.Opts, func(s string) bool { return strings.TrimSpace(s) == "ro" })})
	}
	return out
}
func (c *Collector) collectDiskUsage(now time.Time, partitions []disk.PartitionStat) []DiskPartition {
	if c.mountpointIsDir == nil || c.blockDeviceTotal == nil || c.mountpointDirCacheAt.IsZero() || now.Sub(c.mountpointDirCacheAt) >= partitionsRefreshInterval {
		c.mountpointIsDir, c.blockDeviceTotal, c.mountpointDirCacheAt = make(map[string]bool), make(map[string]uint64), now
	}
	var local []DiskPartition
	if hostRoot := strings.TrimSpace(c.hostRoot); hostRoot != "" && isDir(hostRoot) {
		if c.hostMountsCache.expired(now, 10*time.Second) {
			if mounts, err := readHostMounts(c.hostRoot); err == nil {
				c.hostMountsCache.val, c.hostMountsCache.at = mounts, now
			}
		}
		if len(c.hostMountsCache.val) > 0 {
			local = collectPartitionUsageCached(hostMountsToCandidates(c.hostMountsCache.val, hostRoot), hostRoot, c.mountpointIsDir, c.blockDeviceTotal)
		}
		if len(local) == 0 {
			if u, err := statFilesystemUsage(hostRoot); err == nil {
				local = []DiskPartition{{"host-root", "/", u.Fstype, u.Total, u.Used, u.Free, u.UsedPercent}}
			}
		}
	} else {
		local = collectPartitionUsageCached(partitionsToCandidates(partitions), c.hostRoot, c.mountpointIsDir, c.blockDeviceTotal)
	}
	return mergeMountedRemotePartitions(local, c.sampleMountedRemotePartitionsAt(now))
}
func partitionDedupeKey(fstype, device, majorMinor, hostRoot string) (string, string, bool) {
	switch trimLower(fstype) {
	case "apfs":
		if m := apfsContainerDevicePattern.FindStringSubmatch(device); m != nil {
			return m[1], m[1], false
		}
	case "zfs":
		if pool, _, _ := strings.Cut(device, "/"); device != "" && !strings.HasPrefix(device, "/") && pool != "" {
			return "zfs:" + pool, "zfs:" + pool, true
		}
	}
	if major, _, ok := strings.Cut(strings.TrimSpace(majorMinor), ":"); ok && major != "" && major != "0" {
		return "devmm:" + strings.TrimSpace(majorMinor), device, false
	}
	if strings.HasPrefix(device, "/dev/") && (runtime.GOOS == "linux" || strings.TrimSpace(hostRoot) != "") {
		if blk := resolveLinuxDeviceToBlockName(device, hostRoot); blk != "" {
			return "devblk:" + blk, device, false
		}
	}
	return device, device, false
}
func collectPartitionUsageCached(candidates []mountCandidate, hostRoot string, mountpointDirCache map[string]bool, blockTotalCache map[string]uint64) []DiskPartition {
	seenMP, seenDev, seenZFS, poolIdx := make(map[string]struct{}), make(map[string]struct{}), make(map[string]struct{}), make(map[string]int)
	out := make([]DiskPartition, 0, len(candidates))
	for _, c := range candidates {
		device, cleanedMP, statPath := strings.TrimSpace(c.Device), filepath.Clean(strings.TrimSpace(c.Mountpoint)), cmp.Or(strings.TrimSpace(c.StatPath), c.Mountpoint)
		if device == "" || (c.ReadOnly && cleanedMP != "/") || hasKey(seenMP, cleanedMP) || shouldSkipPartition(disk.PartitionStat{Device: device, Mountpoint: c.Mountpoint, Fstype: c.Fstype}, statPath, mountpointDirCache) {
			continue
		}
		devKey, displayDev, isZFS := partitionDedupeKey(c.Fstype, device, c.MajorMinor, hostRoot)
		if device != "none" && hasKey(seenDev, devKey) {
			if idx, ok := poolIdx[devKey]; ok {
				if isZFS && markSeen(seenZFS, device) {
					if u, err := statFilesystemUsage(statPath); err == nil {
						seenMP[cleanedMP] = struct{}{}
						e := &out[idx]
						e.Used, e.Free = e.Used+u.Used, max(e.Free, u.Free)
						e.Total, e.UsedPercent = e.Used+e.Free, percentOf(e.Used, e.Used+e.Free)
					}
				}
				if cleanedMP == "/" && out[idx].Mountpoint != "/" {
					out[idx].Device, out[idx].Mountpoint = displayDev, cleanedMP
				}
			}
			continue
		}
		u, err := statFilesystemUsage(statPath)
		if err != nil {
			continue
		}
		seenMP[cleanedMP] = struct{}{}
		if device != "none" {
			seenDev[devKey], poolIdx[devKey] = struct{}{}, len(out)
			if isZFS {
				seenZFS[device] = struct{}{}
			}
		}
		u.Fstype = cmp.Or(c.Fstype, u.Fstype)
		if isZFS {
			u.Total, u.UsedPercent = u.Used+u.Free, percentOf(u.Used, u.Used+u.Free)
		} else if total := resolvePartitionTotalCached(device, hostRoot, u.Total, blockTotalCache); total > u.Total && total >= u.Used {
			u.Total, u.UsedPercent = total, percentOf(u.Used, total)
		}
		out = append(out, DiskPartition{displayDev, c.Mountpoint, u.Fstype, u.Total, u.Used, u.Free, u.UsedPercent})
	}
	return out
}
func resolvePartitionTotalCached(device, hostRoot string, statTotal uint64, totalCache map[string]uint64) (total uint64) {
	dev := strings.TrimSpace(device)
	blk := strings.Trim(strings.TrimPrefix(dev, "/dev/"), "/")
	if !strings.HasPrefix(dev, "/dev/") || blk == "" {
		return statTotal
	}
	if totalCache != nil {
		if cached, ok := totalCache[device]; ok {
			return cached
		}
		defer func() { totalCache[device] = total }()
	}
	readSz := func(name string) uint64 {
		if sz, ok := readSysfsUint64(hostSysPath(hostRoot, "class", "block", name, "size")); name != "" && ok {
			return sz * 512
		}
		return 0
	}
	if sz := readSz(blk); sz > 0 {
		return sz
	}
	for _, cand := range []string{pick(strings.TrimSpace(hostRoot) != "", filepath.Join(strings.TrimSpace(hostRoot), strings.TrimPrefix(dev, "/")), ""), dev} {
		if res, err := filepath.EvalSymlinks(cand); cand != "" && err == nil && res != "" {
			name := pick(cand == dev, strings.Trim(strings.TrimPrefix(res, "/dev/"), "/"), filepath.Base(res))
			if (cand != dev || strings.HasPrefix(res, "/dev/")) && name != "." && name != "/" {
				if sz := readSz(name); sz > 0 {
					return sz
				}
			}
		}
	}
	return statTotal
}
func shouldSkipPartition(p disk.PartitionStat, statPath string, mountpointDirCache map[string]bool) bool {
	mp, fstype := filepath.Clean(strings.TrimSpace(p.Mountpoint)), strings.ToLower(p.Fstype)
	if p.Mountpoint == "" || p.Mountpoint == "none" || isWindowsSkippedPartition(p.Mountpoint) ||
		slices.ContainsFunc(skipMountPrefixes, func(pre string) bool { return mp == pre || strings.HasPrefix(mp, pre+"/") }) ||
		(hasKey(skipFilesystems, fstype) && mp != "/") || strings.HasPrefix(fstype, "fuse.") ||
		(mp != "/" && isLocalVirtualContainerMount(p.Device, p.Mountpoint, p.Fstype)) {
		return true
	}
	checkPath := cmp.Or(strings.TrimSpace(statPath), p.Mountpoint)
	if runtime.GOOS == "windows" && len(checkPath) == 2 && checkPath[1] == ':' {
		checkPath += `\`
	}
	if okDir, cached := mountpointDirCache[checkPath]; mountpointDirCache != nil && cached {
		return !okDir
	}
	okDir := isDir(checkPath)
	if mountpointDirCache != nil {
		mountpointDirCache[checkPath] = okDir
	}
	return !okDir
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
func readHostMounts(hostRoot string) ([]hostMount, error) {
	var lastErr error
	for _, p := range []string{filepath.Join(hostRoot, "proc", "1", "mountinfo"), filepath.Join(hostRoot, "proc", "self", "mountinfo"), filepath.Join(hostRoot, "proc", "mounts")} {
		if mounts, err := parseMountFile(p, strings.HasSuffix(p, "mountinfo")); err == nil && len(mounts) > 0 {
			return mounts, nil
		} else if err != nil {
			lastErr = err
		}
	}
	return nil, lastErr
}
func parseMountFile(path string, isMountInfo bool) ([]hostMount, error) {
	var mounts []hostMount
	err := scanFileLines(path, func(raw string) {
		var dev, mp, fs, mm, opts string
		if isMountInfo {
			lStr, rStr, ok := strings.Cut(strings.TrimSpace(raw), " - ")
			left, right := strings.Fields(lStr), strings.Fields(rStr)
			if !ok || len(left) < 5 || len(right) < 2 {
				return
			}
			dev, mp, fs, mm = right[1], left[4], right[0], strings.TrimSpace(left[2])
			if len(left) >= 6 {
				opts = left[5]
			}
		} else if f := strings.Fields(raw); len(f) >= 3 {
			dev, mp, fs = f[0], f[1], f[2]
			if len(f) >= 4 {
				opts = f[3]
			}
		} else {
			return
		}
		ro := slices.ContainsFunc(strings.Split(decodeMountField(opts), ","), func(s string) bool { return strings.TrimSpace(s) == "ro" })
		mounts = append(mounts, hostMount{decodeMountField(dev), decodeMountField(mp), decodeMountField(fs), mm, ro})
	})
	return mounts, err
}
func parseMountInfoFile(path string) ([]hostMount, error) { return parseMountFile(path, true) }
func decodeMountField(value string) string {
	if !strings.ContainsRune(value, '\\') {
		return value
	}
	var b strings.Builder
	b.Grow(len(value))
	for i := 0; i < len(value); i++ {
		if value[i] == '\\' && i+3 < len(value) {
			if d, err := strconv.ParseUint(value[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(d))
				i += 3
				continue
			}
		}
		b.WriteByte(value[i])
	}
	return b.String()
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
		path = pick(filepath.IsAbs(target), filepath.Join(root, strings.TrimPrefix(filepath.Clean(target), string(filepath.Separator))), filepath.Join(filepath.Dir(path), target))
	}
	path = filepath.Clean(path)
	if rel, err := filepath.Rel(root, path); err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return nil, os.ErrPermission
	}
	return os.Open(path)
}
func readHostOSRelease(hostRoot string) string {
	for _, rel := range [2]string{filepath.Join("etc", "os-release"), filepath.Join("usr", "lib", "os-release")} {
		if file, err := openHostRootFile(hostRoot, rel); hostRoot != "" && err == nil {
			defer file.Close()
			vals := map[string]string{}
			_ = scanReaderLines(file, func(line string) {
				if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
					vals[k] = strings.Trim(v, `"`)
				}
			})
			return cmp.Or(vals["PRETTY_NAME"], pick(vals["NAME"] != "" && vals["VERSION"] != "", vals["NAME"]+" "+vals["VERSION"], vals["NAME"]))
		}
	}
	return ""
}
func readHostCPUInfo(hostRoot string) (model string, cores int) {
	if strings.TrimSpace(hostRoot) == "" {
		return "", 0
	}
	var hardware string
	_ = scanFileLines(filepath.Join(strings.TrimSpace(hostRoot), "proc", "cpuinfo"), func(line string) {
		if k, v, ok := strings.Cut(line, ":"); ok {
			val := strings.Join(strings.Fields(v), " ")
			switch trimLower(k) {
			case "processor":
				cores++
			case "model name", "cpu model":
				model = cmp.Or(model, val)
			case "hardware":
				hardware = cmp.Or(hardware, val)
			}
		}
	})
	return cmp.Or(model, hardware), cores
}
func normalizeArch(v string) string { return cmp.Or(archAliases[trimLower(v)], trimLower(v)) }
func normalizeOSLabel(platform, version string) string {
	name, ver := strings.TrimSpace(platform), strings.TrimSpace(version)
	if name == "" {
		return ""
	}
	if slices.Contains([]string{"darwin", "macos", "mac os", "osx", "os x"}, strings.ToLower(name)) {
		return pick(ver != "", "macOS "+ver, "macOS")
	}
	return pick(ver != "" && !strings.Contains(name, ver), name+" "+ver, name)
}
func detectArch() string {
	if runtime.GOOS == "windows" {
		for _, env := range []string{"PROCESSOR_ARCHITECTURE", "PROCESSOR_ARCHITEW6432"} {
			if v := strings.ToUpper(strings.TrimSpace(os.Getenv(env))); winArchMap[v] != "" {
				return winArchMap[v]
			} else if strings.HasPrefix(v, "ARM") {
				return "arm"
			}
		}
	}
	return runtime.GOARCH
}
func detectDiskType(partitions []disk.PartitionStat, hostRoot string) string {
	candidates := slices.Clone(partitions)
	if strings.TrimSpace(hostRoot) != "" {
		if mounts, err := readHostMounts(hostRoot); err == nil {
			for _, m := range mounts {
				candidates = append(candidates, disk.PartitionStat{Device: m.Device, Mountpoint: m.Mountpoint, Fstype: m.Fstype})
			}
		}
	}
	physicalSet := listLinuxPhysicalBlockSet(hostRoot)
	var rootTypes, allTypes []string
	for _, part := range candidates {
		dev := strings.TrimSpace(part.Device)
		if !strings.HasPrefix(dev, "/dev/") {
			continue
		}
		blocks := resolveLinuxPhysicalDisks(dev, hostRoot, physicalSet)
		if b := blockDeviceName(dev); len(blocks) == 0 && b != "" && !isIgnoredLinuxBlockDevice(b) {
			blocks = []string{b}
		}
		for _, b := range blocks {
			if dt := linuxBlockDiskType(hostRoot, b); dt != "" {
				allTypes = append(allTypes, dt)
				if filepath.Clean(strings.TrimSpace(part.Mountpoint)) == "/" {
					rootTypes = append(rootTypes, dt)
				}
			}
		}
	}
	if best := cmp.Or(pickHighestDiskType(rootTypes), pickHighestDiskType(allTypes)); best != "" {
		return best
	}
	var sysTypes []string
	for _, name := range readDirNames(hostSysPath(hostRoot, "block")) {
		if dt := linuxBlockDiskType(hostRoot, name); dt != "" {
			sysTypes = append(sysTypes, dt)
		}
	}
	return pickHighestDiskType(sysTypes)
}
func blockDeviceName(device string) string {
	base := filepath.Base(strings.TrimSpace(device))
	if anyPrefix(base, "nvme", "mmcblk") {
		if idx := strings.LastIndex(base, "p"); idx > 0 {
			return base[:idx]
		}
		return base
	}
	return strings.TrimRightFunc(base, func(r rune) bool { return r >= '0' && r <= '9' })
}
func readRotational(hostRoot, device string) (int, bool) {
	v, err := readSysfsInt(hostSysPath(hostRoot, "block", device, "queue", "rotational"))
	return v, err == nil
}
func cloneGPUInfos(src []GPUInfo) []GPUInfo {
	copied := slices.Clone(src)
	for i := range copied {
		g := &copied[i]
		g.Engine3DPercent, g.EngineCopyPercent, g.EngineVideoEncodePercent, g.EngineVideoDecodePercent = clonePtr(g.Engine3DPercent), clonePtr(g.EngineCopyPercent), clonePtr(g.EngineVideoEncodePercent), clonePtr(g.EngineVideoDecodePercent)
	}
	return copied
}
func mergeGPUStaticFields(next, prev []GPUInfo) []GPUInfo {
	if len(next) == 0 || len(prev) == 0 {
		return next
	}
	merged, byID, byIdx := cloneGPUInfos(next), make(map[string]GPUInfo, len(prev)), make(map[int]GPUInfo, len(prev))
	for _, p := range prev {
		if id := strings.TrimSpace(p.ID); id != "" {
			byID[id] = p
		}
		byIdx[p.Index] = p
	}
	for i := range merged {
		m := &merged[i]
		prior, found := byID[strings.TrimSpace(m.ID)]
		if strings.TrimSpace(m.ID) == "" || !found {
			prior, found = byIdx[m.Index]
		}
		if found {
			m.ID, m.Name, m.Vendor, m.DriverVersion, m.DriverDate, m.DirectXVersion, m.SharedMemoryTotal = cmp.Or(m.ID, prior.ID), cmp.Or(m.Name, prior.Name), cmp.Or(m.Vendor, prior.Vendor), cmp.Or(m.DriverVersion, prior.DriverVersion), cmp.Or(m.DriverDate, prior.DriverDate), cmp.Or(m.DirectXVersion, prior.DirectXVersion), cmp.Or(m.SharedMemoryTotal, prior.SharedMemoryTotal)
		}
	}
	return merged
}
func (c *Collector) collectGPUStatsAt(now time.Time, includeStatic bool, sampler gpuSampler) ([]GPUInfo, bool) {
	c.gpuMu.Lock()
	wantStatic := includeStatic || c.gpuPendingStatic
	if (!c.gpuSampleAt.IsZero() && now.Sub(c.gpuSampleAt) < gpuSampleRefreshInterval && (!wantStatic || c.gpuSampleStatic)) || c.gpuRefreshing {
		c.gpuPendingStatic = c.gpuPendingStatic || (c.gpuRefreshing && includeStatic)
		res, ok := cloneGPUInfos(c.gpuSample), c.gpuSampleOK
		c.gpuMu.Unlock()
		return res, ok
	}
	c.gpuRefreshing, c.gpuPendingStatic = true, c.gpuPendingStatic && !wantStatic
	syncInit, res, ok := c.gpuSampleAt.IsZero(), cloneGPUInfos(c.gpuSample), c.gpuSampleOK
	c.gpuMu.Unlock()
	if syncInit {
		gpus, ok := c.executeGPUSample(now, wantStatic, sampler)
		return cloneGPUInfos(gpus), ok
	}
	go c.executeGPUSample(time.Now(), wantStatic, sampler)
	return res, ok
}
func (c *Collector) executeGPUSample(now time.Time, includeStatic bool, sampler gpuSampler) ([]GPUInfo, bool) {
	finished := false
	defer func() {
		if !finished {
			c.gpuMu.Lock()
			c.gpuRefreshing = false
			c.gpuMu.Unlock()
		}
	}()
	for sampleTime, wantStatic := now, includeStatic; ; sampleTime, wantStatic = time.Now(), true {
		var gpus []GPUInfo
		var err error
		if sampler != nil {
			gpus, err = sampler(c.nvidiaSMICache.val, wantStatic)
		} else {
			nvPath := func() string { return c.nvidiaSMICache.get(sampleTime, 60*time.Second, lookupNVIDIASMIPath) }
			switch runtime.GOOS {
			case "darwin":
				gpus, err = runDarwinGPUSample(wantStatic)
			case "windows":
				gpus, err = c.collectWindowsGPUs(sampleTime, nvPath(), wantStatic)
			case "linux":
				gpus, err = collectLinuxGPUs(c.hostRoot, nvPath(), wantStatic, runNVIDIAGPUSample)
			default:
				if p := nvPath(); p != "" {
					gpus, err = runNVIDIAGPUSample(p, wantStatic)
				}
			}
		}
		c.gpuMu.Lock()
		if err != nil {
			c.warnOnce("gpu", err)
			gpus, c.gpuSample, c.gpuSampleStatic, c.gpuSampleAt, c.gpuSampleOK = nil, nil, false, sampleTime, false
		} else {
			if !wantStatic {
				gpus = mergeGPUStaticFields(gpus, c.gpuSample)
			}
			c.gpuSample, c.gpuSampleStatic, c.gpuSampleAt, c.gpuSampleOK = gpus, wantStatic, sampleTime, true
		}
		if !c.gpuPendingStatic {
			c.gpuRefreshing, finished = false, true
			c.gpuMu.Unlock()
			return gpus, err == nil
		}
		c.gpuPendingStatic = false
		c.gpuMu.Unlock()
	}
}
func collectLinuxGPUs(hostRoot, nvidiaPath string, includeStatic bool, nvSampler gpuSampler) ([]GPUInfo, error) {
	if nvidiaPath != "" && nvSampler != nil {
		if nvGPUs, err := nvSampler(nvidiaPath, includeStatic); err == nil {
			sysGPUs, _ := collectLinuxSysfsGPUsWithOptions(hostRoot, includeStatic, false)
			for i := range sysGPUs {
				sysGPUs[i].Index = len(nvGPUs) + i
			}
			return append(slices.Clone(nvGPUs), sysGPUs...), nil
		}
	}
	return collectLinuxSysfsGPUsWithOptions(hostRoot, includeStatic, true)
}
func runNVIDIAGPUSample(path string, includeStatic bool) ([]GPUInfo, error) {
	var out []byte
	var err error
	for _, q := range [2]string{
		"--query-gpu=index,uuid,name,driver_version,utilization.gpu,utilization.encoder,utilization.decoder,memory.total,memory.used,memory.free,temperature.gpu,power.draw",
		"--query-gpu=index,uuid,name,driver_version,utilization.gpu,memory.total,memory.used,memory.free,temperature.gpu,power.draw",
	} {
		out, err = runCommandWithTimeout(context.Background(), 2*time.Second, path, q, "--format=csv,noheader,nounits")
		if err == nil || os.IsTimeout(err) || errors.Is(err, context.DeadlineExceeded) {
			break
		}
	}
	if err != nil {
		return nil, fmt.Errorf("采样失败: %w", err)
	}
	gpus, err := parseNVIDIAGPUStats(string(out), includeStatic)
	if err != nil {
		return nil, fmt.Errorf("输出解析失败: %w", err)
	}
	return gpus, nil
}
func parseNVIDIAGPUStats(raw string, includeStatic bool) ([]GPUInfo, error) {
	r := csv.NewReader(strings.NewReader(raw))
	r.TrimLeadingSpace, r.FieldsPerRecord = true, -1
	records, err := r.ReadAll()
	if err != nil {
		return nil, err
	}
	mib := func(s string) uint64 { return uint64(finiteNonNegative(parseOptionalFloatVal(s)) * 1024 * 1024) }
	gpus := make([]GPUInfo, 0, len(records))
	for _, rec := range records {
		if len(rec) < 10 || isUnsupportedMetricText(rec[0]) {
			continue
		}
		index, err := strconv.Atoi(stripBracketPlaceholder(rec[0]))
		if err != nil {
			continue
		}
		off, encF, decF := 5, "", ""
		if len(rec) >= 12 {
			encF, decF, off = rec[5], rec[6], 7
		}
		memTotal, memUsed := mib(rec[off]), mib(rec[off+1])
		gpu := GPUInfo{
			Index: index, ID: cleanGPUText(rec[1], 128), UtilizationPercent: clampPercent(parseOptionalFloatVal(rec[4])),
			EngineVideoEncodePercent: parseOptionalPercentPtr(encF), EngineVideoDecodePercent: parseOptionalPercentPtr(decF),
			MemoryTotal: memTotal, MemoryUsed: memUsed, MemoryFree: mib(rec[off+2]), MemoryUsedPercent: clampPercent(percentOf(memUsed, memTotal)),
			TemperatureC: finiteNonNegative(parseOptionalFloatVal(rec[off+3])), PowerW: finiteNonNegative(parseOptionalFloatVal(rec[off+4])),
		}
		if includeStatic {
			gpu.Name, gpu.Vendor, gpu.DriverVersion = cleanGPUText(rec[2], 160), "NVIDIA", cleanGPUText(rec[3], 64)
		}
		gpus = append(gpus, gpu)
	}
	return gpus, nil
}
func runDarwinGPUSample(includeStatic bool) ([]GPUInfo, error) {
	out, err := runCommandWithTimeout(context.Background(), 2*time.Second, "/usr/sbin/ioreg", "-r", "-d", "1", "-c", "IOAccelerator")
	if err != nil {
		return nil, fmt.Errorf("采样失败: %w", err)
	}
	var gpus []GPUInfo
	var cur *GPUInfo
	for line := range strings.SplitSeq(string(out), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "+-o ") {
			gpus = append(gpus, GPUInfo{Index: len(gpus)})
			cur = &gpus[len(gpus)-1]
		} else if kRaw, vRaw, ok := strings.Cut(trimmed, " = "); cur != nil && ok {
			key, val := strings.Trim(strings.TrimSpace(kRaw), `"`), strings.TrimSpace(vRaw)
			if key == "PerformanceStatistics" {
				for part := range strings.SplitSeq(strings.Trim(val, "{}"), ",") {
					if ik, iv, ok := strings.Cut(part, "="); ok {
						switch strings.Trim(strings.TrimSpace(ik), `"`) {
						case "Device Utilization %":
							cur.UtilizationPercent = clampPercent(parseOptionalFloatVal(iv))
						case "Renderer Utilization %":
							cur.Engine3DPercent = parseOptionalPercentPtr(iv)
						case "In use system memory":
							cur.MemoryUsed = cmp.Or(uint64(finiteNonNegative(parseOptionalFloatVal(iv))), cur.MemoryUsed)
						}
					}
				}
			} else if key == "model" && includeStatic {
				cur.Name, cur.Vendor = cleanGPUText(strings.Trim(val, `"`), 160), "Apple"
			}
		}
	}
	return gpus, nil
}
func stripBracketPlaceholder(raw string) string {
	v := strings.TrimSpace(raw)
	if len(v) >= 2 && v[0] == '[' && v[len(v)-1] == ']' {
		return strings.TrimSpace(v[1 : len(v)-1])
	}
	return v
}
func isUnsupportedMetricText(raw string) bool {
	v := stripBracketPlaceholder(raw)
	return v == "" || strings.EqualFold(v, "N/A") || strings.Contains(strings.ToLower(v), "not supported")
}
func sanitizeOptionalPercentPtr(ptr *float64) *float64 {
	if ptr == nil {
		return nil
	}
	return new(clampPercent(*ptr))
}
func parseOptionalPercentPtr(raw string) *float64 {
	if v, ok := parseOptionalFloat(raw); ok {
		return new(clampPercent(v))
	}
	return nil
}
func parseOptionalFloatVal(raw string) float64 {
	v, _ := parseOptionalFloat(raw)
	return v
}
func parseOptionalFloat(raw string) (float64, bool) {
	v := strings.TrimSpace(strings.TrimSuffix(strings.TrimSuffix(stripBracketPlaceholder(raw), "%"), "W"))
	if isUnsupportedMetricText(v) {
		return 0, false
	}
	parsed, err := strconv.ParseFloat(v, 64)
	return parsed, err == nil
}
func cleanGPUText(raw string, maxLen int) string {
	return pick(isUnsupportedMetricText(raw), "", cleanCompactText(raw, maxLen))
}
