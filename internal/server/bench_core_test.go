package server

import (
	"fmt"
	"testing"
	"time"

	"cyber_monitor/internal/metrics"

	"github.com/gorilla/websocket"
)

func newBenchFleetStore(now time.Time, nodeCount int) (*Store, *Hub) {
	cycleStart := now.Add(-24 * time.Hour).Unix()
	groups := []string{"asia", "europe", "america", "edge"}
	groupTree := []GroupNode{
		{Name: "asia", Children: []GroupNode{{Name: "hk"}, {Name: "jp"}, {Name: "sg"}}},
		{Name: "europe", Children: []GroupNode{{Name: "de"}, {Name: "nl"}}},
		{Name: "america", Children: []GroupNode{{Name: "us"}, {Name: "ca"}}},
		{Name: "edge", Children: []GroupNode{{Name: "cdn"}}},
	}
	catalog := []TestCatalogItem{
		{ID: "probe-1", Name: "CF-TCP", Type: "tcp", Host: "1.1.1.1", Port: 443, IntervalSec: 10, Scope: &AlertScope{Mode: "all"}},
		{ID: "probe-2", Name: "Google-ICMP", Type: "icmp", Host: "8.8.8.8", IntervalSec: 10, Scope: &AlertScope{Mode: "include", Groups: []string{"asia", "europe"}}},
		{ID: "probe-3", Name: "Quad9-TCP", Type: "tcp", Host: "9.9.9.9", Port: 443, IntervalSec: 30},
	}
	store := &Store{
		nodes:             make(map[string]NodeState, nodeCount),
		profiles:          make(map[string]*NodeProfile, nodeCount),
		alerted:           make(map[string]AlertedState),
		offlineSessions:   make(map[string]OfflineSessionState),
		alertStates:       make(map[string]RuleAlertState),
		ruleSamples:       make(map[ruleSampleKey][]ruleSample),
		loginAttempts:     make(map[string]*loginAttempt),
		configRefresh:     make(map[string]struct{}),
		agentIngestRate:   make(map[string]agentRateWindow),
		agentRegisterRate: make(map[string]agentRateWindow),
		settings: Settings{
			AdminPath:       "/admin",
			AdminUser:       "admin",
			TokenSalt:       "bench-token-salt",
			SiteTitle:       "CyberMonitor Bench",
			HomeTitle:       "CyberMonitor",
			HomeSubtitle:    "Fleet Monitor",
			Locale:          "zh-CN",
			AlertOfflineSec: defaultAlertOfflineSec,
			Groups:          groups,
			GroupTree:       groupTree,
			TestCatalog:     catalog,
			AlertRules: []AlertRule{
				{ID: "offline", Name: "节点离线", Enabled: true, Metric: "offline", DurationSec: defaultAlertOfflineSec, Scope: AlertScope{Mode: "all"}, NotifyRecover: true, Repeat: "once"},
			},
		},
	}
	lat1, lat2, lat3, lat4 := 12.4, 28.7, 45.1, 89.3
	poh := uint64(4320)
	rb, wb := uint64(10<<30), uint64(6<<30)
	e3d := 22.5
	for i := 0; i < nodeCount; i++ {
		id := fmt.Sprintf("node-%03d", i+1)
		grp := groups[i%len(groups)]
		child := groupTree[i%len(groupTree)].Children[i%len(groupTree[i%len(groupTree)].Children)].Name
		sel := grp + ":" + child
		store.nodes[id] = NodeState{
			Stats: metrics.NodeStats{
				NodeID:               id,
				NodeName:             fmt.Sprintf("%s-vps-%d", grp, (i*17)%nodeCount+1),
				NodeAlias:            fmt.Sprintf("%s-vps-%d", grp, (i*17)%nodeCount+1),
				NodeGroup:            grp,
				Hostname:             fmt.Sprintf("host-%03d.example.net", i+1),
				PublicIPv4:           fmt.Sprintf("203.0.113.%d", (i%250)+1),
				PublicIPv6:           fmt.Sprintf("2001:db8::%x", i+1),
				OS:                   "Ubuntu 24.04 LTS",
				Arch:                 "amd64",
				Virtualization:       "kvm",
				StaticInfo:           true,
				StaticUpdatedAt:      now.Unix(),
				DeployMode:           "systemd",
				AgentVersion:         "v2.4.0",
				AgentRemoteUpdate:    true,
				UptimeSec:            uint64(86400 + i*60),
				Timestamp:            now.Unix(),
				NetSpeedMbps:         1000,
				CPU:                  metrics.CPUInfo{UsagePercent: float64(10 + i%70), Load1: 0.42, Load5: 0.38, Load15: 0.31, Model: "AMD EPYC 7763 64-Core Processor", Cores: 4},
				Memory:               metrics.MemInfo{Total: 8 << 30, Used: 3 << 30, Free: 5 << 30, UsedPercent: 37.5},
				Disk:                 []metrics.DiskPartition{{Device: "/dev/vda1", Mountpoint: "/", Fstype: "ext4", Total: 80 << 30, Used: 25 << 30, Free: 55 << 30, UsedPercent: 31.25}, {Device: "/dev/vdb1", Mountpoint: "/data", Fstype: "ext4", Total: 200 << 30, Used: 60 << 30, Free: 140 << 30, UsedPercent: 30}},
				DiskType:             "NVMe",
				DiskIO:               metrics.DiskIO{ReadBytes: 1 << 30, WriteBytes: 2 << 30, ReadBytesPerSec: 120000, WriteBytesPerSec: 85000},
				DiskDetails:          []metrics.DiskDevice{{Name: "nvme0n1", Model: "Samsung PM9A3", Type: "NVMe", System: true, Total: 80 << 30, Used: 25 << 30, Free: 55 << 30, UsedPercent: 31.25, PowerOnHours: &poh, ReadBytes: &rb, WriteBytes: &wb, ReadBytesPerSec: 120000, WriteBytesPerSec: 85000}},
				DiskDetailsCollected: true,
				DiskDetailsUpdatedAt: now.Unix(),
				Network:              metrics.NetworkIO{BytesSent: uint64(50+i) << 20, BytesRecv: uint64(80+i) << 20, TxBytesPerSec: 1250000, RxBytesPerSec: 2500000},
				GPU:                  []metrics.GPUInfo{{Index: 0, ID: "gpu-0", Name: "NVIDIA L4", Vendor: "NVIDIA", DriverVersion: "550.54", UtilizationPercent: 18.5, Engine3DPercent: &e3d, MemoryTotal: 24 << 30, MemoryUsed: 4 << 30, MemoryFree: 20 << 30, MemoryUsedPercent: 16.6, TemperatureC: 48, PowerW: 32}},
				GPUCollected:         true,
				ProcessCount:         142,
				TCPConns:             85,
				UDPConns:             12,
				NetworkTests: []metrics.NetworkTestResult{
					{Name: "CF-TCP", Type: "tcp", Host: "1.1.1.1", Port: 443, LatencyMs: &lat1, PacketLoss: 0, Status: "ok", CheckedAt: now.Unix()},
					{Name: "Google-ICMP", Type: "icmp", Host: "8.8.8.8", LatencyMs: &lat2, PacketLoss: 0, Status: "ok", CheckedAt: now.Unix()},
					{Name: "Quad9-TCP", Type: "tcp", Host: "9.9.9.9", Port: 443, LatencyMs: &lat3, PacketLoss: 0, Status: "ok", CheckedAt: now.Unix()},
					{Name: "Edge-ICMP", Type: "icmp", Host: "1.0.0.1", LatencyMs: &lat4, PacketLoss: 0, Status: "ok", CheckedAt: now.Unix()},
				},
			},
			LastSeen:  now,
			FirstSeen: now.Add(-72 * time.Hour),
		}
		store.profiles[id] = &NodeProfile{
			ServerID:             fmt.Sprintf("srv%07d", i+1),
			AlertEnabled:         boolPointer(true),
			Alias:                fmt.Sprintf("%s-vps-%d", grp, (i*17)%nodeCount+1),
			Group:                grp,
			Tags:                 []string{child},
			Groups:               []string{sel},
			GroupSeeded:          true,
			Region:               "SG",
			DiskType:             "NVMe",
			DiskCheckIntervalSec: defaultDiskCheckIntervalSec,
			NetSpeedMbps:         1000,
			TrafficLimitBytes:    1 << 40,
			TrafficLimitType:     "sum",
			TrafficResetDay:      1,
			TrafficCounter:       &TrafficCounter{CycleStart: cycleStart, LastSent: uint64(50+i) << 20, LastRecv: uint64(80+i) << 20, AccSent: uint64(20+i) << 20, AccRecv: uint64(30+i) << 20},
			TestIntervalSec:      defaultTestIntervalSec,
			TestSelections:       []TestSelection{{TestID: "probe-3", IntervalSec: 30}},
			UpdatedAt:            now.Unix(),
		}
	}
	hub := &Hub{clients: map[*websocket.Conn]*hubClient{
		new(websocket.Conn): {variant: publicVariantBalanced, send: make(chan hubMessage, wsSendQueueSize), done: make(chan struct{})},
		new(websocket.Conn): {variant: adminVariant, adminTokenSalt: "bench-token-salt", send: make(chan hubMessage, wsSendQueueSize), done: make(chan struct{})},
	}}
	return store, hub
}

func BenchmarkTickRunnerIdle200Nodes(b *testing.B) {
	now := time.Now().Truncate(time.Second)
	store, hub := newBenchFleetStore(now, 200)
	runner := &tickRunner{}
	t0 := now.Add(time.Second)
	runner.runOnce(store, hub, t0)
	t1 := t0.Add(time.Second)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		runner.runOnce(store, hub, t1)
	}
}

func BenchmarkTickRunnerSingleNodeUpdate200Nodes(b *testing.B) {
	now := time.Now().Truncate(time.Second)
	store, hub := newBenchFleetStore(now, 200)
	runner := &tickRunner{}
	t0 := now.Add(time.Second)
	runner.runOnce(store, hub, t0)
	t1 := t0.Add(time.Second)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		store.mu.Lock()
		n := store.nodes["node-042"]
		n.Stats.CPU.UsagePercent = float64(10 + i%80)
		n.Stats.Network.TxBytesPerSec = float64(1000000 + i)
		n.Stats.Timestamp = t1.Unix() + int64(i)
		store.nodes["node-042"] = n
		store.mu.Unlock()

		runner.runOnce(store, hub, t1)
	}
}
