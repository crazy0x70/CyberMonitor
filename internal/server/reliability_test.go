package server

import (
	"context"
	"encoding/json"
	"math"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cyber_monitor/internal/agentrpc"
	"cyber_monitor/internal/metrics"
	"cyber_monitor/internal/server/history"
	"cyber_monitor/internal/updater"
)

func newTestStore(t *testing.T) *Store {
	t.Helper()
	settings, err := initSettings(Config{JWTSecret: "test-jwt-secret"})
	if err != nil {
		t.Fatalf("initSettings failed: %v", err)
	}
	return &Store{
		nodes:           make(map[string]NodeState),
		profiles:        make(map[string]*NodeProfile),
		settings:        settings,
		alerted:         make(map[string]AlertedState),
		offlineSessions: make(map[string]OfflineSessionState),
		alertStates:     make(map[string]RuleAlertState),
		ruleSamples:     make(map[ruleSampleKey][]ruleSample),
		loginAttempts:   make(map[string]*loginAttempt),
		configRefresh:   make(map[string]struct{}),
		startedAt:       time.Now().Add(-2 * time.Hour),
	}
}

func TestOfflineAlertRecoveryAfterRetrySuccess(t *testing.T) {
	store := newTestStore(t)
	now := time.Now()
	nodeID := "node-alpha"
	store.settings.AlertOfflineSec = 60
	store.settings.AlertRules = []AlertRule{builtinOfflineAlertRule(60)}
	store.settings.NotifyChannels = []NotifyChannel{{
		ID:      "ch-feishu",
		Type:    notifyChannelTypeFeishu,
		Name:    "Feishu",
		Enabled: true,
		Secrets: map[string]string{"webhook": "https://open.feishu.cn/open-apis/bot/v2/hook/test"},
	}}
	store.profiles[nodeID] = &NodeProfile{
		Alias:        "Alpha",
		AlertEnabled: boolPointer(true),
	}
	store.nodes[nodeID] = NodeState{
		Stats:    metrics.NodeStats{NodeID: nodeID, NodeName: "alpha", OS: "linux"},
		LastSeen: now.Add(-120 * time.Second),
	}

	// 1. Trigger offline alert.
	_, offlineEvents, _, _ := store.CollectAlertEvents(now)
	if len(offlineEvents) != 1 {
		t.Fatalf("expected 1 offline event, got %d", len(offlineEvents))
	}

	// 2. First delivery attempt fails on all channels -> RetryCount = 1, Delivered empty.
	store.RecordAlertDelivery(offlineEvents, map[string]bool{"ch-feishu": false}, true)
	if state := store.alerted[nodeID]; state.RetryCount != 1 || len(state.Delivered) != 0 {
		t.Fatalf("unexpected alerted state after failed attempt: %+v", state)
	}

	// 3. Retry triggers after backoff and succeeds on all channels.
	retryAt := store.alerted[nodeID].NextRetryAt.Add(time.Second)
	_, retryEvents, _, _ := store.CollectAlertEvents(retryAt)
	if len(retryEvents) != 1 {
		t.Fatalf("expected 1 retry offline event, got %d", len(retryEvents))
	}
	store.RecordAlertDelivery(retryEvents, map[string]bool{"ch-feishu": true}, true)
	if state := store.alerted[nodeID]; state.RetryCount != 0 || !state.Delivered["ch-feishu"] {
		t.Fatalf("expected Delivered recorded and RetryCount reset after retry success, got %+v", state)
	}

	// 4. Node recovers -> recovery notification must be emitted (not skipped).
	recoverAt := retryAt.Add(10 * time.Second)
	store.nodes[nodeID] = NodeState{
		Stats:    metrics.NodeStats{NodeID: nodeID, NodeName: "alpha", OS: "linux"},
		LastSeen: recoverAt,
	}
	_, _, recoveredEvents, skippedEvents := store.CollectAlertEvents(recoverAt)
	if len(recoveredEvents) != 1 {
		t.Fatalf("expected 1 recovery event, got %d (skipped=%d)", len(recoveredEvents), len(skippedEvents))
	}
	if len(skippedEvents) != 0 {
		t.Fatalf("expected 0 skipped recovery events, got %d", len(skippedEvents))
	}
}

func TestHiddenNodePreservedAcrossRestartAndConfigImport(t *testing.T) {
	store := newTestStore(t)
	now := time.Now()
	nodeID := "hidden-node"
	store.settings.Groups = []string{"Prod"}
	store.settings.GroupTree = buildGroupTree([]string{"Prod"})
	store.profiles[nodeID] = &NodeProfile{
		ServerID:        "srv-stable-01",
		Alias:           "Secret Node",
		Groups:          []string{"Prod"},
		HideFromDisplay: true,
		HideFromCR:      true,
		HideFromAll:     true,
		AlertEnabled:    boolPointer(true),
		TrafficCounter: &TrafficCounter{
			CycleStart: now.Add(-24 * time.Hour).Unix(),
			LastSent:   1000,
			LastRecv:   2000,
			AccSent:    50000,
			AccRecv:    80000,
		},
	}
	store.nodes[nodeID] = NodeState{
		Stats:    metrics.NodeStats{NodeID: nodeID, NodeName: "secret"},
		LastSeen: now,
	}

	// 1. Verify persistence normalization (restart path) does NOT unhide the node.
	dataPath := filepath.Join(t.TempDir(), "state.json")
	if err := savePersistedData(dataPath, store.snapshotPersistedLocked()); err != nil {
		t.Fatalf("savePersistedData failed: %v", err)
	}
	loaded, ok, err := loadPersistedData(dataPath)
	if err != nil || !ok {
		t.Fatalf("loadPersistedData failed: ok=%v err=%v", ok, err)
	}
	loadedProfile := loaded.Profiles[nodeID]
	if loadedProfile == nil || !loadedProfile.HideFromDisplay || !loadedProfile.HideFromCR || !loadedProfile.HideFromAll {
		t.Fatalf("expected hidden flags preserved after reload, got %+v", loadedProfile)
	}

	// 2. Verify ExportConfig -> ImportConfig preserves hidden flags, ServerID, and TrafficCounter.
	exported := store.ExportConfig()
	if _, err := store.ImportConfig(exported); err != nil {
		t.Fatalf("ImportConfig failed: %v", err)
	}
	importedProfile := store.profiles[nodeID]
	if importedProfile == nil {
		t.Fatalf("missing profile after import")
	}
	if !importedProfile.HideFromDisplay || !importedProfile.HideFromCR || !importedProfile.HideFromAll {
		t.Fatalf("expected hidden flags preserved after import, got %+v", importedProfile)
	}
	if importedProfile.ServerID != "srv-stable-01" {
		t.Fatalf("expected ServerID preserved as srv-stable-01, got %q", importedProfile.ServerID)
	}
	if importedProfile.TrafficCounter == nil || importedProfile.TrafficCounter.AccSent != 50000 || importedProfile.TrafficCounter.AccRecv != 80000 {
		t.Fatalf("expected TrafficCounter preserved after import, got %+v", importedProfile.TrafficCounter)
	}
	if publicNodes := store.Snapshot(); len(publicNodes) != 0 {
		t.Fatalf("expected hidden node excluded from public Snapshot(), got %d nodes", len(publicNodes))
	}
}

func TestThresholdFiringStateClearedOnMuteExcludeAndDelete(t *testing.T) {
	store := newTestStore(t)
	now := time.Now()
	nodeID := "node-hot"
	ruleID := "r_cpu_high"
	store.settings.AlertRules = []AlertRule{
		builtinOfflineAlertRule(300),
		{
			ID:            ruleID,
			Name:          "High CPU",
			Enabled:       true,
			Metric:        alertMetricCPU,
			Op:            alertOpGT,
			Threshold:     80,
			DurationSec:   0,
			Ratio:         0.7,
			Scope:         AlertScope{Mode: alertScopeAll},
			NotifyRecover: true,
			Repeat:        alertRepeatOnce,
		},
	}
	store.profiles[nodeID] = &NodeProfile{
		ServerID:     "srv-hot-1",
		Alias:        "Hot",
		AlertEnabled: boolPointer(true),
	}
	store.nodes[nodeID] = NodeState{
		Stats:    metrics.NodeStats{NodeID: nodeID, NodeName: "hot", CPU: metrics.CPUInfo{UsagePercent: 95}},
		LastSeen: now,
	}

	// Trigger FIRING state.
	batches := store.CollectRuleEvents(now, RuleEvalCadence{})
	if len(batches) != 1 || store.alertStatusCounts().Firing != 1 {
		t.Fatalf("expected 1 firing alert, batches=%d firing=%d", len(batches), store.alertStatusCounts().Firing)
	}

	// Case A: Excluding node from rule scope clears FIRING state on next evaluation.
	store.settings.AlertRules[1].Scope.Exclude = []string{nodeID}
	store.CollectRuleEvents(now.Add(time.Second), RuleEvalCadence{})
	if store.alertStatusCounts().Firing != 0 {
		t.Fatalf("expected firing count 0 after excluding node from rule scope, got %d", store.alertStatusCounts().Firing)
	}

	// Re-trigger FIRING state.
	store.settings.AlertRules[1].Scope.Exclude = nil
	store.CollectRuleEvents(now.Add(2*time.Second), RuleEvalCadence{})
	if store.alertStatusCounts().Firing != 1 {
		t.Fatalf("expected firing count 1 after re-including node, got %d", store.alertStatusCounts().Firing)
	}

	// Case B: Disabling alerts on node via UpdateProfile immediately clears FIRING state.
	if _, ok, err := store.UpdateProfile(nodeID, NodeProfileUpdate{AlertEnabled: boolPointer(false)}); err != nil || !ok {
		t.Fatalf("UpdateProfile failed: ok=%v err=%v", ok, err)
	}
	if store.alertStatusCounts().Firing != 0 {
		t.Fatalf("expected firing count 0 after muting node, got %d", store.alertStatusCounts().Firing)
	}

	// Re-enable and re-trigger, then verify DeleteNode clears alertStates.
	if _, ok, err := store.UpdateProfile(nodeID, NodeProfileUpdate{AlertEnabled: boolPointer(true)}); err != nil || !ok {
		t.Fatalf("UpdateProfile re-enable failed: ok=%v err=%v", ok, err)
	}
	store.CollectRuleEvents(now.Add(3*time.Second), RuleEvalCadence{})
	if store.alertStatusCounts().Firing != 1 {
		t.Fatalf("expected firing count 1 before delete, got %d", store.alertStatusCounts().Firing)
	}
	if _, err := store.DeleteNode(nodeID); err != nil {
		t.Fatalf("DeleteNode failed: %v", err)
	}
	if store.alertStatusCounts().Firing != 0 || len(store.alertStates) != 0 {
		t.Fatalf("expected alertStates cleared after DeleteNode, got firing=%d len=%d", store.alertStatusCounts().Firing, len(store.alertStates))
	}
}

func TestUpdateSettingsValidationDoesNotLeakProfileMutations(t *testing.T) {
	store := newTestStore(t)
	store.settings.Groups = []string{"GroupA", "GroupB"}
	store.settings.GroupTree = buildGroupTree([]string{"GroupA", "GroupB"})
	store.profiles["node-1"] = &NodeProfile{
		Groups: []string{"GroupA"},
		Group:  "GroupA",
	}

	invalidDays := 99
	moves := []GroupMove{{From: "GroupA", To: "GroupB"}}
	_, err := store.UpdateSettings(SettingsUpdate{
		GroupMoves:          &moves,
		ResourceHistoryDays: &invalidDays,
	})
	if err == nil {
		t.Fatalf("expected error for invalid resource_history_days")
	}
	if got := store.profiles["node-1"].Groups; len(got) != 1 || got[0] != "GroupA" {
		t.Fatalf("expected profile groups unchanged after validation failure, got %v", got)
	}
}

func TestResolveAIProviderSelectionForModelsAllowsEmptyModel(t *testing.T) {
	settings := defaultAISettings()
	override := &AIProviderConfig{
		BaseURL: "https://api.example.com/v1",
		APIKey:  "sk-test-123",
		Model:   "",
	}
	if _, err := resolveAIProviderSelectionForModels(settings, aiProviderOpenAICompatible, override); err != nil {
		t.Fatalf("expected model listing selection to succeed without model, got %v", err)
	}
	if _, err := resolveAIProviderSelection(settings, aiProviderOpenAICompatible, override); err == nil {
		t.Fatalf("expected regular AI selection to reject empty model on openai_compatible")
	}
}

func TestAlertCalendarDaysUntilAcrossDST(t *testing.T) {
	loc, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Skipf("timezone America/New_York unavailable: %v", err)
	}
	// 2026-03-08 is US spring-forward DST (23-hour day).
	now := time.Date(2026, 3, 5, 9, 0, 0, 0, loc)
	expireAt := time.Date(2026, 3, 12, 0, 0, 0, 0, loc).Unix()
	if got := alertCalendarDaysUntil(now, expireAt); got != 7 {
		t.Fatalf("expected 7 calendar days across DST spring-forward, got %d", got)
	}
}

func TestTrafficCounterIgnoresTransientZeroSample(t *testing.T) {
	store := newTestStore(t)
	now := time.Now()
	profile := &NodeProfile{
		TrafficLimitBytes: 1024 * 1024,
		TrafficLimitType:  "sum",
		TrafficResetDay:   1,
	}
	// Initial baseline.
	store.applyTrafficCounterLocked("n1", profile, metrics.NodeStats{
		Network: metrics.NetworkIO{BytesSent: 100000, BytesRecv: 200000},
	}, 0, now)
	// Transient 0/0 read failure sample must be ignored.
	store.applyTrafficCounterLocked("n1", profile, metrics.NodeStats{
		Network: metrics.NetworkIO{BytesSent: 0, BytesRecv: 0},
	}, 0, now.Add(time.Second))
	if profile.TrafficCounter.LastSent != 100000 || profile.TrafficCounter.LastRecv != 200000 {
		t.Fatalf("expected LastSent/LastRecv preserved on transient 0/0 sample, got %+v", profile.TrafficCounter)
	}
	// Next healthy sample adds only real delta (1000 / 2000).
	store.applyTrafficCounterLocked("n1", profile, metrics.NodeStats{
		Network: metrics.NetworkIO{BytesSent: 101000, BytesRecv: 202000},
	}, 0, now.Add(2*time.Second))
	if profile.TrafficCounter.AccSent != 1000 || profile.TrafficCounter.AccRecv != 2000 {
		t.Fatalf("expected AccSent=1000 AccRecv=2000, got %+v", profile.TrafficCounter)
	}
}

func TestSystemStatusMonitorReusesProcessInstance(t *testing.T) {
	m := newSystemStatusMonitor()
	m.sample()
	first := m.selfProc
	if first == nil {
		t.Fatalf("expected selfProc initialized after first sample")
	}
	m.sample()
	if m.selfProc != first {
		t.Fatalf("expected selfProc reused across samples")
	}
}

func TestProbesOverviewRawAccuracyAndPipeName(t *testing.T) {
	dataDir := t.TempDir()
	mgr, err := history.OpenManager(dataDir, 7)
	if err != nil {
		t.Fatalf("OpenManager failed: %v", err)
	}
	defer mgr.Close()

	store := newTestStore(t)
	store.historyManager = mgr
	nodeID := "node-probe"
	base := time.Now().UTC().Truncate(time.Minute).Add(-10 * time.Minute)
	lat := 12.5
	// Write 20 samples spaced 2s apart (all within a single 87s 24h downsample bucket):
	// 19 failures + 1 success => exact availability = 5.0%, exact samples = 20.
	for i := 0; i < 20; i++ {
		ts := base.Add(time.Duration(i*2) * time.Second)
		res := metrics.NetworkTestResult{
			Name:       "US | Cloudflare",
			Type:       "tcp",
			Host:       "1.1.1.1",
			Port:       443,
			Status:     "timeout",
			PacketLoss: 100,
			CheckedAt:  ts.Unix(),
		}
		if i == 10 {
			res.Status = "ok"
			res.LatencyMs = &lat
			res.PacketLoss = 0
		}
		if err := mgr.AppendNetworkBatch(nodeID, []metrics.NetworkTestResult{res}, ts); err != nil {
			t.Fatalf("AppendNetworkBatch failed: %v", err)
		}
	}

	rawStats, err := store.QueryNodeProbeOverviewStats(context.Background(), nodeID, base.Add(-23*time.Hour), base.Add(time.Hour))
	if err != nil {
		t.Fatalf("QueryNodeProbeOverviewStats failed: %v", err)
	}
	targets := aggregateProbeTargetOverviewStats(map[string]map[string]*history.NetworkOverviewStats{
		nodeID: rawStats,
	})
	if len(targets) != 1 {
		t.Fatalf("expected 1 target (including '|' in name), got %d: %+v", len(targets), targets)
	}
	got := targets[0]
	if got.Samples != 20 {
		t.Fatalf("expected 20 raw samples, got %d", got.Samples)
	}
	if math.Abs(got.AvailabilityPct-5.0) > 0.01 {
		t.Fatalf("expected 5.0%% availability, got %.2f%%", got.AvailabilityPct)
	}
	if got.P95LatencyMs == nil || math.Abs(*got.P95LatencyMs-12.5) > 0.01 {
		t.Fatalf("expected P95=12.5ms, got %v", got.P95LatencyMs)
	}
}

func TestVerifyEmbeddedWebAssets(t *testing.T) {
	if err := verifyEmbeddedWebAssets(); err != nil {
		t.Fatalf("verifyEmbeddedWebAssets failed: %v", err)
	}
}

func TestNotificationMessagesFormatting(t *testing.T) {
	ts := time.Date(2026, 11, 26, 16, 45, 12, 0, time.Local).Unix()
	offlineSingle := buildAlertMessage("Crazy0x70's Monitor", []AlertEvent{
		{Display: "BuyVM LasVegas", OfflineSec: 300, LastSeen: ts},
	})
	title, body := splitNotifyTitleBody(offlineSingle)
	if title != "【Crazy0x70's Monitor】🔴 节点离线 · BuyVM LasVegas" {
		t.Fatalf("unexpected offline single title: %q", title)
	}
	if !strings.Contains(body, "已离线：5分钟") || !strings.Contains(body, "最后在线：2026-11-26 16:45:12") {
		t.Fatalf("unexpected offline single body: %q", body)
	}

	recoverySingle := buildRecoveryMessage("Crazy0x70's Monitor", []AlertEvent{
		{Display: "BuyVM LasVegas", OfflineSec: 360, LastSeen: ts + 360},
	})
	title, body = splitNotifyTitleBody(recoverySingle)
	if title != "【Crazy0x70's Monitor】🟢 节点恢复 · BuyVM LasVegas" {
		t.Fatalf("unexpected recovery single title: %q", title)
	}
	if !strings.Contains(body, "中断时长：6分钟") || !strings.Contains(body, "恢复时间：2026-11-26 16:51:12") {
		t.Fatalf("unexpected recovery single body: %q", body)
	}

	offlineMulti := buildAlertMessage("CyberMonitor", []AlertEvent{
		{Display: "NodeA", OfflineSec: 300, LastSeen: ts},
		{Display: "NodeB", OfflineSec: 120, LastSeen: ts},
	})
	title, body = splitNotifyTitleBody(offlineMulti)
	if title != "【CyberMonitor】🔴 节点离线（2 台）" {
		t.Fatalf("unexpected offline multi title: %q", title)
	}
	if !strings.Contains(body, "• NodeA · 已离线 5分钟") || !strings.Contains(body, "• NodeB · 已离线 2分钟") {
		t.Fatalf("unexpected offline multi body: %q", body)
	}

	expiryMsg := buildRuleNoticeMessage(RuleNoticeBatch{
		SiteTitle: "CyberMonitor",
		Rule:      AlertRule{Name: "节点到期", Metric: alertMetricExpiry},
	}, []RuleAlertEvent{
		{Display: "BuyVM LasVegas", Days: 3, ExpireDate: "2026-12-01"},
	})
	title, body = splitNotifyTitleBody(expiryMsg)
	if title != "【CyberMonitor】⏳ 到期提醒 · BuyVM LasVegas" || body != "剩余时间：3 天（2026-12-01 到期）" {
		t.Fatalf("unexpected expiry message: title=%q body=%q", title, body)
	}

	trafficMsg := buildRuleNoticeMessage(RuleNoticeBatch{
		SiteTitle: "CyberMonitor",
		Rule:      AlertRule{Name: "流量配额", Metric: alertMetricTrafficQuota},
	}, []RuleAlertEvent{
		{Display: "BuyVM LasVegas", Value: 85.0, UsedBytes: 850_000_000_000, QuotaBytes: 1_000_000_000_000},
	})
	title, body = splitNotifyTitleBody(trafficMsg)
	if title != "【CyberMonitor】📶 流量提醒 · BuyVM LasVegas" || body != "本月已用：85.0%（850 GB / 1.0 TB）" {
		t.Fatalf("unexpected traffic message: title=%q body=%q", title, body)
	}
}

func TestMergeNodeStatsPreservesDiskDetailsAcrossStaticRefresh(t *testing.T) {
	poh1 := uint64(1234)
	read1 := uint64(500_000)
	write1 := uint64(900_000)

	initial := metrics.NodeStats{
		NodeID:               "node-disk-1",
		NodeName:             "disk-1",
		OS:                   "Debian 12",
		Arch:                 "amd64",
		StaticInfo:           true,
		StaticUpdatedAt:      1000,
		DiskType:             "SSD",
		CPU:                  metrics.CPUInfo{Model: "EPYC 7763", Cores: 8},
		DiskDetailsCollected: true,
		DiskDetailsUpdatedAt: 1000,
		DiskDetails: []metrics.DiskDevice{
			{
				Name:             "nvme0n1",
				Model:            "Samsung 980 PRO",
				Type:             "NVMe",
				System:           true,
				Total:            1_000_000_000_000,
				Used:             250_000_000_000,
				Free:             750_000_000_000,
				UsedPercent:      25.0,
				PowerOnHours:     &poh1,
				ReadBytes:        &read1,
				WriteBytes:       &write1,
				ReadBytesPerSec:  4096,
				WriteBytesPerSec: 8192,
			},
		},
	}

	// 1. Normal 1s tick (StaticInfo=false, DiskDetailsCollected=false): preserves both static info and DiskDetails.
	tick1 := mergeNodeStatsStaticInfo(initial, metrics.NodeStats{
		NodeID:    "node-disk-1",
		Timestamp: 1001,
		CPU:       metrics.CPUInfo{UsagePercent: 12.5},
	})
	if tick1.OS != "Debian 12" || tick1.DiskType != "SSD" || !tick1.StaticInfo || tick1.StaticUpdatedAt != 1000 {
		t.Fatalf("expected static info preserved on normal tick, got %+v", tick1)
	}
	if !tick1.DiskDetailsCollected || tick1.DiskDetailsUpdatedAt != 1000 || len(tick1.DiskDetails) != 1 {
		t.Fatalf("expected DiskDetails preserved on normal tick, got collected=%v updatedAt=%d len=%d",
			tick1.DiskDetailsCollected, tick1.DiskDetailsUpdatedAt, len(tick1.DiskDetails))
	}

	// Deep-clone isolation check on merged result & cloneNodeStats.
	cloned := cloneNodeStats(tick1)
	*initial.DiskDetails[0].PowerOnHours = 9999
	*initial.DiskDetails[0].ReadBytes = 1
	*initial.DiskDetails[0].WriteBytes = 2
	if *tick1.DiskDetails[0].PowerOnHours != 1234 || *tick1.DiskDetails[0].ReadBytes != 500_000 || *tick1.DiskDetails[0].WriteBytes != 900_000 {
		t.Fatalf("mergeNodeStatsStaticInfo aliased DiskDevice pointers: %+v", tick1.DiskDetails[0])
	}
	*tick1.DiskDetails[0].PowerOnHours = 7777
	*tick1.DiskDetails[0].ReadBytes = 3
	*tick1.DiskDetails[0].WriteBytes = 4
	if *cloned.DiskDetails[0].PowerOnHours != 1234 || *cloned.DiskDetails[0].ReadBytes != 500_000 || *cloned.DiskDetails[0].WriteBytes != 900_000 {
		t.Fatalf("cloneNodeStats aliased DiskDevice pointers: %+v", cloned.DiskDetails[0])
	}
	// Restore tick1 pointer values for next stages.
	*tick1.DiskDetails[0].PowerOnHours = 1234
	*tick1.DiskDetails[0].ReadBytes = 500_000
	*tick1.DiskDetails[0].WriteBytes = 900_000

	// 2. 30m static refresh (StaticInfo=true, DiskDetailsCollected=false): MUST NOT wipe DiskDetails!
	staticRefresh := mergeNodeStatsStaticInfo(tick1, metrics.NodeStats{
		NodeID:          "node-disk-1",
		OS:              "Debian 12.8",
		Arch:            "amd64",
		StaticInfo:      true,
		StaticUpdatedAt: 2800,
		DiskType:        "SSD",
		CPU:             metrics.CPUInfo{Model: "EPYC 7763", Cores: 8},
	})
	if staticRefresh.OS != "Debian 12.8" || staticRefresh.StaticUpdatedAt != 2800 {
		t.Fatalf("expected fresh static info applied, got OS=%q updatedAt=%d", staticRefresh.OS, staticRefresh.StaticUpdatedAt)
	}
	if !staticRefresh.DiskDetailsCollected || staticRefresh.DiskDetailsUpdatedAt != 1000 || len(staticRefresh.DiskDetails) != 1 {
		t.Fatalf("static refresh wiped DiskDetails: collected=%v updatedAt=%d len=%d",
			staticRefresh.DiskDetailsCollected, staticRefresh.DiskDetailsUpdatedAt, len(staticRefresh.DiskDetails))
	}
	if staticRefresh.DiskDetails[0].Model != "Samsung 980 PRO" || *staticRefresh.DiskDetails[0].PowerOnHours != 1234 {
		t.Fatalf("unexpected DiskDetails after static refresh: %+v", staticRefresh.DiskDetails[0])
	}

	// 3. Disk details sweep completes (StaticInfo=false, DiskDetailsCollected=true) with refined DiskType="NVMe".
	poh2 := uint64(1300)
	read2 := uint64(600_000)
	write2 := uint64(1_100_000)
	diskRefresh := mergeNodeStatsStaticInfo(staticRefresh, metrics.NodeStats{
		NodeID:               "node-disk-1",
		Timestamp:            3000,
		DiskType:             "NVMe",
		DiskDetailsCollected: true,
		DiskDetailsUpdatedAt: 3000,
		DiskDetails: []metrics.DiskDevice{
			{
				Name:         "nvme0n1",
				Model:        "Samsung 990 PRO",
				Type:         "NVMe",
				System:       true,
				PowerOnHours: &poh2,
				ReadBytes:    &read2,
				WriteBytes:   &write2,
			},
		},
	})
	if diskRefresh.OS != "Debian 12.8" || diskRefresh.CPU.Model != "EPYC 7763" {
		t.Fatalf("expected static info preserved during disk refresh, got OS=%q CPU=%q", diskRefresh.OS, diskRefresh.CPU.Model)
	}
	if diskRefresh.DiskType != "NVMe" {
		t.Fatalf("expected refined DiskType=NVMe preserved during disk refresh, got %q", diskRefresh.DiskType)
	}
	if !diskRefresh.DiskDetailsCollected || diskRefresh.DiskDetailsUpdatedAt != 3000 || len(diskRefresh.DiskDetails) != 1 || diskRefresh.DiskDetails[0].Model != "Samsung 990 PRO" {
		t.Fatalf("expected DiskDetails replaced on DiskDetailsCollected=true, got %+v", diskRefresh.DiskDetails)
	}
	poh2 = 8888
	if *diskRefresh.DiskDetails[0].PowerOnHours != 1300 {
		t.Fatalf("expected DiskDetails deep-cloned on replacement, got %d", *diskRefresh.DiskDetails[0].PowerOnHours)
	}
}

func TestDiskCheckIntervalSecNormalizationAndConfigSync(t *testing.T) {
	cases := []struct {
		in   int
		want int
	}{
		{-100, 604800},
		{0, 604800},
		{3600, 604800},
		{86400, 86400},
		{604800, 604800},
		{2592000, 2592000},
		{9999999, 604800},
	}
	for _, tc := range cases {
		if got := normalizeDiskCheckIntervalSec(tc.in); got != tc.want {
			t.Fatalf("normalizeDiskCheckIntervalSec(%d) = %d, want %d", tc.in, got, tc.want)
		}
	}

	store := newTestStore(t)
	store.agentIngestRate = make(map[string]agentRateWindow)
	store.agentRegisterRate = make(map[string]agentRateWindow)

	nodeID := "node-disk-cfg"
	now := time.Now()
	poh := uint64(420)
	readTotal := uint64(10_000)
	writeTotal := uint64(20_000)

	// Unregistered/nil-profile default config should return defaultDiskCheckIntervalSec.
	store.mu.RLock()
	nilCfg := store.buildAgentConfigAtLocked("unknown-node", now, false)
	store.mu.RUnlock()
	if nilCfg.DiskCheckIntervalSec != defaultDiskCheckIntervalSec {
		t.Fatalf("expected nil-profile DiskCheckIntervalSec=%d, got %d", defaultDiskCheckIntervalSec, nilCfg.DiskCheckIntervalSec)
	}

	// Register node with online stats and DiskDetails.
	store.profiles[nodeID] = &NodeProfile{
		ServerID:       "srv-disk-01",
		AgentAuthToken: "secret-agent-token-1234567890",
		Alias:          "Disk Node",
		AlertEnabled:   boolPointer(true),
	}
	store.nodes[nodeID] = NodeState{
		Stats: metrics.NodeStats{
			NodeID:               nodeID,
			NodeName:             "disk-node",
			DiskDetailsCollected: true,
			DiskDetailsUpdatedAt: now.Unix(),
			DiskDetails: []metrics.DiskDevice{
				{
					Name:             "sda",
					Model:            "WD Red",
					Type:             "HDD",
					System:           true,
					Total:            4_000_000_000_000,
					Used:             1_000_000_000_000,
					Free:             3_000_000_000_000,
					UsedPercent:      25,
					PowerOnHours:     &poh,
					ReadBytes:        &readTotal,
					WriteBytes:       &writeTotal,
					ReadBytesPerSec:  12345,
					WriteBytesPerSec: 67890,
				},
			},
		},
		LastSeen:  now,
		FirstSeen: now.Add(-time.Hour),
	}

	// UpdateProfile to 7d (604800) must normalize, persist value, and set RefreshConfig=true.
	weekly := 604800
	updatedProfile, ok, err := store.UpdateProfile(nodeID, NodeProfileUpdate{
		DiskCheckIntervalSec: &weekly,
	})
	if err != nil || !ok {
		t.Fatalf("UpdateProfile failed: ok=%v err=%v", ok, err)
	}
	if updatedProfile.DiskCheckIntervalSec != 604800 {
		t.Fatalf("expected DiskCheckIntervalSec=604800, got %d", updatedProfile.DiskCheckIntervalSec)
	}
	if !store.HasPendingAgentConfigRefresh(nodeID) {
		t.Fatalf("expected RefreshConfig pending after updating DiskCheckIntervalSec")
	}

	// buildAgentConfigAtLocked and gRPC GetConfig must return 604800.
	store.mu.RLock()
	builtCfg := store.buildAgentConfigAtLocked(nodeID, now, false)
	store.mu.RUnlock()
	if builtCfg.DiskCheckIntervalSec != 604800 {
		t.Fatalf("buildAgentConfigAtLocked DiskCheckIntervalSec=%d, want 604800", builtCfg.DiskCheckIntervalSec)
	}

	rpcSrv := &agentRPCServer{api: newAgentAPI(store, nil)}
	rpcCfg, err := rpcSrv.GetConfig(context.Background(), &agentrpc.ConfigRequest{
		NodeID:     nodeID,
		AgentToken: "secret-agent-token-1234567890",
	})
	if err != nil {
		t.Fatalf("GetConfig RPC failed: %v", err)
	}
	if rpcCfg.DiskCheckIntervalSec != 604800 {
		t.Fatalf("GetConfig RPC DiskCheckIntervalSec=%d, want 604800", rpcCfg.DiskCheckIntervalSec)
	}
	if store.HasPendingAgentConfigRefresh(nodeID) {
		t.Fatalf("expected RefreshConfig cleared after GetConfig delivery")
	}

	// Config export / import round-trip preserves DiskCheckIntervalSec and reconciles refresh.
	exported := store.ExportConfig()
	if exported.Profiles[nodeID] == nil || exported.Profiles[nodeID].DiskCheckIntervalSec != 604800 {
		t.Fatalf("expected exported DiskCheckIntervalSec=604800, got %+v", exported.Profiles[nodeID])
	}
	exported.Profiles[nodeID].DiskCheckIntervalSec = 2592000
	if _, err := store.ImportConfig(exported); err != nil {
		t.Fatalf("ImportConfig failed: %v", err)
	}
	if !store.HasPendingAgentConfigRefresh(nodeID) {
		t.Fatalf("expected RefreshConfig pending after ImportConfig changed DiskCheckIntervalSec")
	}
	store.mu.RLock()
	onlineView, found := store.nodeViewLocked(nodeID, now)
	store.mu.RUnlock()
	if !found || onlineView.DiskCheckIntervalSec != 2592000 {
		t.Fatalf("expected online NodeView DiskCheckIntervalSec=2592000, got found=%v val=%d", found, onlineView.DiskCheckIntervalSec)
	}

	// publicNodeView clears DiskCheckIntervalSec to 0 while preserving DiskDetails safely.
	pubView := publicNodeView(onlineView)
	if pubView.DiskCheckIntervalSec != 0 {
		t.Fatalf("expected publicNodeView DiskCheckIntervalSec=0, got %d", pubView.DiskCheckIntervalSec)
	}
	if len(pubView.Stats.DiskDetails) != 1 || pubView.Stats.DiskDetails[0].Model != "WD Red" || *pubView.Stats.DiskDetails[0].PowerOnHours != 420 {
		t.Fatalf("expected publicNodeView to preserve DiskDetails, got %+v", pubView.Stats.DiskDetails)
	}
	*pubView.Stats.DiskDetails[0].PowerOnHours = 999
	if *onlineView.Stats.DiskDetails[0].PowerOnHours != 420 {
		t.Fatalf("publicNodeView aliased DiskDetails pointer")
	}

	// AI resolveDiskType falls back cleanly to system disk in DiskDetails when node/stats DiskType are empty.
	if gotType := resolveDiskType(onlineView, onlineView.Stats); gotType != "HDD" {
		t.Fatalf("resolveDiskType fallback = %q, want HDD", gotType)
	}

	// Offline nodeViewLocked must zero ReadBytesPerSec and WriteBytesPerSec on DiskDetails without mutating stored stats.
	store.mu.RLock()
	offlineView, found := store.nodeViewLocked(nodeID, now.Add(time.Minute))
	store.mu.RUnlock()
	if !found || offlineView.Status != nodeStatusOffline {
		t.Fatalf("expected offline node view, got found=%v status=%q", found, offlineView.Status)
	}
	if offlineView.Stats.DiskDetails[0].ReadBytesPerSec != 0 || offlineView.Stats.DiskDetails[0].WriteBytesPerSec != 0 {
		t.Fatalf("expected offline DiskDetails rates zeroed, got read=%v write=%v",
			offlineView.Stats.DiskDetails[0].ReadBytesPerSec, offlineView.Stats.DiskDetails[0].WriteBytesPerSec)
	}
	if *offlineView.Stats.DiskDetails[0].ReadBytes != 10_000 || *offlineView.Stats.DiskDetails[0].WriteBytes != 20_000 {
		t.Fatalf("expected offline DiskDetails cumulative counters preserved, got %+v", offlineView.Stats.DiskDetails[0])
	}
	if store.nodes[nodeID].Stats.DiskDetails[0].ReadBytesPerSec != 12345 {
		t.Fatalf("offline nodeViewLocked mutated stored DiskDetails rate")
	}

	// Invalid update value normalizes back to 604800 (1 week).
	invalid := 123
	resetProfile, ok, err := store.UpdateProfile(nodeID, NodeProfileUpdate{
		DiskCheckIntervalSec: &invalid,
	})
	if err != nil || !ok || resetProfile.DiskCheckIntervalSec != defaultDiskCheckIntervalSec {
		t.Fatalf("expected invalid DiskCheckIntervalSec normalized to %d, got ok=%v err=%v val=%d",
			defaultDiskCheckIntervalSec, ok, err, resetProfile.DiskCheckIntervalSec)
	}
}

func TestVirtualizationMergeOverrideExportAndPublicSanitization(t *testing.T) {
	// 1. mergeNodeStatsStaticInfo preserves Virtualization across non-static ticks.
	base := mergeNodeStatsStaticInfo(metrics.NodeStats{}, metrics.NodeStats{
		NodeID:          "node-virt-1",
		OS:              "Debian 12",
		Arch:            "amd64",
		Virtualization:  "KVM",
		StaticInfo:      true,
		StaticUpdatedAt: 1000,
		Timestamp:       1000,
	})
	tick1 := mergeNodeStatsStaticInfo(base, metrics.NodeStats{
		NodeID:    "node-virt-1",
		Timestamp: 1001,
		CPU:       metrics.CPUInfo{UsagePercent: 10},
	})
	if tick1.Virtualization != "KVM" {
		t.Fatalf("expected Virtualization=KVM preserved on normal tick, got %q", tick1.Virtualization)
	}

	// 2. Store profile override, config export/import round-trip, and publicNodeView physical-host suppression.
	store := newTestStore(t)
	const nodeID = "node-virt-store"
	now := time.Now()
	store.profiles[nodeID] = &NodeProfile{
		ServerID:       "srv-virt-01",
		AgentAuthToken: "secret-agent-token-virt-12345",
		Alias:          "Virt Test",
		AlertEnabled:   boolPointer(true),
	}
	store.nodes[nodeID] = NodeState{
		Stats: metrics.NodeStats{
			NodeID:          nodeID,
			NodeName:        "Virt Test",
			OS:              "Debian 12",
			Arch:            "amd64",
			Virtualization:  "KVM",
			StaticInfo:      true,
			StaticUpdatedAt: now.Unix(),
			Timestamp:       now.Unix(),
		},
		LastSeen:  now,
		FirstSeen: now.Add(-time.Hour),
	}

	overrideLXC := "  LXC  "
	profile, ok, err := store.UpdateProfile(nodeID, NodeProfileUpdate{Virtualization: &overrideLXC})
	if err != nil || !ok || profile.Virtualization != "LXC" {
		t.Fatalf("UpdateProfile Virtualization failed: ok=%v err=%v val=%q", ok, err, profile.Virtualization)
	}
	exported := store.ExportConfig()
	if exported.Profiles[nodeID] == nil || exported.Profiles[nodeID].Virtualization != "LXC" {
		t.Fatalf("ExportConfig did not include Virtualization=LXC: %+v", exported.Profiles[nodeID])
	}
	exported.Profiles[nodeID].Virtualization = "Xen"
	if _, err := store.ImportConfig(exported); err != nil {
		t.Fatalf("ImportConfig failed: %v", err)
	}
	store.mu.RLock()
	adminView, found := store.nodeViewLocked(nodeID, now)
	store.mu.RUnlock()
	if !found || adminView.Virtualization != "Xen" {
		t.Fatalf("expected Virtualization=Xen after import, got found=%v val=%q", found, adminView.Virtualization)
	}
	pubView := publicNodeView(adminView)
	if pubView.Virtualization != "Xen" || pubView.Stats.Virtualization != "KVM" {
		t.Fatalf("expected publicNodeView override preserved, got view=%q stats=%q", pubView.Virtualization, pubView.Stats.Virtualization)
	}

	// Physical host override ("none" / "物理机") suppresses Stats.Virtualization in publicNodeView and AI summary.
	for _, marker := range []string{"none", "物理机"} {
		m := marker
		if _, ok, err := store.UpdateProfile(nodeID, NodeProfileUpdate{Virtualization: &m}); err != nil || !ok {
			t.Fatalf("UpdateProfile(%q) failed: ok=%v err=%v", marker, ok, err)
		}
		store.mu.RLock()
		v, _ := store.nodeViewLocked(nodeID, now)
		store.mu.RUnlock()
		if v.Virtualization != marker {
			t.Fatalf("admin view should retain marker %q, got %q", marker, v.Virtualization)
		}
		pv := publicNodeView(v)
		if pv.Virtualization != "" || pv.Stats.Virtualization != "" {
			t.Fatalf("publicNodeView should suppress virtualization for %q, got view=%q stats=%q", marker, pv.Virtualization, pv.Stats.Virtualization)
		}
		if gotAI := resolveVirtualization(v, v.Stats); gotAI != "" {
			t.Fatalf("resolveVirtualization(%q) = %q, want empty", marker, gotAI)
		}
	}
}

func TestGPUStaticMergeCloneAndOfflineZeroing(t *testing.T) {
	eng3d := 12.0
	engEnc := 4.0
	prev := []metrics.GPUInfo{{
		Index:                    0,
		ID:                       "GPU-rtx2060s",
		Name:                     "NVIDIA GeForce RTX 2060 SUPER",
		Vendor:                   "NVIDIA",
		DriverVersion:            "32.0.15.7680",
		DriverDate:               "2025-06-12",
		DirectXVersion:           "12 (FL 12.1)",
		UtilizationPercent:       12,
		Engine3DPercent:          &eng3d,
		EngineVideoEncodePercent: &engEnc,
		MemoryTotal:              8_000_000_000,
		MemoryUsed:               1_000_000_000,
		SharedMemoryTotal:        64_000_000_000,
		SharedMemoryUsed:         50_000_000,
		TemperatureC:             52,
		PowerW:                   48,
	}}
	// Dynamic-only tick omits static fields; mergeGPUStaticInfo must preserve them and deep-clone pointers.
	inc3d := 25.0
	merged := mergeGPUStaticInfo(prev, []metrics.GPUInfo{{
		Index:              0,
		ID:                 "GPU-rtx2060s",
		UtilizationPercent: 25,
		Engine3DPercent:    &inc3d,
		MemoryTotal:        8_000_000_000,
		MemoryUsed:         2_000_000_000,
		TemperatureC:       58,
		PowerW:             75,
	}}, true)
	if len(merged) != 1 || merged[0].DriverDate != "2025-06-12" || merged[0].DirectXVersion != "12 (FL 12.1)" || merged[0].SharedMemoryTotal != 64_000_000_000 {
		t.Fatalf("mergeGPUStaticInfo did not preserve static GPU fields: %+v", merged)
	}
	inc3d = 99.0
	if *merged[0].Engine3DPercent != 25.0 {
		t.Fatalf("mergeGPUStaticInfo aliased Engine3DPercent pointer: got %v", *merged[0].Engine3DPercent)
	}

	// Offline nodeViewLocked must zero live GPU utilization/engines/temp/power without mutating stored stats.
	store := newTestStore(t)
	const nodeID = "node-gpu-offline"
	now := time.Now()
	store.profiles[nodeID] = &NodeProfile{
		ServerID:       "srv-gpu-01",
		AgentAuthToken: "secret-agent-token-gpu-12345",
		Alias:          "GPU Node",
		AlertEnabled:   boolPointer(true),
	}
	store.nodes[nodeID] = NodeState{
		Stats: metrics.NodeStats{
			NodeID:       nodeID,
			NodeName:     "GPU Node",
			GPU:          cloneGPUInfos(merged),
			GPUCollected: true,
			Timestamp:    now.Unix(),
		},
		LastSeen:  now,
		FirstSeen: now.Add(-time.Hour),
	}
	store.mu.RLock()
	offlineView, ok := store.nodeViewLocked(nodeID, now.Add(time.Minute))
	store.mu.RUnlock()
	if !ok || offlineView.Status != nodeStatusOffline || len(offlineView.Stats.GPU) != 1 {
		t.Fatalf("expected offline GPU node view, got ok=%v status=%q gpus=%d", ok, offlineView.Status, len(offlineView.Stats.GPU))
	}
	og := offlineView.Stats.GPU[0]
	if og.UtilizationPercent != 0 || og.TemperatureC != 0 || og.PowerW != 0 || og.Engine3DPercent != nil {
		t.Fatalf("expected offline GPU dynamic fields zeroed, got %+v", og)
	}
	if og.Name != "NVIDIA GeForce RTX 2060 SUPER" || og.DriverVersion != "32.0.15.7680" {
		t.Fatalf("expected offline GPU static fields preserved, got %+v", og)
	}
	if store.nodes[nodeID].Stats.GPU[0].TemperatureC != 58 {
		t.Fatalf("offline nodeViewLocked mutated stored GPU temperature")
	}
}

func TestImportConfigFreshServerRedactedSecretsAndServerID(t *testing.T) {
	src := newTestStore(t)
	src.mu.Lock()
	src.settings.AdminAuth = AdminAuthSettings{
		PasswordLoginEnabled: false,
		GitHub: OAuth2ProviderSettings{
			Enabled:       true,
			ClientID:      "gh-client-1",
			ClientSecret:  "gh-secret-1",
			AllowedLogins: []string{"alice"},
		},
		OIDC: OIDCProviderSettings{
			Enabled:         true,
			DisplayName:     "Corp SSO",
			IssuerURL:       "https://idp.example.com",
			ClientID:        "oidc-client-1",
			ClientSecret:    "oidc-secret-1",
			AllowedSubjects: []string{"sub-1"},
		},
	}
	src.settings.NotifyChannels = []NotifyChannel{
		{
			ID:      "c_tg_1",
			Type:    notifyChannelTypeTelegram,
			Name:    "Ops Telegram",
			Enabled: true,
			Config:  map[string]string{"chat_ids": "123456"},
			Secrets: map[string]string{"bot_token": "123456:ABCDEF_secret_token"},
		},
	}
	src.profiles["node-a"] = &NodeProfile{ServerID: "srv-keep-a", Alias: "Node A", AlertEnabled: boolPointer(true)}
	src.profiles["node-b"] = &NodeProfile{ServerID: "srv-keep-b", Alias: "Node B", AlertEnabled: boolPointer(true)}
	src.mu.Unlock()

	exported := src.ExportConfig()
	if exported.Profiles["node-a"] == nil || exported.Profiles["node-a"].ServerID != "srv-keep-a" {
		t.Fatalf("expected ExportConfig to include ServerID, got %+v", exported.Profiles["node-a"])
	}
	// Inject duplicate ServerID on a third profile to verify deduplication on import.
	exported.Profiles["node-c"] = &ConfigTransferProfile{ServerID: "srv-keep-a", Alias: "Node C"}

	dst := newTestStore(t)
	if _, err := dst.ImportConfig(exported); err != nil {
		t.Fatalf("fresh-server ImportConfig with redacted secrets failed: %v", err)
	}

	dst.mu.RLock()
	defer dst.mu.RUnlock()
	if dst.settings.AdminAuth.GitHub.Enabled || dst.settings.AdminAuth.OIDC.Enabled {
		t.Fatalf("expected redacted SSO providers auto-disabled on fresh server, got %+v", dst.settings.AdminAuth)
	}
	if !dst.settings.AdminAuth.PasswordLoginEnabled {
		t.Fatalf("expected PasswordLoginEnabled forced true when no SSO remains enabled")
	}
	if len(dst.settings.NotifyChannels) != 1 || dst.settings.NotifyChannels[0].Enabled {
		t.Fatalf("expected redacted NotifyChannel auto-disabled on fresh server, got %+v", dst.settings.NotifyChannels)
	}
	if dst.profiles["node-a"].ServerID != "srv-keep-a" || dst.profiles["node-b"].ServerID != "srv-keep-b" {
		t.Fatalf("expected ServerIDs preserved on fresh server, got a=%q b=%q", dst.profiles["node-a"].ServerID, dst.profiles["node-b"].ServerID)
	}
	if dst.profiles["node-c"].ServerID == "" || dst.profiles["node-c"].ServerID == "srv-keep-a" {
		t.Fatalf("expected duplicate ServerID deduplicated for node-c, got %q", dst.profiles["node-c"].ServerID)
	}
}

func TestCloneSettingsDeepClonesAlertRulesAndTestCatalogScope(t *testing.T) {
	orig := Settings{
		AlertRules: []AlertRule{
			{
				ID:         "r1",
				Metric:     "cpu",
				ChannelIDs: []string{"ch1"},
				LeadDays:   []int{7, 3},
				Scope: AlertScope{
					Mode:    "include",
					Nodes:   []string{"node-1"},
					Groups:  []string{"prod"},
					Exclude: []string{"node-2"},
				},
			},
		},
		TestCatalog: []TestCatalogItem{
			{
				ID:   "t1",
				Name: "CF",
				Type: "icmp",
				Host: "1.1.1.1",
				Scope: &AlertScope{
					Mode:    "include",
					Nodes:   []string{"node-1"},
					Groups:  []string{"prod"},
					Exclude: []string{"node-2"},
				},
			},
		},
	}

	cloned := cloneSettings(orig)
	cloned.AlertRules[0].Scope.Nodes[0] = "mutated-node"
	cloned.AlertRules[0].ChannelIDs[0] = "mutated-ch"
	cloned.AlertRules[0].LeadDays[0] = 99
	cloned.TestCatalog[0].Scope.Nodes[0] = "mutated-tc-node"
	cloned.TestCatalog[0].Scope.Groups[0] = "mutated-tc-group"
	cloned.TestCatalog[0].Scope.Exclude[0] = "mutated-tc-excl"

	if orig.AlertRules[0].Scope.Nodes[0] != "node-1" || orig.AlertRules[0].ChannelIDs[0] != "ch1" || orig.AlertRules[0].LeadDays[0] != 7 {
		t.Fatalf("cloneSettings aliased AlertRules slices: %+v", orig.AlertRules[0])
	}
	if orig.TestCatalog[0].Scope.Nodes[0] != "node-1" || orig.TestCatalog[0].Scope.Groups[0] != "prod" || orig.TestCatalog[0].Scope.Exclude[0] != "node-2" {
		t.Fatalf("cloneSettings aliased TestCatalog Scope: %+v", orig.TestCatalog[0].Scope)
	}
}

func TestAISummaryIncludesHardwareGPUsAndDisksAndOfflineCleanup(t *testing.T) {
	store := newTestStore(t)
	now := time.Now()
	poh := uint64(4200)
	nodeID := "node-ai-hw"
	store.mu.Lock()
	store.profiles[nodeID] = &NodeProfile{
		ServerID:     "srv-ai-01",
		Alias:        "GPU Box",
		AlertEnabled: boolPointer(true),
	}
	store.nodes[nodeID] = NodeState{
		Stats: metrics.NodeStats{
			NodeID:   nodeID,
			NodeName: "gpu-box",
			CPU: metrics.CPUInfo{
				UsagePercent: 37.5,
				Load1:        2.4,
				Load5:        1.8,
				Load15:       1.2,
				Model:        "AMD EPYC 7763",
				Cores:        64,
			},
			Memory: metrics.MemInfo{
				Total:       128 * 1024 * 1024 * 1024,
				UsedPercent: 45,
			},
			Disk: []metrics.DiskPartition{
				{Device: "/dev/nvme0n1p1", Mountpoint: "/", Total: 2_000_000_000_000, Used: 500_000_000_000, UsedPercent: 25},
			},
			DiskDetails: []metrics.DiskDevice{
				{
					Name:         "nvme0n1",
					Model:        "Samsung 990 PRO",
					Type:         "NVMe",
					System:       true,
					Total:        2_000_000_000_000,
					UsedPercent:  25,
					PowerOnHours: &poh,
				},
			},
			GPU: []metrics.GPUInfo{
				{
					Index:              0,
					Name:               "NVIDIA RTX 4090",
					Vendor:             "NVIDIA",
					UtilizationPercent: 68,
					MemoryUsed:         12_000_000_000,
					MemoryTotal:        24_000_000_000,
					TemperatureC:       64,
					PowerW:             280,
				},
			},
			Timestamp: now.Unix(),
		},
		LastSeen:  now,
		FirstSeen: now.Add(-time.Hour),
	}
	onlineView, ok := store.nodeViewLocked(nodeID, now)
	offlineView, okOff := store.nodeViewLocked(nodeID, now.Add(time.Minute))
	store.mu.Unlock()

	if !ok || !okOff {
		t.Fatalf("expected online and offline views")
	}
	if offlineView.Stats.CPU.UsagePercent != 0 || offlineView.Stats.CPU.Load1 != 0 || offlineView.Stats.CPU.Load5 != 0 || offlineView.Stats.CPU.Load15 != 0 {
		t.Fatalf("expected offline CPU usage and loads zeroed, got %+v", offlineView.Stats.CPU)
	}

	summary := buildAIServerSummary(context.Background(), onlineView, nil, store, now)
	if summary.CPUModel != "AMD EPYC 7763" || summary.CPUCores != 64 || summary.Load1 != 2.4 {
		t.Fatalf("unexpected AI CPU fields: model=%q cores=%d load1=%v", summary.CPUModel, summary.CPUCores, summary.Load1)
	}
	if summary.MemTotalBytes != 128*1024*1024*1024 || summary.DiskTotalBytes != 2_000_000_000_000 || summary.DiskUsedBytes != 500_000_000_000 {
		t.Fatalf("unexpected AI memory/disk totals: mem=%d diskTotal=%d diskUsed=%d", summary.MemTotalBytes, summary.DiskTotalBytes, summary.DiskUsedBytes)
	}
	if len(summary.GPUs) != 1 || summary.GPUs[0].Name != "NVIDIA RTX 4090" || summary.GPUs[0].MemoryTotalBytes != 24_000_000_000 || summary.GPUs[0].TemperatureC != 64 {
		t.Fatalf("unexpected AI GPU summary: %+v", summary.GPUs)
	}
	if len(summary.Disks) != 1 || summary.Disks[0].Model != "Samsung 990 PRO" || summary.Disks[0].PowerOnHours == nil || *summary.Disks[0].PowerOnHours != 4200 {
		t.Fatalf("unexpected AI Disk summary: %+v", summary.Disks)
	}

	// Verify mergeNodeStatsStaticInfo preserves non-empty DiskDetails when incoming reports empty DiskDetailsCollected.
	merged := mergeNodeStatsStaticInfo(store.nodes[nodeID].Stats, metrics.NodeStats{
		NodeID:               nodeID,
		DiskDetailsCollected: true,
		DiskDetails:          nil,
		DiskDetailsUpdatedAt: now.Add(time.Minute).Unix(),
	})
	if len(merged.DiskDetails) != 1 || merged.DiskDetails[0].Name != "nvme0n1" {
		t.Fatalf("expected non-empty DiskDetails preserved on empty collected report, got %+v", merged.DiskDetails)
	}
}

func TestNodeDiskUsageIncludesMountedCloudAndSaturatesUint64(t *testing.T) {
	// 1. Local + mounted rclone/network partitions sum together for card total & alert evaluation.
	disks := []metrics.DiskPartition{
		{Device: "/dev/nvme0n1p2", Mountpoint: "/", Fstype: "ext4", Total: 100, Used: 50},
		{Device: "onedrive:", Mountpoint: "/mnt/onedrive", Fstype: "cloud", Total: 900, Used: 850},
	}
	used, total, pct, ok := nodeDiskUsage(disks)
	if !ok || used != 900 || total != 1000 || pct != 90 {
		t.Fatalf("expected 900/1000 (90%%), got used=%d total=%d pct=%v ok=%v", used, total, pct, ok)
	}

	// 2. Multiple huge virtual-quota cloud mounts must saturate cleanly instead of wrapping uint64.
	huge := uint64(1) << 63 // 8 EiB each
	hugeDisks := []metrics.DiskPartition{
		{Device: "rclone1:", Mountpoint: "/mnt/c1", Fstype: "cloud", Total: huge, Used: 1000},
		{Device: "rclone2:", Mountpoint: "/mnt/c2", Fstype: "cloud", Total: huge, Used: 1000},
		{Device: "rclone3:", Mountpoint: "/mnt/c3", Fstype: "cloud", Total: huge, Used: 1000},
	}
	hUsed, hTotal, hPct, hOK := nodeDiskUsage(hugeDisks)
	if !hOK || hUsed != 3000 || hTotal != ^uint64(0) || hPct < 0 || hPct > 1 {
		t.Fatalf("expected saturated uint64 total with ~0%% usage, got used=%d total=%d pct=%v ok=%v", hUsed, hTotal, hPct, hOK)
	}
}

func TestResolveDiskTypeIgnoresMountedRemoteDiskTypes(t *testing.T) {
	stats := metrics.NodeStats{
		DiskDetails: []metrics.DiskDevice{
			{Name: "vda", System: true, Type: ""},
			{Name: "Z:", System: false, Type: "Cloud"},
			{Name: "/mnt/nas", System: false, Type: "Network"},
			{Name: "/mnt/fuse", System: false, Type: "FUSE"},
		},
	}
	if got := resolveDiskType(NodeView{}, stats); got != "" {
		t.Fatalf("expected Cloud/Network/FUSE ignored by resolveDiskType, got %q", got)
	}

	statsWithNVMe := metrics.NodeStats{
		DiskDetails: []metrics.DiskDevice{
			{Name: "PhysicalDrive0", System: true, Type: "NVMe"},
			{Name: "Z:", System: false, Type: "Cloud"},
		},
	}
	if got := resolveDiskType(NodeView{}, statsWithNVMe); got != "NVMe" {
		t.Fatalf("expected NVMe from system physical disk, got %q", got)
	}
}

func TestMergeNodeStatsPreservesDiskTypeAndGPUOnEmptyStaticRefresh(t *testing.T) {
	current := metrics.NodeStats{
		NodeID:       "win-node",
		OS:           "Windows 11",
		DiskType:     "NVMe",
		StaticInfo:   true,
		GPUCollected: true,
		GPU:          []metrics.GPUInfo{{Index: 0, Name: "RTX 4090", Vendor: "NVIDIA"}},
	}
	incoming := metrics.NodeStats{
		NodeID:       "win-node",
		OS:           "Windows 11",
		DiskType:     "",
		StaticInfo:   true,
		GPUCollected: false,
		GPU:          nil,
	}
	merged := mergeNodeStatsStaticInfo(current, incoming)
	if merged.DiskType != "NVMe" {
		t.Fatalf("expected existing DiskType NVMe preserved on empty StaticInfo refresh, got %q", merged.DiskType)
	}
	if len(merged.GPU) != 1 || merged.GPU[0].Name != "RTX 4090" {
		t.Fatalf("expected existing GPU preserved when GPUCollected=false on StaticInfo refresh, got %+v", merged.GPU)
	}
}

func TestUpdateNodeStatsClockRollbackAndOutOfOrderDiskDetails(t *testing.T) {
	store := newTestStore(t)

	baseTS := time.Now().Unix()
	if _, _, err := store.updateNodeStats(metrics.NodeStats{
		NodeID:     "node-ntp",
		Timestamp:  baseTS + 120,
		CPU:        metrics.CPUInfo{UsagePercent: 80},
		StaticInfo: true,
		OS:         "Windows 11",
	}); err != nil {
		t.Fatalf("initial updateNodeStats failed: %v", err)
	}

	// Minor out-of-order frame (5s behind) keeps newer dynamic CPU yet MUST NOT drop fresh DiskDetails.
	if _, _, err := store.updateNodeStats(metrics.NodeStats{
		NodeID:               "node-ntp",
		Timestamp:            baseTS + 115,
		CPU:                  metrics.CPUInfo{UsagePercent: 10},
		DiskType:             "NVMe",
		DiskDetailsCollected: true,
		DiskDetailsUpdatedAt: baseTS + 115,
		DiskDetails: []metrics.DiskDevice{
			{Name: "PhysicalDrive0", Type: "NVMe", System: true, Total: 1_000_000_000_000},
			{Name: "Z:", Model: "CloudFS", Type: "Cloud", Total: 10_000_000_000_000},
		},
	}); err != nil {
		t.Fatalf("out-of-order disk details updateNodeStats failed: %v", err)
	}

	store.mu.RLock()
	afterOOO := store.nodes["node-ntp"].Stats
	store.mu.RUnlock()
	if afterOOO.CPU.UsagePercent != 80 {
		t.Fatalf("expected newer CPU 80 preserved on 5s out-of-order frame, got %v", afterOOO.CPU.UsagePercent)
	}
	if len(afterOOO.DiskDetails) != 2 || afterOOO.DiskType != "NVMe" {
		t.Fatalf("expected DiskDetails & DiskType preserved on out-of-order frame, got type=%q details=%+v", afterOOO.DiskType, afterOOO.DiskDetails)
	}

	// Significant NTP clock rollback (>30s backward) must replace dynamic stats rather than freezing the node.
	if _, _, err := store.updateNodeStats(metrics.NodeStats{
		NodeID:    "node-ntp",
		Timestamp: baseTS,
		CPU:       metrics.CPUInfo{UsagePercent: 33},
	}); err != nil {
		t.Fatalf("clock rollback updateNodeStats failed: %v", err)
	}

	store.mu.RLock()
	afterRollback := store.nodes["node-ntp"].Stats
	store.mu.RUnlock()
	if afterRollback.CPU.UsagePercent != 33 || afterRollback.Timestamp != baseTS {
		t.Fatalf("expected NTP clock rollback accepted, got cpu=%v ts=%d", afterRollback.CPU.UsagePercent, afterRollback.Timestamp)
	}
	if len(afterRollback.DiskDetails) != 2 {
		t.Fatalf("expected DiskDetails retained across NTP rollback, got %+v", afterRollback.DiskDetails)
	}
}

func TestPublicNodeViewMapsCloudDiskTypeToHDD(t *testing.T) {
	adminView := NodeView{
		DiskType: "NVMe",
		Stats: metrics.NodeStats{
			NodeID:   "node-cloud-disk",
			DiskType: "NVMe",
			DiskDetails: []metrics.DiskDevice{
				{Name: "PhysicalDrive0", Type: "NVMe", System: true, Total: 1_000_000_000_000},
				{Name: "Z:", Model: "OpenList · NTFS", Type: "Cloud", Total: 10_000_000_000_000},
				{Name: "Y:", Model: "Drive2", Type: "云盘", Total: 5_000_000_000_000},
				{Name: "N:", Model: `\\nas\share`, Type: "Network", Total: 2_000_000_000_000},
			},
		},
	}
	pub := publicNodeView(adminView)
	if pub.DiskType != "NVMe" || pub.Stats.DiskType != "NVMe" {
		t.Fatalf("expected NVMe system disk type preserved, got view=%q stats=%q", pub.DiskType, pub.Stats.DiskType)
	}
	if len(pub.Stats.DiskDetails) != 4 {
		t.Fatalf("expected 4 public disk entries, got %d", len(pub.Stats.DiskDetails))
	}
	if pub.Stats.DiskDetails[0].Type != "NVMe" ||
		pub.Stats.DiskDetails[1].Type != "HDD" ||
		pub.Stats.DiskDetails[2].Type != "HDD" ||
		pub.Stats.DiskDetails[3].Type != "Network" {
		t.Fatalf("unexpected public disk types: %+v", pub.Stats.DiskDetails)
	}
	// Ensure adminView was NOT mutated in place.
	if adminView.Stats.DiskDetails[1].Type != "Cloud" {
		t.Fatalf("expected adminView Cloud type untouched, got %q", adminView.Stats.DiskDetails[1].Type)
	}

	// Explicit Cloud node-level disk_type is also projected to HDD publicly.
	cloudOnly := publicNodeView(NodeView{DiskType: "Cloud", Stats: metrics.NodeStats{DiskType: "云盘"}})
	if cloudOnly.DiskType != "HDD" || cloudOnly.Stats.DiskType != "HDD" {
		t.Fatalf("expected Cloud node DiskType projected to HDD publicly, got view=%q stats=%q", cloudOnly.DiskType, cloudOnly.Stats.DiskType)
	}
}

func TestResolveAgentUpdateSupportedAllowsHTTPControlPlane(t *testing.T) {
	httpStats := metrics.NodeStats{
		NodeID:            "node-http-1",
		OS:                "linux",
		DeployMode:        "systemd",
		AgentRemoteUpdate: true,
	}
	if !resolveAgentUpdateSupported(httpStats) {
		t.Fatalf("expected HTTP agent to support remote updates, got reason=%q", resolveAgentUpdateUnsupportedReason(httpStats))
	}

	// Older agents reporting AgentUpdateInsecure=true over HTTP must also be accepted
	// as long as AgentRemoteUpdate is true and AgentUpdateDisabled is false.
	legacyHTTPStats := metrics.NodeStats{
		NodeID:              "node-http-legacy",
		OS:                  "linux",
		DeployMode:          "systemd",
		AgentRemoteUpdate:   true,
		AgentUpdateDisabled: false,
		AgentUpdateInsecure: true,
	}
	if !resolveAgentUpdateSupported(legacyHTTPStats) {
		t.Fatalf("expected legacy HTTP agent with AgentUpdateInsecure=true to support remote updates, got reason=%q", resolveAgentUpdateUnsupportedReason(legacyHTTPStats))
	}

	legacyDockerHTTPStats := metrics.NodeStats{
		NodeID:              "node-http-docker",
		OS:                  "linux",
		DeployMode:          "docker",
		DockerManagedUpdate: true,
		AgentRemoteUpdate:   true,
		AgentUpdateDisabled: false,
		AgentUpdateInsecure: true,
	}
	if !resolveAgentUpdateSupported(legacyDockerHTTPStats) {
		t.Fatalf("expected docker-managed HTTP agent to support remote updates, got reason=%q", resolveAgentUpdateUnsupportedReason(legacyDockerHTTPStats))
	}

	inContainerDockerStats := metrics.NodeStats{
		NodeID:              "node-docker-in-container",
		OS:                  "Alpine Linux 3.21",
		Arch:                "amd64",
		DeployMode:          "docker",
		DockerManagedUpdate: false,
		AgentRemoteUpdate:   true,
		AgentUpdateDisabled: false,
	}
	if !resolveAgentUpdateSupported(inContainerDockerStats) {
		t.Fatalf("expected in-container docker agent to support remote updates, got reason=%q", resolveAgentUpdateUnsupportedReason(inContainerDockerStats))
	}
	if reason := resolveAgentUpdateUnsupportedReason(inContainerDockerStats); reason != "" {
		t.Fatalf("expected empty unsupported reason for in-container docker agent, got %q", reason)
	}
	if mode := resolveAgentUpdateMode(inContainerDockerStats); mode != string(updater.DeployModeDocker) {
		t.Fatalf("expected update mode %q for in-container docker agent, got %q", updater.DeployModeDocker, mode)
	}

	incapableDockerStats := inContainerDockerStats
	incapableDockerStats.AgentRemoteUpdate = false
	if resolveAgentUpdateSupported(incapableDockerStats) {
		t.Fatalf("expected docker agent with AgentRemoteUpdate=false to remain unsupported")
	}
	dockerReason := resolveAgentUpdateUnsupportedReason(incapableDockerStats)
	if !strings.Contains(dockerReason, "Docker Agent") || !strings.Contains(dockerReason, "/app") || !strings.Contains(dockerReason, "CM_ENABLE_DOCKER_UPDATE=1") {
		t.Fatalf("expected clear Docker-specific unsupported reason, got %q", dockerReason)
	}

	disabledStats := legacyHTTPStats
	disabledStats.AgentUpdateDisabled = true
	if resolveAgentUpdateSupported(disabledStats) {
		t.Fatalf("expected AgentUpdateDisabled=true to remain unsupported")
	}
	if got := resolveAgentUpdateUnsupportedReason(disabledStats); got != "当前 Agent 已禁用远程更新" {
		t.Fatalf("unexpected disabled reason: %q", got)
	}

	incapableStats := legacyHTTPStats
	incapableStats.AgentRemoteUpdate = false
	if resolveAgentUpdateSupported(incapableStats) {
		t.Fatalf("expected AgentRemoteUpdate=false to remain unsupported")
	}
	if got := resolveAgentUpdateUnsupportedReason(incapableStats); got != "当前 Agent 未上报远程更新能力" {
		t.Fatalf("unexpected incapable non-docker reason: %q", got)
	}

	winCapableStats := metrics.NodeStats{
		NodeID:            "node-win-1",
		OS:                "Microsoft Windows Server 2022",
		Arch:              "amd64",
		DeployMode:        "binary",
		AgentRemoteUpdate: true,
	}
	if !resolveAgentUpdateSupported(winCapableStats) {
		t.Fatalf("expected capable Windows agent to support remote updates, got reason=%q", resolveAgentUpdateUnsupportedReason(winCapableStats))
	}
	winLegacyStats := winCapableStats
	winLegacyStats.AgentRemoteUpdate = false
	if resolveAgentUpdateSupported(winLegacyStats) {
		t.Fatalf("expected legacy Windows agent with AgentRemoteUpdate=false to remain unsupported")
	}

	store := newTestStore(t)
	store.settings.AgentToken = "bootstrap-token-secret"
	issued, apiErr := store.registerAgentAuthToken("node-idempotent-1", "bootstrap-token-secret", time.Now())
	if apiErr != nil || issued == "" {
		t.Fatalf("initial registerAgentAuthToken failed: tok=%q err=%v", issued, apiErr)
	}
	confirmed, apiErr := store.registerAgentAuthToken("node-idempotent-1", issued, time.Now())
	if apiErr != nil || confirmed != issued {
		t.Fatalf("expected idempotent confirmation of node dedicated token, got tok=%q err=%v", confirmed, apiErr)
	}
}

func TestAgentUpdateReleaseAssetErrorDockerValidation(t *testing.T) {
	inContainerDocker := metrics.NodeStats{
		NodeID:              "node-docker-binary",
		OS:                  "Alpine Linux 3.21",
		Arch:                "amd64",
		DeployMode:          "docker",
		DockerManagedUpdate: false,
		AgentRemoteUpdate:   true,
	}
	validRelease := updater.ReleaseInfo{
		LatestVersion: "1.2.3",
		DownloadURL:   "https://github.com/crazy0x70/CyberMonitor/releases/download/v1.2.3/cyber-monitor-agent-linux-amd64",
		ChecksumURL:   "https://github.com/crazy0x70/CyberMonitor/releases/download/v1.2.3/SHA256SUMS",
	}

	if msg := agentUpdateReleaseAssetError(inContainerDocker, validRelease); msg != "" {
		t.Fatalf("expected valid release assets accepted for in-container docker agent, got %q", msg)
	}

	missingDownload := validRelease
	missingDownload.DownloadURL = ""
	if msg := agentUpdateReleaseAssetError(inContainerDocker, missingDownload); msg == "" {
		t.Fatalf("expected missing DownloadURL rejected for in-container docker agent")
	}

	missingChecksum := validRelease
	missingChecksum.ChecksumURL = ""
	if msg := agentUpdateReleaseAssetError(inContainerDocker, missingChecksum); msg == "" {
		t.Fatalf("expected missing ChecksumURL rejected for in-container docker agent")
	}

	tamperedDownload := validRelease
	tamperedDownload.DownloadURL = "https://evil.example/crazy0x70/CyberMonitor/releases/download/v1.2.3/cyber-monitor-agent-linux-amd64"
	if msg := agentUpdateReleaseAssetError(inContainerDocker, tamperedDownload); msg == "" {
		t.Fatalf("expected tampered DownloadURL rejected for in-container docker agent")
	}

	wrongArchDownload := validRelease
	wrongArchDownload.DownloadURL = "https://github.com/crazy0x70/CyberMonitor/releases/download/v1.2.3/cyber-monitor-agent-linux-arm64"
	if msg := agentUpdateReleaseAssetError(inContainerDocker, wrongArchDownload); msg == "" {
		t.Fatalf("expected mismatched arch DownloadURL rejected for in-container docker agent")
	}

	tamperedChecksum := validRelease
	tamperedChecksum.ChecksumURL = "https://github.com/crazy0x70/CyberMonitor/releases/download/v1.2.4/SHA256SUMS"
	if msg := agentUpdateReleaseAssetError(inContainerDocker, tamperedChecksum); msg == "" {
		t.Fatalf("expected mismatched tag ChecksumURL rejected for in-container docker agent")
	}

	// docker-managed nodes also validate DownloadURL & ChecksumURL when a binary asset URL is present,
	// and only bypass the missing-asset error when DownloadURL is empty (fallback to image recreation).
	dockerManaged := inContainerDocker
	dockerManaged.DockerManagedUpdate = true
	if msg := agentUpdateReleaseAssetError(dockerManaged, validRelease); msg != "" {
		t.Fatalf("expected valid release assets accepted for docker-managed agent, got %q", msg)
	}
	if msg := agentUpdateReleaseAssetError(dockerManaged, tamperedDownload); msg == "" {
		t.Fatalf("expected tampered DownloadURL rejected for docker-managed agent when DownloadURL is non-empty")
	}
	if msg := agentUpdateReleaseAssetError(dockerManaged, missingChecksum); msg == "" {
		t.Fatalf("expected missing ChecksumURL rejected for docker-managed agent when DownloadURL is non-empty")
	}
	if msg := agentUpdateReleaseAssetError(dockerManaged, missingDownload); msg != "" {
		t.Fatalf("expected empty DownloadURL allowed as fallback for docker-managed agent, got %q", msg)
	}
	missingVersion := missingDownload
	missingVersion.LatestVersion = ""
	if msg := agentUpdateReleaseAssetError(dockerManaged, missingVersion); msg == "" {
		t.Fatalf("expected missing LatestVersion rejected even for docker-managed agent")
	}
}

func TestPublicTrafficProjectionAndCycleRollover(t *testing.T) {
	// 1. Direct effectiveTrafficView unit checks: nil, zero now, billing modes, rollover, Feb clamp.
	if used, cycleStart := effectiveTrafficView(nil, time.Now()); used != 0 || cycleStart != 0 {
		t.Fatalf("expected nil profile to return (0,0), got (%d,%d)", used, cycleStart)
	}

	feb28 := time.Date(2026, time.February, 28, 12, 0, 0, 0, time.Local)
	feb28Cycle := trafficCycleStartFor(feb28, 31).Unix()
	jan31Cycle := trafficCycleStartFor(time.Date(2026, time.January, 31, 12, 0, 0, 0, time.Local), 31).Unix()
	rolloverProfile := &NodeProfile{
		TrafficLimitBytes: 1_000_000_000_000,
		TrafficLimitType:  "sum",
		TrafficResetDay:   31,
		TrafficCounter: &TrafficCounter{
			CycleStart: jan31Cycle,
			AccSent:    400_000_000_000,
			AccRecv:    300_000_000_000,
		},
	}
	if used, cycleStart := effectiveTrafficView(rolloverProfile, feb28); used != 0 || cycleStart != feb28Cycle {
		t.Fatalf("expected rollover on Feb 28 (resetDay=31) -> (0, %d), got (%d, %d)", feb28Cycle, used, cycleStart)
	}

	// Zero now falls back to time.Now().
	zeroNowProfile := &NodeProfile{TrafficLimitBytes: 1_000_000_000, TrafficResetDay: 1}
	if used, cycleStart := effectiveTrafficView(zeroNowProfile, time.Time{}); used != 0 || cycleStart <= 0 {
		t.Fatalf("expected quota profile with nil counter & zero now to return (0, >0), got (%d, %d)", used, cycleStart)
	}
	noQuotaNilCounter := &NodeProfile{TrafficLimitBytes: 0, TrafficResetDay: 1}
	if used, cycleStart := effectiveTrafficView(noQuotaNilCounter, feb28); used != 0 || cycleStart != 0 {
		t.Fatalf("expected no-quota profile with nil counter to return (0, 0), got (%d, %d)", used, cycleStart)
	}

	// 2. publicNodeView direct projection: preserves normalized traffic fields when TrafficLimitBytes > 0,
	// omits all 5 when == 0, and always strips every admin/security redline field.
	adminPopulated := NodeView{
		ServerID:                 "srv-hidden-id",
		AlertEnabled:             true,
		DiskCheckIntervalSec:     3600,
		ScopedTestIDs:            []string{"scoped-1"},
		AgentUpdateSupported:     true,
		AgentUpdateMode:          "systemd",
		AgentUpdateState:         "updating",
		AgentUpdateTargetVersion: "v9.9.9",
		AgentUpdateMessage:       "secret",
		TrafficLimitBytes:        500_000_000_000,
		TrafficLimitType:         "invalid-mode",
		TrafficResetDay:          99,
		TrafficUsedBytes:         123_456_789,
		TrafficCycleStart:        feb28Cycle,
		Stats: metrics.NodeStats{
			NodeID:              "node-redline",
			PublicIPv4:          "198.51.100.5",
			PublicIPv6:          "2001:db8::5",
			DeployMode:          "systemd",
			AgentVersion:        "v2.0.0",
			AgentUpdateDisabled: true,
			AgentUpdateInsecure: true,
			DockerManagedUpdate: true,
			AgentRemoteUpdate:   true,
		},
	}
	pubQuota := publicNodeView(adminPopulated)
	if pubQuota.ServerID != "" || pubQuota.AlertEnabled || pubQuota.DiskCheckIntervalSec != 0 ||
		len(pubQuota.ScopedTestIDs) != 0 || pubQuota.AgentUpdateSupported || pubQuota.AgentUpdateMode != "" ||
		pubQuota.AgentUpdateState != "" || pubQuota.AgentUpdateTargetVersion != "" || pubQuota.AgentUpdateMessage != "" ||
		pubQuota.Stats.PublicIPv4 != "" || pubQuota.Stats.PublicIPv6 != "" || pubQuota.Stats.DeployMode != "" ||
		pubQuota.Stats.AgentVersion != "" || pubQuota.Stats.AgentUpdateDisabled || pubQuota.Stats.AgentUpdateInsecure ||
		pubQuota.Stats.DockerManagedUpdate || pubQuota.Stats.AgentRemoteUpdate {
		t.Fatalf("publicNodeView leaked admin/security redline field: %+v", pubQuota)
	}
	if pubQuota.TrafficLimitBytes != 500_000_000_000 ||
		pubQuota.TrafficLimitType != "sum" ||
		pubQuota.TrafficResetDay != 1 ||
		pubQuota.TrafficUsedBytes != 123_456_789 ||
		pubQuota.TrafficCycleStart != feb28Cycle {
		t.Fatalf("publicNodeView did not preserve/normalize traffic fields: %+v", pubQuota)
	}

	adminNoQuota := adminPopulated
	adminNoQuota.TrafficLimitBytes = 0
	pubNoQuota := publicNodeView(adminNoQuota)
	if pubNoQuota.TrafficLimitBytes != 0 || pubNoQuota.TrafficLimitType != "" ||
		pubNoQuota.TrafficResetDay != 0 || pubNoQuota.TrafficUsedBytes != 0 || pubNoQuota.TrafficCycleStart != 0 {
		t.Fatalf("publicNodeView must zero all 5 traffic fields when TrafficLimitBytes==0: %+v", pubNoQuota)
	}

	// 3. End-to-end publicSnapshotLocked + JSON serialization across modes, no-quota omission, and rollover.
	store := newTestStore(t)
	now := time.Now().Truncate(time.Second)
	currentCycleDay1 := trafficCycleStartFor(now, 1).Unix()
	currentCycleDay10 := trafficCycleStartFor(now, 10).Unix()
	currentCycleDay15 := trafficCycleStartFor(now, 15).Unix()
	prevCycleDay1 := trafficCycleStartFor(trafficCycleStartFor(now, 1).Add(-24*time.Hour), 1).Unix()

	type modeCase struct {
		nodeID     string
		limitType  string
		wantType   string
		resetDay   int
		wantReset  int
		accSent    uint64
		accRecv    uint64
		wantUsed   uint64
		cycleStart int64
	}
	modeCases := []modeCase{
		{nodeID: "quota-sum", limitType: "", wantType: "sum", resetDay: 0, wantReset: 1, accSent: 300_000, accRecv: 700_000, wantUsed: 1_000_000, cycleStart: currentCycleDay1},
		{nodeID: "quota-max", limitType: "max", wantType: "max", resetDay: 15, wantReset: 15, accSent: 300_000, accRecv: 700_000, wantUsed: 700_000, cycleStart: currentCycleDay15},
		{nodeID: "quota-up", limitType: "up", wantType: "up", resetDay: 1, wantReset: 1, accSent: 300_000, accRecv: 700_000, wantUsed: 300_000, cycleStart: currentCycleDay1},
		{nodeID: "quota-down", limitType: "down", wantType: "down", resetDay: 15, wantReset: 15, accSent: 300_000, accRecv: 700_000, wantUsed: 700_000, cycleStart: currentCycleDay15},
	}
	for _, tc := range modeCases {
		store.nodes[tc.nodeID] = NodeState{
			Stats:    metrics.NodeStats{NodeID: tc.nodeID, Hostname: tc.nodeID},
			LastSeen: now,
		}
		store.profiles[tc.nodeID] = &NodeProfile{
			Alias:             tc.nodeID,
			TrafficLimitBytes: 1_000_000_000_000,
			TrafficLimitType:  tc.limitType,
			TrafficResetDay:   tc.resetDay,
			TrafficCounter: &TrafficCounter{
				CycleStart: tc.cycleStart,
				AccSent:    tc.accSent,
				AccRecv:    tc.accRecv,
			},
		}
	}

	// Node with TrafficLimitBytes == 0 and accumulated TrafficCounter: must omit all 5 traffic_* keys publicly.
	store.nodes["quota-none"] = NodeState{
		Stats:    metrics.NodeStats{NodeID: "quota-none", Hostname: "quota-none"},
		LastSeen: now,
	}
	store.profiles["quota-none"] = &NodeProfile{
		Alias:             "quota-none",
		TrafficLimitBytes: 0,
		TrafficLimitType:  "sum",
		TrafficResetDay:   10,
		TrafficCounter: &TrafficCounter{
			CycleStart: currentCycleDay10,
			AccSent:    999_000,
			AccRecv:    888_000,
		},
	}

	// Offline node with stale previous-cycle counter (and no traffic_quota alert rule): must immediately roll over to 0 used.
	store.nodes["quota-rollover"] = NodeState{
		Stats:    metrics.NodeStats{NodeID: "quota-rollover", Hostname: "quota-rollover"},
		LastSeen: now.Add(-2 * time.Hour),
	}
	store.profiles["quota-rollover"] = &NodeProfile{
		Alias:             "quota-rollover",
		TrafficLimitBytes: 200_000_000_000,
		TrafficLimitType:  "sum",
		TrafficResetDay:   1,
		TrafficCounter: &TrafficCounter{
			CycleStart: prevCycleDay1,
			AccSent:    150_000_000_000,
			AccRecv:    60_000_000_000,
		},
	}

	store.mu.RLock()
	publicViews := store.publicSnapshotLocked()
	store.mu.RUnlock()

	pubByID := make(map[string]NodeView, len(publicViews))
	pubJSONByID := make(map[string]map[string]any, len(publicViews))
	for _, view := range publicViews {
		pubByID[view.Stats.NodeID] = view
		raw, err := json.Marshal(view)
		if err != nil {
			t.Fatalf("json.Marshal(%s) failed: %v", view.Stats.NodeID, err)
		}
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatalf("json.Unmarshal(%s) failed: %v", view.Stats.NodeID, err)
		}
		pubJSONByID[view.Stats.NodeID] = m
	}

	for _, tc := range modeCases {
		v, ok := pubByID[tc.nodeID]
		if !ok {
			t.Fatalf("missing %s in public snapshot", tc.nodeID)
		}
		if v.TrafficLimitBytes != 1_000_000_000_000 ||
			v.TrafficLimitType != tc.wantType ||
			v.TrafficResetDay != tc.wantReset ||
			v.TrafficUsedBytes != tc.wantUsed ||
			v.TrafficCycleStart != tc.cycleStart {
			t.Fatalf("%s unexpected public traffic projection: %+v", tc.nodeID, v)
		}
		jm := pubJSONByID[tc.nodeID]
		if jm["traffic_limit_type"] != tc.wantType ||
			jm["traffic_reset_day"] != float64(tc.wantReset) ||
			jm["traffic_used_bytes"] != float64(tc.wantUsed) ||
			jm["traffic_cycle_start"] != float64(tc.cycleStart) {
			t.Fatalf("%s unexpected JSON traffic fields: %v", tc.nodeID, jm)
		}
	}

	noQuotaJSON := pubJSONByID["quota-none"]
	for _, key := range []string{"traffic_limit_bytes", "traffic_limit_type", "traffic_reset_day", "traffic_used_bytes", "traffic_cycle_start"} {
		if _, exists := noQuotaJSON[key]; exists {
			t.Fatalf("quota-none must omit %s in public JSON, got %v", key, noQuotaJSON)
		}
	}

	rolloverView := pubByID["quota-rollover"]
	if rolloverView.TrafficUsedBytes != 0 || rolloverView.TrafficCycleStart != currentCycleDay1 {
		t.Fatalf("quota-rollover expected (used=0, cycleStart=%d), got (used=%d, cycleStart=%d)",
			currentCycleDay1, rolloverView.TrafficUsedBytes, rolloverView.TrafficCycleStart)
	}
	rolloverJSON := pubJSONByID["quota-rollover"]
	if _, exists := rolloverJSON["traffic_used_bytes"]; exists {
		t.Fatalf("quota-rollover expected traffic_used_bytes omitted at 0 via omitempty, got %v", rolloverJSON)
	}
	if rolloverJSON["traffic_cycle_start"] != float64(currentCycleDay1) ||
		rolloverJSON["traffic_limit_bytes"] != float64(200_000_000_000) ||
		rolloverJSON["traffic_limit_type"] != "sum" ||
		rolloverJSON["traffic_reset_day"] != float64(1) {
		t.Fatalf("quota-rollover unexpected public JSON after rollover: %v", rolloverJSON)
	}

	// AdminSnapshot must also reflect rollover immediately for quota-rollover and keep counter usage for quota-none.
	adminViews := store.AdminSnapshot()
	adminByID := make(map[string]NodeView, len(adminViews))
	for _, view := range adminViews {
		adminByID[view.Stats.NodeID] = view
	}
	if adminRoll := adminByID["quota-rollover"]; adminRoll.TrafficUsedBytes != 0 || adminRoll.TrafficCycleStart != currentCycleDay1 {
		t.Fatalf("admin snapshot expected rollover (used=0, cycleStart=%d), got (used=%d, cycleStart=%d)",
			currentCycleDay1, adminRoll.TrafficUsedBytes, adminRoll.TrafficCycleStart)
	}
	if adminNoQuotaView := adminByID["quota-none"]; adminNoQuotaView.TrafficUsedBytes != 1_887_000 || adminNoQuotaView.TrafficCycleStart != currentCycleDay10 {
		t.Fatalf("admin snapshot expected quota-none usage retained (1887000, %d), got (%d, %d)",
			currentCycleDay10, adminNoQuotaView.TrafficUsedBytes, adminNoQuotaView.TrafficCycleStart)
	}
}

func TestTrafficCycleWindowUpdateProfileAndOfflineReconcile(t *testing.T) {
	// 1. trafficCycleWindowFor boundary clamping (month-end 31 -> Feb 28 / leap Feb 29, year wrap).
	jan31 := time.Date(2026, time.January, 31, 12, 0, 0, 0, time.Local)
	cs, ncs := trafficCycleWindowFor(jan31, 31)
	if !cs.Equal(time.Date(2026, time.January, 31, 0, 0, 0, 0, time.Local)) ||
		!ncs.Equal(time.Date(2026, time.February, 28, 0, 0, 0, 0, time.Local)) {
		t.Fatalf("unexpected non-leap Jan 31 window: [%v, %v)", cs, ncs)
	}
	leapJan31 := time.Date(2024, time.January, 31, 12, 0, 0, 0, time.Local)
	csLeap, ncsLeap := trafficCycleWindowFor(leapJan31, 31)
	if !csLeap.Equal(time.Date(2024, time.January, 31, 0, 0, 0, 0, time.Local)) ||
		!ncsLeap.Equal(time.Date(2024, time.February, 29, 0, 0, 0, 0, time.Local)) {
		t.Fatalf("unexpected leap Jan 31 window: [%v, %v)", csLeap, ncsLeap)
	}
	dec15 := time.Date(2026, time.December, 15, 8, 0, 0, 0, time.Local)
	csDec, ncsDec := trafficCycleWindowFor(dec15, 15)
	if !csDec.Equal(time.Date(2026, time.December, 15, 0, 0, 0, 0, time.Local)) ||
		!ncsDec.Equal(time.Date(2027, time.January, 15, 0, 0, 0, 0, time.Local)) {
		t.Fatalf("unexpected year-rollover window: [%v, %v)", csDec, ncsDec)
	}

	// 2. Deterministic forward, backward, and future-cycle reconciliation + applyTrafficCounterLocked.
	jun15 := time.Date(2026, time.June, 15, 12, 0, 0, 0, time.Local)
	jun1 := time.Date(2026, time.June, 1, 0, 0, 0, 0, time.Local).Unix()
	jun10 := time.Date(2026, time.June, 10, 0, 0, 0, 0, time.Local).Unix()
	may20 := time.Date(2026, time.May, 20, 0, 0, 0, 0, time.Local).Unix()
	jul1 := time.Date(2026, time.July, 1, 0, 0, 0, 0, time.Local).Unix()

	store := newTestStore(t)
	store.settings.AlertRules = []AlertRule{
		builtinOfflineAlertRule(300),
		{ID: "r_trf", Name: "Traffic", Enabled: true, Metric: alertMetricTrafficQuota, Threshold: 80, Scope: AlertScope{Mode: alertScopeAll}},
	}
	store.nodes["n-cycle"] = NodeState{
		Stats: metrics.NodeStats{
			NodeID:    "n-cycle",
			UptimeSec: 5000,
			Network:   metrics.NetworkIO{BytesSent: 10_000, BytesRecv: 20_000},
		},
		LastSeen: jun15,
	}

	// Forward shift: resetDay 1 -> 10 puts old CycleStart (Jun 1) before new window [Jun 10, Jul 10) => resets usage & step states.
	pForward := &NodeProfile{
		TrafficLimitBytes: 1_000_000,
		TrafficResetDay:   10,
		TrafficCounter: &TrafficCounter{
			CycleStart: jun1,
			AccSent:    400_000,
			AccRecv:    500_000,
			LastSent:   1_000,
			LastRecv:   2_000,
		},
	}
	store.alertStates[ruleStateKey("n-cycle", "r_trf")] = RuleAlertState{State: ruleStateFiring, LastStepPct: 90}
	if !trafficCounterNeedsCycleReset(pForward, jun15) {
		t.Fatalf("expected forward-shifted cycle to need reset")
	}
	if used, csView := effectiveTrafficView(pForward, jun15); used != 0 || csView != jun10 {
		t.Fatalf("effectiveTrafficView forward-shifted got (%d, %d), want (0, %d)", used, csView, jun10)
	}
	changed, reset := store.reconcileTrafficCounterCycleLocked("n-cycle", pForward, jun15)
	if !changed || !reset {
		t.Fatalf("expected reconcile forward shift (true, true), got (%v, %v)", changed, reset)
	}
	if pForward.TrafficCounter.CycleStart != jun10 ||
		pForward.TrafficCounter.AccSent != 0 ||
		pForward.TrafficCounter.AccRecv != 0 ||
		pForward.TrafficCounter.LastSent != 10_000 ||
		pForward.TrafficCounter.LastRecv != 20_000 {
		t.Fatalf("unexpected counter after forward reset: %+v", pForward.TrafficCounter)
	}
	if _, exists := store.alertStates[ruleStateKey("n-cycle", "r_trf")]; exists {
		t.Fatalf("expected traffic_quota alert state cleared on forward reset")
	}

	// Backward widening: resetDay 10 -> 1 puts existing CycleStart (Jun 10) strictly inside (Jun 1, Jul 1) => align CycleStart, retain usage.
	pBackward := &NodeProfile{
		TrafficLimitBytes: 1_000_000,
		TrafficResetDay:   1,
		TrafficCounter: &TrafficCounter{
			CycleStart: jun10,
			AccSent:    120_000,
			AccRecv:    230_000,
			LastSent:   10_000,
			LastRecv:   20_000,
		},
	}
	if trafficCounterNeedsCycleReset(pBackward, jun15) {
		t.Fatalf("backward-widened cycle within [Jun 1, Jul 1) must not trigger reset")
	}
	if used, csView := effectiveTrafficView(pBackward, jun15); used != 350_000 || csView != jun1 {
		t.Fatalf("effectiveTrafficView backward-widened got (%d, %d), want (350000, %d)", used, csView, jun1)
	}
	// applyTrafficCounterLocked aligns CycleStart to Jun 1 AND still accumulates incoming bytes on the same tick.
	ch, cyc := store.applyTrafficCounterLocked("n-cycle", pBackward, metrics.NodeStats{
		UptimeSec: 5005,
		Network:   metrics.NetworkIO{BytesSent: 11_000, BytesRecv: 22_000},
	}, 5000, jun15)
	if !ch || !cyc {
		t.Fatalf("expected applyTrafficCounterLocked backward align (true, true), got (%v, %v)", ch, cyc)
	}
	if pBackward.TrafficCounter.CycleStart != jun1 || pBackward.TrafficCounter.AccSent != 121_000 || pBackward.TrafficCounter.AccRecv != 232_000 {
		t.Fatalf("unexpected counter after backward align + tick: %+v", pBackward.TrafficCounter)
	}

	// Backward widening crossing into previous month: resetDay 10 -> 20 puts CycleStart (Jun 10) inside (May 20, Jun 20).
	pBackPrevMonth := &NodeProfile{
		TrafficLimitBytes: 1_000_000,
		TrafficResetDay:   20,
		TrafficCounter: &TrafficCounter{
			CycleStart: jun10,
			AccSent:    50_000,
			AccRecv:    70_000,
		},
	}
	ch, cyc = store.reconcileTrafficCounterCycleLocked("n-cycle", pBackPrevMonth, jun15)
	if !ch || !cyc || pBackPrevMonth.TrafficCounter.CycleStart != may20 || pBackPrevMonth.TrafficCounter.AccSent != 50_000 || pBackPrevMonth.TrafficCounter.AccRecv != 70_000 {
		t.Fatalf("expected backward align to May 20 retaining usage, got ch=%v cyc=%v counter=%+v", ch, cyc, pBackPrevMonth.TrafficCounter)
	}

	// Future CycleStart (>= nextCycleStart): must reset usage and cycle start.
	pFuture := &NodeProfile{
		TrafficLimitBytes: 1_000_000,
		TrafficResetDay:   1,
		TrafficCounter: &TrafficCounter{
			CycleStart: jul1,
			AccSent:    700_000,
			AccRecv:    200_000,
			LastSent:   1_000,
			LastRecv:   2_000,
		},
	}
	if !trafficCounterNeedsCycleReset(pFuture, jun15) {
		t.Fatalf("expected future CycleStart (>= nextCycleStart) to need reset")
	}
	if used, csView := effectiveTrafficView(pFuture, jun15); used != 0 || csView != jun1 {
		t.Fatalf("effectiveTrafficView future cycle got (%d, %d), want (0, %d)", used, csView, jun1)
	}
	ch, cyc = store.reconcileTrafficCounterCycleLocked("n-cycle", pFuture, jun15)
	if !ch || !cyc || pFuture.TrafficCounter.CycleStart != jun1 || pFuture.TrafficCounter.AccSent != 0 || pFuture.TrafficCounter.AccRecv != 0 {
		t.Fatalf("expected future cycle reset to Jun 1 with zero usage, got ch=%v cyc=%v counter=%+v", ch, cyc, pFuture.TrafficCounter)
	}

	// 3. Store.UpdateProfile immediately reconciles & persists forward, backward, and future TrafficResetDay updates.
	persistPath := filepath.Join(t.TempDir(), "state.json")
	storePersist := newTestStore(t)
	storePersist.dataPath = persistPath
	now := time.Now()
	curStartDay1, curNextDay1 := trafficCycleWindowFor(now, 1)
	prevStartDay1 := trafficCycleStartFor(curStartDay1.Add(-24*time.Hour), 1)
	storePersist.nodes["n-upd"] = NodeState{
		Stats: metrics.NodeStats{
			NodeID:  "n-upd",
			Network: metrics.NetworkIO{BytesSent: 55_000, BytesRecv: 66_000},
		},
		LastSeen: now,
	}
	// Case A: stale prior cycle + UpdateProfile(TrafficResetDay=1) resets immediately and persists.
	storePersist.profiles["n-upd"] = &NodeProfile{
		TrafficLimitBytes: 1_000_000,
		TrafficResetDay:   1,
		TrafficCounter: &TrafficCounter{
			CycleStart: prevStartDay1.Unix(),
			AccSent:    300_000,
			AccRecv:    400_000,
			LastSent:   1_000,
			LastRecv:   2_000,
		},
	}
	resetDay1 := 1
	updatedA, ok, err := storePersist.UpdateProfile("n-upd", NodeProfileUpdate{TrafficResetDay: &resetDay1})
	if err != nil || !ok {
		t.Fatalf("UpdateProfile forward/stale failed: ok=%v err=%v", ok, err)
	}
	if updatedA.TrafficCounter.CycleStart != curStartDay1.Unix() ||
		updatedA.TrafficCounter.AccSent != 0 ||
		updatedA.TrafficCounter.AccRecv != 0 ||
		updatedA.TrafficCounter.LastSent != 55_000 ||
		updatedA.TrafficCounter.LastRecv != 66_000 {
		t.Fatalf("UpdateProfile stale reset unexpected counter: %+v", updatedA.TrafficCounter)
	}

	// Case B: backward widening (CycleStart strictly inside (curStartDay1, curNextDay1)) aligns CycleStart & preserves usage.
	storePersist.mu.Lock()
	storePersist.profiles["n-upd"].TrafficCounter = &TrafficCounter{
		CycleStart: curStartDay1.Add(2 * time.Hour).Unix(),
		AccSent:    111_000,
		AccRecv:    222_000,
		LastSent:   55_000,
		LastRecv:   66_000,
	}
	storePersist.mu.Unlock()
	updatedB, ok, err := storePersist.UpdateProfile("n-upd", NodeProfileUpdate{TrafficResetDay: &resetDay1})
	if err != nil || !ok {
		t.Fatalf("UpdateProfile backward align failed: ok=%v err=%v", ok, err)
	}
	if updatedB.TrafficCounter.CycleStart != curStartDay1.Unix() ||
		updatedB.TrafficCounter.AccSent != 111_000 ||
		updatedB.TrafficCounter.AccRecv != 222_000 {
		t.Fatalf("UpdateProfile backward align unexpected counter: %+v", updatedB.TrafficCounter)
	}

	// Case C: future CycleStart (>= curNextDay1) resets immediately and persists to state.json.
	storePersist.mu.Lock()
	storePersist.profiles["n-upd"].TrafficCounter = &TrafficCounter{
		CycleStart: curNextDay1.Add(24 * time.Hour).Unix(),
		AccSent:    888_000,
		AccRecv:    999_000,
		LastSent:   1_000,
		LastRecv:   2_000,
	}
	storePersist.mu.Unlock()
	updatedC, ok, err := storePersist.UpdateProfile("n-upd", NodeProfileUpdate{TrafficResetDay: &resetDay1})
	if err != nil || !ok {
		t.Fatalf("UpdateProfile future reset failed: ok=%v err=%v", ok, err)
	}
	if updatedC.TrafficCounter.CycleStart != curStartDay1.Unix() ||
		updatedC.TrafficCounter.AccSent != 0 ||
		updatedC.TrafficCounter.AccRecv != 0 {
		t.Fatalf("UpdateProfile future reset unexpected counter: %+v", updatedC.TrafficCounter)
	}
	loaded, loadedOK, err := loadPersistedData(persistPath)
	if err != nil || !loadedOK || loaded.Profiles["n-upd"] == nil || loaded.Profiles["n-upd"].TrafficCounter == nil {
		t.Fatalf("failed reloading persisted profile after UpdateProfile: ok=%v err=%v", loadedOK, err)
	}
	if gotC := loaded.Profiles["n-upd"].TrafficCounter; gotC.CycleStart != curStartDay1.Unix() || gotC.AccSent != 0 || gotC.AccRecv != 0 {
		t.Fatalf("persisted TrafficCounter did not reflect immediate reset: %+v", gotC)
	}

	// 4. reconcileProfiles rolls over an offline node WITHOUT any traffic_quota alert rule.
	offlineStore := newTestStore(t)
	offlineStore.settings.AlertRules = []AlertRule{builtinOfflineAlertRule(300)}
	feb27 := time.Date(2026, time.February, 27, 23, 59, 0, 0, time.Local)
	feb28 := time.Date(2026, time.February, 28, 0, 5, 0, 0, time.Local)
	jan31Start := trafficCycleStartFor(feb27, 31).Unix()
	feb28Start := trafficCycleStartFor(feb28, 31).Unix()

	offlineStore.nodes["n-offline"] = NodeState{
		Stats: metrics.NodeStats{
			NodeID:  "n-offline",
			Network: metrics.NetworkIO{BytesSent: 777_000, BytesRecv: 888_000},
		},
		LastSeen: feb27.Add(-6 * time.Hour),
	}
	offlineStore.profiles["n-offline"] = &NodeProfile{
		TrafficLimitBytes: 500_000_000,
		TrafficLimitType:  "sum",
		TrafficResetDay:   31,
		TrafficCounter: &TrafficCounter{
			CycleStart: jan31Start,
			AccSent:    250_000_000,
			AccRecv:    150_000_000,
			LastSent:   100_000,
			LastRecv:   200_000,
		},
	}
	if offlineStore.reconcileProfiles(feb27) {
		t.Fatalf("expected reconcileProfiles before rollover (Feb 27) to return false")
	}
	if !offlineStore.reconcileProfiles(feb28) {
		t.Fatalf("expected reconcileProfiles at rollover (Feb 28) to return true for offline node without traffic_quota rule")
	}
	gotCounter := offlineStore.profiles["n-offline"].TrafficCounter
	if gotCounter.CycleStart != feb28Start ||
		gotCounter.AccSent != 0 ||
		gotCounter.AccRecv != 0 ||
		gotCounter.LastSent != 777_000 ||
		gotCounter.LastRecv != 888_000 {
		t.Fatalf("unexpected counter after offline reconcileProfiles rollover: %+v", gotCounter)
	}
	if offlineStore.reconcileProfiles(feb28.Add(time.Minute)) {
		t.Fatalf("expected steady-state reconcileProfiles after rollover to return false")
	}
}
