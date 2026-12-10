package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"math"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"cyber_monitor/internal/agentrpc"
	"cyber_monitor/internal/metrics"
	"cyber_monitor/internal/server/history"
	"cyber_monitor/internal/updater"

	"github.com/gorilla/websocket"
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
		ID: "ch-feishu", Type: notifyChannelTypeFeishu, Name: "Feishu", Enabled: true,
		Secrets: map[string]string{"webhook": "https://open.feishu.cn/open-apis/bot/v2/hook/test"},
	}}
	store.profiles[nodeID] = &NodeProfile{Alias: "Alpha", AlertEnabled: boolPointer(true)}
	store.nodes[nodeID] = NodeState{Stats: metrics.NodeStats{NodeID: nodeID, NodeName: "alpha", OS: "linux"}, LastSeen: now.Add(-120 * time.Second)}

	_, offlineEvents, _, _ := store.CollectAlertEvents(now)
	if len(offlineEvents) != 1 {
		t.Fatalf("expected 1 offline event, got %d", len(offlineEvents))
	}
	store.RecordAlertDelivery(offlineEvents, map[string]bool{"ch-feishu": false}, true)
	if state := store.alerted[nodeID]; state.RetryCount != 1 || len(state.Delivered) != 0 {
		t.Fatalf("unexpected alerted state after failed attempt: %+v", state)
	}

	retryAt := store.alerted[nodeID].NextRetryAt.Add(time.Second)
	_, retryEvents, _, _ := store.CollectAlertEvents(retryAt)
	if len(retryEvents) != 1 {
		t.Fatalf("expected 1 retry offline event, got %d", len(retryEvents))
	}
	store.RecordAlertDelivery(retryEvents, map[string]bool{"ch-feishu": true}, true)
	if state := store.alerted[nodeID]; state.RetryCount != 0 || !state.Delivered["ch-feishu"] {
		t.Fatalf("expected Delivered recorded and RetryCount reset, got %+v", state)
	}

	recoverAt := retryAt.Add(10 * time.Second)
	store.nodes[nodeID] = NodeState{Stats: metrics.NodeStats{NodeID: nodeID, NodeName: "alpha", OS: "linux"}, LastSeen: recoverAt}
	if _, _, recovered, skipped := store.CollectAlertEvents(recoverAt); len(recovered) != 1 || len(skipped) != 0 {
		t.Fatalf("expected 1 recovery event and 0 skipped, got recovered=%d skipped=%d", len(recovered), len(skipped))
	}
}

func TestHiddenNodePreservedAcrossRestartAndConfigImport(t *testing.T) {
	store := newTestStore(t)
	now := time.Now()
	nodeID := "hidden-node"
	store.settings.Groups = []string{"Prod"}
	store.settings.GroupTree = buildGroupTree([]string{"Prod"})
	store.profiles[nodeID] = &NodeProfile{
		ServerID: "srv-stable-01", Alias: "Secret Node", Groups: []string{"Prod"},
		HideFromDisplay: true, HideFromCR: true, HideFromAll: true, AlertEnabled: boolPointer(true),
		TrafficCounter: &TrafficCounter{CycleStart: now.Add(-24 * time.Hour).Unix(), LastSent: 1000, LastRecv: 2000, AccSent: 50000, AccRecv: 80000},
	}
	store.nodes[nodeID] = NodeState{Stats: metrics.NodeStats{NodeID: nodeID, NodeName: "secret"}, LastSeen: now}

	dataPath := filepath.Join(t.TempDir(), "state.json")
	if err := savePersistedData(dataPath, store.snapshotPersistedLocked()); err != nil {
		t.Fatalf("savePersistedData failed: %v", err)
	}
	loaded, ok, err := loadPersistedData(dataPath)
	if err != nil || !ok || loaded.Profiles[nodeID] == nil || !loaded.Profiles[nodeID].HideFromDisplay || !loaded.Profiles[nodeID].HideFromCR || !loaded.Profiles[nodeID].HideFromAll {
		t.Fatalf("expected hidden flags preserved after reload, ok=%v err=%v profile=%+v", ok, err, loaded.Profiles[nodeID])
	}

	if _, err := store.ImportConfig(store.ExportConfig()); err != nil {
		t.Fatalf("ImportConfig failed: %v", err)
	}
	p := store.profiles[nodeID]
	if p == nil || !p.HideFromDisplay || !p.HideFromCR || !p.HideFromAll || p.ServerID != "srv-stable-01" || p.TrafficCounter == nil || p.TrafficCounter.AccSent != 50000 || p.TrafficCounter.AccRecv != 80000 {
		t.Fatalf("expected hidden flags, ServerID, and TrafficCounter preserved across import, got %+v", p)
	}
	if len(store.Snapshot()) != 0 {
		t.Fatalf("expected hidden node excluded from public Snapshot()")
	}
}

func TestUpdateSettingsValidationDoesNotLeakProfileMutations(t *testing.T) {
	store := newTestStore(t)
	store.settings.Groups = []string{"GroupA", "GroupB"}
	store.settings.GroupTree = buildGroupTree([]string{"GroupA", "GroupB"})
	store.profiles["node-1"] = &NodeProfile{Groups: []string{"GroupA"}, Group: "GroupA"}

	invalidDays := 99
	moves := []GroupMove{{From: "GroupA", To: "GroupB"}}
	if _, err := store.UpdateSettings(SettingsUpdate{GroupMoves: &moves, ResourceHistoryDays: &invalidDays}); err == nil {
		t.Fatalf("expected error for invalid resource_history_days")
	}
	if got := store.profiles["node-1"].Groups; len(got) != 1 || got[0] != "GroupA" {
		t.Fatalf("expected profile groups unchanged after validation failure, got %v", got)
	}
}

func TestAlertLifecycleBehavioral(t *testing.T) {
	store := newTestStore(t)
	webRoot, err := fs.Sub(webFS, "web")
	if err != nil {
		t.Fatalf("fs.Sub: %v", err)
	}
	cfg := Config{JWTSecret: "test-jwt-secret"}
	creds := store.Credentials()
	adminTok, _, err := generateToken(cfg.JWTSecret, creds.AdminUser, creds.TokenSalt)
	if err != nil {
		t.Fatalf("generateToken: %v", err)
	}
	hub := &Hub{clients: map[*websocket.Conn]*hubClient{}}
	mux, _, err := newRouteMuxes(routeDeps{cfg: cfg, store: store, hub: hub, webRoot: webRoot})
	if err != nil {
		t.Fatalf("newRouteMuxes: %v", err)
	}

	doAdmin := func(method, path string, body any) *httptest.ResponseRecorder {
		t.Helper()
		var rdr *bytes.Reader
		if body != nil {
			b, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			rdr = bytes.NewReader(b)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, path, rdr)
		req.Header.Set("Authorization", "Bearer "+adminTok)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	// 1. PUT /api/v1/admin/settings rejects invalid rule IDs and caps threshold DurationSec.
	for _, badID := range []string{"bad|id", "bad id", strings.Repeat("a", 65)} {
		rec := doAdmin(http.MethodPut, "/api/v1/admin/settings", SettingsUpdate{
			AlertRules: &[]AlertRule{builtinOfflineAlertRule(60), {ID: badID, Enabled: true, Metric: alertMetricCPU, Op: alertOpGT, Threshold: 80}},
		})
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for invalid rule ID %q, got %d: %s", badID, rec.Code, rec.Body.String())
		}
	}
	groups := []string{"prod", "dev"}
	rules := []AlertRule{
		{ID: offlineAlertRuleID, Name: "Offline", Enabled: true, Metric: alertMetricOffline, DurationSec: 60, Scope: AlertScope{Mode: alertScopeInclude, Groups: []string{"prod"}}},
		{ID: "cpu_high", Name: "High CPU", Enabled: true, Metric: alertMetricCPU, Op: alertOpGT, Threshold: 80, DurationSec: 200000, Scope: AlertScope{Mode: alertScopeInclude, Groups: []string{"prod"}}},
		{ID: "mem_disabled", Name: "Mem Off", Enabled: false, Metric: alertMetricMemory, Op: alertOpGT, Threshold: 90, Scope: AlertScope{Mode: alertScopeAll}},
	}
	offlineSec := int64(60)
	rec := doAdmin(http.MethodPut, "/api/v1/admin/settings", SettingsUpdate{Groups: &groups, AlertOfflineSec: &offlineSec, AlertRules: &rules})
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT settings failed: %d %s", rec.Code, rec.Body.String())
	}
	var setView SettingsView
	if err := json.Unmarshal(rec.Body.Bytes(), &setView); err != nil {
		t.Fatalf("unmarshal settings view: %v", err)
	}
	if setView.AlertRules[1].DurationSec != maxThresholdDurationSec {
		t.Fatalf("expected DurationSec capped at %d, got %d", maxThresholdDurationSec, setView.AlertRules[1].DurationSec)
	}

	// Switch cpu_high to instant (DurationSec=0) so heartbeats fire immediately via CollectRuleEvents.
	rules[1].DurationSec = 0
	if r := doAdmin(http.MethodPut, "/api/v1/admin/settings", SettingsUpdate{AlertRules: &rules}); r.Code != http.StatusOK {
		t.Fatalf("PUT instant rule failed: %d %s", r.Code, r.Body.String())
	}

	// Ingest nodes: n-valid (prod, enabled), n-muted (prod, muted), n-other (dev), plus pipe-prefix pair ("node" and "node|extra").
	now := time.Now()
	for _, n := range []struct {
		id, group string
		muted     bool
	}{
		{"n-valid", "prod", false},
		{"n-muted", "prod", true},
		{"n-other", "dev", false},
		{"node", "prod", false},
		{"node|extra", "prod", false},
	} {
		if _, _, err := store.updateNodeStats(metrics.NodeStats{NodeID: n.id, NodeName: n.id, CPU: metrics.CPUInfo{UsagePercent: 95}}); err != nil {
			t.Fatalf("updateNodeStats(%s): %v", n.id, err)
		}
		g := []string{n.group}
		ae := !n.muted
		if _, ok, err := store.UpdateProfile(n.id, NodeProfileUpdate{Groups: &g, AlertEnabled: &ae}); err != nil || !ok {
			t.Fatalf("UpdateProfile(%s): ok=%v err=%v", n.id, ok, err)
		}
	}

	// POST /api/v1/admin/alerts/rules/preview reports matching prod nodes (excluding muted/out-of-scope).
	prevRec := doAdmin(http.MethodPost, "/api/v1/admin/alerts/rules/preview", rules[1])
	if prevRec.Code != http.StatusOK {
		t.Fatalf("preview rule HTTP failed: %d %s", prevRec.Code, prevRec.Body.String())
	}

	// Trigger CPU alerts on n-valid, node, node|extra (3 firing); then mark n-valid offline too.
	if b := store.CollectRuleEvents(now.Add(time.Second), RuleEvalCadence{}); len(b) != 1 || len(b[0].Events) != 3 {
		t.Fatalf("expected 3 CPU alerts (n-valid, node, node|extra), got %+v", b)
	}
	store.mu.Lock()
	sValid := store.nodes["n-valid"]
	sValid.LastSeen = now.Add(-120 * time.Second)
	store.nodes["n-valid"] = sValid
	store.mu.Unlock()
	if _, offEvs, _, _ := store.CollectAlertEvents(now.Add(2 * time.Second)); len(offEvs) != 1 {
		t.Fatalf("expected 1 offline event for n-valid, got %d", len(offEvs))
	}

	fetchStatus := func() (SystemStatus, SettingsView) {
		t.Helper()
		var st SystemStatus
		var sv SettingsView
		r1 := doAdmin(http.MethodGet, "/api/v1/admin/system/status", nil)
		r2 := doAdmin(http.MethodGet, "/api/v1/admin/settings", nil)
		if r1.Code != http.StatusOK || r2.Code != http.StatusOK {
			t.Fatalf("status/settings HTTP failed: %d / %d", r1.Code, r2.Code)
		}
		if err := json.Unmarshal(r1.Body.Bytes(), &st); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(r2.Body.Bytes(), &sv); err != nil {
			t.Fatal(err)
		}
		return st, sv
	}

	// 3 CPU alerts + 1 offline alert = 4 firing across 3 distinct nodes (n-valid deduplicated).
	st, sv := fetchStatus()
	if st.Alerts.Firing != 4 || st.Alerts.Nodes != 3 || sv.AlertRuleStatus["cpu_high"].Firing != 3 || sv.AlertRuleStatus[offlineAlertRuleID].Firing != 1 || sv.AlertRuleStatus["mem_disabled"].Firing != 0 {
		t.Fatalf("unexpected alert HTTP status: alerts=%+v ruleStatus=%+v", st.Alerts, sv.AlertRuleStatus)
	}

	// Pipe-prefix isolation: DeleteNode("node") clears "node" without clobbering "node|extra".
	if deleted, err := store.DeleteNode("node"); err != nil || !deleted {
		t.Fatalf("DeleteNode(node): deleted=%v err=%v", deleted, err)
	}
	st, sv = fetchStatus()
	if st.Alerts.Firing != 3 || st.Alerts.Nodes != 2 || sv.AlertRuleStatus["cpu_high"].Firing != 2 {
		t.Fatalf("expected DeleteNode(node) to preserve node|extra, alerts=%+v status=%+v", st.Alerts, sv.AlertRuleStatus)
	}

	// Muting n-valid and disabling AlertOfflineSec=0 immediately drop counts in HTTP responses.
	if _, ok, err := store.UpdateProfile("n-valid", NodeProfileUpdate{AlertEnabled: boolPointer(false)}); err != nil || !ok {
		t.Fatalf("mute n-valid failed: ok=%v err=%v", ok, err)
	}
	zeroOff := int64(0)
	if r := doAdmin(http.MethodPut, "/api/v1/admin/settings", SettingsUpdate{AlertOfflineSec: &zeroOff}); r.Code != http.StatusOK {
		t.Fatalf("set AlertOfflineSec=0 failed: %d", r.Code)
	}
	st, sv = fetchStatus()
	if st.Alerts.Firing != 1 || st.Alerts.Nodes != 1 || sv.AlertRuleStatus[offlineAlertRuleID].Firing != 0 || sv.AlertRuleStatus["cpu_high"].Firing != 1 {
		t.Fatalf("expected only node|extra firing after mute + AlertOfflineSec=0, alerts=%+v status=%+v", st.Alerts, sv.AlertRuleStatus)
	}

	// Disabling all rules drops counts to 0 immediately.
	rules[0].Enabled, rules[1].Enabled = false, false
	if r := doAdmin(http.MethodPut, "/api/v1/admin/settings", SettingsUpdate{AlertRules: &rules}); r.Code != http.StatusOK {
		t.Fatalf("disable rules failed: %d", r.Code)
	}
	st, sv = fetchStatus()
	if st.Alerts.Firing != 0 || st.Alerts.Nodes != 0 || sv.AlertRuleStatus["cpu_high"].Firing != 0 {
		t.Fatalf("expected 0 alerts after disabling all rules, alerts=%+v status=%+v", st.Alerts, sv.AlertRuleStatus)
	}

	// 2. RLE 100s sliding window math (75% violated > 0.70 ratio -> fires cleanly with exact 0.75 violated ratio).
	rleStore := newTestStore(t)
	rleRules := []AlertRule{
		builtinOfflineAlertRule(300),
		{ID: "r_rle", Name: "RLE", Enabled: true, Metric: alertMetricCPU, Op: alertOpGT, Threshold: 80, DurationSec: 100, Ratio: 0.70, Scope: AlertScope{Mode: alertScopeAll}},
	}
	if _, err := rleStore.UpdateSettings(SettingsUpdate{AlertRules: &rleRules}); err != nil {
		t.Fatal(err)
	}
	baseRLE := time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC)
	var rleBatches []RuleNoticeBatch
	for i := 0; i <= 100; i++ {
		cpu := 10.0
		if i < 75 {
			cpu = 95.0
		}
		ts := baseRLE.Add(time.Duration(i) * time.Second)
		rleStore.nodes["n-rle"] = NodeState{Stats: metrics.NodeStats{NodeID: "n-rle", CPU: metrics.CPUInfo{UsagePercent: cpu}}, LastSeen: ts}
		rleBatches = append(rleBatches, rleStore.CollectRuleEvents(ts, RuleEvalCadence{})...)
	}
	if len(rleBatches) != 1 || len(rleBatches[0].Events) != 1 || rleBatches[0].Events[0].ViolatedRatio == nil || math.Abs(*rleBatches[0].Events[0].ViolatedRatio-0.75) > 1e-6 {
		t.Fatalf("expected 75%% RLE window to fire once with ratio=0.75, got %+v", rleBatches)
	}

	// 3. Expiry scan at 09:00, skipped lead days deduplication, DST calendar days, and unmute rescan trigger.
	loc8 := time.FixedZone("UTC+8", 8*3600)
	nineExact := time.Date(2026, 5, 2, 9, 0, 0, 0, loc8)
	if !(&tickRunner{lastExpiryScan: time.Date(2026, 5, 1, 9, 5, 0, 0, loc8)}).expiryScanDue(nineExact) {
		t.Fatalf("expected expiryScanDue=true at exact 09:00:00")
	}
	expStore := newTestStore(t)
	expRules := []AlertRule{
		builtinOfflineAlertRule(300),
		{ID: "exp1", Name: "Expiry", Enabled: true, Metric: alertMetricExpiry, LeadDays: []int{7, 3, 1}, Scope: AlertScope{Mode: alertScopeAll}},
	}
	if _, err := expStore.UpdateSettings(SettingsUpdate{AlertRules: &expRules}); err != nil {
		t.Fatal(err)
	}
	expStore.nodes["n-exp"] = NodeState{Stats: metrics.NodeStats{NodeID: "n-exp"}, LastSeen: nineExact}
	expStore.profiles["n-exp"] = &NodeProfile{ServerID: "SRV-EXP", AlertEnabled: boolPointer(true), ExpireAt: nineExact.AddDate(0, 0, 2).Unix()}
	expBatches := expStore.CollectRuleEvents(nineExact, RuleEvalCadence{ExpiryScan: true})
	if len(expBatches) != 1 || len(expBatches[0].Events) != 1 || expBatches[0].Events[0].Days != 2 {
		t.Fatalf("expected 1 expiry alert for daysLeft=2, got %+v", expBatches)
	}
	if dup := expStore.CollectRuleEvents(nineExact.Add(time.Hour), RuleEvalCadence{ExpiryScan: true}); len(dup) != 0 {
		t.Fatalf("expected no duplicate expiry alert on same day, got %+v", dup)
	}
	// Mute -> no rescan trigger; Unmute via UpdateAlertEnabledByServerID -> triggers expiry rescan on tickRunner.
	tr := &tickRunner{lastExpiryScan: nineExact, lastExpiryConfigGen: expStore.expiryConfigGen.Load()}
	if _, _, ok, err := expStore.UpdateAlertEnabledByServerID("SRV-EXP", false); err != nil || !ok {
		t.Fatalf("mute SRV-EXP failed: ok=%v err=%v", ok, err)
	}
	if expStore.expiryConfigGen.Load() != tr.lastExpiryConfigGen {
		t.Fatalf("expected mute not to trigger expiry rescan")
	}
	if _, _, ok, err := expStore.UpdateAlertEnabledByServerID("SRV-EXP", true); err != nil || !ok {
		t.Fatalf("unmute SRV-EXP failed: ok=%v err=%v", ok, err)
	}
	if expStore.expiryConfigGen.Load() == tr.lastExpiryConfigGen {
		t.Fatalf("expected unmute to schedule immediate expiry rescan")
	}
	// DST spring-forward (23-hour day in America/New_York): Mar 5 -> Mar 12 must trigger exact 7-day lead.
	if nyLoc, err := time.LoadLocation("America/New_York"); err == nil {
		nyNow := time.Date(2026, 3, 5, 9, 0, 0, 0, nyLoc)
		expStore.nodes["n-dst"] = NodeState{Stats: metrics.NodeStats{NodeID: "n-dst"}, LastSeen: nyNow}
		expStore.profiles["n-dst"] = &NodeProfile{AlertEnabled: boolPointer(true), ExpireAt: time.Date(2026, 3, 12, 0, 0, 0, 0, nyLoc).Unix()}
		dstBatches := expStore.CollectRuleEvents(nyNow, RuleEvalCadence{ExpiryScan: true})
		if len(dstBatches) != 1 || len(dstBatches[0].Events) != 1 || dstBatches[0].Events[0].Days != 7 {
			t.Fatalf("expected 7 calendar days across DST spring-forward, got %+v", dstBatches)
		}
	}

	// 4. Notification message formatting contract (offline single/multi, recovery, expiry, traffic quota).
	ts := time.Date(2026, 11, 26, 16, 45, 12, 0, time.Local).Unix()
	for _, tc := range []struct {
		name, msg, wantTitle, wantBodySub string
	}{
		{"offline-single", buildAlertMessage("Crazy0x70's Monitor", []AlertEvent{{Display: "BuyVM LasVegas", OfflineSec: 300, LastSeen: ts}}), "【Crazy0x70's Monitor】🔴 节点离线 · BuyVM LasVegas", "已离线：5分钟"},
		{"recovery-single", buildRecoveryMessage("Crazy0x70's Monitor", []AlertEvent{{Display: "BuyVM LasVegas", OfflineSec: 360, LastSeen: ts + 360}}), "【Crazy0x70's Monitor】🟢 节点恢复 · BuyVM LasVegas", "中断时长：6分钟"},
		{"offline-multi", buildAlertMessage("CyberMonitor", []AlertEvent{{Display: "NodeA", OfflineSec: 300, LastSeen: ts}, {Display: "NodeB", OfflineSec: 120, LastSeen: ts}}), "【CyberMonitor】🔴 节点离线（2 台）", "• NodeB · 已离线 2分钟"},
		{"expiry", buildRuleNoticeMessage(RuleNoticeBatch{SiteTitle: "CyberMonitor", Rule: AlertRule{Name: "节点到期", Metric: alertMetricExpiry}}, []RuleAlertEvent{{Display: "BuyVM LasVegas", Days: 3, ExpireDate: "2026-12-01"}}), "【CyberMonitor】⏳ 到期提醒 · BuyVM LasVegas", "剩余时间：3 天（2026-12-01 到期）"},
		{"traffic", buildRuleNoticeMessage(RuleNoticeBatch{SiteTitle: "CyberMonitor", Rule: AlertRule{Name: "流量配额", Metric: alertMetricTrafficQuota}}, []RuleAlertEvent{{Display: "BuyVM LasVegas", Value: 85.0, UsedBytes: 850e9, QuotaBytes: 1000e9}}), "【CyberMonitor】📶 流量提醒 · BuyVM LasVegas", "本月已用：85.0%（850 GB / 1.0 TB）"},
	} {
		title, body := splitNotifyTitleBody(tc.msg)
		if title != tc.wantTitle || !strings.Contains(body, tc.wantBodySub) {
			t.Fatalf("%s: got title=%q body=%q", tc.name, title, body)
		}
	}
}

func TestNodeStatsIngestionMergeOfflineZeroingAndPublicProjectionBehavioral(t *testing.T) {
	store := newTestStore(t)
	now := time.Now().Truncate(time.Second)
	poh1, read1, write1 := uint64(1234), uint64(500_000), uint64(900_000)
	eng3d, engEnc := 12.0, 4.0

	// 1. Initial full heartbeat with static info, DiskDetails (NVMe + Cloud + 云盘 + Network), and GPU static+dynamic fields.
	initial := metrics.NodeStats{
		NodeID: "node-hw-1", NodeName: "hw-1", OS: "Debian 12", Arch: "amd64",
		StaticInfo: true, StaticUpdatedAt: now.Unix(), Timestamp: now.Unix(), DiskType: "SSD",
		CPU:                  metrics.CPUInfo{UsagePercent: 37.5, Load1: 2.4, Load5: 1.8, Load15: 1.2, Model: "EPYC 7763", Cores: 8},
		DiskDetailsCollected: true, DiskDetailsUpdatedAt: now.Unix(),
		DiskDetails: []metrics.DiskDevice{
			{Name: "nvme0n1", Model: "Samsung 980 PRO", Type: "NVMe", System: true, Total: 1e12, Used: 250e9, Free: 750e9, UsedPercent: 25, PowerOnHours: &poh1, ReadBytes: &read1, WriteBytes: &write1, ReadBytesPerSec: 4096, WriteBytesPerSec: 8192},
			{Name: "Z:", Model: "OpenList · NTFS", Type: "Cloud", Total: 10e12},
			{Name: "Y:", Model: "Drive2", Type: "云盘", Total: 5e12},
			{Name: "N:", Model: `\\nas\share`, Type: "Network", Total: 2e12},
		},
		GPUCollected: true,
		GPU: []metrics.GPUInfo{{
			Index: 0, ID: "GPU-rtx2060s", Name: "NVIDIA GeForce RTX 2060 SUPER", Vendor: "NVIDIA",
			DriverVersion: "32.0.15.7680", DriverDate: "2025-06-12", DirectXVersion: "12 (FL 12.1)",
			UtilizationPercent: 12, Engine3DPercent: &eng3d, EngineVideoEncodePercent: &engEnc,
			MemoryTotal: 8e9, MemoryUsed: 1e9, SharedMemoryTotal: 64e9, SharedMemoryUsed: 50e6, TemperatureC: 52, PowerW: 48,
		}},
	}
	if _, _, err := store.updateNodeStats(initial); err != nil {
		t.Fatalf("initial updateNodeStats: %v", err)
	}
	// Mutate caller pointers to verify deep-clone isolation.
	poh1, read1, write1, eng3d = 9999, 1, 2, 99.0

	// 2. Normal 1s tick + 30m static refresh (empty DiskType/GPUCollected=false) + empty DiskDetailsCollected must preserve DiskDetails, DiskType, and GPU static metadata.
	inc3d := 25.0
	for _, inc := range []metrics.NodeStats{
		{NodeID: "node-hw-1", Timestamp: now.Unix() + 1, CPU: metrics.CPUInfo{UsagePercent: 12.5}, GPUCollected: true, GPU: []metrics.GPUInfo{{Index: 0, ID: "GPU-rtx2060s", UtilizationPercent: 25, Engine3DPercent: &inc3d, MemoryTotal: 8e9, MemoryUsed: 2e9, TemperatureC: 58, PowerW: 75}}},
		{NodeID: "node-hw-1", Timestamp: now.Unix() + 2, OS: "Debian 12.8", Arch: "amd64", StaticInfo: true, StaticUpdatedAt: now.Unix() + 2, DiskType: "", CPU: metrics.CPUInfo{Model: "EPYC 7763", Cores: 8}},
		{NodeID: "node-hw-1", Timestamp: now.Unix() + 3, DiskDetailsCollected: true, DiskDetails: nil, DiskDetailsUpdatedAt: now.Unix() + 3},
	} {
		if _, _, err := store.updateNodeStats(inc); err != nil {
			t.Fatalf("updateNodeStats step: %v", err)
		}
	}
	inc3d = 88.0

	// 3. Verify AdminSnapshot vs public Snapshot: Cloud/云盘 mapped to HDD publicly while Admin view untouched; deep-clone & GPU static preserved.
	adminSnap := store.AdminSnapshot()
	pubSnap := store.Snapshot()
	if len(adminSnap) != 1 || len(pubSnap) != 1 {
		t.Fatalf("expected 1 node in snapshots, admin=%d pub=%d", len(adminSnap), len(pubSnap))
	}
	a, p := adminSnap[0], pubSnap[0]
	if a.Stats.OS != "Debian 12.8" || a.Stats.DiskType != "SSD" || len(a.Stats.DiskDetails) != 4 || *a.Stats.DiskDetails[0].PowerOnHours != 1234 ||
		len(a.Stats.GPU) != 1 || a.Stats.GPU[0].DriverDate != "2025-06-12" || a.Stats.GPU[0].DirectXVersion != "12 (FL 12.1)" ||
		a.Stats.GPU[0].SharedMemoryTotal != 64e9 || *a.Stats.GPU[0].Engine3DPercent != 25.0 || a.Stats.DiskDetails[1].Type != "Cloud" {
		t.Fatalf("admin snapshot static/merge/clone invariant failed: %+v", a.Stats)
	}
	if p.Stats.DiskDetails[0].Type != "NVMe" || p.Stats.DiskDetails[1].Type != "HDD" || p.Stats.DiskDetails[2].Type != "HDD" || p.Stats.DiskDetails[3].Type != "Network" {
		t.Fatalf("public snapshot Cloud->HDD projection failed: %+v", p.Stats.DiskDetails)
	}

	// Explicit Cloud node-level disk_type is also projected to HDD publicly.
	if _, _, err := store.updateNodeStats(metrics.NodeStats{NodeID: "node-cloud-only", StaticInfo: true, DiskType: "云盘", Timestamp: now.Unix()}); err != nil {
		t.Fatal(err)
	}
	cloudType := "Cloud"
	if _, _, err := store.UpdateProfile("node-cloud-only", NodeProfileUpdate{DiskType: &cloudType}); err != nil {
		t.Fatal(err)
	}
	for _, v := range store.Snapshot() {
		if v.Stats.NodeID == "node-cloud-only" && (v.DiskType != "HDD" || v.Stats.DiskType != "HDD") {
			t.Fatalf("expected public Cloud DiskType projected to HDD, got view=%q stats=%q", v.DiskType, v.Stats.DiskType)
		}
	}

	// 4. Refined disk sweep replaces DiskDetails while preserving static info; offline view zeroes live rates/CPU/GPU without mutating stored stats.
	poh2 := uint64(1300)
	if _, _, err := store.updateNodeStats(metrics.NodeStats{
		NodeID: "node-hw-1", Timestamp: now.Unix() + 10, DiskType: "NVMe", DiskDetailsCollected: true, DiskDetailsUpdatedAt: now.Unix() + 10,
		DiskDetails: []metrics.DiskDevice{{Name: "nvme0n1", Model: "Samsung 990 PRO", Type: "NVMe", System: true, PowerOnHours: &poh2, ReadBytes: &read1, WriteBytes: &write1, ReadBytesPerSec: 12345, WriteBytesPerSec: 67890}},
	}); err != nil {
		t.Fatal(err)
	}
	store.mu.Lock()
	ns := store.nodes["node-hw-1"]
	ns.LastSeen = now.Add(-5 * time.Minute)
	store.nodes["node-hw-1"] = ns
	store.mu.Unlock()
	var offView NodeView
	for _, v := range store.AdminSnapshot() {
		if v.Stats.NodeID == "node-hw-1" {
			offView = v
		}
	}
	if offView.Status != nodeStatusOffline || offView.Stats.CPU.UsagePercent != 0 || offView.Stats.CPU.Load1 != 0 ||
		offView.Stats.DiskDetails[0].Model != "Samsung 990 PRO" || offView.Stats.DiskDetails[0].ReadBytesPerSec != 0 || offView.Stats.DiskDetails[0].WriteBytesPerSec != 0 ||
		offView.Stats.GPU[0].UtilizationPercent != 0 || offView.Stats.GPU[0].TemperatureC != 0 || offView.Stats.GPU[0].PowerW != 0 || offView.Stats.GPU[0].Engine3DPercent != nil ||
		offView.Stats.GPU[0].DriverVersion != "32.0.15.7680" || store.nodes["node-hw-1"].Stats.GPU[0].TemperatureC != 58 || store.nodes["node-hw-1"].Stats.DiskDetails[0].ReadBytesPerSec != 12345 {
		t.Fatalf("offline zeroing invariant failed: offView=%+v", offView)
	}

	// 5. nodeDiskUsage sums mounted cloud + local and saturates uint64; resolveDiskType ignores Cloud/Network/FUSE.
	if u, tot, pct, ok := nodeDiskUsage([]metrics.DiskPartition{{Device: "/dev/nvme0n1p2", Mountpoint: "/", Total: 100, Used: 50}, {Device: "onedrive:", Mountpoint: "/mnt/od", Fstype: "cloud", Total: 900, Used: 850}}); !ok || u != 900 || tot != 1000 || pct != 90 {
		t.Fatalf("nodeDiskUsage mismatch: used=%d total=%d pct=%v ok=%v", u, tot, pct, ok)
	}
	huge := uint64(1) << 63
	if u, tot, pct, ok := nodeDiskUsage([]metrics.DiskPartition{{Total: huge, Used: 1000}, {Total: huge, Used: 1000}, {Total: huge, Used: 1000}}); !ok || u != 3000 || tot != ^uint64(0) || pct < 0 || pct > 1 {
		t.Fatalf("nodeDiskUsage uint64 saturation mismatch: used=%d total=%d pct=%v ok=%v", u, tot, pct, ok)
	}
	if got := resolveDiskType(NodeView{}, metrics.NodeStats{DiskDetails: []metrics.DiskDevice{{Name: "vda", System: true}, {Name: "Z:", Type: "Cloud"}, {Name: "/mnt/nas", Type: "Network"}, {Name: "/mnt/f", Type: "FUSE"}}}); got != "" {
		t.Fatalf("expected Cloud/Network/FUSE ignored by resolveDiskType, got %q", got)
	}
	if got := resolveDiskType(NodeView{}, metrics.NodeStats{DiskDetails: []metrics.DiskDevice{{Name: "PhysicalDrive0", System: true, Type: "NVMe"}, {Name: "Z:", Type: "Cloud"}}}); got != "NVMe" {
		t.Fatalf("expected NVMe from physical system disk, got %q", got)
	}
}

func TestControlPlaneAndAIContracts(t *testing.T) {
	// 1. Probes overview HTTP endpoint: raw accuracy (1/20 = 5.0%), '|' in target name, renamed canonical dedup, and weighted P95.
	hm, err := history.OpenManager(t.TempDir(), 7)
	if err != nil {
		t.Fatalf("OpenManager: %v", err)
	}
	defer hm.Close()
	pStore := newTestStore(t)
	pStore.historyManager = hm
	if _, _, err := pStore.updateNodeStats(metrics.NodeStats{NodeID: "node-probe", Hostname: "probe"}); err != nil {
		t.Fatal(err)
	}
	base := time.Now().UTC().Truncate(time.Minute).Add(-10 * time.Minute)
	lat := 12.5
	for i := 0; i < 20; i++ {
		ts := base.Add(time.Duration(i*2) * time.Second)
		res := metrics.NetworkTestResult{Name: "US | Cloudflare", Type: "tcp", Host: "1.1.1.1", Port: 443, Status: "timeout", PacketLoss: 100, CheckedAt: ts.Unix()}
		if i == 10 {
			res.Status, res.LatencyMs, res.PacketLoss = "ok", &lat, 0
		}
		if err := hm.AppendNetworkBatch("node-probe", []metrics.NetworkTestResult{res}, ts); err != nil {
			t.Fatal(err)
		}
	}
	rec := httptest.NewRecorder()
	handleAdminProbesOverview(pStore, make(chan struct{}, 2))(rec, httptest.NewRequest(http.MethodGet, "/api/v1/admin/probes/overview?range=24h", nil))
	var ov ProbesOverviewResponse
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &ov) != nil || len(ov.Targets) != 1 ||
		ov.Targets[0].Samples != 20 || math.Abs(ov.Targets[0].AvailabilityPct-5.0) > 0.01 ||
		ov.Targets[0].P95LatencyMs == nil || math.Abs(*ov.Targets[0].P95LatencyMs-12.5) > 0.01 {
		t.Fatalf("unexpected probes overview raw accuracy response: code=%d resp=%+v", rec.Code, ov)
	}
	// Canonical dedup on renamed probe & latencyCount-weighted P95 via sfAggregateProbeOverview.
	heavyLat, lightLat := make([]float64, 100), make([]float64, 100)
	for i := range heavyLat {
		heavyLat[i], lightLat[i] = 10.0, 500.0
	}
	dedupTargets, _ := sfAggregateProbeOverview(map[string]map[string]*history.NetworkOverviewStats{
		"n1": {
			"icmp|1.1.1.1|0|old name": {AvailSamples: 50000, AvailOK: 50000, Latencies: heavyLat, LatencySum: 500000, LatencyCount: 50000},
			"icmp|1.1.1.1|0|new name": {AvailSamples: 100, AvailOK: 100, Latencies: lightLat, LatencySum: 50000, LatencyCount: 100},
		},
	}, nil, false)
	if len(dedupTargets) != 1 || dedupTargets[0].P95LatencyMs == nil || *dedupTargets[0].P95LatencyMs > 50 {
		t.Fatalf("expected renamed probe merged with weighted P95≈10ms, got %+v", dedupTargets)
	}

	// 2. Notifier URL/header safety + ImportConfig runtime preservation + DeleteNode scope pruning + ExportConfig deep-clone isolation.
	if _, err := newBarkNotifier(NotifyChannel{Type: notifyChannelTypeBark, Enabled: true, Config: map[string]string{"server_url": "https://api.day.app?foo=1"}, Secrets: map[string]string{"device_key": "k"}}); err == nil {
		t.Fatalf("expected bark URL with query rejected")
	}
	if _, err := newTelegramNotifier(NotifyChannel{Type: notifyChannelTypeTelegram, Enabled: true, Config: map[string]string{"chat_ids": "12345", "api_endpoint": "https://api.telegram.org#frag"}, Secrets: map[string]string{"bot_token": "123456:ABCDEF_valid_token"}}); err == nil {
		t.Fatalf("expected telegram URL with fragment rejected")
	}
	if _, err := newEmailNotifier(NotifyChannel{Type: notifyChannelTypeEmail, Enabled: true, Config: map[string]string{"host": "smtp.example.com", "from": "a@example.com\r\nBcc: evil@example.com", "to": "b@example.com"}}); err == nil {
		t.Fatalf("expected CRLF in email from rejected")
	}
	s := newTestStore(t)
	s.nodes["live-1"] = NodeState{Stats: metrics.NodeStats{NodeID: "live-1"}}
	s.profiles["live-1"] = &NodeProfile{ServerID: "SRV01", AgentAuthToken: "secret-agent-token", TrafficCounter: &TrafficCounter{CycleStart: 100, AccSent: 1234, LastSent: 1234}}
	s.settings.NotifyChannels = []NotifyChannel{{ID: "ch1", Type: notifyChannelTypeSlack, Name: "Slack", Enabled: false}}
	s.settings.AlertRules = []AlertRule{
		builtinOfflineAlertRule(60),
		{ID: "r1", Enabled: true, Metric: alertMetricCPU, Op: alertOpGT, Threshold: 80, ChannelIDs: []string{"ch1"}, LeadDays: []int{7, 3}, Scope: AlertScope{Mode: alertScopeInclude, Nodes: []string{"live-1", "other"}, Groups: []string{"prod"}, Exclude: []string{"live-1"}}},
	}
	s.settings.TestCatalog = []TestCatalogItem{{ID: "t1", Name: "CF", Type: "icmp", Host: "1.1.1.1", Scope: &AlertScope{Mode: alertScopeInclude, Nodes: []string{"live-1"}, Groups: []string{"prod"}}}}
	exp := s.ExportConfig()
	exp.Settings.AlertRules[1].Scope.Nodes[0] = "mutated-export"
	exp.Settings.TestCatalog[0].Scope.Nodes[0] = "mutated-tc"
	if s.settings.AlertRules[1].Scope.Nodes[0] != "live-1" || s.settings.TestCatalog[0].Scope.Nodes[0] != "live-1" {
		t.Fatalf("ExportConfig aliased internal Settings slices")
	}
	if _, err := s.ImportConfig(ConfigTransferData{Version: 1, Settings: s.SettingsView(), Profiles: map[string]*ConfigTransferProfile{}}); err != nil {
		t.Fatalf("ImportConfig: %v", err)
	}
	if p := s.profiles["live-1"]; p == nil || p.AgentAuthToken != "secret-agent-token" || p.ServerID != "SRV01" || p.TrafficCounter == nil || p.TrafficCounter.AccSent != 1234 {
		t.Fatalf("expected live node runtime fields carried across import, got %+v", p)
	}
	if del, err := s.DeleteNode("live-1"); err != nil || !del || len(s.settings.AlertRules[1].Scope.Nodes) != 1 || s.settings.AlertRules[1].Scope.Nodes[0] != "other" || len(s.settings.TestCatalog[0].Scope.Nodes) != 0 {
		t.Fatalf("expected DeleteNode to prune scopes, del=%v err=%v", del, err)
	}

	// 3. AI contracts: empty model for model-listing only, BaseURL key inheritance, UTF-8 error truncation, hardware summary & >40-node compact budget.
	override := &AIProviderConfig{BaseURL: "https://api.example.com/v1", APIKey: "sk-test-123"}
	if _, err := resolveAIProviderSelectionForModels(defaultAISettings(), aiProviderOpenAICompatible, override); err != nil {
		t.Fatalf("expected model listing selection to allow empty model, got %v", err)
	}
	if _, err := resolveAIProviderSelection(defaultAISettings(), aiProviderOpenAICompatible, override); err == nil {
		t.Fatalf("expected regular selection to reject empty model")
	}
	aiCfg := AISettings{OpenAI: AIProviderConfig{BaseURL: "https://api.openai.com/v1/", APIKey: "sk-stored", Model: "gpt-5.2"}}
	if sel, err := resolveAIProviderSelectionWithOptions(aiCfg, "openai", &AIProviderConfig{BaseURL: "https://api.openai.com/v1", Model: "gpt-5.2"}, true); err != nil || sel.Config.APIKey != "sk-stored" {
		t.Fatalf("expected stored APIKey inherited on matching BaseURL, sel=%+v err=%v", sel, err)
	}
	if _, err := resolveAIProviderSelectionWithOptions(aiCfg, "openai", &AIProviderConfig{BaseURL: "https://evil.example/v1", Model: "gpt-5.2"}, true); err == nil {
		t.Fatalf("expected APIKey NOT inherited when BaseURL differs")
	}
	if msg := aiRequestErrorMessage(errors.New("x" + strings.Repeat("中文错", 40))); len(msg) > 180 || !utf8.ValidString(msg) {
		t.Fatalf("aiRequestErrorMessage UTF-8/len check failed: len=%d valid=%v", len(msg), utf8.ValidString(msg))
	}
	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte("a" + strings.Repeat("限流错误", 1000)))
	}))
	defer errSrv.Close()
	var out map[string]any
	if err := aiDoJSON(context.Background(), errSrv.Client(), http.MethodGet, errSrv.URL, nil, nil, &out); err == nil || !utf8.ValidString(err.Error()) || len(err.Error()) > maxHTTPErrorBodyBytes+64 {
		t.Fatalf("aiDoJSON UTF-8 error body truncation failed: err=%v", err)
	}

	aiStore := newTestStore(t)
	poh := uint64(4200)
	if _, _, err := aiStore.updateNodeStats(metrics.NodeStats{
		NodeID: "ai-hw", NodeName: "gpu-box", StaticInfo: true,
		CPU:    metrics.CPUInfo{UsagePercent: 37.5, Load1: 2.4, Model: "AMD EPYC 7763", Cores: 64},
		Memory: metrics.MemInfo{Total: 128 << 30, UsedPercent: 45},
		Disk:   []metrics.DiskPartition{{Device: "/dev/nvme0n1p1", Mountpoint: "/", Total: 2e12, Used: 500e9, UsedPercent: 25}},
		DiskDetailsCollected: true,
		DiskDetails: []metrics.DiskDevice{{Name: "nvme0n1", Model: "Samsung 990 PRO", Type: "NVMe", System: true, Total: 2e12, UsedPercent: 25, PowerOnHours: &poh}},
		GPUCollected: true,
		GPU: []metrics.GPUInfo{{Index: 0, Name: "NVIDIA RTX 4090", Vendor: "NVIDIA", UtilizationPercent: 68, MemoryUsed: 12e9, MemoryTotal: 24e9, TemperatureC: 64, PowerW: 280}},
	}); err != nil {
		t.Fatal(err)
	}
	aiSnap := buildAISnapshotForQuestion(context.Background(), aiStore, "")
	if len(aiSnap.Servers) != 1 || aiSnap.Servers[0].CPUModel != "AMD EPYC 7763" || aiSnap.Servers[0].CPUCores != 64 ||
		aiSnap.Servers[0].MemTotalBytes != 128<<30 || aiSnap.Servers[0].DiskTotalBytes != 2e12 || aiSnap.Servers[0].DiskUsedBytes != 500e9 ||
		len(aiSnap.Servers[0].GPUs) != 1 || aiSnap.Servers[0].GPUs[0].TemperatureC != 64 ||
		len(aiSnap.Servers[0].Disks) != 1 || *aiSnap.Servers[0].Disks[0].PowerOnHours != 4200 {
		t.Fatalf("unexpected AI hardware snapshot: %+v", aiSnap.Servers)
	}
	bigStore := newTestStore(t)
	for i := 0; i < 45; i++ {
		id := "n-" + strconv.Itoa(i)
		bigStore.nodes[id] = NodeState{Stats: metrics.NodeStats{NodeID: id, GPU: []metrics.GPUInfo{{Name: "GPU0"}}}, LastSeen: time.Now()}
		bigStore.profiles[id] = &NodeProfile{ServerID: "S" + strconv.Itoa(i)}
	}
	if bigSnap := buildAISnapshotForQuestion(context.Background(), bigStore, ""); len(bigSnap.Servers) != 45 || len(bigSnap.Servers[0].GPUs) != 0 {
		t.Fatalf("expected >40-node compact mode to omit verbose GPUs, servers=%d", len(bigSnap.Servers))
	}

	// 4. Agent remote update support matrix via Store.AdminSnapshot + idempotent token registration + formatters.
	uStore := newTestStore(t)
	uStore.settings.AgentToken = "bootstrap-token-secret"
	for _, tc := range []struct {
		id, mode, reasonSub string
		stats               metrics.NodeStats
		wantOK              bool
	}{
		{"http-ok", "systemd", "", metrics.NodeStats{NodeID: "http-ok", OS: "linux", DeployMode: "systemd", AgentRemoteUpdate: true}, true},
		{"http-legacy", "systemd", "", metrics.NodeStats{NodeID: "http-legacy", OS: "linux", DeployMode: "systemd", AgentRemoteUpdate: true, AgentUpdateInsecure: true}, true},
		{"docker-managed", "docker", "", metrics.NodeStats{NodeID: "docker-managed", OS: "linux", DeployMode: "docker", DockerManagedUpdate: true, AgentRemoteUpdate: true, AgentUpdateInsecure: true}, true},
		{"docker-in-c", string(updater.DeployModeDocker), "", metrics.NodeStats{NodeID: "docker-in-c", OS: "Alpine Linux 3.21", Arch: "amd64", DeployMode: "docker", AgentRemoteUpdate: true}, true},
		{"docker-ro", string(updater.DeployModeDocker), "CM_ENABLE_DOCKER_UPDATE=1", metrics.NodeStats{NodeID: "docker-ro", OS: "Alpine Linux 3.21", Arch: "amd64", DeployMode: "docker", AgentRemoteUpdate: false}, false},
		{"disabled", "systemd", "当前 Agent 已禁用远程更新", metrics.NodeStats{NodeID: "disabled", OS: "linux", DeployMode: "systemd", AgentRemoteUpdate: true, AgentUpdateDisabled: true}, false},
		{"incapable", "systemd", "当前 Agent 未上报远程更新能力", metrics.NodeStats{NodeID: "incapable", OS: "linux", DeployMode: "systemd", AgentRemoteUpdate: false}, false},
		{"win-ok", "binary", "", metrics.NodeStats{NodeID: "win-ok", OS: "Microsoft Windows Server 2022", Arch: "amd64", DeployMode: "binary", AgentRemoteUpdate: true}, true},
		{"win-legacy", "binary", "当前 Agent 未上报远程更新能力", metrics.NodeStats{NodeID: "win-legacy", OS: "Microsoft Windows Server 2022", Arch: "amd64", DeployMode: "binary", AgentRemoteUpdate: false}, false},
	} {
		if _, _, err := uStore.updateNodeStats(tc.stats); err != nil {
			t.Fatal(err)
		}
		var got NodeView
		for _, v := range uStore.AdminSnapshot() {
			if v.Stats.NodeID == tc.id {
				got = v
			}
		}
		if got.AgentUpdateSupported != tc.wantOK || (tc.reasonSub != "" && !strings.Contains(got.AgentUpdateMessage, tc.reasonSub)) || (tc.wantOK && got.AgentUpdateMessage != "") {
			t.Fatalf("%s: supported=%v mode=%q msg=%q", tc.id, got.AgentUpdateSupported, got.AgentUpdateMode, got.AgentUpdateMessage)
		}
	}
	issued, apiErr := uStore.registerAgentAuthToken("node-idempotent-1", "bootstrap-token-secret", time.Now())
	if apiErr != nil || issued == "" {
		t.Fatalf("registerAgentAuthToken failed: tok=%q err=%v", issued, apiErr)
	}
	if confirmed, apiErr := uStore.registerAgentAuthToken("node-idempotent-1", issued, time.Now()); apiErr != nil || confirmed != issued {
		t.Fatalf("expected idempotent dedicated token confirmation, got tok=%q err=%v", confirmed, apiErr)
	}
	if formatTelegramBytes(math.NaN()) != "0.00 B" || formatTelegramBytes(math.Inf(1)) != "0.00 B" ||
		!strings.HasSuffix(formatTelegramBytes(2<<50), "PB") || formatTrafficBytes(2e15) != "2.0 PB" || formatTrafficBytes(5000) != "5 KB" {
		t.Fatalf("formatter PB/NaN/Inf contract failed")
	}
}

func TestDiskCheckIntervalSecNormalizationAndConfigSync(t *testing.T) {
	store := newTestStore(t)
	store.agentIngestRate, store.agentRegisterRate = map[string]agentRateWindow{}, map[string]agentRateWindow{}
	nodeID, now := "node-disk-cfg", time.Now()
	poh, readTotal, writeTotal := uint64(420), uint64(10_000), uint64(20_000)

	store.profiles[nodeID] = &NodeProfile{ServerID: "srv-disk-01", AgentAuthToken: "secret-agent-token-1234567890", Alias: "Disk Node", AlertEnabled: boolPointer(true)}
	if _, _, err := store.updateNodeStats(metrics.NodeStats{
		NodeID: nodeID, NodeName: "disk-node", DiskDetailsCollected: true, DiskDetailsUpdatedAt: now.Unix(),
		DiskDetails: []metrics.DiskDevice{{Name: "sda", Model: "WD Red", Type: "HDD", System: true, Total: 4e12, Used: 1e12, Free: 3e12, UsedPercent: 25, PowerOnHours: &poh, ReadBytes: &readTotal, WriteBytes: &writeTotal, ReadBytesPerSec: 12345, WriteBytesPerSec: 67890}},
	}); err != nil {
		t.Fatal(err)
	}

	rpcSrv := &agentRPCServer{api: newAgentAPI(store, nil)}
	for _, tc := range []struct {
		in, want int
	}{{86400, 86400}, {604800, 604800}, {2592000, 2592000}, {-100, defaultDiskCheckIntervalSec}, {0, defaultDiskCheckIntervalSec}, {123, defaultDiskCheckIntervalSec}} {
		val := tc.in
		prof, ok, err := store.UpdateProfile(nodeID, NodeProfileUpdate{DiskCheckIntervalSec: &val})
		if err != nil || !ok || prof.DiskCheckIntervalSec != tc.want {
			t.Fatalf("UpdateProfile(%d) = (%d, %v, %v), want %d", tc.in, prof.DiskCheckIntervalSec, ok, err, tc.want)
		}
	}
	weekly := 604800
	if _, _, err := store.UpdateProfile(nodeID, NodeProfileUpdate{DiskCheckIntervalSec: &weekly}); err != nil {
		t.Fatal(err)
	}
	if !store.HasPendingAgentConfigRefresh(nodeID) {
		t.Fatalf("expected RefreshConfig pending after DiskCheckIntervalSec update")
	}
	rpcCfg, err := rpcSrv.GetConfig(context.Background(), &agentrpc.ConfigRequest{NodeID: nodeID, AgentToken: "secret-agent-token-1234567890"})
	if err != nil || rpcCfg.DiskCheckIntervalSec != 604800 || store.HasPendingAgentConfigRefresh(nodeID) {
		t.Fatalf("unexpected GetConfig RPC result: cfg=%+v err=%v pending=%v", rpcCfg, err, store.HasPendingAgentConfigRefresh(nodeID))
	}

	exported := store.ExportConfig()
	if exported.Profiles[nodeID] == nil || exported.Profiles[nodeID].DiskCheckIntervalSec != 604800 {
		t.Fatalf("expected exported DiskCheckIntervalSec=604800, got %+v", exported.Profiles[nodeID])
	}
	exported.Profiles[nodeID].DiskCheckIntervalSec = 2592000
	if _, err := store.ImportConfig(exported); err != nil || !store.HasPendingAgentConfigRefresh(nodeID) {
		t.Fatalf("expected RefreshConfig pending after ImportConfig changed DiskCheckIntervalSec, err=%v", err)
	}
	adminView, pubView := store.AdminSnapshot()[0], store.Snapshot()[0]
	if adminView.DiskCheckIntervalSec != 2592000 || pubView.DiskCheckIntervalSec != 0 || len(pubView.Stats.DiskDetails) != 1 || *pubView.Stats.DiskDetails[0].PowerOnHours != 420 {
		t.Fatalf("unexpected admin/public DiskCheckIntervalSec views: admin=%+v pub=%+v", adminView, pubView)
	}
	*pubView.Stats.DiskDetails[0].PowerOnHours = 999
	if *adminView.Stats.DiskDetails[0].PowerOnHours != 420 || resolveDiskType(adminView, adminView.Stats) != "HDD" {
		t.Fatalf("public Snapshot aliased DiskDetails pointer or resolveDiskType mismatch")
	}
}

func TestVirtualizationMergeOverrideExportAndPublicSanitization(t *testing.T) {
	store := newTestStore(t)
	const nodeID = "node-virt-store"
	now := time.Now()
	if _, _, err := store.updateNodeStats(metrics.NodeStats{NodeID: nodeID, NodeName: "Virt Test", OS: "Debian 12", Arch: "amd64", Virtualization: "KVM", StaticInfo: true, StaticUpdatedAt: now.Unix(), Timestamp: now.Unix()}); err != nil {
		t.Fatal(err)
	}
	// Non-static tick preserves Virtualization=KVM.
	if _, _, err := store.updateNodeStats(metrics.NodeStats{NodeID: nodeID, Timestamp: now.Unix() + 1, CPU: metrics.CPUInfo{UsagePercent: 10}}); err != nil {
		t.Fatal(err)
	}

	overrideLXC := "  LXC  "
	if profile, ok, err := store.UpdateProfile(nodeID, NodeProfileUpdate{Virtualization: &overrideLXC}); err != nil || !ok || profile.Virtualization != "LXC" {
		t.Fatalf("UpdateProfile Virtualization failed: ok=%v err=%v val=%q", ok, err, profile.Virtualization)
	}
	exported := store.ExportConfig()
	if exported.Profiles[nodeID] == nil || exported.Profiles[nodeID].Virtualization != "LXC" {
		t.Fatalf("ExportConfig missing Virtualization=LXC")
	}
	exported.Profiles[nodeID].Virtualization = "Xen"
	if _, err := store.ImportConfig(exported); err != nil {
		t.Fatalf("ImportConfig: %v", err)
	}
	if a, p := store.AdminSnapshot()[0], store.Snapshot()[0]; a.Virtualization != "Xen" || p.Virtualization != "Xen" || p.Stats.Virtualization != "KVM" {
		t.Fatalf("unexpected admin/public virtualization after import: admin=%q pub=%q/%q", a.Virtualization, p.Virtualization, p.Stats.Virtualization)
	}
	for _, marker := range []string{"none", "物理机"} {
		m := marker
		if _, ok, err := store.UpdateProfile(nodeID, NodeProfileUpdate{Virtualization: &m}); err != nil || !ok {
			t.Fatalf("UpdateProfile(%q): ok=%v err=%v", marker, ok, err)
		}
		a, p := store.AdminSnapshot()[0], store.Snapshot()[0]
		if a.Virtualization != marker || p.Virtualization != "" || p.Stats.Virtualization != "" || resolveVirtualization(a, a.Stats) != "" {
			t.Fatalf("physical marker %q suppression failed: admin=%q pub=%q/%q", marker, a.Virtualization, p.Virtualization, p.Stats.Virtualization)
		}
	}
}

func TestImportConfigFreshServerRedactedSecretsAndServerID(t *testing.T) {
	src := newTestStore(t)
	src.mu.Lock()
	src.settings.AdminAuth = AdminAuthSettings{
		PasswordLoginEnabled: false,
		GitHub:               OAuth2ProviderSettings{Enabled: true, ClientID: "gh-client-1", ClientSecret: "gh-secret-1", AllowedLogins: []string{"alice"}},
		OIDC:                 OIDCProviderSettings{Enabled: true, DisplayName: "Corp SSO", IssuerURL: "https://idp.example.com", ClientID: "oidc-client-1", ClientSecret: "oidc-secret-1", AllowedSubjects: []string{"sub-1"}},
	}
	src.settings.NotifyChannels = []NotifyChannel{{
		ID: "c_tg_1", Type: notifyChannelTypeTelegram, Name: "Ops Telegram", Enabled: true,
		Config: map[string]string{"chat_ids": "123456"}, Secrets: map[string]string{"bot_token": "123456:ABCDEF_secret_token"},
	}}
	src.profiles["node-a"] = &NodeProfile{ServerID: "srv-keep-a", Alias: "Node A", AlertEnabled: boolPointer(true)}
	src.profiles["node-b"] = &NodeProfile{ServerID: "srv-keep-b", Alias: "Node B", AlertEnabled: boolPointer(true)}
	src.mu.Unlock()

	exported := src.ExportConfig()
	if exported.Profiles["node-a"] == nil || exported.Profiles["node-a"].ServerID != "srv-keep-a" {
		t.Fatalf("expected ExportConfig to include ServerID, got %+v", exported.Profiles["node-a"])
	}
	exported.Profiles["node-c"] = &ConfigTransferProfile{ServerID: "srv-keep-a", Alias: "Node C"}

	dst := newTestStore(t)
	if _, err := dst.ImportConfig(exported); err != nil {
		t.Fatalf("fresh-server ImportConfig failed: %v", err)
	}
	dst.mu.RLock()
	defer dst.mu.RUnlock()
	if dst.settings.AdminAuth.GitHub.Enabled || dst.settings.AdminAuth.OIDC.Enabled || !dst.settings.AdminAuth.PasswordLoginEnabled {
		t.Fatalf("unexpected fresh-server AdminAuth: %+v", dst.settings.AdminAuth)
	}
	if len(dst.settings.NotifyChannels) != 1 || dst.settings.NotifyChannels[0].Enabled {
		t.Fatalf("expected redacted NotifyChannel auto-disabled, got %+v", dst.settings.NotifyChannels)
	}
	if dst.profiles["node-a"].ServerID != "srv-keep-a" || dst.profiles["node-b"].ServerID != "srv-keep-b" || dst.profiles["node-c"].ServerID == "" || dst.profiles["node-c"].ServerID == "srv-keep-a" {
		t.Fatalf("unexpected ServerID preservation/dedup: a=%q b=%q c=%q", dst.profiles["node-a"].ServerID, dst.profiles["node-b"].ServerID, dst.profiles["node-c"].ServerID)
	}
}

func TestUpdateNodeStatsClockRollbackAndOutOfOrderDiskDetails(t *testing.T) {
	store := newTestStore(t)
	baseTS := time.Now().Unix()
	if _, _, err := store.updateNodeStats(metrics.NodeStats{NodeID: "node-ntp", Timestamp: baseTS + 120, CPU: metrics.CPUInfo{UsagePercent: 80}, StaticInfo: true, OS: "Windows 11"}); err != nil {
		t.Fatal(err)
	}
	// Minor out-of-order frame (5s behind) keeps newer dynamic CPU yet MUST NOT drop fresh DiskDetails.
	if _, _, err := store.updateNodeStats(metrics.NodeStats{
		NodeID: "node-ntp", Timestamp: baseTS + 115, CPU: metrics.CPUInfo{UsagePercent: 10}, DiskType: "NVMe",
		DiskDetailsCollected: true, DiskDetailsUpdatedAt: baseTS + 115,
		DiskDetails: []metrics.DiskDevice{{Name: "PhysicalDrive0", Type: "NVMe", System: true, Total: 1e12}, {Name: "Z:", Model: "CloudFS", Type: "Cloud", Total: 10e12}},
	}); err != nil {
		t.Fatal(err)
	}
	if got := store.AdminSnapshot()[0].Stats; got.CPU.UsagePercent != 80 || len(got.DiskDetails) != 2 || got.DiskType != "NVMe" {
		t.Fatalf("out-of-order frame handling failed: %+v", got)
	}
	// Significant NTP clock rollback (>30s backward) replaces dynamic stats while keeping DiskDetails.
	if _, _, err := store.updateNodeStats(metrics.NodeStats{NodeID: "node-ntp", Timestamp: baseTS, CPU: metrics.CPUInfo{UsagePercent: 33}}); err != nil {
		t.Fatal(err)
	}
	if got := store.AdminSnapshot()[0].Stats; got.CPU.UsagePercent != 33 || got.Timestamp != baseTS || len(got.DiskDetails) != 2 {
		t.Fatalf("NTP clock rollback failed: %+v", got)
	}
}

func TestAgentUpdateReleaseAssetErrorDockerValidation(t *testing.T) {
	inContainer := metrics.NodeStats{NodeID: "node-docker-binary", OS: "Alpine Linux 3.21", Arch: "amd64", DeployMode: "docker", AgentRemoteUpdate: true}
	valid := updater.ReleaseInfo{
		LatestVersion: "1.2.3",
		DownloadURL:   "https://github.com/crazy0x70/CyberMonitor/releases/download/v1.2.3/cyber-monitor-agent-linux-amd64",
		ChecksumURL:   "https://github.com/crazy0x70/CyberMonitor/releases/download/v1.2.3/SHA256SUMS",
	}
	dockerManaged := inContainer
	dockerManaged.DockerManagedUpdate = true

	cases := []struct {
		name    string
		stats   metrics.NodeStats
		rel     updater.ReleaseInfo
		wantErr bool
	}{
		{"in-container valid", inContainer, valid, false},
		{"in-container missing download", inContainer, updater.ReleaseInfo{LatestVersion: "1.2.3", ChecksumURL: valid.ChecksumURL}, true},
		{"in-container missing checksum", inContainer, updater.ReleaseInfo{LatestVersion: "1.2.3", DownloadURL: valid.DownloadURL}, true},
		{"in-container tampered host", inContainer, updater.ReleaseInfo{LatestVersion: "1.2.3", DownloadURL: "https://evil.example/crazy0x70/CyberMonitor/releases/download/v1.2.3/cyber-monitor-agent-linux-amd64", ChecksumURL: valid.ChecksumURL}, true},
		{"in-container wrong arch", inContainer, updater.ReleaseInfo{LatestVersion: "1.2.3", DownloadURL: "https://github.com/crazy0x70/CyberMonitor/releases/download/v1.2.3/cyber-monitor-agent-linux-arm64", ChecksumURL: valid.ChecksumURL}, true},
		{"in-container mismatched tag checksum", inContainer, updater.ReleaseInfo{LatestVersion: "1.2.3", DownloadURL: valid.DownloadURL, ChecksumURL: "https://github.com/crazy0x70/CyberMonitor/releases/download/v1.2.4/SHA256SUMS"}, true},
		{"docker-managed valid", dockerManaged, valid, false},
		{"docker-managed tampered host", dockerManaged, updater.ReleaseInfo{LatestVersion: "1.2.3", DownloadURL: "https://evil.example/crazy0x70/CyberMonitor/releases/download/v1.2.3/cyber-monitor-agent-linux-amd64", ChecksumURL: valid.ChecksumURL}, true},
		{"docker-managed missing checksum with url", dockerManaged, updater.ReleaseInfo{LatestVersion: "1.2.3", DownloadURL: valid.DownloadURL}, true},
		{"docker-managed empty download fallback", dockerManaged, updater.ReleaseInfo{LatestVersion: "1.2.3", ChecksumURL: valid.ChecksumURL}, false},
		{"docker-managed missing version", dockerManaged, updater.ReleaseInfo{ChecksumURL: valid.ChecksumURL}, true},
	}
	for _, tc := range cases {
		if msg := agentUpdateReleaseAssetError(tc.stats, tc.rel); (msg != "") != tc.wantErr {
			t.Errorf("%s: errMsg=%q, wantErr=%v", tc.name, msg, tc.wantErr)
		}
	}
}

func TestTrafficQuotaAutoRenewAndReconcileBehavioral(t *testing.T) {
	// 1. Traffic counter via updateNodeStats: transient 0/0 ignored, secondary NIC detach without reboot -> 0 delta, real OS reboot -> counts delta.
	sCnt := newTestStore(t)
	limit := uint64(1e9)
	sCnt.profiles["n1"] = &NodeProfile{TrafficLimitBytes: limit, TrafficLimitType: "sum", TrafficResetDay: 1}
	for _, st := range []metrics.NodeStats{
		{NodeID: "n1", UptimeSec: 10000, Network: metrics.NetworkIO{BytesSent: 500_000, BytesRecv: 600_000}},
		{NodeID: "n1", UptimeSec: 10002, Network: metrics.NetworkIO{BytesSent: 0, BytesRecv: 0}},          // transient 0/0 ignored
		{NodeID: "n1", UptimeSec: 10005, Network: metrics.NetworkIO{BytesSent: 400_000, BytesRecv: 450_000}}, // secondary NIC detach without reboot -> re-baseline, 0 delta
		{NodeID: "n1", UptimeSec: 10008, Network: metrics.NetworkIO{BytesSent: 401_000, BytesRecv: 452_000}}, // +1000 / +2000
		{NodeID: "n1", UptimeSec: 20, Network: metrics.NetworkIO{BytesSent: 5_000, BytesRecv: 8_000}},        // real OS reboot -> +5000 / +8000
	} {
		if _, _, err := sCnt.updateNodeStats(st); err != nil {
			t.Fatal(err)
		}
	}
	if tc := sCnt.profiles["n1"].TrafficCounter; tc.AccSent != 6_000 || tc.AccRecv != 10_000 || addUint64Saturating(math.MaxUint64-10, 50) != math.MaxUint64 {
		t.Fatalf("unexpected traffic counter accumulation: %+v", tc)
	}

	// 2. Public/Admin snapshot projection: redline privacy stripping, sum/max/up/down modes, TrafficLimitBytes==0 omission, stale cycle rollover.
	store := newTestStore(t)
	now := time.Now().Truncate(time.Second)
	curDay1 := trafficCycleStartFor(now, 1).Unix()
	curDay10 := trafficCycleStartFor(now, 10).Unix()
	curDay15 := trafficCycleStartFor(now, 15).Unix()
	prevDay1 := trafficCycleStartFor(trafficCycleStartFor(now, 1).Add(-24*time.Hour), 1).Unix()

	for _, tc := range []struct {
		id, lt, wantLT string
		rd, wantRD     int
		sent, recv     uint64
		wantUsed       uint64
		cs             int64
	}{
		{"quota-sum", "", "sum", 0, 1, 300_000, 700_000, 1_000_000, curDay1},
		{"quota-max", "max", "max", 15, 15, 300_000, 700_000, 700_000, curDay15},
		{"quota-up", "up", "up", 1, 1, 300_000, 700_000, 300_000, curDay1},
		{"quota-down", "down", "down", 15, 15, 300_000, 700_000, 700_000, curDay15},
	} {
		store.nodes[tc.id] = NodeState{Stats: metrics.NodeStats{
			NodeID: tc.id, Hostname: tc.id, PublicIPv4: "198.51.100.5", PublicIPv6: "2001:db8::5",
			DeployMode: "systemd", AgentVersion: "v2.0.0", AgentUpdateDisabled: true, AgentUpdateInsecure: true, DockerManagedUpdate: true, AgentRemoteUpdate: true,
		}, LastSeen: now}
		store.profiles[tc.id] = &NodeProfile{
			ServerID: "srv-" + tc.id, Alias: tc.id, AlertEnabled: boolPointer(true), DiskCheckIntervalSec: 3600,
			AgentUpdateState: "updating", AgentUpdateTargetVersion: "v9.9.9", AgentUpdateMessage: "secret",
			TrafficLimitBytes: 1e12, TrafficLimitType: tc.lt, TrafficResetDay: tc.rd,
			TrafficCounter: &TrafficCounter{CycleStart: tc.cs, AccSent: tc.sent, AccRecv: tc.recv},
		}
	}
	store.nodes["quota-none"] = NodeState{Stats: metrics.NodeStats{NodeID: "quota-none"}, LastSeen: now}
	store.profiles["quota-none"] = &NodeProfile{TrafficLimitBytes: 0, TrafficLimitType: "sum", TrafficResetDay: 10, TrafficCounter: &TrafficCounter{CycleStart: curDay10, AccSent: 999_000, AccRecv: 888_000}}
	store.nodes["quota-rollover"] = NodeState{Stats: metrics.NodeStats{NodeID: "quota-rollover"}, LastSeen: now.Add(-2 * time.Hour)}
	store.profiles["quota-rollover"] = &NodeProfile{TrafficLimitBytes: 200e9, TrafficLimitType: "sum", TrafficResetDay: 1, TrafficCounter: &TrafficCounter{CycleStart: prevDay1, AccSent: 150e9, AccRecv: 60e9}}

	pubByID, pubJSON := map[string]NodeView{}, map[string]map[string]any{}
	for _, v := range store.Snapshot() {
		pubByID[v.Stats.NodeID] = v
		raw, _ := json.Marshal(v)
		var m map[string]any
		_ = json.Unmarshal(raw, &m)
		pubJSON[v.Stats.NodeID] = m
	}
	qSum := pubByID["quota-sum"]
	if qSum.ServerID != "" || qSum.AlertEnabled || qSum.DiskCheckIntervalSec != 0 || qSum.AgentUpdateState != "" || qSum.AgentUpdateMessage != "" ||
		qSum.Stats.PublicIPv4 != "" || qSum.Stats.PublicIPv6 != "" || qSum.Stats.DeployMode != "" || qSum.Stats.AgentVersion != "" ||
		qSum.Stats.AgentUpdateDisabled || qSum.Stats.AgentUpdateInsecure || qSum.Stats.DockerManagedUpdate || qSum.Stats.AgentRemoteUpdate {
		t.Fatalf("public snapshot leaked admin/security redline field: %+v", qSum)
	}
	if qSum.TrafficLimitType != "sum" || qSum.TrafficResetDay != 1 || qSum.TrafficUsedBytes != 1_000_000 ||
		pubByID["quota-max"].TrafficUsedBytes != 700_000 || pubByID["quota-up"].TrafficUsedBytes != 300_000 || pubByID["quota-down"].TrafficUsedBytes != 700_000 {
		t.Fatalf("public traffic mode projection mismatch")
	}
	for _, k := range []string{"traffic_limit_bytes", "traffic_limit_type", "traffic_reset_day", "traffic_used_bytes", "traffic_cycle_start"} {
		if _, exists := pubJSON["quota-none"][k]; exists {
			t.Fatalf("quota-none must omit %s publicly", k)
		}
	}
	if pubByID["quota-rollover"].TrafficUsedBytes != 0 || pubByID["quota-rollover"].TrafficCycleStart != curDay1 {
		t.Fatalf("quota-rollover did not roll over publicly: %+v", pubByID["quota-rollover"])
	}
	for _, av := range store.AdminSnapshot() {
		if av.Stats.NodeID == "quota-rollover" && (av.TrafficUsedBytes != 0 || av.TrafficCycleStart != curDay1) {
			t.Fatalf("admin snapshot missed rollover: %+v", av)
		}
		if av.Stats.NodeID == "quota-none" && (av.TrafficUsedBytes != 1_887_000 || av.TrafficCycleStart != curDay10) {
			t.Fatalf("admin snapshot lost quota-none usage: %+v", av)
		}
	}

	// 3. Cycle window clamping (Feb 28 / leap Feb 29 / year wrap), UpdateProfile persistence on forward/backward/future cycles, auto-renew clamping, stale update expiry, and offline tracker.
	cs, ncs := trafficCycleWindowFor(time.Date(2026, 1, 31, 12, 0, 0, 0, time.Local), 31)
	csL, ncsL := trafficCycleWindowFor(time.Date(2024, 1, 31, 12, 0, 0, 0, time.Local), 31)
	csD, ncsD := trafficCycleWindowFor(time.Date(2026, 12, 15, 8, 0, 0, 0, time.Local), 15)
	if !cs.Equal(time.Date(2026, 1, 31, 0, 0, 0, 0, time.Local)) || !ncs.Equal(time.Date(2026, 2, 28, 0, 0, 0, 0, time.Local)) ||
		!csL.Equal(time.Date(2024, 1, 31, 0, 0, 0, 0, time.Local)) || !ncsL.Equal(time.Date(2024, 2, 29, 0, 0, 0, 0, time.Local)) ||
		!csD.Equal(time.Date(2026, 12, 15, 0, 0, 0, 0, time.Local)) || !ncsD.Equal(time.Date(2027, 1, 15, 0, 0, 0, 0, time.Local)) {
		t.Fatalf("trafficCycleWindowFor boundary clamping failed")
	}

	persistPath := filepath.Join(t.TempDir(), "state.json")
	sp := newTestStore(t)
	sp.dataPath = persistPath
	curStart, curNext := trafficCycleWindowFor(now, 1)
	prevStart := trafficCycleStartFor(curStart.Add(-24*time.Hour), 1)
	sp.nodes["n-upd"] = NodeState{Stats: metrics.NodeStats{NodeID: "n-upd", Network: metrics.NetworkIO{BytesSent: 55_000, BytesRecv: 66_000}}, LastSeen: now}
	sp.profiles["n-upd"] = &NodeProfile{
		AutoRenew: true, ExpireAt: now.Add(10 * 24 * time.Hour).Unix(), RenewIntervalSec: 90 * 86400,
		TrafficLimitBytes: 1_000_000, TrafficResetDay: 1,
		TrafficCounter: &TrafficCounter{CycleStart: prevStart.Unix(), AccSent: 300_000, AccRecv: 400_000, LastSent: 1_000, LastRecv: 2_000},
	}
	rd1 := 1
	// Case A: stale prior cycle resets on UpdateProfile.
	if uA, ok, err := sp.UpdateProfile("n-upd", NodeProfileUpdate{TrafficResetDay: &rd1}); err != nil || !ok || uA.TrafficCounter.CycleStart != curStart.Unix() || uA.TrafficCounter.AccSent != 0 || uA.TrafficCounter.LastSent != 55_000 {
		t.Fatalf("UpdateProfile stale cycle reset failed: ok=%v err=%v c=%+v", ok, err, uA.TrafficCounter)
	}
	// Case B: backward widening preserves usage & aligns CycleStart.
	sp.profiles["n-upd"].TrafficCounter = &TrafficCounter{CycleStart: curStart.Add(2 * time.Hour).Unix(), AccSent: 111_000, AccRecv: 222_000, LastSent: 55_000, LastRecv: 66_000}
	if uB, ok, err := sp.UpdateProfile("n-upd", NodeProfileUpdate{TrafficResetDay: &rd1}); err != nil || !ok || uB.TrafficCounter.CycleStart != curStart.Unix() || uB.TrafficCounter.AccSent != 111_000 || uB.TrafficCounter.AccRecv != 222_000 {
		t.Fatalf("UpdateProfile backward align failed: ok=%v err=%v c=%+v", ok, err, uB.TrafficCounter)
	}
	// Case C: future CycleStart resets & persists to state.json; ExpireAt-only preserves RenewIntervalSec; AutoRenew=false clears it.
	sp.profiles["n-upd"].TrafficCounter = &TrafficCounter{CycleStart: curNext.Add(24 * time.Hour).Unix(), AccSent: 888_000, AccRecv: 999_000}
	newExp := now.Add(20 * 24 * time.Hour).Unix()
	if uC, ok, err := sp.UpdateProfile("n-upd", NodeProfileUpdate{TrafficResetDay: &rd1, ExpireAt: &newExp}); err != nil || !ok || uC.TrafficCounter.AccSent != 0 || uC.RenewIntervalSec != 90*86400 {
		t.Fatalf("UpdateProfile future reset/expire failed: ok=%v err=%v prof=%+v", ok, err, uC)
	}
	if loaded, ok, err := loadPersistedData(persistPath); err != nil || !ok || loaded.Profiles["n-upd"].TrafficCounter.AccSent != 0 || loaded.Profiles["n-upd"].TrafficCounter.CycleStart != curStart.Unix() {
		t.Fatalf("persisted TrafficCounter mismatch after reset: ok=%v err=%v", ok, err)
	}
	autoOff := false
	if uOff, ok, err := sp.UpdateProfile("n-upd", NodeProfileUpdate{AutoRenew: &autoOff}); err != nil || !ok || uOff.RenewIntervalSec != 0 {
		t.Fatalf("expected RenewIntervalSec cleared when AutoRenew=false, got %+v", uOff)
	}

	// 4. reconcileProfiles handles offline rollover without traffic_quota rule, auto-renew Jan 31 -> Feb 28 clamping, stale update expiry, and ReconcileOfflineTracker.
	recStore := newTestStore(t)
	feb27 := time.Date(2026, 2, 27, 23, 59, 0, 0, time.Local)
	feb28 := time.Date(2026, 2, 28, 0, 5, 0, 0, time.Local)
	recStore.nodes["n-off"] = NodeState{Stats: metrics.NodeStats{NodeID: "n-off", Network: metrics.NetworkIO{BytesSent: 777_000, BytesRecv: 888_000}}, LastSeen: feb27.Add(-6 * time.Hour)}
	recStore.profiles["n-off"] = &NodeProfile{
		AutoRenew: true, ExpireAt: time.Date(2026, 1, 31, 0, 0, 0, 0, time.UTC).Unix(), RenewIntervalSec: 30 * 86400,
		TrafficLimitBytes: 500e6, TrafficLimitType: "sum", TrafficResetDay: 31,
		TrafficCounter: &TrafficCounter{CycleStart: trafficCycleStartFor(feb27, 31).Unix(), AccSent: 250e6, AccRecv: 150e6},
		AgentUpdate:    &AgentUpdateInstruction{ID: "upd-1", Version: "v9.9.9", RequestedAt: feb28.Add(-2 * time.Hour).Unix()},
		AgentUpdateState: agentUpdateStatePending,
	}
	if !recStore.reconcileProfiles(feb28) {
		t.Fatalf("expected reconcileProfiles to roll over traffic, renew Jan 31->Feb 28, and expire stale update")
	}
	pOff := recStore.profiles["n-off"]
	if pOff.TrafficCounter.CycleStart != trafficCycleStartFor(feb28, 31).Unix() || pOff.TrafficCounter.AccSent != 0 || pOff.TrafficCounter.LastSent != 777_000 ||
		!time.Unix(pOff.ExpireAt, 0).UTC().Equal(time.Date(2026, 2, 28, 0, 0, 0, 0, time.UTC)) ||
		pOff.AgentUpdate != nil || pOff.AgentUpdateState != agentUpdateStateFailed {
		t.Fatalf("unexpected post-reconcile profile state: %+v", pOff)
	}
	recStore.ReconcileOfflineTracker(feb27.Add(-6 * time.Hour))
	if len(recStore.offlineSessions) != 0 {
		t.Fatalf("expected 0 offline sessions while online")
	}
	recStore.ReconcileOfflineTracker(feb28)
	if _, ok := recStore.offlineSessions["n-off"]; !ok {
		t.Fatalf("expected offline session recorded once threshold exceeded")
	}
}
