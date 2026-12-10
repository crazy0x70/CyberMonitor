package server

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"cyber_monitor/internal/metrics"
)

func TestCorrectnessInvariant_I2_3_AlertRuleStateMachine(t *testing.T) {
	base := time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC)

	t.Run("zero_channel_no_retry_storm_and_ok_cleanup", func(t *testing.T) {
		store := newTestStore(t)
		store.dataPath = filepath.Join(t.TempDir(), "state.json")
		var persistCalls atomic.Int32
		store.persistSaveHook = func(string, PersistedData) error {
			persistCalls.Add(1)
			return nil
		}
		store.settings.AlertRules = []AlertRule{
			builtinOfflineAlertRule(300),
			{
				ID:            "r_cpu_nochan",
				Name:          "CPU",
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
		store.profiles["n1"] = &NodeProfile{Alias: "Node1", AlertEnabled: boolPointer(true)}
		store.nodes["n1"] = NodeState{
			Stats:    metrics.NodeStats{NodeID: "n1", CPU: metrics.CPUInfo{UsagePercent: 95}},
			LastSeen: base,
		}

		batches := store.CollectRuleEvents(base, RuleEvalCadence{})
		if len(batches) != 1 || len(batches[0].Channels) != 0 {
			t.Fatalf("expected 1 alert batch with 0 channels, got %+v", batches)
		}
		persistCalls.Store(0)
		deliverRuleBatches(store, batches)

		key := ruleStateKey("n1", "r_cpu_nochan")
		store.mu.RLock()
		st := store.alertStates[key]
		store.mu.RUnlock()
		if st.RetryCount != 0 || !st.NextRetryAt.IsZero() {
			t.Fatalf("expected zero-channel delivery not to schedule retries, got RetryCount=%d NextRetryAt=%v", st.RetryCount, st.NextRetryAt)
		}
		if got := persistCalls.Load(); got != 0 {
			t.Fatalf("expected 0 extra persist calls on zero-channel alert delivery, got %d", got)
		}

		// Subsequent ticks must not retry or persist.
		for i := 1; i <= 5; i++ {
			ts := base.Add(time.Duration(i) * time.Minute)
			store.nodes["n1"] = NodeState{
				Stats:    metrics.NodeStats{NodeID: "n1", CPU: metrics.CPUInfo{UsagePercent: 95}},
				LastSeen: ts,
			}
			if b := store.CollectRuleEvents(ts, RuleEvalCadence{}); len(b) != 0 {
				t.Fatalf("expected 0 retry batches on tick %d with 0 channels, got %+v", i, b)
			}
		}

		// OK recovery state delivered with 0 channels must be cleaned up cleanly (never stuck in OK with NextRetryAt).
		evID := "ev-rec-0chan"
		store.mu.Lock()
		store.alertStates[key] = RuleAlertState{State: ruleStateOK, EventID: evID}
		store.mu.Unlock()
		deliverRuleBatches(store, []RuleNoticeBatch{{
			Rule:     store.settings.AlertRules[1],
			Kind:     ruleNoticeRecovery,
			Channels: nil,
			Events:   []RuleAlertEvent{{RuleID: "r_cpu_nochan", NodeID: "n1", EventID: evID}},
		}})
		store.mu.RLock()
		_, stillExists := store.alertStates[key]
		store.mu.RUnlock()
		if stillExists {
			t.Fatalf("expected OK recovery state cleaned up when 0 channels exist")
		}
	})

	t.Run("no_spurious_recovery_after_failed_initial_and_backoff_repeat", func(t *testing.T) {
		store := newTestStore(t)
		store.settings.NotifyChannels = []NotifyChannel{{ID: "ch1", Type: notifyChannelTypeSlack, Name: "Slack", Enabled: true}}
		store.settings.AlertRules = []AlertRule{
			builtinOfflineAlertRule(300),
			{
				ID:            "r_backoff",
				Name:          "CPU Backoff",
				Enabled:       true,
				Metric:        alertMetricCPU,
				Op:            alertOpGT,
				Threshold:     80,
				DurationSec:   0,
				Ratio:         0.7,
				Scope:         AlertScope{Mode: alertScopeAll},
				NotifyRecover: true,
				Repeat:        alertRepeatBackoff,
			},
		}
		store.profiles["n1"] = &NodeProfile{Alias: "Node1", AlertEnabled: boolPointer(true)}
		store.nodes["n1"] = NodeState{
			Stats:    metrics.NodeStats{NodeID: "n1", CPU: metrics.CPUInfo{UsagePercent: 95}},
			LastSeen: base,
		}

		// 1. Initial firing fails delivery.
		b1 := store.CollectRuleEvents(base, RuleEvalCadence{})
		if len(b1) != 1 || b1[0].Kind != ruleNoticeAlert {
			t.Fatalf("expected 1 initial firing batch, got %+v", b1)
		}
		store.RecordRuleDelivery(b1[0], map[string]bool{"ch1": false})

		// 2. Backoff repeat at t+15m fires (advancing LastNotifiedAt != FiringSince), also fails delivery.
		tRepeat := base.Add(15 * time.Minute)
		store.mu.Lock()
		st := store.alertStates[ruleStateKey("n1", "r_backoff")]
		st.NextRetryAt = time.Time{} // simulate retry window cleared so backoff repeat fires
		store.alertStates[ruleStateKey("n1", "r_backoff")] = st
		store.nodes["n1"] = NodeState{
			Stats:    metrics.NodeStats{NodeID: "n1", CPU: metrics.CPUInfo{UsagePercent: 95}},
			LastSeen: tRepeat,
		}
		store.mu.Unlock()
		b2 := store.CollectRuleEvents(tRepeat, RuleEvalCadence{})
		if len(b2) != 1 || b2[0].Kind != ruleNoticeAlert {
			t.Fatalf("expected 1 backoff repeat batch, got %+v", b2)
		}
		store.RecordRuleDelivery(b2[0], map[string]bool{"ch1": false})

		// 3. Node recovers at t+16m -> ZERO firing alerts ever succeeded, so recovery MUST be suppressed!
		tRecover := base.Add(16 * time.Minute)
		store.nodes["n1"] = NodeState{
			Stats:    metrics.NodeStats{NodeID: "n1", CPU: metrics.CPUInfo{UsagePercent: 10}},
			LastSeen: tRecover,
		}
		bRec := store.CollectRuleEvents(tRecover, RuleEvalCadence{})
		if len(bRec) != 0 {
			t.Fatalf("expected spurious recovery suppressed when 0 firing alerts ever succeeded, got %+v", bRec)
		}
		if _, exists := store.alertStates[ruleStateKey("n1", "r_backoff")]; exists {
			t.Fatalf("expected alert state deleted after suppressed recovery")
		}

		// Control: if initial firing DID succeed, then backoff repeat failed, recovery MUST still be emitted.
		t2 := base.Add(20 * time.Minute)
		store.nodes["n1"] = NodeState{
			Stats:    metrics.NodeStats{NodeID: "n1", CPU: metrics.CPUInfo{UsagePercent: 95}},
			LastSeen: t2,
		}
		c1 := store.CollectRuleEvents(t2, RuleEvalCadence{})
		store.RecordRuleDelivery(c1[0], map[string]bool{"ch1": true})

		t2Rep := t2.Add(15 * time.Minute)
		store.nodes["n1"] = NodeState{
			Stats:    metrics.NodeStats{NodeID: "n1", CPU: metrics.CPUInfo{UsagePercent: 95}},
			LastSeen: t2Rep,
		}
		c2 := store.CollectRuleEvents(t2Rep, RuleEvalCadence{})
		if len(c2) != 1 {
			t.Fatalf("expected control backoff repeat batch, got %+v", c2)
		}
		store.RecordRuleDelivery(c2[0], map[string]bool{"ch1": false})

		t2Rec := t2.Add(16 * time.Minute)
		store.nodes["n1"] = NodeState{
			Stats:    metrics.NodeStats{NodeID: "n1", CPU: metrics.CPUInfo{UsagePercent: 10}},
			LastSeen: t2Rec,
		}
		cRec := store.CollectRuleEvents(t2Rec, RuleEvalCadence{})
		if len(cRec) != 1 || cRec[0].Kind != ruleNoticeRecovery {
			t.Fatalf("expected recovery emitted when initial firing succeeded, got %+v", cRec)
		}
	})

	t.Run("no_unknown_value_backoff_repeat_spam_when_offline_or_metric_missing", func(t *testing.T) {
		store := newTestStore(t)
		store.settings.AlertOfflineSec = 60
		store.settings.NotifyChannels = []NotifyChannel{{ID: "ch1", Type: notifyChannelTypeSlack, Name: "Slack", Enabled: true}}
		store.settings.AlertRules = []AlertRule{
			builtinOfflineAlertRule(60),
			{
				ID:            "r_cpu_off",
				Name:          "CPU",
				Enabled:       true,
				Metric:        alertMetricCPU,
				Op:            alertOpGT,
				Threshold:     80,
				DurationSec:   0,
				Ratio:         0.7,
				Scope:         AlertScope{Mode: alertScopeAll},
				NotifyRecover: true,
				Repeat:        alertRepeatBackoff,
			},
			{
				ID:            "r_probe_lat",
				Name:          "Probe Latency",
				Enabled:       true,
				Metric:        "probe_latency",
				ProbeName:     "CF",
				Op:            alertOpGT,
				Threshold:     100,
				DurationSec:   0,
				Ratio:         0.7,
				Scope:         AlertScope{Mode: alertScopeAll},
				NotifyRecover: true,
				Repeat:        alertRepeatBackoff,
			},
		}
		lat := 250.0
		store.profiles["n1"] = &NodeProfile{Alias: "Node1", AlertEnabled: boolPointer(true)}
		store.nodes["n1"] = NodeState{
			Stats: metrics.NodeStats{
				NodeID:       "n1",
				CPU:          metrics.CPUInfo{UsagePercent: 95},
				NetworkTests: []metrics.NetworkTestResult{{Name: "CF", Status: "ok", LatencyMs: &lat}},
			},
			LastSeen: base,
		}
		fired := store.CollectRuleEvents(base, RuleEvalCadence{})
		if len(fired) != 2 {
			t.Fatalf("expected 2 initial firing batches, got %d", len(fired))
		}
		for _, b := range fired {
			store.RecordRuleDelivery(b, map[string]bool{"ch1": true})
		}

		// Case A: Node goes offline -> neither rule may emit ValueUnknown backoff repeats.
		for _, off := range []time.Duration{15 * time.Minute, 45 * time.Minute, 2 * time.Hour} {
			if b := store.CollectRuleEvents(base.Add(off), RuleEvalCadence{}); len(b) != 0 {
				t.Fatalf("expected 0 ValueUnknown backoff repeats while node offline at +%v, got %+v", off, b)
			}
		}

		// Case B: Node comes back online with CPU healthy (recovers CPU) and probe target removed (probe_latency unknown).
		tOnline := base.Add(3 * time.Hour)
		store.nodes["n1"] = NodeState{
			Stats: metrics.NodeStats{
				NodeID:       "n1",
				CPU:          metrics.CPUInfo{UsagePercent: 10},
				NetworkTests: nil, // probe target removed -> latency unknown
			},
			LastSeen: tOnline,
		}
		recBatches := store.CollectRuleEvents(tOnline, RuleEvalCadence{})
		if len(recBatches) != 1 || recBatches[0].Rule.ID != "r_cpu_off" || recBatches[0].Kind != ruleNoticeRecovery {
			t.Fatalf("expected only CPU recovery batch when node returns online without probe target, got %+v", recBatches)
		}
		store.RecordRuleDelivery(recBatches[0], map[string]bool{"ch1": true})

		// Advancing further with probe target still missing must NOT emit ValueUnknown backoff repeats.
		for _, off := range []time.Duration{15 * time.Minute, 45 * time.Minute} {
			ts := tOnline.Add(off)
			store.nodes["n1"] = NodeState{
				Stats:    metrics.NodeStats{NodeID: "n1", CPU: metrics.CPUInfo{UsagePercent: 10}},
				LastSeen: ts,
			}
			if b := store.CollectRuleEvents(ts, RuleEvalCadence{}); len(b) != 0 {
				t.Fatalf("expected 0 ValueUnknown backoff repeats when probe metric missing at +%v, got %+v", off, b)
			}
		}
	})
}

func TestCorrectnessInvariant_I3_1_SnapshotCacheSoundness(t *testing.T) {
	t.Run("cycle_rollover_invalidates_cache_when_cycle_start_is_zero", func(t *testing.T) {
		store := newTestStore(t)
		loc := time.Local
		apr30 := time.Date(2026, 4, 30, 23, 59, 58, 0, loc)
		may01 := time.Date(2026, 5, 1, 0, 0, 2, 0, loc)

		store.nodes["n1"] = NodeState{
			Stats:    metrics.NodeStats{NodeID: "n1", Hostname: "h1"},
			LastSeen: apr30,
		}
		store.profiles["n1"] = &NodeProfile{
			ServerID:          "srv-1",
			Alias:             "Node1",
			AlertEnabled:      boolPointer(true),
			TrafficLimitBytes: 1000,
			TrafficLimitType:  "sum",
			TrafficResetDay:   1,
			TrafficCounter:    &TrafficCounter{CycleStart: 0, AccSent: 120},
		}

		// Warm snapshot cache in April.
		bufApr, _ := store.scSnapshotBuf(apr30, true)
		snapApr := unmarshalSharedBuf(t, bufApr)
		bufApr.release()
		aprCycle := trafficCycleStartFor(apr30, 1).Unix()
		if len(snapApr.Nodes) != 1 || snapApr.Nodes[0].TrafficCycleStart != aprCycle {
			t.Fatalf("expected April cycle start %d, got %+v", aprCycle, snapApr.Nodes)
		}

		// Advance time across rollover into May (without mutating TrafficCounter).
		bufMay, _ := store.scSnapshotBuf(may01, true)
		snapMay := unmarshalSharedBuf(t, bufMay)
		bufMay.release()
		mayCycle := trafficCycleStartFor(may01, 1).Unix()
		if len(snapMay.Nodes) != 1 || snapMay.Nodes[0].TrafficCycleStart != mayCycle {
			t.Fatalf("expected cached May cycle start %d (matching uncached), got %d", mayCycle, snapMay.Nodes[0].TrafficCycleStart)
		}
	})

	t.Run("untrimmed_profile_groups_cached_matches_uncached", func(t *testing.T) {
		store := newTestStore(t)
		now := time.Now().Truncate(time.Second)
		store.settings.GroupTree = []GroupNode{{Name: "Prod", Children: []GroupNode{{Name: "Tag1"}}}}
		store.settings.Groups = []string{"Prod"}
		store.nodes["n1"] = NodeState{
			Stats:    metrics.NodeStats{NodeID: "n1", Hostname: "h1"},
			LastSeen: now,
		}
		store.profiles["n1"] = &NodeProfile{
			ServerID:     "srv-1",
			Alias:        "Node1",
			AlertEnabled: boolPointer(true),
			Groups:       []string{" Prod:Tag1 "},
		}

		if g, tags, ok := primaryGroupTagsFromNormalizedSelections([]string{" Prod:Tag1 "}); ok {
			t.Fatalf("expected primaryGroupTagsFromNormalizedSelections to reject untrimmed selection, got ok=true g=%q tags=%v", g, tags)
		}

		for _, admin := range []bool{false, true} {
			buf, _ := store.scSnapshotBuf(now, admin)
			cached := unmarshalSharedBuf(t, buf)
			buf.release()
			if len(cached.Nodes) != 1 {
				t.Fatalf("admin=%v expected 1 node, got %d", admin, len(cached.Nodes))
			}
			if !slices.Equal(cached.Nodes[0].Groups, []string{"Prod:Tag1"}) {
				t.Fatalf("admin=%v cached snapshot preserved untrimmed groups %q instead of [\"Prod:Tag1\"]", admin, cached.Nodes[0].Groups)
			}
		}
	})
}

func TestCorrectnessInvariant_I3_4_GroupTreeAndSelections(t *testing.T) {
	t.Run("reserved_groups_are_case_insensitive", func(t *testing.T) {
		for _, reserved := range []string{"all", "All", "ALL", " all ", "c&r", "C&r", "C&R", "全部"} {
			if got := normalizeGroupName(reserved); got != "" {
				t.Fatalf("normalizeGroupName(%q) expected \"\", got %q", reserved, got)
			}
			if got := normalizeGroups([]string{reserved, "Prod"}); !slices.Equal(got, []string{"Prod"}) {
				t.Fatalf("normalizeGroups(%q) expected [Prod], got %v", reserved, got)
			}
			if g, tag := parseGroupSelection(reserved); g != "" || tag != "" {
				t.Fatalf("parseGroupSelection(%q) expected (\"\",\"\"), got (%q,%q)", reserved, g, tag)
			}
			if g, tag := parseGroupSelection("Prod:" + reserved); g != "" || tag != "" {
				t.Fatalf("parseGroupSelection(%q) expected (\"\",\"\"), got (%q,%q)", "Prod:"+reserved, g, tag)
			}
		}
	})

	t.Run("normalizeGroupTree_rejects_separators_and_reserved_in_child_tags", func(t *testing.T) {
		got := normalizeGroupTree([]GroupNode{
			{Name: "all", Children: []GroupNode{{Name: "a"}}},
			{Name: "c&r", Children: []GroupNode{{Name: "b"}}},
			{
				Name: "Prod",
				Children: []GroupNode{
					{Name: "us:east"},
					{Name: "eu/west"},
					{Name: "all"},
					{Name: "c&r"},
					{Name: "web"},
				},
			},
		})
		if len(got) != 1 || got[0].Name != "Prod" || len(got[0].Children) != 1 || got[0].Children[0].Name != "web" {
			t.Fatalf("expected only Prod->[web], got %+v", got)
		}
	})

	t.Run("buildGroupTree_supports_colon_and_slash", func(t *testing.T) {
		got := buildGroupTree([]string{"Prod:web", "Prod/api", "Prod:web", "all:x", "Prod/bad:sep"})
		if len(got) != 1 || got[0].Name != "Prod" || len(got[0].Children) != 2 || got[0].Children[0].Name != "web" || got[0].Children[1].Name != "api" {
			t.Fatalf("expected Prod->[web api], got %+v", got)
		}
	})

	t.Run("update_settings_groups_merges_duplicate_roots", func(t *testing.T) {
		store := newTestStore(t)
		store.settings.GroupTree = []GroupNode{{Name: "Existing"}}
		store.settings.Groups = []string{"Existing"}
		groups := []string{"Prod:a", "Prod:b"}
		view, err := store.UpdateSettings(SettingsUpdate{Groups: &groups})
		if err != nil {
			t.Fatalf("UpdateSettings(Groups) failed: %v", err)
		}
		if len(view.GroupTree) != 1 || view.GroupTree[0].Name != "Prod" || len(view.GroupTree[0].Children) != 2 ||
			view.GroupTree[0].Children[0].Name != "a" || view.GroupTree[0].Children[1].Name != "b" {
			t.Fatalf("expected merged Prod->[a b] without dropping b, got %+v", view.GroupTree)
		}
	})

	t.Run("parseGroupSelection_rejects_mixed_or_repeated_separators", func(t *testing.T) {
		for _, bad := range []string{"Prod/tag:sub", "Prod:tag/sub", "Prod:a:b", "Prod/a/b"} {
			if g, tag := parseGroupSelection(bad); g != "" || tag != "" {
				t.Fatalf("parseGroupSelection(%q) expected (\"\",\"\"), got (%q,%q)", bad, g, tag)
			}
		}
		if g, tag := parseGroupSelection("Prod:web"); g != "Prod" || tag != "web" {
			t.Fatalf("expected (Prod, web), got (%q, %q)", g, tag)
		}
		if g, tag := parseGroupSelection("Prod/web"); g != "Prod" || tag != "web" {
			t.Fatalf("expected (Prod, web), got (%q, %q)", g, tag)
		}
	})
}

func TestCorrectnessInvariant_I3_6_ExportImportAndLegacySlashGroups(t *testing.T) {
	t.Run("export_import_preserves_group_seeded_and_prevents_reseed", func(t *testing.T) {
		store, api, bootstrapToken := newGroupSeedTestStore(t)
		id, tok, apiErr := api.registerNormalized("node-seed-rt", bootstrapToken)
		if apiErr != nil {
			t.Fatalf("register failed: %+v", apiErr)
		}
		now := time.Now().Unix()
		if _, apiErr := api.ingest(metrics.NodeStats{
			NodeID: id, Hostname: id, NodeGroup: "Production", Timestamp: now,
		}, tok); apiErr != nil {
			t.Fatalf("initial ingest failed: %+v", apiErr)
		}

		// Admin clears node's group (GroupSeeded remains true).
		empty := []string{}
		if _, ok, err := store.UpdateProfile(id, NodeProfileUpdate{Groups: &empty}); err != nil || !ok {
			t.Fatalf("UpdateProfile clear failed: ok=%v err=%v", ok, err)
		}

		exported := store.ExportConfig()
		exportedRaw, err := json.Marshal(exported)
		if err != nil {
			t.Fatalf("marshal ExportConfig failed: %v", err)
		}
		var exportedMap map[string]any
		if err := json.Unmarshal(exportedRaw, &exportedMap); err != nil {
			t.Fatalf("unmarshal ExportConfig map failed: %v", err)
		}
		profMap, _ := exportedMap["profiles"].(map[string]any)
		nodeProfMap, _ := profMap[id].(map[string]any)
		if seededVal, _ := nodeProfMap["group_seeded"].(bool); !seededVal {
			t.Fatalf("expected ExportConfig JSON to preserve group_seeded=true, got %+v", nodeProfMap)
		}

		// Import into same server AND verify no re-seeding on next heartbeat.
		if _, err := store.ImportConfig(exported); err != nil {
			t.Fatalf("ImportConfig (same server) failed: %v", err)
		}
		store.mu.Lock()
		clear(store.agentIngestRate)
		seededAfterSame := store.profiles[id].GroupSeeded
		store.mu.Unlock()
		if !seededAfterSame {
			t.Fatalf("expected GroupSeeded=true preserved after ImportConfig on same server")
		}
		if _, apiErr := api.ingest(metrics.NodeStats{
			NodeID: id, Hostname: id, NodeGroup: "Production", Timestamp: now + 5,
		}, tok); apiErr != nil {
			t.Fatalf("post-import ingest failed: %+v", apiErr)
		}
		store.mu.RLock()
		gotGroups := slices.Clone(store.profiles[id].Groups)
		store.mu.RUnlock()
		if len(gotGroups) != 0 {
			t.Fatalf("expected cleared node groups not re-seeded after Export->Import, got %v", gotGroups)
		}

		// Import into fresh server must also preserve GroupSeeded=true.
		fresh := newTestStore(t)
		if _, err := fresh.ImportConfig(exported); err != nil {
			t.Fatalf("ImportConfig (fresh server) failed: %v", err)
		}
		fresh.mu.RLock()
		freshSeeded := fresh.profiles[id] != nil && fresh.profiles[id].GroupSeeded
		fresh.mu.RUnlock()
		if !freshSeeded {
			t.Fatalf("expected fresh server ImportConfig to preserve GroupSeeded=true")
		}

		// Legacy export (without group_seeded field in JSON) imported onto existing server preserves old.GroupSeeded=true via copyRT.
		delete(nodeProfMap, "group_seeded")
		legacyRaw, err := json.Marshal(exportedMap)
		if err != nil {
			t.Fatalf("marshal legacyExport failed: %v", err)
		}
		var legacyExport ConfigTransferData
		if err := json.Unmarshal(legacyRaw, &legacyExport); err != nil {
			t.Fatalf("unmarshal legacyExport failed: %v", err)
		}
		if _, err := store.ImportConfig(legacyExport); err != nil {
			t.Fatalf("ImportConfig (legacy export) failed: %v", err)
		}
		store.mu.RLock()
		legacyPreserved := store.profiles[id].GroupSeeded
		store.mu.RUnlock()
		if !legacyPreserved {
			t.Fatalf("expected copyRT to preserve old.GroupSeeded=true when importing legacy payload")
		}
	})

	t.Run("legacy_state_json_slash_groups_are_not_wiped_on_load", func(t *testing.T) {
		statePath := filepath.Join(t.TempDir(), "state.json")
		legacy := map[string]any{
			"settings": map[string]any{
				"groups": []string{"Prod/tag1", "Prod/tag2"},
			},
			"nodes": map[string]any{
				"n1": map[string]any{"stats": map[string]any{"node_id": "n1", "hostname": "n1"}},
				"n2": map[string]any{"stats": map[string]any{"node_id": "n2", "hostname": "n2"}},
			},
			"profiles": map[string]any{
				"n1": map[string]any{"groups": []string{"Prod:tag1"}},
				"n2": map[string]any{"groups": []string{"Prod/tag2"}},
			},
		}
		raw, err := json.Marshal(legacy)
		if err != nil {
			t.Fatalf("marshal legacy state failed: %v", err)
		}
		if err := os.WriteFile(statePath, raw, 0o600); err != nil {
			t.Fatalf("write legacy state failed: %v", err)
		}

		loaded, ok, err := loadPersistedData(statePath)
		if err != nil || !ok {
			t.Fatalf("loadPersistedData failed: ok=%v err=%v", ok, err)
		}
		if len(loaded.Settings.GroupTree) != 1 || loaded.Settings.GroupTree[0].Name != "Prod" || len(loaded.Settings.GroupTree[0].Children) != 2 {
			t.Fatalf("expected GroupTree built from legacy slash groups before profile normalization, got %+v", loaded.Settings.GroupTree)
		}
		if p1 := loaded.Profiles["n1"]; p1 == nil || !slices.Equal(p1.Groups, []string{"Prod:tag1"}) {
			t.Fatalf("expected n1 legacy profile groups [Prod:tag1] preserved (not wiped), got %+v", p1)
		}
		if p2 := loaded.Profiles["n2"]; p2 == nil || !slices.Equal(p2.Groups, []string{"Prod:tag2"}) {
			t.Fatalf("expected n2 legacy profile groups [Prod:tag2] preserved (not wiped), got %+v", p2)
		}

		// Legacy ImportConfig payload with Groups=["Prod/tag1"] and empty GroupTree must also preserve profile groups.
		impStore := newTestStore(t)
		baseExp := impStore.ExportConfig()
		baseExp.Settings.Groups = []string{"Prod/tag1"}
		baseExp.Settings.GroupTree = nil
		baseExp.Profiles = map[string]*ConfigTransferProfile{
			"n1": {Groups: []string{"Prod:tag1"}},
		}
		if _, err := impStore.ImportConfig(baseExp); err != nil {
			t.Fatalf("ImportConfig with legacy slash Groups failed: %v", err)
		}
		impStore.mu.RLock()
		impGroups := slices.Clone(impStore.profiles["n1"].Groups)
		impStore.mu.RUnlock()
		if !slices.Equal(impGroups, []string{"Prod:tag1"}) {
			t.Fatalf("expected ImportConfig to preserve legacy slash-group profile [Prod:tag1], got %v", impGroups)
		}
	})
}

func TestCorrectnessInvariant_I3_7_TrafficRolloverOnZeroSample(t *testing.T) {
	store := newTestStore(t)
	loc := time.Local
	apr01 := time.Date(2026, 4, 1, 0, 0, 0, 0, loc)
	may01 := time.Date(2026, 5, 1, 0, 1, 0, 0, loc)
	mayStart := trafficCycleStartFor(may01, 1).Unix()

	store.settings.AlertRules = []AlertRule{
		builtinOfflineAlertRule(300),
		{ID: "r_trf", Name: "Traffic", Enabled: true, Metric: alertMetricTrafficQuota, Threshold: 80, Scope: AlertScope{Mode: alertScopeAll}},
	}
	store.alertStates[ruleStateKey("n1", "r_trf")] = RuleAlertState{State: ruleStateFiring, LastStepPct: 90}

	profile := &NodeProfile{
		TrafficLimitBytes: 100000,
		TrafficLimitType:  "sum",
		TrafficResetDay:   1,
		TrafficCounter: &TrafficCounter{
			CycleStart: apr01.Unix(),
			LastSent:   100000,
			LastRecv:   200000,
			AccSent:    50000,
			AccRecv:    40000,
		},
	}

	// First post-rollover heartbeat carries (0, 0): cycle MUST still roll over,
	// alert state MUST clear, AND LastSent/LastRecv MUST stay preserved for next healthy delta.
	changed, cycleReset := store.applyTrafficCounterLocked("n1", profile, metrics.NodeStats{
		Network: metrics.NetworkIO{BytesSent: 0, BytesRecv: 0},
	}, 1000, may01)
	if !changed || !cycleReset {
		t.Fatalf("expected (changed=true, cycleReset=true) on post-rollover (0,0) sample, got (%v, %v)", changed, cycleReset)
	}
	if profile.TrafficCounter.CycleStart != mayStart || profile.TrafficCounter.AccSent != 0 || profile.TrafficCounter.AccRecv != 0 {
		t.Fatalf("expected billing cycle reset to May 1 with zeroed accumulators, got %+v", profile.TrafficCounter)
	}
	if profile.TrafficCounter.LastSent != 100000 || profile.TrafficCounter.LastRecv != 200000 {
		t.Fatalf("expected LastSent/LastRecv preserved across (0,0) rollover sample, got %+v", profile.TrafficCounter)
	}
	if _, exists := store.alertStates[ruleStateKey("n1", "r_trf")]; exists {
		t.Fatalf("expected traffic quota alert state cleared on rollover")
	}

	// Next healthy sample adds only real new-cycle delta (1500, 2500).
	store.applyTrafficCounterLocked("n1", profile, metrics.NodeStats{
		Network:   metrics.NetworkIO{BytesSent: 101500, BytesRecv: 202500},
		UptimeSec: 1060,
	}, 1000, may01.Add(time.Minute))
	if profile.TrafficCounter.AccSent != 1500 || profile.TrafficCounter.AccRecv != 2500 {
		t.Fatalf("expected AccSent=1500 AccRecv=2500 after first healthy post-rollover sample, got %+v", profile.TrafficCounter)
	}
}
