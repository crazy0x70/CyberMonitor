package server

import (
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"cyber_monitor/internal/metrics"
)

func decodeSnapshotJSON(t *testing.T, store *Store, admin bool) Snapshot {
	t.Helper()
	buf, _ := store.scSnapshotBuf(time.Now(), admin)
	defer buf.release()
	var snap Snapshot
	if err := json.Unmarshal(buf.data, &snap); err != nil {
		t.Fatalf("unmarshal snapshot (admin=%v) failed: %v", admin, err)
	}
	return snap
}

func newGroupSeedTestStore(t *testing.T) (*Store, *agentAPI, string) {
	t.Helper()
	store := newTestStore(t)
	store.settings.AgentToken = "test-bootstrap-token"
	return store, &agentAPI{store: store}, store.settings.AgentToken
}

func TestAgentInitialNodeGroupSeededOnFreshServer(t *testing.T) {
	store, api, bootstrapToken := newGroupSeedTestStore(t)
	store.dataPath = filepath.Join(t.TempDir(), "state.json")

	// 1. Fresh server has 0 groups; agent registers and reports initial NodeAlias & NodeGroup.
	nodeID, nodeToken, apiErr := api.registerNormalized("qa-node-01", bootstrapToken)
	if apiErr != nil {
		t.Fatalf("registerNormalized failed: %+v", apiErr)
	}
	_, apiErr = api.ingest(metrics.NodeStats{
		NodeID:    nodeID,
		NodeName:  "qa-host",
		Hostname:  "qa-host",
		NodeAlias: "QA Primary Node",
		NodeGroup: "Production",
		Timestamp: time.Now().Unix(),
	}, nodeToken)
	if apiErr != nil {
		t.Fatalf("initial ingest failed: %+v", apiErr)
	}

	// Profile & Settings must both reflect "Production".
	view := store.SettingsView()
	if !slices.Equal(view.Groups, []string{"Production"}) {
		t.Fatalf("expected settings.Groups=[Production], got %v", view.Groups)
	}
	if len(view.GroupTree) != 1 || view.GroupTree[0].Name != "Production" || len(view.GroupTree[0].Children) != 0 {
		t.Fatalf("expected settings.GroupTree=[{Name:Production}], got %+v", view.GroupTree)
	}

	store.mu.RLock()
	p := store.profiles[nodeID]
	gotGroup, gotGroups, gotSeeded := p.Group, slices.Clone(p.Groups), p.GroupSeeded
	store.mu.RUnlock()
	if gotGroup != "Production" || !slices.Equal(gotGroups, []string{"Production"}) || !gotSeeded {
		t.Fatalf("expected seeded profile group=Production groups=[Production] seeded=true, got group=%q groups=%v seeded=%v", gotGroup, gotGroups, gotSeeded)
	}

	// Both Public & Admin snapshots must expose "Production" in top-level groups and on the node.
	for _, admin := range []bool{false, true} {
		snap := decodeSnapshotJSON(t, store, admin)
		if !slices.Equal(snap.Groups, []string{"Production"}) {
			t.Fatalf("snapshot(admin=%v) expected groups=[Production], got %v", admin, snap.Groups)
		}
		if len(snap.GroupTree) != 1 || snap.GroupTree[0].Name != "Production" {
			t.Fatalf("snapshot(admin=%v) expected group_tree=[Production], got %+v", admin, snap.GroupTree)
		}
		if len(snap.Nodes) != 1 || snap.Nodes[0].Group != "Production" || !slices.Equal(snap.Nodes[0].Groups, []string{"Production"}) || snap.Nodes[0].Stats.NodeGroup != "Production" {
			t.Fatalf("snapshot(admin=%v) node group mismatch: %+v", admin, snap.Nodes)
		}
	}

	// Persisted state.json must contain both the seeded group tree and profile.
	persisted, loaded, err := loadPersistedData(store.dataPath)
	if err != nil || !loaded {
		t.Fatalf("loadPersistedData failed: loaded=%v err=%v", loaded, err)
	}
	if !slices.Equal(persisted.Settings.Groups, []string{"Production"}) || len(persisted.Settings.GroupTree) != 1 || persisted.Settings.GroupTree[0].Name != "Production" {
		t.Fatalf("persisted settings groups mismatch: groups=%v tree=%+v", persisted.Settings.Groups, persisted.Settings.GroupTree)
	}
	if pp := persisted.Profiles[nodeID]; pp == nil || pp.Group != "Production" || !slices.Equal(pp.Groups, []string{"Production"}) || !pp.GroupSeeded {
		t.Fatalf("persisted profile mismatch: %+v", pp)
	}

	// DeliverAgentConfig returns the seeded group.
	cfg, _ := store.DeliverAgentConfig(nodeID, false)
	if cfg.Group != "Production" {
		t.Fatalf("expected DeliverAgentConfig Group=Production, got %q", cfg.Group)
	}

	// 2. Group:Tag and Group/Tag seeding on second and third nodes merge cleanly into GroupTree.
	for _, tc := range []struct {
		id, raw, wantGroup, wantTag, wantSel string
	}{
		{"qa-node-02", "Asia:HK", "Asia", "HK", "Asia:HK"},
		{"qa-node-03", "Asia/SG", "Asia", "SG", "Asia:SG"},
	} {
		nid, tok, err := api.registerNormalized(tc.id, bootstrapToken)
		if err != nil {
			t.Fatalf("register %s failed: %+v", tc.id, err)
		}
		if _, err := api.ingest(metrics.NodeStats{
			NodeID:    nid,
			Hostname:  nid,
			NodeGroup: tc.raw,
			Timestamp: time.Now().Unix(),
		}, tok); err != nil {
			t.Fatalf("ingest %s failed: %+v", tc.id, err)
		}
		store.mu.RLock()
		np := store.profiles[nid]
		g, tags, sels := np.Group, slices.Clone(np.Tags), slices.Clone(np.Groups)
		store.mu.RUnlock()
		if g != tc.wantGroup || !slices.Equal(tags, []string{tc.wantTag}) || !slices.Equal(sels, []string{tc.wantSel}) {
			t.Fatalf("node %s expected group=%q tags=[%q] groups=[%q], got group=%q tags=%v groups=%v", tc.id, tc.wantGroup, tc.wantTag, tc.wantSel, g, tags, sels)
		}
	}
	view = store.SettingsView()
	if !slices.Equal(view.Groups, []string{"Production", "Asia"}) {
		t.Fatalf("expected merged settings.Groups=[Production Asia], got %v", view.Groups)
	}
	if len(view.GroupTree) != 2 || len(view.GroupTree[1].Children) != 2 || view.GroupTree[1].Children[0].Name != "HK" || view.GroupTree[1].Children[1].Name != "SG" {
		t.Fatalf("expected Asia children [HK SG], got %+v", view.GroupTree)
	}
}

func TestAgentInitialNodeGroupDoesNotOverwriteAdminEditsOrDeletedGroups(t *testing.T) {
	store, api, bootstrapToken := newGroupSeedTestStore(t)

	nodeID, nodeToken, apiErr := api.registerNormalized("node-admin-lock", bootstrapToken)
	if apiErr != nil {
		t.Fatalf("register failed: %+v", apiErr)
	}
	now := time.Now().Unix()
	ingestHeartbeat := func(id, tok, group string, ts int64) {
		t.Helper()
		store.mu.Lock()
		clear(store.agentIngestRate)
		store.mu.Unlock()
		if _, apiErr := api.ingest(metrics.NodeStats{
			NodeID:    id,
			Hostname:  id,
			NodeGroup: group,
			Timestamp: ts,
		}, tok); apiErr != nil {
			t.Fatalf("ingest(%s, %q) failed: %+v", id, group, apiErr)
		}
	}
	ingestHeartbeat(nodeID, nodeToken, "Production", now)
	if view := store.SettingsView(); !slices.Equal(view.Groups, []string{"Production"}) {
		t.Fatalf("expected initial seed Production before admin edits, got %v", view.Groups)
	}

	// (a) Admin adds "Staging" and moves the node to "Staging".
	tree := []GroupNode{{Name: "Production"}, {Name: "Staging"}}
	if _, err := store.UpdateSettings(SettingsUpdate{GroupTree: &tree}); err != nil {
		t.Fatalf("UpdateSettings failed: %v", err)
	}
	staging := []string{"Staging"}
	if _, ok, err := store.UpdateProfile(nodeID, NodeProfileUpdate{Groups: &staging}); err != nil || !ok {
		t.Fatalf("UpdateProfile move failed: ok=%v err=%v", ok, err)
	}
	ingestHeartbeat(nodeID, nodeToken, "Production", now+2)
	store.mu.RLock()
	if got := store.profiles[nodeID].Groups; !slices.Equal(got, []string{"Staging"}) {
		store.mu.RUnlock()
		t.Fatalf("expected admin move to Staging preserved, got %v", got)
	}
	store.mu.RUnlock()

	// (b) Admin clears node's group (ungrouped); subsequent heartbeat must NOT re-seed.
	empty := []string{}
	if _, ok, err := store.UpdateProfile(nodeID, NodeProfileUpdate{Groups: &empty}); err != nil || !ok {
		t.Fatalf("UpdateProfile clear failed: ok=%v err=%v", ok, err)
	}
	ingestHeartbeat(nodeID, nodeToken, "Production", now+4)
	store.mu.RLock()
	if len(store.profiles[nodeID].Groups) != 0 || store.profiles[nodeID].Group != "" {
		store.mu.RUnlock()
		t.Fatalf("expected node to remain ungrouped after admin clear, got group=%q groups=%v", store.profiles[nodeID].Group, store.profiles[nodeID].Groups)
	}
	store.mu.RUnlock()

	// (c) Admin deletes "Production" from GroupTree; subsequent heartbeat must NOT resurrect it.
	onlyStaging := []GroupNode{{Name: "Staging"}}
	if _, err := store.UpdateSettings(SettingsUpdate{GroupTree: &onlyStaging}); err != nil {
		t.Fatalf("UpdateSettings delete group failed: %v", err)
	}
	ingestHeartbeat(nodeID, nodeToken, "Production", now+6)
	if view := store.SettingsView(); !slices.Equal(view.Groups, []string{"Staging"}) {
		t.Fatalf("expected deleted group Production not resurrected, got %v", view.Groups)
	}

	// (d) Pre-existing/imported profile with Groups=["Staging"] and GroupSeeded=false
	// must NOT be overwritten and must NOT pollute Settings.GroupTree with agent's NodeGroup.
	id2, tok2, apiErr := api.registerNormalized("node-imported", bootstrapToken)
	if apiErr != nil {
		t.Fatalf("register node-imported failed: %+v", apiErr)
	}
	store.mu.Lock()
	store.profiles[id2].Group = "Staging"
	store.profiles[id2].Groups = []string{"Staging"}
	store.profiles[id2].GroupSeeded = false
	store.mu.Unlock()
	ingestHeartbeat(id2, tok2, "RogueGroup", now+8)
	store.mu.RLock()
	p2 := store.profiles[id2]
	if !slices.Equal(p2.Groups, []string{"Staging"}) || !p2.GroupSeeded {
		store.mu.RUnlock()
		t.Fatalf("expected pre-existing Staging kept and GroupSeeded=true, got groups=%v seeded=%v", p2.Groups, p2.GroupSeeded)
	}
	store.mu.RUnlock()
	if view := store.SettingsView(); slices.Contains(view.Groups, "RogueGroup") {
		t.Fatalf("expected RogueGroup not added for already-grouped profile, got %v", view.Groups)
	}

	// (e) Legacy unseeded profile whose group is pruned by UpdateSettings must NOT resurrect deleted group.
	id3, tok3, apiErr := api.registerNormalized("node-legacy-pruned", bootstrapToken)
	if apiErr != nil {
		t.Fatalf("register node-legacy-pruned failed: %+v", apiErr)
	}
	store.mu.Lock()
	store.settings.GroupTree = []GroupNode{{Name: "Staging"}, {Name: "Legacy"}}
	store.settings.Groups = []string{"Staging", "Legacy"}
	store.profiles[id3].Group = "Legacy"
	store.profiles[id3].Groups = []string{"Legacy"}
	store.profiles[id3].GroupSeeded = false
	store.mu.Unlock()
	if _, err := store.UpdateSettings(SettingsUpdate{GroupTree: &onlyStaging}); err != nil {
		t.Fatalf("UpdateSettings prune Legacy failed: %v", err)
	}
	ingestHeartbeat(id3, tok3, "Legacy", now+10)
	if view := store.SettingsView(); slices.Contains(view.Groups, "Legacy") {
		t.Fatalf("expected pruned Legacy group not resurrected, got %v", view.Groups)
	}
}

func TestAgentInitialNodeGroupEdgeCases(t *testing.T) {
	t.Run("invalid_and_reserved_rejected", func(t *testing.T) {
		invalidCases := []string{
			"",
			"   \t\n  ",
			"ALL",
			"C&R",
			"全部",
			" ALL ",
			"ALL:HK",
			":HK",
			"/HK",
			"A/B:C",
			"Prod:ALL",
			"Prod:C&R",
			"Prod:全部",
			"Prod:HK:extra",
			"Prod:HK/sub",
		}
		for _, raw := range invalidCases {
			store, api, bootstrapToken := newGroupSeedTestStore(t)
			id, tok, apiErr := api.registerNormalized("node-edge", bootstrapToken)
			if apiErr != nil {
				t.Fatalf("register failed: %+v", apiErr)
			}
			if _, apiErr := api.ingest(metrics.NodeStats{
				NodeID:    id,
				Hostname:  id,
				NodeGroup: raw,
				Timestamp: time.Now().Unix(),
			}, tok); apiErr != nil {
				t.Fatalf("ingest(%q) failed: %+v", raw, apiErr)
			}
			if view := store.SettingsView(); len(view.Groups) != 0 || len(view.GroupTree) != 0 {
				t.Fatalf("raw=%q expected no groups created, got groups=%v tree=%+v", raw, view.Groups, view.GroupTree)
			}
			store.mu.RLock()
			p := store.profiles[id]
			if len(p.Groups) != 0 || p.Group != "" || p.GroupSeeded {
				store.mu.RUnlock()
				t.Fatalf("raw=%q expected profile unseeded, got group=%q groups=%v seeded=%v", raw, p.Group, p.Groups, p.GroupSeeded)
			}
			store.mu.RUnlock()
		}
	})

	t.Run("normalization_unicode_comma_and_max_length", func(t *testing.T) {
		longRaw := strings.Repeat("a", 150)
		wantLong := strings.Repeat("a", 120)
		cases := []struct {
			raw       string
			wantGroup string
			wantSel   string
		}{
			{"  Production   East  ", "Production East", "Production East"},
			{"US, EU", "US, EU", "US, EU"},
			{"亚太节点", "亚太节点", "亚太节点"},
			{"亚太/香港", "亚太", "亚太:香港"},
			{longRaw, wantLong, wantLong},
		}
		for _, tc := range cases {
			store, api, bootstrapToken := newGroupSeedTestStore(t)
			id, tok, apiErr := api.registerNormalized("node-norm", bootstrapToken)
			if apiErr != nil {
				t.Fatalf("register failed: %+v", apiErr)
			}
			if _, apiErr := api.ingest(metrics.NodeStats{
				NodeID:    id,
				Hostname:  id,
				NodeGroup: tc.raw,
				Timestamp: time.Now().Unix(),
			}, tok); apiErr != nil {
				t.Fatalf("ingest(%q) failed: %+v", tc.raw, apiErr)
			}
			store.mu.RLock()
			p := store.profiles[id]
			gotGroup, gotGroups := p.Group, slices.Clone(p.Groups)
			store.mu.RUnlock()
			if gotGroup != tc.wantGroup || !slices.Equal(gotGroups, []string{tc.wantSel}) {
				t.Fatalf("raw=%q expected group=%q groups=[%q], got group=%q groups=%v", tc.raw, tc.wantGroup, tc.wantSel, gotGroup, gotGroups)
			}
			if view := store.SettingsView(); !slices.Equal(view.Groups, []string{tc.wantGroup}) {
				t.Fatalf("raw=%q expected settings.Groups=[%q], got %v", tc.raw, tc.wantGroup, view.Groups)
			}
		}
	})

	t.Run("triggers_config_refresh_for_scoped_tests", func(t *testing.T) {
		store, api, bootstrapToken := newGroupSeedTestStore(t)
		cat := []TestCatalogItem{{
			ID:    "probe-prod",
			Name:  "Prod Probe",
			Type:  "tcp",
			Host:  "1.1.1.1",
			Port:  443,
			Scope: &AlertScope{Mode: "include", Groups: []string{"Production"}},
		}}
		if _, err := store.UpdateSettings(SettingsUpdate{TestCatalog: &cat}); err != nil {
			t.Fatalf("UpdateSettings TestCatalog failed: %v", err)
		}
		id, tok, apiErr := api.registerNormalized("node-scoped", bootstrapToken)
		if apiErr != nil {
			t.Fatalf("register failed: %+v", apiErr)
		}
		refresh, apiErr := api.ingest(metrics.NodeStats{
			NodeID:    id,
			Hostname:  id,
			NodeGroup: "Production",
			Timestamp: time.Now().Unix(),
		}, tok)
		if apiErr != nil {
			t.Fatalf("ingest failed: %+v", apiErr)
		}
		if !refresh {
			t.Fatalf("expected refresh_config=true after seeding group so agent pulls group-scoped probes")
		}
		cfg, _ := store.DeliverAgentConfig(id, false)
		if len(cfg.Tests) != 1 || cfg.Tests[0].Name != "Prod Probe" {
			t.Fatalf("expected scoped probe delivered after group seed, got %+v", cfg.Tests)
		}
	})
}
