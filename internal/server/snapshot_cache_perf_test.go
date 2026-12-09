package server

import (
	"bytes"
	"encoding/json"
	"slices"
	"testing"
	"time"
	"unsafe"

	"cyber_monitor/internal/metrics"
)

func unmarshalSharedBuf(t *testing.T, b *scSharedBuf) Snapshot {
	t.Helper()
	var raw bytes.Buffer
	if err := b.writeTo(&raw); err != nil {
		t.Fatalf("scSharedBuf.writeTo failed: %v", err)
	}
	var snap Snapshot
	if err := json.Unmarshal(raw.Bytes(), &snap); err != nil {
		t.Fatalf("unmarshal snapshot failed: %v", err)
	}
	return snap
}

func TestSnapshotCacheProfileReuseAcrossRealHeartbeats(t *testing.T) {
	t.Run("updated_at_is_final_field_of_node_profile", func(t *testing.T) {
		end := unsafe.Offsetof(NodeProfile{}.UpdatedAt) + unsafe.Sizeof(NodeProfile{}.UpdatedAt)
		if end != unsafe.Sizeof(NodeProfile{}) {
			t.Fatalf("NodeProfile.UpdatedAt must remain the final field for scHashProfile prefix hashing: offset+size=%d sizeof=%d", end, unsafe.Sizeof(NodeProfile{}))
		}
	})

	t.Run("steady_heartbeats_preserve_profUnch_and_profReuse", func(t *testing.T) {
		now := time.Now().Truncate(time.Second)
		store, _ := newBenchFleetStore(now, 20)
		// Align billing cycle start & force p.UpdatedAt behind now so updateNodeStats genuinely advances UpdatedAt.
		store.mu.Lock()
		store.profiles["node-005"].TrafficCounter.CycleStart = trafficCycleStartFor(now, 1).Unix()
		store.profiles["node-005"].UpdatedAt = now.Unix() - 5
		store.mu.Unlock()
		// Warm snapshot cache at t0.
		rWarm := store.scTickInspect(now, now, true, true, 0, 0, false, false)
		rWarm.adminBuf.release()
		rWarm.publicBuf.release()

		store.scSnap.mu.Lock()
		fpBefore := store.scSnap.fleetFP
		entry0 := store.scSnap.nodes["node-005"]
		if entry0 == nil || len(entry0.scopedTestIDs) == 0 {
			store.scSnap.mu.Unlock()
			t.Fatalf("expected warm cache entry with scopedTestIDs for node-005")
		}
		origScopedPtr := &entry0.scopedTestIDs[0]
		origGroupsPtr := &entry0.groups[0]
		store.scSnap.mu.Unlock()

		// Simulate a real 1s heartbeat (advancing p.UpdatedAt & CPU with steady network counters).
		store.mu.RLock()
		stats := cloneNodeStats(store.nodes["node-005"].Stats)
		store.mu.RUnlock()
		stats.CPU.UsagePercent = 42.5
		stats.Timestamp = now.Unix() + 1

		if _, _, err := store.updateNodeStats(stats); err != nil {
			t.Fatalf("updateNodeStats failed: %v", err)
		}
		store.mu.RLock()
		gotUpdatedAt := store.profiles["node-005"].UpdatedAt
		store.mu.RUnlock()
		if gotUpdatedAt <= now.Unix()-5 {
			t.Fatalf("expected p.UpdatedAt to advance on heartbeat for persistence compatibility, got %d", gotUpdatedAt)
		}

		t1 := now.Add(time.Second)
		r1 := store.scTickInspect(t1, t1, true, true, rWarm.adminHash, rWarm.publicHash, true, true)
		if r1.adminBuf != nil {
			r1.adminBuf.release()
		}
		if r1.publicBuf != nil {
			r1.publicBuf.release()
		}

		store.scSnap.mu.Lock()
		fpAfter := store.scSnap.fleetFP
		entry1 := store.scSnap.nodes["node-005"]
		afterScopedPtr := &entry1.scopedTestIDs[0]
		afterGroupsPtr := &entry1.groups[0]
		store.scSnap.mu.Unlock()

		if fpAfter.profXOR != fpBefore.profXOR || fpAfter.profAdd != fpBefore.profAdd {
			t.Fatalf("expected fleet profile fingerprint unchanged across steady heartbeat (profUnch fast path), before=(%x,%x) after=(%x,%x)", fpBefore.profXOR, fpBefore.profAdd, fpAfter.profXOR, fpAfter.profAdd)
		}
		if afterScopedPtr != origScopedPtr || afterGroupsPtr != origGroupsPtr {
			t.Fatalf("expected profReuse to keep cached scopedTestIDs & groups slices without reallocating")
		}
	})

	t.Run("active_traffic_heartbeats_reuse_profile_meta_and_update_traffic_view", func(t *testing.T) {
		now := time.Now().Truncate(time.Second)
		store, _ := newBenchFleetStore(now, 20)
		store.mu.Lock()
		store.profiles["node-005"].UpdatedAt = now.Unix() - 5
		store.mu.Unlock()

		r0 := store.scTickInspect(now, now, true, true, 0, 0, false, false)
		r0.adminBuf.release()
		r0.publicBuf.release()

		store.scSnap.mu.Lock()
		entry0 := store.scSnap.nodes["node-005"]
		origScopedPtr := &entry0.scopedTestIDs[0]
		origGroupsPtr := &entry0.groups[0]
		store.scSnap.mu.Unlock()

		store.mu.RLock()
		stats := cloneNodeStats(store.nodes["node-005"].Stats)
		origAcc := store.profiles["node-005"].TrafficCounter.AccSent + store.profiles["node-005"].TrafficCounter.AccRecv
		store.mu.RUnlock()
		stats.CPU.UsagePercent = 55.0
		stats.Network.BytesSent += 100_000
		stats.Network.BytesRecv += 200_000
		stats.Timestamp = now.Unix() + 1

		if _, _, err := store.updateNodeStats(stats); err != nil {
			t.Fatalf("updateNodeStats failed: %v", err)
		}

		t1 := now.Add(time.Second)
		r1 := store.scTickInspect(t1, t1, true, true, r0.adminHash, r0.publicHash, true, true)
		if r1.adminBuf == nil {
			t.Fatalf("expected updated admin snapshot after traffic increment")
		}
		defer r1.adminBuf.release()
		if r1.publicBuf != nil {
			r1.publicBuf.release()
		}

		// Verify TrafficUsedBytes updated accurately in admin snapshot.
		snap := unmarshalSharedBuf(t, r1.adminBuf)
		idx := slices.IndexFunc(snap.Nodes, func(n NodeView) bool { return n.Stats.NodeID == "node-005" })
		if idx < 0 || snap.Nodes[idx].TrafficUsedBytes != origAcc+300_000 {
			t.Fatalf("expected TrafficUsedBytes=%d, got idx=%d view=%+v", origAcc+300_000, idx, snap.Nodes[max(idx, 0)].TrafficUsedBytes)
		}

		// Profile metadata (scopedTestIDs, groups) must still be reused without reallocating!
		store.scSnap.mu.Lock()
		entry1 := store.scSnap.nodes["node-005"]
		afterScopedPtr := &entry1.scopedTestIDs[0]
		afterGroupsPtr := &entry1.groups[0]
		store.scSnap.mu.Unlock()
		if afterScopedPtr != origScopedPtr || afterGroupsPtr != origGroupsPtr {
			t.Fatalf("expected active-traffic heartbeat to reuse cached scopedTestIDs & groups via profile meta hash")
		}

		// Real admin profile edit (changing Groups out of probe-2 scope) MUST invalidate and recompute scopedTestIDs.
		newGroups := []string{"america:us"}
		if _, ok, err := store.UpdateProfile("node-005", NodeProfileUpdate{Groups: &newGroups}); err != nil || !ok {
			t.Fatalf("UpdateProfile failed: ok=%v err=%v", ok, err)
		}
		t2 := t1.Add(time.Second)
		r2 := store.scTickInspect(t2, t2, true, true, r1.adminHash, r1.publicHash, true, true)
		if r2.adminBuf == nil {
			t.Fatalf("expected admin snapshot invalidated after UpdateProfile group change")
		}
		defer r2.adminBuf.release()
		if r2.publicBuf != nil {
			r2.publicBuf.release()
		}
		snap2 := unmarshalSharedBuf(t, r2.adminBuf)
		idx2 := slices.IndexFunc(snap2.Nodes, func(n NodeView) bool { return n.Stats.NodeID == "node-005" })
		if idx2 < 0 || slices.Contains(snap2.Nodes[idx2].ScopedTestIDs, "probe-2") {
			t.Fatalf("expected probe-2 removed from ScopedTestIDs after moving out of asia/europe, got %v", snap2.Nodes[idx2].ScopedTestIDs)
		}
	})

	t.Run("profile_only_waiting_registration_still_reflects_updated_at", func(t *testing.T) {
		store := newTestStore(t)
		now := time.Now().Truncate(time.Second)
		store.profiles["wait-node"] = &NodeProfile{
			ServerID:     "srv-wait-1",
			Alias:        "Waiting Node",
			AlertEnabled: boolPointer(true),
			UpdatedAt:    1700000000,
		}
		b1, _ := store.scSnapshotBuf(now, true)
		snap1 := unmarshalSharedBuf(t, b1)
		b1.release()
		if len(snap1.Nodes) != 1 || snap1.Nodes[0].Status != nodeStatusWaitingRegistration || snap1.Nodes[0].Stats.Timestamp != 1700000000 {
			t.Fatalf("expected waiting_registration timestamp=1700000000, got %+v", snap1.Nodes)
		}

		store.mu.Lock()
		store.profiles["wait-node"].UpdatedAt = 1700000123
		store.mu.Unlock()

		b2, _ := store.scSnapshotBuf(now.Add(time.Second), true)
		snap2 := unmarshalSharedBuf(t, b2)
		b2.release()
		if len(snap2.Nodes) != 1 || snap2.Nodes[0].Status != nodeStatusWaitingRegistration || snap2.Nodes[0].Stats.Timestamp != 1700000123 {
			t.Fatalf("expected waiting_registration timestamp updated to 1700000123, got %+v", snap2.Nodes)
		}
	})

	t.Run("offline_node_preserves_accurate_last_seen_and_status", func(t *testing.T) {
		store := newTestStore(t)
		now := time.Now().Truncate(time.Second)
		if _, _, err := store.updateNodeStats(metrics.NodeStats{
			NodeID:    "node-off",
			Hostname:  "off-host",
			Timestamp: now.Unix(),
		}); err != nil {
			t.Fatalf("updateNodeStats failed: %v", err)
		}
		buf, _ := store.scSnapshotBuf(now.Add(30*time.Second), true)
		defer buf.release()
		snap := unmarshalSharedBuf(t, buf)
		if len(snap.Nodes) != 1 || snap.Nodes[0].Status != nodeStatusOffline || snap.Nodes[0].LastSeen <= 0 {
			t.Fatalf("expected offline node with accurate LastSeen, got %+v", snap.Nodes)
		}
	})
}

func BenchmarkTickRunnerRealisticSteadyTraffic200Nodes(b *testing.B) {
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
		n.Stats.Timestamp = t1.Unix() + int64(i)
		store.nodes["node-042"] = n
		store.profiles["node-042"].UpdatedAt = t1.Unix() + int64(i)
		store.mu.Unlock()

		runner.runOnce(store, hub, t1)
	}
}

func BenchmarkTickRunnerRealisticActiveTraffic200Nodes(b *testing.B) {
	now := time.Now().Truncate(time.Second)
	store, hub := newBenchFleetStore(now, 200)
	runner := &tickRunner{}
	t0 := now.Add(time.Second)
	runner.runOnce(store, hub, t0)
	t1 := t0.Add(time.Second)
	ids := []string{"node-001", "node-021", "node-041", "node-061", "node-081", "node-101", "node-121", "node-141", "node-161", "node-181"}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ts := t1.Unix() + int64(i)
		store.mu.Lock()
		for _, id := range ids {
			n := store.nodes[id]
			n.Stats.CPU.UsagePercent = float64(10 + i%80)
			n.Stats.Network.BytesSent += 4096
			n.Stats.Network.BytesRecv += 8192
			n.Stats.Timestamp = ts
			store.nodes[id] = n
			p := store.profiles[id]
			p.TrafficCounter.AccSent += 4096
			p.TrafficCounter.AccRecv += 8192
			p.TrafficCounter.LastSent = n.Stats.Network.BytesSent
			p.TrafficCounter.LastRecv = n.Stats.Network.BytesRecv
			p.UpdatedAt = ts
		}
		store.mu.Unlock()

		runner.runOnce(store, hub, t1)
	}
}
