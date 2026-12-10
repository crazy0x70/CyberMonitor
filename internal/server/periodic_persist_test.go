package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"cyber_monitor/internal/metrics"
	"github.com/gorilla/websocket"
)

func newPeriodicPersistTestFixture(t *testing.T) (*Store, *agentAPI, string, string, string) {
	t.Helper()
	dir := t.TempDir()
	store := newTestStore(t)
	store.dataPath = filepath.Join(dir, "state.json")
	store.persistInterval = 10 * time.Second
	store.settings.AgentToken = "bootstrap-periodic-token"
	t.Cleanup(func() {
		_ = store.Close()
	})
	hub := &Hub{clients: make(map[*websocket.Conn]*hubClient)}
	api := newAgentAPI(store, hub)

	nodeID, nodeToken, apiErr := api.registerNormalized("node-periodic-1", store.settings.AgentToken)
	if apiErr != nil {
		t.Fatalf("registerNormalized failed: %+v", apiErr)
	}
	baseTS := time.Now().Unix()
	_, apiErr = api.ingest(metrics.NodeStats{
		NodeID:    nodeID,
		NodeName:  "node-periodic-1",
		Hostname:  "node-periodic-1",
		NodeAlias: "Node Periodic 1",
		NodeGroup: "Prod",
		Timestamp: baseTS,
		CPU:       metrics.CPUInfo{UsagePercent: 12.5, Cores: 4},
	}, nodeToken)
	if apiErr != nil {
		t.Fatalf("initial ingest failed: %+v", apiErr)
	}
	return store, api, nodeID, nodeToken, store.dataPath
}

func waitForSignal(t *testing.T, ch <-chan struct{}, timeout time.Duration, label string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(timeout):
		t.Fatalf("timed out waiting for %s after %v", label, timeout)
	}
}

func TestPeriodicPersistAsyncOffHotPathAndAdminMutationUnblocked(t *testing.T) {
	store, api, nodeID, nodeToken, dataPath := newPeriodicPersistTestFixture(t)

	const diskDelay = 200 * time.Millisecond
	writeStarted := make(chan struct{})
	writeDone := make(chan struct{})
	var startOnce, doneOnce sync.Once
	var writes atomic.Int32

	store.persistSaveHook = func(path string, payload PersistedData) error {
		writes.Add(1)
		startOnce.Do(func() { close(writeStarted) })
		time.Sleep(diskDelay)
		err := savePersistedData(path, payload)
		doneOnce.Do(func() { close(writeDone) })
		return err
	}

	// Force periodic checkpoint due (> persistInterval elapsed since lastPersist).
	store.mu.Lock()
	store.lastPersist = time.Now().Add(-15 * time.Second)
	store.mu.Unlock()

	// Probe concurrent admin mutation lock acquisition (agentMutationMu.Lock)
	// as soon as the disk write begins.
	adminLockElapsedCh := make(chan time.Duration, 1)
	go func() {
		select {
		case <-writeStarted:
		case <-time.After(3 * time.Second):
			adminLockElapsedCh <- -1
			return
		}
		start := time.Now()
		store.agentMutationMu.Lock()
		elapsed := time.Since(start)
		store.agentMutationMu.Unlock()
		adminLockElapsedCh <- elapsed
	}()

	nextTS := time.Now().Unix() + 10
	ingestStart := time.Now()
	_, apiErr := api.ingest(metrics.NodeStats{
		NodeID:    nodeID,
		NodeName:  "node-periodic-1",
		Hostname:  "node-periodic-1",
		Timestamp: nextTS,
		CPU:       metrics.CPUInfo{UsagePercent: 67.5, Cores: 4},
	}, nodeToken)
	ingestElapsed := time.Since(ingestStart)
	if apiErr != nil {
		t.Fatalf("periodic ingest failed: %+v", apiErr)
	}

	if ingestElapsed >= 10*time.Millisecond {
		t.Errorf("periodic ingest blocked caller on disk persist: took %v (diskDelay=%v)", ingestElapsed, diskDelay)
	}

	waitForSignal(t, writeStarted, 2*time.Second, "background periodic persist start")
	adminLockElapsed := <-adminLockElapsedCh
	if adminLockElapsed < 0 {
		t.Fatalf("timed out waiting to probe agentMutationMu.Lock()")
	}
	if adminLockElapsed >= 20*time.Millisecond {
		t.Errorf("concurrent agentMutationMu.Lock() was blocked during periodic disk persist: took %v (diskDelay=%v)", adminLockElapsed, diskDelay)
	}
	t.Logf("async periodic persist timings: ingest=%v adminMutationLock=%v (diskDelay=%v)", ingestElapsed, adminLockElapsed, diskDelay)

	// Wait for async disk persist to finish and verify durability + .bak rotation.
	waitForSignal(t, writeDone, 2*time.Second, "background periodic persist completion")
	if got := writes.Load(); got != 1 {
		t.Fatalf("expected 1 periodic write, got %d", got)
	}

	persisted, loaded, err := loadPersistedData(dataPath)
	if err != nil || !loaded {
		t.Fatalf("loadPersistedData failed: loaded=%v err=%v", loaded, err)
	}
	gotCPU := persisted.Nodes[nodeID].Stats.CPU.UsagePercent
	if gotCPU != 67.5 {
		t.Fatalf("persisted CPU usage = %v, want 67.5", gotCPU)
	}
	if _, err := os.Stat(dataPath + ".bak"); err != nil {
		t.Fatalf("expected state.json.bak after periodic rotation: %v", err)
	}

	// Closing an idle store whose periodic worker was started must join the worker before returning.
	if err := store.Close(); err != nil {
		t.Fatalf("store.Close() failed: %v", err)
	}
	store.periodicPersistMu.Lock()
	doneCh := store.periodicPersistDone
	store.periodicPersistMu.Unlock()
	if doneCh == nil {
		t.Fatalf("expected periodic worker to have been started")
	}
	select {
	case <-doneCh:
	default:
		t.Fatalf("periodic worker goroutine did not exit before Close() returned")
	}
}

func TestPeriodicPersistCoalescesBurstsWithoutGoroutineLeak(t *testing.T) {
	store, api, nodeID, nodeToken, dataPath := newPeriodicPersistTestFixture(t)

	writeStarted := make(chan struct{}, 8)
	releaseFirst := make(chan struct{})
	writeFinished := make(chan int32, 8)
	var writeCount atomic.Int32
	var inFlight atomic.Int32
	var maxConcurrent atomic.Int32

	store.persistSaveHook = func(path string, payload PersistedData) error {
		cur := inFlight.Add(1)
		defer inFlight.Add(-1)
		for {
			prev := maxConcurrent.Load()
			if cur <= prev || maxConcurrent.CompareAndSwap(prev, cur) {
				break
			}
		}
		n := writeCount.Add(1)
		select {
		case writeStarted <- struct{}{}:
		default:
		}
		if n == 1 {
			select {
			case <-releaseFirst:
			case <-time.After(500 * time.Millisecond):
			}
		}
		err := savePersistedData(path, payload)
		writeFinished <- n
		return err
	}

	store.mu.Lock()
	store.lastPersist = time.Now().Add(-15 * time.Second)
	store.mu.Unlock()

	baseGoroutines := runtime.NumGoroutine()
	baseTS := time.Now().Unix() + 20

	// Trigger first periodic persist (blocks inside hook on releaseFirst).
	start := time.Now()
	if _, _, err := store.updateNodeStats(metrics.NodeStats{
		NodeID:    nodeID,
		Hostname:  "node-periodic-1",
		Timestamp: baseTS,
		CPU:       metrics.CPUInfo{UsagePercent: 21.0, Cores: 4},
	}); err != nil {
		t.Fatalf("first periodic updateNodeStats failed: %v", err)
	}
	if elapsed := time.Since(start); elapsed >= 50*time.Millisecond {
		t.Fatalf("first periodic updateNodeStats blocked caller for %v", elapsed)
	}
	waitForSignal(t, writeStarted, 2*time.Second, "first periodic write start")

	// Burst 40 concurrent/rapid periodic heartbeats while first disk write is stuck.
	const burstN = 40
	var wg sync.WaitGroup
	burstStart := time.Now()
	for i := 1; i <= burstN; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, _, err := store.updateNodeStats(metrics.NodeStats{
				NodeID:    nodeID,
				Hostname:  "node-periodic-1",
				Timestamp: baseTS + int64(i),
				CPU:       metrics.CPUInfo{UsagePercent: float64(30 + i), Cores: 4},
			}); err != nil {
				t.Errorf("burst updateNodeStats %d failed: %v", i, err)
			}
		}()
	}
	wg.Wait()
	if burstElapsed := time.Since(burstStart); burstElapsed >= 100*time.Millisecond {
		t.Fatalf("burst periodic updateNodeStats blocked for %v", burstElapsed)
	}

	// Send one final ordered heartbeat so we know the exact expected final CPU value.
	if _, apiErr := api.ingest(metrics.NodeStats{
		NodeID:    nodeID,
		NodeName:  "node-periodic-1",
		Hostname:  "node-periodic-1",
		Timestamp: baseTS + burstN + 10,
		CPU:       metrics.CPUInfo{UsagePercent: 99.5, Cores: 4},
	}, nodeToken); apiErr != nil {
		t.Fatalf("final burst ingest failed: %+v", apiErr)
	}

	// Goroutine count must not explode under burst (only 1 background checkpoint worker).
	if delta := runtime.NumGoroutine() - baseGoroutines; delta > 6 {
		t.Fatalf("goroutine count grew by %d under 40-heartbeat burst (want bounded single worker)", delta)
	}

	// Release first write and wait for it to finish.
	close(releaseFirst)
	select {
	case n := <-writeFinished:
		if n != 1 {
			t.Fatalf("expected write #1 to finish first, got #%d", n)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for write #1 to finish")
	}

	// Allow worker to drain any buffered coalesced signal; because lastPersist was just
	// updated by write #1, no redundant immediate double-write should fire.
	time.Sleep(40 * time.Millisecond)
	if got := writeCount.Load(); got != 1 {
		t.Fatalf("expected coalesced signal to skip redundant write within persistInterval, got %d writes", got)
	}
	if maxConcurrent.Load() != 1 {
		t.Fatalf("expected serialized writes (maxConcurrent=1), got %d", maxConcurrent.Load())
	}

	// Close() MUST flush the dirty burst updates (CPU=99.5) that arrived while write #1 was in-flight!
	if err := store.Close(); err != nil {
		t.Fatalf("store.Close() failed: %v", err)
	}
	store.periodicPersistMu.Lock()
	doneCh := store.periodicPersistDone
	store.periodicPersistMu.Unlock()
	if doneCh == nil {
		t.Fatalf("expected periodic persist worker to have been started")
	}
	select {
	case <-doneCh:
	default:
		t.Fatalf("periodic persist worker goroutine did not exit before Close() returned")
	}
	if got := writeCount.Load(); got != 2 {
		t.Fatalf("expected Close() to flush dirty state (total 2 writes), got %d", got)
	}
	persisted, loaded, err := loadPersistedData(dataPath)
	if err != nil || !loaded {
		t.Fatalf("loadPersistedData after Close failed: loaded=%v err=%v", loaded, err)
	}
	if got := persisted.Nodes[nodeID].Stats.CPU.UsagePercent; got != 99.5 {
		t.Fatalf("persisted CPU after Close = %v, want 99.5", got)
	}
}

func TestExplicitPersistMutationsRemainSynchronousAndSerializeWithBackground(t *testing.T) {
	t.Run("explicit_mutations_stay_synchronous", func(t *testing.T) {
		dir := t.TempDir()
		store := newTestStore(t)
		store.dataPath = filepath.Join(dir, "state.json")
		store.persistInterval = 10 * time.Second
		store.settings.AgentToken = "bootstrap-sync-token"
		t.Cleanup(func() { _ = store.Close() })
		hub := &Hub{clients: make(map[*websocket.Conn]*hubClient)}
		api := newAgentAPI(store, hub)

		const delay = 80 * time.Millisecond
		store.persistSaveHook = func(path string, payload PersistedData) error {
			time.Sleep(delay)
			return savePersistedData(path, payload)
		}

		// 1. registerAgentAuthToken (sync persist)
		start := time.Now()
		nodeID, nodeToken, apiErr := api.registerNormalized("node-sync-1", store.settings.AgentToken)
		if apiErr != nil {
			t.Fatalf("registerNormalized failed: %+v", apiErr)
		}
		if elapsed := time.Since(start); elapsed < delay {
			t.Fatalf("registerNormalized did not persist synchronously: took %v < %v", elapsed, delay)
		}

		// 2. Initial updateNodeStats seeding (persist=true -> sync persist)
		start = time.Now()
		_, apiErr = api.ingest(metrics.NodeStats{
			NodeID:    nodeID,
			NodeName:  "node-sync-1",
			Hostname:  "node-sync-1",
			NodeAlias: "Sync Alias",
			NodeGroup: "Core",
			Timestamp: time.Now().Unix(),
		}, nodeToken)
		if apiErr != nil {
			t.Fatalf("initial ingest failed: %+v", apiErr)
		}
		if elapsed := time.Since(start); elapsed < delay {
			t.Fatalf("initial persist=true ingest did not wait synchronously: took %v < %v", elapsed, delay)
		}
		persisted, loaded, err := loadPersistedData(store.dataPath)
		if err != nil || !loaded || persisted.Profiles[nodeID] == nil || persisted.Profiles[nodeID].Alias != "Sync Alias" {
			t.Fatalf("expected seeded profile durable immediately on return, loaded=%v err=%v profile=%+v", loaded, err, persisted.Profiles[nodeID])
		}

		// 3. UpdateProfile (sync persist)
		newAlias := "Updated Sync Alias"
		start = time.Now()
		if _, ok, err := store.UpdateProfile(nodeID, NodeProfileUpdate{Alias: &newAlias}); err != nil || !ok {
			t.Fatalf("UpdateProfile failed: ok=%v err=%v", ok, err)
		}
		if elapsed := time.Since(start); elapsed < delay {
			t.Fatalf("UpdateProfile did not persist synchronously: took %v < %v", elapsed, delay)
		}
		persisted, _, err = loadPersistedData(store.dataPath)
		if err != nil || persisted.Profiles[nodeID].Alias != newAlias {
			t.Fatalf("expected updated alias durable immediately on return, err=%v got=%q", err, persisted.Profiles[nodeID].Alias)
		}

		// 4. UpdateSettings (sync persist)
		newTitle := "Sync Site Title"
		start = time.Now()
		if _, err := store.UpdateSettings(SettingsUpdate{SiteTitle: &newTitle}); err != nil {
			t.Fatalf("UpdateSettings failed: %v", err)
		}
		if elapsed := time.Since(start); elapsed < delay {
			t.Fatalf("UpdateSettings did not persist synchronously: took %v < %v", elapsed, delay)
		}
		persisted, _, err = loadPersistedData(store.dataPath)
		if err != nil || persisted.Settings.SiteTitle != newTitle {
			t.Fatalf("expected updated settings durable immediately on return, err=%v got=%q", err, persisted.Settings.SiteTitle)
		}

		// 5. ImportConfig (sync persist)
		exported := store.ExportConfig()
		exported.Settings.SiteTitle = "Imported Sync Title"
		start = time.Now()
		if _, err := store.ImportConfig(exported); err != nil {
			t.Fatalf("ImportConfig failed: %v", err)
		}
		if elapsed := time.Since(start); elapsed < delay {
			t.Fatalf("ImportConfig did not persist synchronously: took %v < %v", elapsed, delay)
		}
		persisted, _, err = loadPersistedData(store.dataPath)
		if err != nil || persisted.Settings.SiteTitle != "Imported Sync Title" {
			t.Fatalf("expected imported settings durable immediately on return, err=%v got=%q", err, persisted.Settings.SiteTitle)
		}

		// 6. DeleteNode (sync persist)
		start = time.Now()
		if deleted, err := store.DeleteNode(nodeID); err != nil || !deleted {
			t.Fatalf("DeleteNode failed: deleted=%v err=%v", deleted, err)
		}
		if elapsed := time.Since(start); elapsed < delay {
			t.Fatalf("DeleteNode did not persist synchronously: took %v < %v", elapsed, delay)
		}
		persisted, _, err = loadPersistedData(store.dataPath)
		if err != nil || persisted.Nodes[nodeID].Stats.NodeID != "" || persisted.Profiles[nodeID] != nil {
			t.Fatalf("expected node deletion durable immediately on return, err=%v", err)
		}
	})

	t.Run("sync_persist_serializes_cleanly_with_inflight_periodic_worker", func(t *testing.T) {
		store, _, nodeID, _, dataPath := newPeriodicPersistTestFixture(t)

		write1Started := make(chan struct{}, 1)
		releaseWrite1 := make(chan struct{})
		var writes atomic.Int32
		var inFlight atomic.Int32
		var overlapDetected atomic.Bool

		store.persistSaveHook = func(path string, payload PersistedData) error {
			if inFlight.Add(1) > 1 {
				overlapDetected.Store(true)
			}
			defer inFlight.Add(-1)
			n := writes.Add(1)
			if n == 1 {
				select {
				case write1Started <- struct{}{}:
				default:
				}
				select {
				case <-releaseWrite1:
				case <-time.After(500 * time.Millisecond):
				}
			}
			return savePersistedData(path, payload)
		}

		store.mu.Lock()
		store.lastPersist = time.Now().Add(-15 * time.Second)
		store.mu.Unlock()

		// Kick off background periodic write #1.
		if _, _, err := store.updateNodeStats(metrics.NodeStats{
			NodeID:    nodeID,
			Hostname:  "node-periodic-1",
			Timestamp: time.Now().Unix() + 30,
			CPU:       metrics.CPUInfo{UsagePercent: 44.0, Cores: 4},
		}); err != nil {
			t.Fatalf("periodic updateNodeStats failed: %v", err)
		}
		waitForSignal(t, write1Started, 2*time.Second, "periodic write #1 start")

		// Start concurrent synchronous UpdateProfile while periodic write #1 holds persistMu.
		newAlias := "Serialized Alias"
		updateDone := make(chan error, 1)
		go func() {
			_, ok, err := store.UpdateProfile(nodeID, NodeProfileUpdate{Alias: &newAlias})
			if err == nil && !ok {
				err = errors.New("UpdateProfile returned ok=false")
			}
			updateDone <- err
		}()

		// Confirm UpdateProfile waits on persistMu while write #1 is active.
		select {
		case err := <-updateDone:
			t.Fatalf("UpdateProfile returned before in-flight write completed: err=%v", err)
		case <-time.After(40 * time.Millisecond):
		}

		// Release periodic write #1; UpdateProfile must complete immediately after with zero overlap.
		close(releaseWrite1)
		select {
		case err := <-updateDone:
			if err != nil {
				t.Fatalf("UpdateProfile failed: %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for UpdateProfile")
		}

		if overlapDetected.Load() {
			t.Fatalf("detected concurrent overlapping savePersistedData calls!")
		}
		persisted, loaded, err := loadPersistedData(dataPath)
		if err != nil || !loaded {
			t.Fatalf("loadPersistedData failed: loaded=%v err=%v", loaded, err)
		}
		if persisted.Profiles[nodeID].Alias != newAlias || persisted.Nodes[nodeID].Stats.CPU.UsagePercent != 44.0 {
			t.Fatalf("expected both alias=%q and cpu=44.0 persisted, got alias=%q cpu=%v", newAlias, persisted.Profiles[nodeID].Alias, persisted.Nodes[nodeID].Stats.CPU.UsagePercent)
		}
	})
}

func TestStoreCloseShutdownFlushGuaranteeAndSafety(t *testing.T) {
	t.Run("flushes_dirty_update_within_persist_interval", func(t *testing.T) {
		store, _, nodeID, _, dataPath := newPeriodicPersistTestFixture(t)

		// lastPersist is fresh (just written during fixture setup), so this steady heartbeat
		// does NOT trigger periodic persist, only dirties in-memory state.
		if _, _, err := store.updateNodeStats(metrics.NodeStats{
			NodeID:    nodeID,
			Hostname:  "node-periodic-1",
			Timestamp: time.Now().Unix() + 5,
			CPU:       metrics.CPUInfo{UsagePercent: 83.25, Cores: 4},
		}); err != nil {
			t.Fatalf("updateNodeStats failed: %v", err)
		}

		if err := store.Close(); err != nil {
			t.Fatalf("store.Close() failed: %v", err)
		}

		persisted, loaded, err := loadPersistedData(dataPath)
		if err != nil || !loaded {
			t.Fatalf("loadPersistedData failed: loaded=%v err=%v", loaded, err)
		}
		if got := persisted.Nodes[nodeID].Stats.CPU.UsagePercent; got != 83.25 {
			t.Fatalf("expected Close() to flush sub-interval dirty state (83.25), got %v", got)
		}
	})

	t.Run("clean_store_close_does_no_spurious_write_and_is_idempotent", func(t *testing.T) {
		store, _, nodeID, _, _ := newPeriodicPersistTestFixture(t)
		var writes atomic.Int32
		store.persistSaveHook = func(path string, payload PersistedData) error {
			writes.Add(1)
			return savePersistedData(path, payload)
		}

		// Store is already clean right after fixture's synchronous persist.
		if err := store.Close(); err != nil {
			t.Fatalf("first Close failed: %v", err)
		}
		if err := store.Close(); err != nil {
			t.Fatalf("second Close failed: %v", err)
		}
		var nilStore *Store
		if err := nilStore.Close(); err != nil {
			t.Fatalf("nil Store.Close failed: %v", err)
		}
		if got := writes.Load(); got != 0 {
			t.Fatalf("expected 0 writes when closing clean store, got %d", got)
		}

		// Calling updateNodeStats after Close must not panic or spawn a leaked worker.
		baseG := runtime.NumGoroutine()
		store.mu.Lock()
		store.lastPersist = time.Now().Add(-15 * time.Second)
		store.mu.Unlock()
		if _, _, err := store.updateNodeStats(metrics.NodeStats{
			NodeID:    nodeID,
			Hostname:  "node-periodic-1",
			Timestamp: time.Now().Unix() + 100,
			CPU:       metrics.CPUInfo{UsagePercent: 55.0, Cores: 4},
		}); err != nil {
			t.Fatalf("post-Close updateNodeStats failed: %v", err)
		}
		if delta := runtime.NumGoroutine() - baseG; delta > 1 {
			t.Fatalf("post-Close updateNodeStats spawned unexpected goroutines: delta=%d", delta)
		}
		store.periodicPersistMu.Lock()
		workerSpawned := store.periodicPersistDone != nil
		store.periodicPersistMu.Unlock()
		if workerSpawned {
			t.Fatalf("post-Close updateNodeStats must not spawn periodic worker")
		}
		if got := writes.Load(); got != 0 {
			t.Fatalf("expected 0 writes before explicit post-Close flush, got %d", got)
		}
		// Another Close() flushes the post-Close dirty state cleanly.
		if err := store.Close(); err != nil {
			t.Fatalf("post-update Close failed: %v", err)
		}
		if got := writes.Load(); got != 1 {
			t.Fatalf("expected 1 flush write on post-update Close, got %d", got)
		}
	})

	t.Run("inflight_periodic_write_with_newer_update_flushed_by_close", func(t *testing.T) {
		store, _, nodeID, _, dataPath := newPeriodicPersistTestFixture(t)

		write1Started := make(chan struct{})
		releaseWrite1 := make(chan struct{})
		var startOnce sync.Once
		var writes atomic.Int32

		store.persistSaveHook = func(path string, payload PersistedData) error {
			if writes.Add(1) == 1 {
				startOnce.Do(func() { close(write1Started) })
				select {
				case <-releaseWrite1:
				case <-time.After(500 * time.Millisecond):
				}
			}
			return savePersistedData(path, payload)
		}

		store.mu.Lock()
		store.lastPersist = time.Now().Add(-15 * time.Second)
		store.mu.Unlock()

		baseTS := time.Now().Unix() + 50
		if _, _, err := store.updateNodeStats(metrics.NodeStats{
			NodeID:    nodeID,
			Hostname:  "node-periodic-1",
			Timestamp: baseTS,
			CPU:       metrics.CPUInfo{UsagePercent: 41.0, Cores: 4},
		}); err != nil {
			t.Fatalf("v1 updateNodeStats failed: %v", err)
		}
		waitForSignal(t, write1Started, 2*time.Second, "v1 periodic write start")

		// v2 arrives while v1 is actively writing to disk.
		if _, _, err := store.updateNodeStats(metrics.NodeStats{
			NodeID:    nodeID,
			Hostname:  "node-periodic-1",
			Timestamp: baseTS + 1,
			CPU:       metrics.CPUInfo{UsagePercent: 88.5, Cores: 4},
		}); err != nil {
			t.Fatalf("v2 updateNodeStats failed: %v", err)
		}

		closeDone := make(chan error, 1)
		go func() {
			closeDone <- store.Close()
		}()

		// Close() must block until the in-flight v1 write finishes.
		select {
		case err := <-closeDone:
			t.Fatalf("Close() returned before in-flight write finished: err=%v", err)
		case <-time.After(40 * time.Millisecond):
		}

		close(releaseWrite1)
		select {
		case err := <-closeDone:
			if err != nil {
				t.Fatalf("Close() failed: %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for Close() to finish")
		}

		if got := writes.Load(); got != 2 {
			t.Fatalf("expected 2 writes (v1 in-flight + v2 Close flush), got %d", got)
		}
		store.periodicPersistMu.Lock()
		doneCh := store.periodicPersistDone
		store.periodicPersistMu.Unlock()
		select {
		case <-doneCh:
		default:
			t.Fatalf("periodic persist worker still running after Close() returned")
		}
		persisted, loaded, err := loadPersistedData(dataPath)
		if err != nil || !loaded || persisted.Nodes[nodeID].Stats.CPU.UsagePercent != 88.5 {
			t.Fatalf("expected v2 CPU=88.5 flushed on Close, loaded=%v err=%v cpu=%v", loaded, err, persisted.Nodes[nodeID].Stats.CPU.UsagePercent)
		}
	})

	t.Run("concurrent_close_and_retry_after_transient_disk_error", func(t *testing.T) {
		store, _, nodeID, _, dataPath := newPeriodicPersistTestFixture(t)

		var failDisk atomic.Bool
		failDisk.Store(true)
		firstErrDone := make(chan struct{}, 2)

		store.persistSaveHook = func(path string, payload PersistedData) error {
			if failDisk.Load() {
				select {
				case firstErrDone <- struct{}{}:
				default:
				}
				return errors.New("simulated disk full")
			}
			return savePersistedData(path, payload)
		}

		store.mu.Lock()
		store.lastPersist = time.Now().Add(-15 * time.Second)
		store.mu.Unlock()

		if _, _, err := store.updateNodeStats(metrics.NodeStats{
			NodeID:    nodeID,
			Hostname:  "node-periodic-1",
			Timestamp: time.Now().Unix() + 15,
			CPU:       metrics.CPUInfo{UsagePercent: 91.5, Cores: 4},
		}); err != nil {
			t.Fatalf("updateNodeStats failed: %v", err)
		}
		waitForSignal(t, firstErrDone, 2*time.Second, "failed periodic attempt")

		// While disk is still failing, Close() must surface the persist error and leave persistPending dirty.
		if err := store.Close(); err == nil {
			t.Fatalf("expected Close() to return error while disk is failing")
		}

		// Once disk recovers, concurrent Close() calls must cleanly flush and succeed.
		failDisk.Store(false)
		var wg sync.WaitGroup
		errs := make(chan error, 4)
		for i := 0; i < 4; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				errs <- store.Close()
			}()
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			if err != nil {
				t.Fatalf("concurrent recovery Close() failed: %v", err)
			}
		}

		persisted, loaded, err := loadPersistedData(dataPath)
		if err != nil || !loaded || persisted.Nodes[nodeID].Stats.CPU.UsagePercent != 91.5 {
			t.Fatalf("expected recovered Close() to flush CPU=91.5, loaded=%v err=%v cpu=%v", loaded, err, persisted.Nodes[nodeID].Stats.CPU.UsagePercent)
		}
	})

	t.Run("close_retries_failed_sync_persist_pending_without_dirty_gen_bump", func(t *testing.T) {
		store, _, nodeID, _, dataPath := newPeriodicPersistTestFixture(t)
		var failDisk atomic.Bool
		store.persistSaveHook = func(path string, payload PersistedData) error {
			if failDisk.Load() {
				return errors.New("simulated transient sync failure")
			}
			return savePersistedData(path, payload)
		}

		// Sync mutation fails -> sets persistPending=true while persistDirtyGen == persistedGen.
		failDisk.Store(true)
		alias := "Recovered After Sync Fail"
		if _, _, err := store.UpdateProfile(nodeID, NodeProfileUpdate{Alias: &alias}); err == nil {
			t.Fatalf("expected UpdateProfile to fail while disk is failing")
		}

		// Disk recovers; Close() must flush the pending profile change via persistPending.
		failDisk.Store(false)
		if err := store.Close(); err != nil {
			t.Fatalf("Close() failed after disk recovery: %v", err)
		}
		persisted, loaded, err := loadPersistedData(dataPath)
		if err != nil || !loaded || persisted.Profiles[nodeID].Alias != alias {
			t.Fatalf("expected Close() to flush persistPending alias=%q, loaded=%v err=%v got=%q", alias, loaded, err, persisted.Profiles[nodeID].Alias)
		}
	})
}

func TestRunServerShutdownFlushesPendingPeriodicCheckpoint(t *testing.T) {
	dir := t.TempDir()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen ephemeral port failed: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- runServer(ctx, Config{
			Addr:       addr,
			PublicAddr: addr,
			AdminUser:  "admin",
			AdminPass:  "StrongPass123!",
			JWTSecret:  "runserver-shutdown-flush-jwt-secret-123456",
			AgentToken: "runserver-bootstrap-token",
			DataDir:    dir,
		}, nil)
	}()

	client := &http.Client{Timeout: 3 * time.Second}
	baseURL := "http://" + addr

	// Wait for HTTP server readiness.
	ready := false
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		resp, reqErr := client.Get(baseURL + "/api/v1/health")
		if reqErr == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				ready = true
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !ready {
		cancel()
		t.Fatalf("server failed to become ready on %s", addr)
	}

	// Register node.
	regReq, err := http.NewRequest(http.MethodPost, baseURL+"/api/v1/agent/register?node_id=srv-node-1", nil)
	if err != nil {
		t.Fatalf("new register request failed: %v", err)
	}
	regReq.Header.Set("X-AGENT-TOKEN", "runserver-bootstrap-token")
	regResp, err := client.Do(regReq)
	if err != nil {
		t.Fatalf("register request failed: %v", err)
	}
	var regOut struct {
		NodeID     string `json:"node_id"`
		AgentToken string `json:"agent_token"`
	}
	if err := json.NewDecoder(regResp.Body).Decode(&regOut); err != nil {
		_ = regResp.Body.Close()
		t.Fatalf("decode register response failed: %v", err)
	}
	_ = regResp.Body.Close()
	if regResp.StatusCode != http.StatusOK || regOut.AgentToken == "" {
		t.Fatalf("unexpected register response status=%d body=%+v", regResp.StatusCode, regOut)
	}

	postIngest := func(ts int64, cpu float64) {
		t.Helper()
		body, _ := json.Marshal(metrics.NodeStats{
			NodeID:    regOut.NodeID,
			NodeName:  "srv-node-1",
			Hostname:  "srv-node-1",
			NodeAlias: "Server Node 1",
			NodeGroup: "Prod",
			Timestamp: ts,
			CPU:       metrics.CPUInfo{UsagePercent: cpu, Cores: 2},
		})
		req, err := http.NewRequest(http.MethodPost, baseURL+"/api/v1/ingest", bytes.NewReader(body))
		if err != nil {
			t.Fatalf("new ingest request failed: %v", err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-AGENT-TOKEN", regOut.AgentToken)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("ingest request failed: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("ingest status = %d, want 200", resp.StatusCode)
		}
	}

	nowTS := time.Now().Unix()
	postIngest(nowTS, 15.0)    // initial seeding (sync persist)
	postIngest(nowTS+1, 73.25) // steady heartbeat (<10s, dirty in memory)

	// Cancel context and verify clean shutdown flushes final heartbeat to state.json.
	cancel()
	select {
	case runErr := <-errCh:
		if runErr != nil {
			t.Fatalf("runServer returned error: %v", runErr)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("timed out waiting for runServer shutdown")
	}

	persisted, loaded, err := loadPersistedData(filepath.Join(dir, "state.json"))
	if err != nil || !loaded {
		t.Fatalf("loadPersistedData after shutdown failed: loaded=%v err=%v", loaded, err)
	}
	if got := persisted.Nodes[regOut.NodeID].Stats.CPU.UsagePercent; got != 73.25 {
		t.Fatalf("persisted CPU after runServer shutdown = %v, want 73.25", got)
	}
}

func TestPeriodicPersistConcurrentRaceStress(t *testing.T) {
	dir := t.TempDir()
	store := newTestStore(t)
	store.dataPath = filepath.Join(dir, "state.json")
	store.persistInterval = 2 * time.Millisecond
	store.settings.AgentToken = "bootstrap-stress-token"
	t.Cleanup(func() { _ = store.Close() })
	hub := &Hub{clients: make(map[*websocket.Conn]*hubClient)}
	api := newAgentAPI(store, hub)

	const numNodes = 4
	nodeIDs := make([]string, numNodes)
	tokens := make([]string, numNodes)
	for i := 0; i < numNodes; i++ {
		id, tok, apiErr := api.registerNormalized(fmt.Sprintf("stress-node-%d", i), store.settings.AgentToken)
		if apiErr != nil {
			t.Fatalf("register stress-node-%d failed: %+v", i, apiErr)
		}
		nodeIDs[i], tokens[i] = id, tok
		_, apiErr = api.ingest(metrics.NodeStats{
			NodeID:    id,
			NodeName:  id,
			Hostname:  id,
			NodeAlias: "Stress " + id,
			NodeGroup: "Stress",
			Timestamp: time.Now().Unix(),
		}, tok)
		if apiErr != nil {
			t.Fatalf("seed ingest %s failed: %+v", id, apiErr)
		}
	}

	store.persistSaveHook = func(path string, payload PersistedData) error {
		time.Sleep(2 * time.Millisecond)
		return savePersistedData(path, payload)
	}

	var wg sync.WaitGroup
	// Concurrent ingest workers firing periodic checkpoints.
	for i := 0; i < numNodes; i++ {
		idx := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			base := time.Now().Unix() + 10
			for j := 0; j < 25; j++ {
				unlock := store.scLockAgentNode(nodeIDs[idx], false)
				_, _, _ = store.updateNodeStats(metrics.NodeStats{
					NodeID:    nodeIDs[idx],
					Hostname:  nodeIDs[idx],
					Timestamp: base + int64(j),
					CPU:       metrics.CPUInfo{UsagePercent: float64(j), Cores: 2},
				})
				unlock()
				time.Sleep(time.Millisecond)
			}
		}()
	}

	// Concurrent admin profile/settings mutations and agentMutationMu.Lock probes.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for j := 0; j < 10; j++ {
			alias := fmt.Sprintf("Stress Alias %d", j)
			_, _, _ = store.UpdateProfile(nodeIDs[j%numNodes], NodeProfileUpdate{Alias: &alias})
			store.agentMutationMu.Lock()
			store.agentMutationMu.Unlock()
			time.Sleep(2 * time.Millisecond)
		}
	}()

	wg.Wait()

	if err := store.Close(); err != nil {
		t.Fatalf("stress store.Close() failed: %v", err)
	}
	persisted, loaded, err := loadPersistedData(store.dataPath)
	if err != nil || !loaded {
		t.Fatalf("loadPersistedData after stress failed: loaded=%v err=%v", loaded, err)
	}
	for _, id := range nodeIDs {
		if persisted.Nodes[id].Stats.NodeID != id {
			t.Fatalf("missing node %s after stress Close()", id)
		}
	}
}
