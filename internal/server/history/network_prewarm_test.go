package history

import (
	"context"
	"fmt"
	"math"
	"sync"
	"testing"
	"time"

	"cyber_monitor/internal/metrics"
)

func seedPopulatedNetworkStore(tb testing.TB, dir string, nodes, targets, samplesPerSeries int, anchor time.Time) (int64, map[seriesTimeKey]int64) {
	tb.Helper()
	store, err := OpenNetworkStore(dir)
	if err != nil {
		tb.Fatalf("OpenNetworkStore(seed) failed: %v", err)
	}
	expected := make(map[seriesTimeKey]int64, nodes*targets*3)
	step := (20 * time.Hour) / time.Duration(max(samplesPerSeries, 1))
	if step < time.Second {
		step = time.Second
	}
	start := anchor.Add(-time.Duration(samplesPerSeries) * step)
	samples := make([]MigrationSample, 0, nodes*targets*samplesPerSeries+1)
	var maxTS int64
	for n := 0; n < nodes; n++ {
		nodeID := fmt.Sprintf("node-%02d", n)
		for tg := 0; tg < targets; tg++ {
			host := fmt.Sprintf("10.0.%d.%d", n, tg+1)
			name := fmt.Sprintf("probe-%d", tg)
			_, skey := normalizeNetworkSeriesKey(networkTestIdentity{"tcp", host, 443, name})
			for k := 0; k < samplesPerSeries; k++ {
				ts := start.Add(time.Duration(k+1) * step).Truncate(time.Second)
				tsSec := ts.Unix()
				tsMs := tsSec * 1000
				lat := 10.0 + float64((n+tg+k)%25)
				samples = append(samples, MigrationSample{
					NodeID: nodeID,
					Test: metrics.NetworkTestResult{
						Name:       name,
						Type:       "tcp",
						Host:       host,
						Port:       443,
						LatencyMs:  &lat,
						PacketLoss: 0,
						Status:     "ok",
						CheckedAt:  tsSec,
					},
				})
				if tsMs > maxTS {
					maxTS = tsMs
				}
				for _, m := range networkAllMetrics {
					key := seriesTimeKey{m, nodeID, skey}
					if tsMs > expected[key] {
						expected[key] = tsMs
					}
				}
			}
		}
	}
	// Add a sample older than 24h (outside networkOutOfOrderWindow) for an old node.
	oldLat := 15.0
	samples = append(samples, MigrationSample{
		NodeID: "node-old-30h",
		Test: metrics.NetworkTestResult{
			Name:       "old-probe",
			Type:       "icmp",
			Host:       "1.1.1.1",
			LatencyMs:  &oldLat,
			PacketLoss: 0,
			Status:     "ok",
			CheckedAt:  anchor.Add(-30 * time.Hour).Truncate(time.Second).Unix(),
		},
	})
	if err := store.AppendMigrationSamples(samples); err != nil {
		_ = store.Close()
		tb.Fatalf("AppendMigrationSamples(seed) failed: %v", err)
	}
	if err := store.Close(); err != nil {
		tb.Fatalf("Close(seed) failed: %v", err)
	}
	return maxTS, expected
}

func TestNetworkStorePrewarmsLatestSeriesTimeOnOpen(t *testing.T) {
	t.Run("populated_multi_node_24h_store", func(t *testing.T) {
		dir := t.TempDir()
		anchor := time.Now().UTC().Truncate(time.Second).Add(-2 * time.Minute)
		_, expected := seedPopulatedNetworkStore(t, dir, 12, 5, 40, anchor)

		reopened, err := OpenNetworkStore(dir)
		if err != nil {
			t.Fatalf("OpenNetworkStore(reopen) failed: %v", err)
		}
		defer reopened.Close()

		// Must be pre-warmed immediately upon OpenNetworkStore, BEFORE any AppendBatch.
		if !reopened.latestLoaded {
			t.Fatalf("expected latestLoaded=true immediately after OpenNetworkStore")
		}
		if len(reopened.latestSeriesTime) != len(expected) {
			t.Fatalf("pre-warmed latestSeriesTime entries = %d, want %d (24h window only)", len(reopened.latestSeriesTime), len(expected))
		}
		for key, wantTS := range expected {
			if gotTS, ok := reopened.latestSeriesTime[key]; !ok || gotTS != wantTS {
				t.Fatalf("pre-warmed latestSeriesTime[%+v] = (%d, %v), want (%d, true)", key, gotTS, ok, wantTS)
			}
		}

		// Verify first post-restart AppendBatch enforces exact dedup without rescanning:
		// reject stale (<= latest) and accept fresh (> latest).
		nodeID := "node-00"
		_, skey := normalizeNetworkSeriesKey(networkTestIdentity{"tcp", "10.0.0.1", 443, "probe-0"})
		latestMs := expected[seriesTimeKey{networkLatencyMetric, nodeID, skey}]
		latestSec := latestMs / 1000
		bogusDup, bogusOld, freshLat := 999.0, 888.0, 42.5
		freshSec := latestSec + 30
		now := time.Now().UTC()

		if err := reopened.AppendBatch(nodeID, []metrics.NetworkTestResult{
			{Name: "probe-0", Type: "tcp", Host: "10.0.0.1", Port: 443, LatencyMs: &bogusDup, PacketLoss: 0, Status: "ok", CheckedAt: latestSec},
			{Name: "probe-0", Type: "tcp", Host: "10.0.0.1", Port: 443, LatencyMs: &bogusOld, PacketLoss: 0, Status: "ok", CheckedAt: latestSec - 10},
			{Name: "probe-0", Type: "tcp", Host: "10.0.0.1", Port: 443, LatencyMs: &freshLat, PacketLoss: 0, Status: "ok", CheckedAt: freshSec},
		}, now); err != nil {
			t.Fatalf("first post-restart AppendBatch failed: %v", err)
		}

		if got := reopened.latestSeriesTime[seriesTimeKey{networkLatencyMetric, nodeID, skey}]; got != freshSec*1000 {
			t.Fatalf("updated latestSeriesTime = %d, want %d", got, freshSec*1000)
		}

		entries, err := reopened.QueryRangeRaw(context.Background(), nodeID, time.Unix(latestSec-60, 0).UTC(), time.Unix(freshSec+60, 0).UTC())
		if err != nil {
			t.Fatalf("QueryRangeRaw failed: %v", err)
		}
		entry := entries[skey]
		if entry == nil {
			t.Fatalf("missing queried series %q", skey)
		}
		foundFresh := false
		for i, ts := range entry.Times {
			if entry.Latency[i] == nil {
				continue
			}
			v := *entry.Latency[i]
			if math.Abs(v-bogusDup) < 1e-6 || math.Abs(v-bogusOld) < 1e-6 {
				t.Fatalf("stale/duplicate sample was NOT rejected at ts=%d val=%v", ts, v)
			}
			if ts == freshSec && math.Abs(v-freshLat) < 1e-6 {
				foundFresh = true
			}
		}
		if !foundFresh {
			t.Fatalf("expected fresh sample ts=%d lat=%v in TSDB", freshSec, freshLat)
		}
	})

	t.Run("fresh_empty_store_opens_prewarmed", func(t *testing.T) {
		store, err := OpenNetworkStore(t.TempDir())
		if err != nil {
			t.Fatalf("OpenNetworkStore(empty) failed: %v", err)
		}
		defer store.Close()

		if !store.latestLoaded {
			t.Fatalf("expected fresh empty NetworkStore to have latestLoaded=true immediately after OpenNetworkStore")
		}
		if len(store.latestSeriesTime) != 0 {
			t.Fatalf("expected empty latestSeriesTime on fresh store, got %d", len(store.latestSeriesTime))
		}

		lat := 7.5
		now := time.Now().UTC().Truncate(time.Second)
		if err := store.AppendBatch("fresh-node", []metrics.NetworkTestResult{
			{Name: "CF", Type: "icmp", Host: "1.1.1.1", LatencyMs: &lat, Status: "ok", CheckedAt: now.Unix()},
		}, now); err != nil {
			t.Fatalf("AppendBatch on fresh store failed: %v", err)
		}
		if len(store.latestSeriesTime) != 3 {
			t.Fatalf("expected 3 series entries after first append, got %d", len(store.latestSeriesTime))
		}
	})

	t.Run("delete_node_and_clear_before_first_append_keep_prewarmed_cache_consistent", func(t *testing.T) {
		dir := t.TempDir()
		anchor := time.Now().UTC().Truncate(time.Second).Add(-2 * time.Minute)
		_, expected := seedPopulatedNetworkStore(t, dir, 2, 1, 5, anchor)

		reopened, err := OpenNetworkStore(dir)
		if err != nil {
			t.Fatalf("OpenNetworkStore(reopen) failed: %v", err)
		}
		defer reopened.Close()

		if !reopened.latestLoaded {
			t.Fatalf("expected latestLoaded=true right after OpenNetworkStore")
		}
		if err := reopened.DeleteNode("node-00"); err != nil {
			t.Fatalf("DeleteNode failed: %v", err)
		}
		for k := range reopened.latestSeriesTime {
			if k.nodeID == "node-00" {
				t.Fatalf("expected node-00 evicted from pre-warmed latestSeriesTime after DeleteNode")
			}
		}

		// Re-ingesting node-00 at an earlier timestamp (< prevSec0) must NOT be blocked
		// by stale pre-warmed dedup entries after DeleteNode evicted node-00.
		_, skey0 := normalizeNetworkSeriesKey(networkTestIdentity{"tcp", "10.0.0.1", 443, "probe-0"})
		prevSec0 := expected[seriesTimeKey{networkLatencyMetric, "node-00", skey0}] / 1000
		earlierSec0 := prevSec0 - 5
		newLat := 55.5
		if err := reopened.AppendBatch("node-00", []metrics.NetworkTestResult{
			{Name: "probe-0", Type: "tcp", Host: "10.0.0.1", Port: 443, LatencyMs: &newLat, Status: "ok", CheckedAt: earlierSec0},
		}, time.Now().UTC()); err != nil {
			t.Fatalf("AppendBatch after DeleteNode failed: %v", err)
		}
		if got := reopened.latestSeriesTime[seriesTimeKey{networkLatencyMetric, "node-00", skey0}]; got != earlierSec0*1000 {
			t.Fatalf("expected evicted node-00 to record earlierSec0=%d in latestSeriesTime, got %d", earlierSec0*1000, got)
		}

		// Meanwhile, node-01's pre-warmed timestamp still deduplicates stale samples.
		_, skey1 := normalizeNetworkSeriesKey(networkTestIdentity{"tcp", "10.0.1.1", 443, "probe-0"})
		prevSec1 := expected[seriesTimeKey{networkLatencyMetric, "node-01", skey1}] / 1000
		dupLat := 777.0
		if err := reopened.AppendBatch("node-01", []metrics.NetworkTestResult{
			{Name: "probe-0", Type: "tcp", Host: "10.0.1.1", Port: 443, LatencyMs: &dupLat, Status: "ok", CheckedAt: prevSec1},
		}, time.Now().UTC()); err != nil {
			t.Fatalf("AppendBatch(node-01 stale) failed: %v", err)
		}
		entries1, err := reopened.QueryRangeRaw(context.Background(), "node-01", time.Unix(prevSec1-10, 0).UTC(), time.Unix(prevSec1+10, 0).UTC())
		if err != nil {
			t.Fatalf("QueryRangeRaw(node-01) failed: %v", err)
		}
		for _, v := range entries1[skey1].Latency {
			if v != nil && math.Abs(*v-dupLat) < 1e-6 {
				t.Fatalf("expected stale node-01 sample (777.0) rejected after DeleteNode(node-00)")
			}
		}

		if err := reopened.Clear(); err != nil {
			t.Fatalf("Clear failed: %v", err)
		}
		if !reopened.latestLoaded || len(reopened.latestSeriesTime) != 0 {
			t.Fatalf("expected Clear to leave latestLoaded=true and 0 entries, got loaded=%v len=%d", reopened.latestLoaded, len(reopened.latestSeriesTime))
		}
	})

	t.Run("lazy_fallback_still_works_when_unloaded", func(t *testing.T) {
		dir := t.TempDir()
		anchor := time.Now().UTC().Truncate(time.Second).Add(-2 * time.Minute)
		_, expected := seedPopulatedNetworkStore(t, dir, 2, 2, 10, anchor)

		reopened, err := OpenNetworkStore(dir)
		if err != nil {
			t.Fatalf("OpenNetworkStore(reopen) failed: %v", err)
		}
		defer reopened.Close()

		// Simulate unloaded state (e.g. transient pre-warm failure or direct construction).
		reopened.mu.Lock()
		reopened.latestLoaded = false
		clear(reopened.latestSeriesTime)
		reopened.mu.Unlock()

		_, skey := normalizeNetworkSeriesKey(networkTestIdentity{"tcp", "10.0.0.1", 443, "probe-0"})
		latestSec := expected[seriesTimeKey{networkLatencyMetric, "node-00", skey}] / 1000
		bogusDup, freshLat := 999.0, 33.3
		freshSec := latestSec + 20

		if err := reopened.AppendBatch("node-00", []metrics.NetworkTestResult{
			{Name: "probe-0", Type: "tcp", Host: "10.0.0.1", Port: 443, LatencyMs: &bogusDup, Status: "ok", CheckedAt: latestSec},
			{Name: "probe-0", Type: "tcp", Host: "10.0.0.1", Port: 443, LatencyMs: &freshLat, Status: "ok", CheckedAt: freshSec},
		}, time.Now().UTC()); err != nil {
			t.Fatalf("fallback AppendBatch failed: %v", err)
		}
		if !reopened.latestLoaded {
			t.Fatalf("expected fallback AppendBatch to set latestLoaded=true")
		}
		if len(reopened.latestSeriesTime) != len(expected) {
			t.Fatalf("expected fallback scan to populate %d series, got %d", len(expected), len(reopened.latestSeriesTime))
		}
		entries, err := reopened.QueryRangeRaw(context.Background(), "node-00", time.Unix(latestSec-10, 0).UTC(), time.Unix(freshSec+10, 0).UTC())
		if err != nil {
			t.Fatalf("QueryRangeRaw failed: %v", err)
		}
		foundFresh := false
		for i, ts := range entries[skey].Times {
			if entries[skey].Latency[i] == nil {
				continue
			}
			v := *entries[skey].Latency[i]
			if math.Abs(v-bogusDup) < 1e-6 {
				t.Fatalf("fallback path failed to reject duplicate sample")
			}
			if ts == freshSec && math.Abs(v-freshLat) < 1e-6 {
				foundFresh = true
			}
		}
		if !foundFresh {
			t.Fatalf("fallback path failed to persist fresh sample")
		}
	})

	t.Run("prewarm_error_leaves_latest_loaded_false", func(t *testing.T) {
		store, err := OpenNetworkStore(t.TempDir())
		if err != nil {
			t.Fatalf("OpenNetworkStore failed: %v", err)
		}
		if err := store.Close(); err != nil {
			t.Fatalf("Close failed: %v", err)
		}
		store.latestLoaded = false
		if err := store.ensureLatestSeriesTimeLoaded(time.Now()); err == nil {
			t.Fatalf("expected ensureLatestSeriesTimeLoaded on closed TSDB to return error")
		}
		if store.latestLoaded {
			t.Fatalf("expected latestLoaded to remain false after scan error")
		}
	})

	t.Run("concurrent_post_restart_append_and_query_race_free", func(t *testing.T) {
		dir := t.TempDir()
		anchor := time.Now().UTC().Truncate(time.Second).Add(-2 * time.Minute)
		maxTSMs, _ := seedPopulatedNetworkStore(t, dir, 4, 2, 10, anchor)

		reopened, err := OpenNetworkStore(dir)
		if err != nil {
			t.Fatalf("OpenNetworkStore(reopen) failed: %v", err)
		}
		defer reopened.Close()

		baseSec := maxTSMs/1000 + 10
		var wg sync.WaitGroup
		for n := 0; n < 4; n++ {
			nodeID := fmt.Sprintf("node-%02d", n)
			host := fmt.Sprintf("10.0.%d.1", n)
			wg.Add(2)
			go func() {
				defer wg.Done()
				for k := 0; k < 10; k++ {
					lat := 20.0 + float64(k)
					if err := reopened.AppendBatch(nodeID, []metrics.NetworkTestResult{
						{Name: "probe-0", Type: "tcp", Host: host, Port: 443, LatencyMs: &lat, Status: "ok", CheckedAt: baseSec + int64(k)},
					}, time.Now().UTC()); err != nil {
						t.Errorf("concurrent AppendBatch(%s) failed: %v", nodeID, err)
					}
				}
			}()
			go func() {
				defer wg.Done()
				for k := 0; k < 5; k++ {
					if _, err := reopened.QueryPublicRange(context.Background(), nodeID, anchor.Add(-time.Hour), time.Now().UTC()); err != nil {
						t.Errorf("concurrent QueryPublicRange(%s) failed: %v", nodeID, err)
					}
				}
			}()
		}
		wg.Wait()
	})
}

func BenchmarkNetworkStoreFirstPostRestartAppendBatch(b *testing.B) {
	dir := b.TempDir()
	anchor := time.Now().UTC().Truncate(time.Second).Add(-10 * time.Minute)
	// Realistic established fleet: 20 nodes x 5 targets x 3 metrics = 300 series, 120 samples/series (36,000 samples in 24h).
	maxTSMs, _ := seedPopulatedNetworkStore(b, dir, 20, 5, 120, anchor)
	nextSec := maxTSMs/1000 + 10
	lat := 18.5

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		b.StopTimer()
		store, err := OpenNetworkStore(dir)
		if err != nil {
			b.Fatalf("OpenNetworkStore failed: %v", err)
		}
		tsSec := nextSec + int64(i)
		batch := []metrics.NetworkTestResult{
			{Name: "probe-0", Type: "tcp", Host: "10.0.0.1", Port: 443, LatencyMs: &lat, PacketLoss: 0, Status: "ok", CheckedAt: tsSec},
			{Name: "probe-1", Type: "tcp", Host: "10.0.0.2", Port: 443, LatencyMs: &lat, PacketLoss: 0, Status: "ok", CheckedAt: tsSec},
			{Name: "probe-2", Type: "tcp", Host: "10.0.0.3", Port: 443, LatencyMs: &lat, PacketLoss: 0, Status: "ok", CheckedAt: tsSec},
			{Name: "probe-3", Type: "tcp", Host: "10.0.0.4", Port: 443, LatencyMs: &lat, PacketLoss: 0, Status: "ok", CheckedAt: tsSec},
			{Name: "probe-4", Type: "tcp", Host: "10.0.0.5", Port: 443, LatencyMs: &lat, PacketLoss: 0, Status: "ok", CheckedAt: tsSec},
		}
		now := time.Now().UTC()

		b.StartTimer()
		err = store.AppendBatch("node-00", batch, now)
		b.StopTimer()

		if err != nil {
			_ = store.Close()
			b.Fatalf("AppendBatch failed: %v", err)
		}
		if err := store.Close(); err != nil {
			b.Fatalf("Close failed: %v", err)
		}
	}
}
