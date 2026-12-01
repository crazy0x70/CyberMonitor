package history

import (
	"context"
	"math"
	"sync"
	"testing"
	"time"

	"cyber_monitor/internal/metrics"
)

func TestParseNetworkSeriesKeyAllowsPipeInName(t *testing.T) {
	parsed, err := ParseNetworkSeriesKey("tcp|1.1.1.1|443|us | cloudflare | edge")
	if err != nil {
		t.Fatalf("expected key with '|' in name to parse, got %v", err)
	}
	if parsed.Type != "tcp" || parsed.Host != "1.1.1.1" || parsed.Port != 443 || parsed.Name != "us | cloudflare | edge" {
		t.Fatalf("unexpected parsed identity: %+v", parsed)
	}
}

func TestResourceStoreDeleteAndClearConcurrency(t *testing.T) {
	store, err := OpenResourceStore(t.TempDir(), 7)
	if err != nil {
		t.Fatalf("OpenResourceStore failed: %v", err)
	}
	defer store.Close()

	now := time.Now().UTC()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 30; i++ {
			_ = store.Observe("node-a", metrics.NodeStats{
				CPU:    metrics.CPUInfo{UsagePercent: float64(i)},
				Memory: metrics.MemInfo{UsedPercent: 40},
			}, now.Add(time.Duration(i)*time.Second))
		}
	}()
	go func() {
		defer wg.Done()
		_ = store.DeleteNode("node-a")
		_ = store.Clear()
	}()
	wg.Wait()
}

func TestAvailabilityForTestStatusAndLoss(t *testing.T) {
	lat := 2045.0
	cases := []struct {
		name string
		test metrics.NetworkTestResult
		want float64
	}{
		{name: "timeout with bogus latency", test: metrics.NetworkTestResult{Status: "timeout", PacketLoss: 100, LatencyMs: &lat}, want: 0},
		{name: "error with bogus latency", test: metrics.NetworkTestResult{Status: "error", PacketLoss: 100, LatencyMs: &lat}, want: 0},
		{name: "100% loss even if status ok", test: metrics.NetworkTestResult{Status: "ok", PacketLoss: 100, LatencyMs: &lat}, want: 0},
		{name: "ok without latency", test: metrics.NetworkTestResult{Status: "ok", PacketLoss: 0}, want: 1},
		{name: "online status", test: metrics.NetworkTestResult{Status: "online", PacketLoss: 0}, want: 1},
		{name: "empty status with latency", test: metrics.NetworkTestResult{Status: "", PacketLoss: 0, LatencyMs: &lat}, want: 1},
		{name: "empty status without latency", test: metrics.NetworkTestResult{Status: "", PacketLoss: 0}, want: 0},
	}
	for _, tc := range cases {
		if got := availabilityForTest(tc.test); got != tc.want {
			t.Fatalf("%s: expected availability=%.0f, got %.0f", tc.name, tc.want, got)
		}
	}
}

func TestNetworkStoreOverviewLatencyReservoirCap(t *testing.T) {
	store, err := OpenNetworkStore(t.TempDir())
	if err != nil {
		t.Fatalf("OpenNetworkStore failed: %v", err)
	}
	defer store.Close()

	base := time.Now().UTC().Add(-2 * time.Hour).Truncate(time.Second)
	const total = maxOverviewLatencyReservoir + 500
	var expectedSum float64
	samples := make([]MigrationSample, 0, total)
	for i := 0; i < total; i++ {
		v := float64(10 + (i % 100))
		expectedSum += v
		samples = append(samples, MigrationSample{
			NodeID: "node-res",
			Test: metrics.NetworkTestResult{
				Name:       "CF",
				Type:       "icmp",
				Host:       "1.1.1.1",
				LatencyMs:  &v,
				PacketLoss: 0,
				Status:     "ok",
				CheckedAt:  base.Add(time.Duration(i) * time.Second).Unix(),
			},
		})
	}
	if err := store.AppendMigrationSamples(samples); err != nil {
		t.Fatalf("AppendMigrationSamples failed: %v", err)
	}

	overview, err := store.QueryOverviewStats(context.Background(), "node-res", base.Add(-time.Minute), base.Add(time.Duration(total+10)*time.Second))
	if err != nil {
		t.Fatalf("QueryOverviewStats failed: %v", err)
	}
	stats := overview["icmp|1.1.1.1|0|cf"]
	if stats == nil {
		t.Fatalf("expected stats entry, got keys=%v", overview)
	}
	if len(stats.Latencies) != maxOverviewLatencyReservoir {
		t.Fatalf("expected reservoir capped at %d, got %d", maxOverviewLatencyReservoir, len(stats.Latencies))
	}
	if stats.LatencyCount != total {
		t.Fatalf("expected exact LatencyCount=%d, got %d", total, stats.LatencyCount)
	}
	if math.Abs(stats.LatencySum-expectedSum) > 1e-6 {
		t.Fatalf("expected exact LatencySum=%f, got %f", expectedSum, stats.LatencySum)
	}
}

func TestResourceStoreClockSkewResyncAndCommittedCap(t *testing.T) {
	store, err := OpenResourceStore(t.TempDir(), 7)
	if err != nil {
		t.Fatalf("OpenResourceStore failed: %v", err)
	}
	defer store.Close()

	base := time.Now().UTC().Truncate(time.Minute)
	// Skew clock far into the future, then step back > 2*resourceBucketInterval.
	store.mu.Lock()
	store.advanceClockLocked(base.Add(10 * time.Minute))
	got := store.advanceClockLocked(base)
	store.mu.Unlock()
	if !got.Equal(base) {
		t.Fatalf("expected clock to resync to %v after >2*interval backward step, got %v", base, got)
	}

	// Minor jitter (<= 2*resourceBucketInterval) stays monotonic.
	store.mu.Lock()
	store.advanceClockLocked(base.Add(10 * time.Second))
	gotMonotonic := store.advanceClockLocked(base)
	store.mu.Unlock()
	if !gotMonotonic.Equal(base.Add(10 * time.Second)) {
		t.Fatalf("expected minor jitter to keep monotonic clock %v, got %v", base.Add(10*time.Second), gotMonotonic)
	}

	// Verify committed map stays capped at resourceAccumulatorLimit.
	store.mu.Lock()
	for i := 0; i < resourceAccumulatorLimit+200; i++ {
		store.markCommittedLocked("ephemeral-"+time.Duration(i).String(), &resourceBucket{start: base.Add(time.Duration(i) * time.Second)})
	}
	committedLen := len(store.committed)
	store.mu.Unlock()
	if committedLen > resourceAccumulatorLimit {
		t.Fatalf("expected committed map capped at <= %d, got %d", resourceAccumulatorLimit, committedLen)
	}
}

func TestResourceStoreQueryResourceStatsWindows(t *testing.T) {
	store, err := OpenResourceStore(t.TempDir(), 7)
	if err != nil {
		t.Fatalf("OpenResourceStore failed: %v", err)
	}
	defer store.Close()

	now := time.Now().UTC().Truncate(time.Minute)
	samples := []struct {
		at  time.Time
		cpu float64
	}{
		{at: now.Add(-3 * 24 * time.Hour), cpu: 20},
		{at: now.Add(-12 * time.Hour), cpu: 50},
		{at: now.Add(-10 * time.Minute), cpu: 80},
	}
	for _, s := range samples {
		if err := store.Observe("n1", metrics.NodeStats{
			CPU:    metrics.CPUInfo{UsagePercent: s.cpu},
			Memory: metrics.MemInfo{UsedPercent: 40},
		}, s.at); err != nil {
			t.Fatalf("Observe failed: %v", err)
		}
	}
	if err := store.FlushExpired(now.Add(time.Minute)); err != nil {
		t.Fatalf("FlushExpired failed: %v", err)
	}

	got, err := store.QueryResourceStatsWindows(context.Background(), "n1", now, []ResourceWindowSpec{
		{Key: "1h", From: now.Add(-time.Hour)},
		{Key: "24h", From: now.Add(-24 * time.Hour)},
		{Key: "7d", From: now.Add(-7 * 24 * time.Hour)},
	})
	if err != nil {
		t.Fatalf("QueryResourceStatsWindows failed: %v", err)
	}
	if got["1h"].CPU.Count != 1 || math.Abs(got["1h"].CPU.Avg()-80) > 1e-6 {
		t.Fatalf("unexpected 1h stats: %+v", got["1h"].CPU)
	}
	if got["24h"].CPU.Count != 2 || math.Abs(got["24h"].CPU.Avg()-65) > 1e-6 {
		t.Fatalf("unexpected 24h stats: %+v", got["24h"].CPU)
	}
	if got["7d"].CPU.Count != 3 || math.Abs(got["7d"].CPU.Avg()-50) > 1e-6 {
		t.Fatalf("unexpected 7d stats: %+v", got["7d"].CPU)
	}
}

func TestHistoryStoresDoubleCloseSafe(t *testing.T) {
	rs, err := OpenResourceStore(t.TempDir(), 7)
	if err != nil {
		t.Fatalf("OpenResourceStore failed: %v", err)
	}
	if err := rs.Close(); err != nil {
		t.Fatalf("first ResourceStore.Close failed: %v", err)
	}
	if err := rs.Close(); err != nil {
		t.Fatalf("second ResourceStore.Close failed: %v", err)
	}

	ns, err := OpenNetworkStore(t.TempDir())
	if err != nil {
		t.Fatalf("OpenNetworkStore failed: %v", err)
	}
	if err := ns.Close(); err != nil {
		t.Fatalf("first NetworkStore.Close failed: %v", err)
	}
	if err := ns.Close(); err != nil {
		t.Fatalf("second NetworkStore.Close failed: %v", err)
	}

	osStore, err := OpenOfflineStore(t.TempDir())
	if err != nil {
		t.Fatalf("OpenOfflineStore failed: %v", err)
	}
	if err := osStore.Close(); err != nil {
		t.Fatalf("first OfflineStore.Close failed: %v", err)
	}
	if err := osStore.Close(); err != nil {
		t.Fatalf("second OfflineStore.Close failed: %v", err)
	}
}

func TestOfflineStoreHasEventForSessionToleranceAndNodeID(t *testing.T) {
	store, err := OpenOfflineStore(t.TempDir())
	if err != nil {
		t.Fatalf("OpenOfflineStore failed: %v", err)
	}
	defer store.Close()

	// StartedAt at .499s while recoveredAt-duration sits at .501s (2ms across rounding boundary).
	startedAt := time.Now().UTC().Add(-2 * time.Minute).Truncate(time.Second).Add(499 * time.Millisecond)
	recoveredAt := startedAt.Add(30*time.Second + 2*time.Millisecond)
	if err := store.AppendEvent("node-off", recoveredAt, 30*time.Second); err != nil {
		t.Fatalf("AppendEvent failed: %v", err)
	}
	found, err := store.HasEventForSession("  node-off  ", startedAt)
	if err != nil {
		t.Fatalf("HasEventForSession failed: %v", err)
	}
	if !found {
		t.Fatalf("expected HasEventForSession to match within <=1s tolerance across rounding boundary")
	}
	foundFar, err := store.HasEventForSession("node-off", startedAt.Add(5*time.Second))
	if err != nil {
		t.Fatalf("HasEventForSession failed: %v", err)
	}
	if foundFar {
		t.Fatalf("expected HasEventForSession not to match session 5s away")
	}
	if _, err := store.HasEventForSession("bad/node", startedAt); err == nil {
		t.Fatalf("expected invalid node id to fail NormalizeNodeID")
	}
}

func TestNetworkStoreFiltersCutoffBeforeDownsampling(t *testing.T) {
	store, err := OpenNetworkStore(t.TempDir())
	if err != nil {
		t.Fatalf("OpenNetworkStore failed: %v", err)
	}
	defer store.Close()

	// Choose a range > 7 days so bucketMillis > 0 and cutoffSeconds falls inside a bucket.
	to := time.Now().UTC().Truncate(time.Hour)
	cutoff := to.Add(-networkRetentionDays * 24 * time.Hour)
	from := to.Add(-10 * 24 * time.Hour)
	bucketMillis := downsampleBucketMillis(from.UnixMilli(), to.UnixMilli())
	bucketSec := bucketMillis / 1000
	// Pick a timestamp just before cutoff and one just after cutoff inside the SAME bucket.
	// Adjust `to` if cutoff is aligned exactly on a bucket boundary.
	if cutoff.Unix()%bucketSec == 0 {
		to = to.Add(15 * time.Second)
		cutoff = to.Add(-networkRetentionDays * 24 * time.Hour)
		from = to.Add(-10 * 24 * time.Hour)
	}
	preCutoff := cutoff.Add(-5 * time.Second).Unix()
	postCutoff := cutoff.Add(5 * time.Second).Unix()
	if preCutoff-preCutoff%bucketSec != postCutoff-postCutoff%bucketSec {
		t.Skip("cutoff boundary aligned between samples")
	}
	preVal := 999.0
	postVal := 10.0
	if err := store.AppendMigrationSamples([]MigrationSample{
		{
			NodeID: "node-cut",
			Test: metrics.NetworkTestResult{
				Name: "CF", Type: "icmp", Host: "1.1.1.1",
				LatencyMs: &preVal, PacketLoss: 0, Status: "ok", CheckedAt: preCutoff,
			},
		},
		{
			NodeID: "node-cut",
			Test: metrics.NetworkTestResult{
				Name: "CF", Type: "icmp", Host: "1.1.1.1",
				LatencyMs: &postVal, PacketLoss: 0, Status: "ok", CheckedAt: postCutoff,
			},
		},
	}); err != nil {
		t.Fatalf("AppendMigrationSamples failed: %v", err)
	}
	entries, err := store.QueryPublicRange(context.Background(), "node-cut", from, to)
	if err != nil {
		t.Fatalf("QueryPublicRange failed: %v", err)
	}
	entry := entries["icmp|1.1.1.1|0|cf"]
	if entry == nil || len(entry.Latency) != 1 || entry.Latency[0] == nil {
		t.Fatalf("expected 1 downsampled bucket with post-cutoff value, got %+v", entry)
	}
	if math.Abs(*entry.Latency[0]-10.0) > 1e-6 {
		t.Fatalf("expected pre-cutoff sample (999ms) excluded before downsampling, got bucket avg %.2f", *entry.Latency[0])
	}
}

func TestResourceStoreDeleteAndClearAfterClose(t *testing.T) {
	store, err := OpenResourceStore(t.TempDir(), 7)
	if err != nil {
		t.Fatalf("OpenResourceStore failed: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	if err := store.DeleteNode("node-a"); err != errNilResourceStore {
		t.Fatalf("expected errNilResourceStore from DeleteNode after Close, got %v", err)
	}
	if err := store.Clear(); err != errNilResourceStore {
		t.Fatalf("expected errNilResourceStore from Clear after Close, got %v", err)
	}
}

func TestResourceSampleFromStatsSkipsZeroTotalMemoryError(t *testing.T) {
	// Transient mem.VirtualMemory() failure emits Total=0, UsedPercent=0 -> memory sample must be skipped.
	failedMem := resourceSampleFromStats(metrics.NodeStats{
		CPU:    metrics.CPUInfo{UsagePercent: 25},
		Memory: metrics.MemInfo{Total: 0, Used: 0, UsedPercent: 0},
	})
	if !failedMem.valid[0] || failedMem.valid[1] {
		t.Fatalf("expected failed memory sample skipped while CPU stays valid, got valid=%v", failedMem.valid)
	}

	// Valid memory with 0% usage (Total > 0) or legacy fixture with UsedPercent > 0 remains valid.
	validMem := resourceSampleFromStats(metrics.NodeStats{
		Memory: metrics.MemInfo{Total: 16 * 1024 * 1024 * 1024, UsedPercent: 0},
	})
	if !validMem.valid[1] {
		t.Fatalf("expected memory sample with Total>0 to remain valid")
	}
}
