package history

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"cyber_monitor/internal/metrics"

	"github.com/prometheus/prometheus/model/labels"
	"github.com/prometheus/prometheus/storage"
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

func TestResourceDownsampleBucketAlignment(t *testing.T) {
	base := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)
	stepMs := resourceBucketInterval.Milliseconds()

	if got := resourceDownsampleBucketMillis(base.UnixMilli(), base.Add(time.Hour).UnixMilli()); got != 0 {
		t.Fatalf("expected 1h resource range to stay raw (0), got %dms", got)
	}
	if got := resourceDownsampleBucketMillis(base.UnixMilli(), base.Add(8*time.Hour).UnixMilli()); got != 0 {
		t.Fatalf("expected 8h resource range to stay raw (0), got %dms", got)
	}
	for _, tc := range []struct {
		name string
		span time.Duration
	}{
		{"24h", 24 * time.Hour},
		{"7d", 7 * 24 * time.Hour},
		{"30d", 30 * 24 * time.Hour},
	} {
		got := resourceDownsampleBucketMillis(base.UnixMilli(), base.Add(tc.span).UnixMilli())
		if got <= 0 || got%stepMs != 0 {
			t.Fatalf("%s: expected positive multiple of %dms, got %dms", tc.name, stepMs, got)
		}
		if buckets := tc.span.Milliseconds() / got; buckets > maxPointsPerSeries {
			t.Fatalf("%s: bucket count %d exceeds cap %d", tc.name, buckets, maxPointsPerSeries)
		}
	}

	// Verify metricSeries.observe aligns samples by floor(tsSeconds / bucketSeconds) * bucketSeconds.
	series := newMetricSeries(60_000)
	series.observe(121, 10)
	series.observe(179, 30)
	series.observe(180, 50)
	if len(series.buckets) != 2 {
		t.Fatalf("expected 2 floor-aligned buckets, got %d", len(series.buckets))
	}
	if got := series.valueAt(120); got == nil || math.Abs(*got-20) > 1e-6 {
		t.Fatalf("expected bucket 120 avg=20, got %v", got)
	}
	if got := series.valueAt(180); got == nil || math.Abs(*got-50) > 1e-6 {
		t.Fatalf("expected bucket 180 avg=50, got %v", got)
	}
}

func TestHistoryQueriesRespectContextCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	now := time.Now().UTC()

	ns, err := OpenNetworkStore(t.TempDir())
	if err != nil {
		t.Fatalf("OpenNetworkStore failed: %v", err)
	}
	defer ns.Close()
	if _, err := ns.QueryPublicRange(ctx, "n1", now.Add(-time.Hour), now); !errors.Is(err, context.Canceled) {
		t.Fatalf("NetworkStore.QueryPublicRange expected context.Canceled, got %v", err)
	}
	if _, err := ns.QueryOverviewStats(ctx, "n1", now.Add(-time.Hour), now); !errors.Is(err, context.Canceled) {
		t.Fatalf("NetworkStore.QueryOverviewStats expected context.Canceled, got %v", err)
	}

	rs, err := OpenResourceStore(t.TempDir(), 7)
	if err != nil {
		t.Fatalf("OpenResourceStore failed: %v", err)
	}
	defer rs.Close()
	if _, err := rs.QueryPublicRange(ctx, "n1", now.Add(-time.Hour), now); !errors.Is(err, context.Canceled) {
		t.Fatalf("ResourceStore.QueryPublicRange expected context.Canceled, got %v", err)
	}
	if _, err := rs.QueryResourceStats(ctx, "n1", now.Add(-time.Hour), now); !errors.Is(err, context.Canceled) {
		t.Fatalf("ResourceStore.QueryResourceStats expected context.Canceled, got %v", err)
	}
	if _, err := rs.QueryResourceStatsWindows(ctx, "n1", now, []ResourceWindowSpec{{Key: "1h", From: now.Add(-time.Hour)}}); !errors.Is(err, context.Canceled) {
		t.Fatalf("ResourceStore.QueryResourceStatsWindows expected context.Canceled, got %v", err)
	}

	osStore, err := OpenOfflineStore(t.TempDir())
	if err != nil {
		t.Fatalf("OpenOfflineStore failed: %v", err)
	}
	defer osStore.Close()
	if _, err := osStore.QueryInsights(ctx, "n1", now, 10); !errors.Is(err, context.Canceled) {
		t.Fatalf("OfflineStore.QueryInsights expected context.Canceled, got %v", err)
	}
}

func TestNetworkStoreOverviewEnforcesRetentionCutoff(t *testing.T) {
	store, err := OpenNetworkStore(t.TempDir())
	if err != nil {
		t.Fatalf("OpenNetworkStore failed: %v", err)
	}
	defer store.Close()

	to := time.Now().UTC().Truncate(time.Second)
	cutoff := to.Add(-networkRetentionDays * 24 * time.Hour)
	oldVal := 500.0
	freshVal := 20.0
	if err := store.AppendMigrationSamples([]MigrationSample{
		{
			NodeID: "n-ret",
			Test: metrics.NetworkTestResult{
				Name: "CF", Type: "icmp", Host: "1.1.1.1",
				LatencyMs: &oldVal, PacketLoss: 0, Status: "ok",
				CheckedAt: cutoff.Add(-time.Hour).Unix(),
			},
		},
		{
			NodeID: "n-ret",
			Test: metrics.NetworkTestResult{
				Name: "CF", Type: "icmp", Host: "1.1.1.1",
				LatencyMs: &freshVal, PacketLoss: 0, Status: "ok",
				CheckedAt: to.Add(-10 * time.Minute).Unix(),
			},
		},
	}); err != nil {
		t.Fatalf("AppendMigrationSamples failed: %v", err)
	}

	overview, err := store.QueryOverviewStats(context.Background(), "n-ret", cutoff.Add(-2*time.Hour), to)
	if err != nil {
		t.Fatalf("QueryOverviewStats failed: %v", err)
	}
	stats := overview["icmp|1.1.1.1|0|cf"]
	if stats == nil {
		t.Fatalf("expected stats entry, got %v", overview)
	}
	if stats.AvailSamples != 1 || stats.LatencyCount != 1 || math.Abs(stats.LatencySum-20.0) > 1e-6 {
		t.Fatalf("expected pre-cutoff sample excluded from overview, got availSamples=%d count=%d sum=%f", stats.AvailSamples, stats.LatencyCount, stats.LatencySum)
	}
}

func TestResourceStoreHasNodeHistoryIncludesUnflushedAndCloseRace(t *testing.T) {
	store, err := OpenResourceStore(t.TempDir(), 7)
	if err != nil {
		t.Fatalf("OpenResourceStore failed: %v", err)
	}

	now := time.Now().UTC()
	if err := store.Observe("n-mem", metrics.NodeStats{
		CPU:    metrics.CPUInfo{UsagePercent: 15},
		Memory: metrics.MemInfo{Total: 1024, Used: 512, UsedPercent: 50},
	}, now); err != nil {
		t.Fatalf("Observe failed: %v", err)
	}
	has, err := store.HasNodeHistory("n-mem")
	if err != nil {
		t.Fatalf("HasNodeHistory failed: %v", err)
	}
	if !has {
		t.Fatalf("expected HasNodeHistory=true for unflushed in-memory accumulator")
	}

	// Race DeleteNode, Clear, SetRetentionDays against Close() under -race.
	var wg sync.WaitGroup
	wg.Add(4)
	go func() {
		defer wg.Done()
		_ = store.DeleteNode("n-mem")
	}()
	go func() {
		defer wg.Done()
		_ = store.Clear()
	}()
	go func() {
		defer wg.Done()
		store.SetRetentionDays(3)
	}()
	go func() {
		defer wg.Done()
		_ = store.Close()
	}()
	wg.Wait()
}

func TestOpenTSDBWithRecoveryQuarantinesCorruptionAndPreservesLockedDB(t *testing.T) {
	root := t.TempDir()
	// 1. Corrupt head chunk segment -> quarantined to <dir>.corrupt-* and cleanly reopened.
	corruptDir := filepath.Join(root, "corrupt-net")
	chunksHeadDir := filepath.Join(corruptDir, "chunks_head")
	if err := os.MkdirAll(chunksHeadDir, 0o755); err != nil {
		t.Fatalf("MkdirAll failed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(chunksHeadDir, "000001"), []byte("corrupt-head-chunk-header"), 0o644); err != nil {
		t.Fatalf("WriteFile failed: %v", err)
	}

	ns, err := OpenNetworkStore(corruptDir)
	if err != nil {
		t.Fatalf("expected OpenNetworkStore to recover corrupt TSDB dir, got %v", err)
	}
	defer ns.Close()

	matches, err := filepath.Glob(corruptDir + ".corrupt-*")
	if err != nil || len(matches) != 1 {
		t.Fatalf("expected 1 quarantine directory, got %v (err=%v)", matches, err)
	}

	// 2. Non-recoverable open error (active TSDB lock) MUST NOT quarantine the directory.
	if _, err := OpenNetworkStore(corruptDir); err == nil {
		t.Fatalf("expected second OpenNetworkStore on locked dir to fail")
	}
	matchesAfterLock, err := filepath.Glob(corruptDir + ".corrupt-*")
	if err != nil || len(matchesAfterLock) != 1 {
		t.Fatalf("expected lock contention NOT to quarantine active TSDB, got %v (err=%v)", matchesAfterLock, err)
	}
}

type errNotFoundOnRefAppender struct {
	storage.Appender
	notFoundCalls int
	relabelCalls  int
}

func (a *errNotFoundOnRefAppender) Append(ref storage.SeriesRef, l labels.Labels, t int64, v float64) (storage.SeriesRef, error) {
	if ref != 0 {
		a.notFoundCalls++
		return 0, storage.ErrNotFound
	}
	a.relabelCalls++
	return a.Appender.Append(0, l, t, v)
}

func TestNetworkStoreSeriesRefInvalidationReopenDeleteClear(t *testing.T) {
	dir := t.TempDir()
	store, err := OpenNetworkStore(dir)
	if err != nil {
		t.Fatalf("OpenNetworkStore failed: %v", err)
	}

	base := time.Now().UTC().Truncate(time.Second).Add(-30 * time.Minute)
	lat1, lat2, lat3 := 11.5, 22.5, 33.5
	makeTest := func(lat float64, ts time.Time) metrics.NetworkTestResult {
		v := lat
		return metrics.NetworkTestResult{
			Name: "CF-Primary", Type: "tcp", Host: "1.1.1.1", Port: 443,
			LatencyMs: &v, PacketLoss: 0, Status: "ok", CheckedAt: ts.Unix(),
		}
	}

	// 1. Initial write populates cached SeriesRefs for node-a and node-b.
	if err := store.AppendBatch("node-a", []metrics.NetworkTestResult{makeTest(lat1, base)}, base); err != nil {
		t.Fatalf("AppendBatch(node-a) failed: %v", err)
	}
	if err := store.AppendBatch("node-b", []metrics.NetworkTestResult{makeTest(lat1, base)}, base); err != nil {
		t.Fatalf("AppendBatch(node-b) failed: %v", err)
	}

	_, skey := normalizeNetworkSeriesKey(networkTestIdentity{"tcp", "1.1.1.1", 443, "CF-Primary"})
	store.mu.Lock()
	entryA := store.nodeCaches["node-a"].bySeriesKey[skey]
	entryB := store.nodeCaches["node-b"].bySeriesKey[skey]
	if entryA == nil || entryB == nil {
		store.mu.Unlock()
		t.Fatalf("expected cached entries for node-a and node-b")
	}
	origRefsA := entryA.refs
	for i, r := range origRefsA {
		if r == 0 {
			store.mu.Unlock()
			t.Fatalf("expected non-zero cached SeriesRef[%d] for node-a", i)
		}
	}
	// 2. Corrupt node-a cached refs to simulate head truncation / GC'd refs.
	entryA.refs = [3]storage.SeriesRef{999999991, 999999992, 999999993}
	store.mu.Unlock()

	t2 := base.Add(10 * time.Second)
	if err := store.AppendBatch("node-a", []metrics.NetworkTestResult{makeTest(lat2, t2)}, t2); err != nil {
		t.Fatalf("AppendBatch after stale ref corruption failed: %v", err)
	}
	store.mu.Lock()
	repairedRefsA := store.nodeCaches["node-a"].bySeriesKey[skey].refs
	store.mu.Unlock()
	if repairedRefsA != origRefsA {
		t.Fatalf("expected stale refs repaired back to %v, got %v", origRefsA, repairedRefsA)
	}

	// 3. Explicitly verify storage.ErrNotFound fallback path with wrapper appender.
	t3 := base.Add(20 * time.Second)
	store.mu.Lock()
	mockApp := &errNotFoundOnRefAppender{Appender: store.db.Appender(context.Background())}
	store.pendingTimes = store.pendingTimes[:0]
	store.pendingRefs = store.pendingRefs[:0]
	err = store.appendNetworkTestLocked(mockApp, "node-a", store.nodeCacheLocked("node-a"), makeTest(lat3, t3), t3)
	if err == nil {
		err = mockApp.Commit()
		if err == nil {
			store.commitPendingLocked()
		}
	} else {
		_ = mockApp.Rollback()
		store.discardPendingLocked()
	}
	store.mu.Unlock()
	if err != nil {
		t.Fatalf("ErrNotFound fallback append failed: %v", err)
	}
	if mockApp.notFoundCalls != 3 || mockApp.relabelCalls != 3 {
		t.Fatalf("expected 3 ErrNotFound fallbacks and 3 relabels, got notFound=%d relabel=%d", mockApp.notFoundCalls, mockApp.relabelCalls)
	}

	// Verify all 3 samples persisted cleanly for node-a.
	rawA, err := store.QueryRangeRaw(context.Background(), "node-a", base.Add(-time.Minute), t3.Add(time.Minute))
	if err != nil || rawA[skey] == nil || len(rawA[skey].Times) != 3 {
		t.Fatalf("expected 3 samples for node-a after stale/ErrNotFound recovery, got err=%v entry=%+v", err, rawA[skey])
	}

	// 4. DeleteNode invalidates only node-a's cached refs while keeping node-b intact.
	if err := store.DeleteNode("node-a"); err != nil {
		t.Fatalf("DeleteNode(node-a) failed: %v", err)
	}
	store.mu.Lock()
	_, hasA := store.nodeCaches["node-a"]
	_, hasB := store.nodeCaches["node-b"]
	store.mu.Unlock()
	if hasA || !hasB {
		t.Fatalf("expected DeleteNode to evict node-a and keep node-b, got hasA=%v hasB=%v", hasA, hasB)
	}
	if err := store.AppendBatch("node-a", []metrics.NetworkTestResult{makeTest(44.5, base.Add(5*time.Second))}, t3); err != nil {
		t.Fatalf("re-append node-a after DeleteNode failed: %v", err)
	}

	// 5. Clear invalidates all cached refs.
	if err := store.Clear(); err != nil {
		t.Fatalf("Clear failed: %v", err)
	}
	store.mu.Lock()
	cacheLen, seriesCnt := len(store.nodeCaches), store.cachedSeriesCount
	store.mu.Unlock()
	if cacheLen != 0 || seriesCnt != 0 {
		t.Fatalf("expected Clear to empty ref caches, got nodeCaches=%d cachedSeriesCount=%d", cacheLen, seriesCnt)
	}

	// 6. AppendBatches multi-node batching + same-node duplicate dedup isolation.
	t4 := base.Add(40 * time.Second)
	t5 := base.Add(50 * time.Second)
	if err := store.AppendBatches([]NetworkNodeBatch{
		{NodeID: "node-a", Tests: []metrics.NetworkTestResult{makeTest(10.0, t4)}},
		{NodeID: "node-b", Tests: []metrics.NetworkTestResult{makeTest(20.0, t4)}},
		{NodeID: "node-a", Tests: []metrics.NetworkTestResult{makeTest(999.0, t4)}}, // duplicate timestamp -> rejected
		{NodeID: "node-a", Tests: []metrics.NetworkTestResult{makeTest(30.0, t5)}},
	}, t5); err != nil {
		t.Fatalf("AppendBatches failed: %v", err)
	}
	rawA2, err := store.QueryRangeRaw(context.Background(), "node-a", t4.Add(-time.Second), t5.Add(time.Second))
	if err != nil || rawA2[skey] == nil || len(rawA2[skey].Times) != 2 {
		t.Fatalf("expected 2 deduplicated samples for node-a, got err=%v entry=%+v", err, rawA2[skey])
	}
	if math.Abs(*rawA2[skey].Latency[0]-10.0) > 1e-6 || math.Abs(*rawA2[skey].Latency[1]-30.0) > 1e-6 {
		t.Fatalf("unexpected node-a latencies after AppendBatches dedup: %v, %v", *rawA2[skey].Latency[0], *rawA2[skey].Latency[1])
	}

	// 7. Reopen safety: fresh empty cache, prewarmed dedup, new writes succeed and preserve history.
	if err := store.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	reopened, err := OpenNetworkStore(dir)
	if err != nil {
		t.Fatalf("reopen OpenNetworkStore failed: %v", err)
	}
	defer reopened.Close()
	if len(reopened.nodeCaches) != 0 {
		t.Fatalf("expected empty nodeCaches on reopen, got %d", len(reopened.nodeCaches))
	}
	t6 := base.Add(60 * time.Second)
	if err := reopened.AppendBatch("node-a", []metrics.NetworkTestResult{makeTest(40.0, t6)}, t6); err != nil {
		t.Fatalf("AppendBatch after reopen failed: %v", err)
	}
	rawReopen, err := reopened.QueryRangeRaw(context.Background(), "node-a", t4.Add(-time.Second), t6.Add(time.Second))
	if err != nil || rawReopen[skey] == nil || len(rawReopen[skey].Times) != 3 {
		t.Fatalf("expected 3 samples across reopen, got err=%v entry=%+v", err, rawReopen[skey])
	}

	// 8. Concurrent group-commit stress under -race (multiple writers + readers + AppendBatches).
	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(gid int) {
			defer wg.Done()
			nid := fmt.Sprintf("conc-node-%d", gid%6)
			for step := 0; step < 15; step++ {
				ts := t6.Add(time.Duration(step*2+gid+1) * time.Second)
				if err := reopened.AppendBatch(nid, []metrics.NetworkTestResult{makeTest(float64(10+step), ts)}, ts); err != nil {
					t.Errorf("concurrent AppendBatch(%s) failed: %v", nid, err)
				}
			}
		}(g)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for step := 0; step < 10; step++ {
			if _, err := reopened.QueryPublicRange(context.Background(), "conc-node-0", base, t6.Add(time.Minute)); err != nil {
				t.Errorf("concurrent QueryPublicRange failed: %v", err)
			}
		}
	}()
	wg.Wait()
}

func TestResourceStoreSeriesRefInvalidationReopenDeleteClear(t *testing.T) {
	dir := t.TempDir()
	store, err := OpenResourceStore(dir, 7)
	if err != nil {
		t.Fatalf("OpenResourceStore failed: %v", err)
	}

	base := time.Now().UTC().Truncate(resourceBucketInterval).Add(-time.Hour)
	makeStats := func(cpu, mem, rx, tx float64) metrics.NodeStats {
		return metrics.NodeStats{
			CPU:     metrics.CPUInfo{UsagePercent: cpu},
			Memory:  metrics.MemInfo{Total: 16 << 30, Used: 8 << 30, UsedPercent: mem},
			Network: metrics.NetworkIO{RxBytesPerSec: rx, TxBytesPerSec: tx},
		}
	}

	// 1. Batched FlushExpired across 6 nodes populates cached SeriesRefs.
	for i := 0; i < 6; i++ {
		id := fmt.Sprintf("rnode-%d", i)
		if err := store.Observe(id, makeStats(float64(10+i), float64(40+i), 1000, 500), base); err != nil {
			t.Fatalf("Observe(%s) failed: %v", id, err)
		}
	}
	if err := store.FlushExpired(base.Add(resourceBucketInterval)); err != nil {
		t.Fatalf("FlushExpired failed: %v", err)
	}
	store.mu.Lock()
	origRefs0 := store.seriesRefs["rnode-0"]
	for i, r := range origRefs0 {
		if r == 0 {
			store.mu.Unlock()
			t.Fatalf("expected non-zero cached resource SeriesRef[%d]", i)
		}
	}
	// 2. Corrupt cached refs for rnode-0 to test automatic stale-ref fallback in direct batch flush.
	store.seriesRefs["rnode-0"] = [4]storage.SeriesRef{88888881, 88888882, 88888883, 88888884}
	store.mu.Unlock()

	t2 := base.Add(resourceBucketInterval)
	for i := 0; i < 6; i++ {
		id := fmt.Sprintf("rnode-%d", i)
		if err := store.Observe(id, makeStats(float64(20+i), float64(50+i), 2000, 1000), t2); err != nil {
			t.Fatalf("Observe(%s, t2) failed: %v", id, err)
		}
	}
	if err := store.FlushExpired(t2.Add(resourceBucketInterval)); err != nil {
		t.Fatalf("FlushExpired(t2) after stale ref corruption failed: %v", err)
	}
	store.mu.Lock()
	repairedRefs0 := store.seriesRefs["rnode-0"]
	store.mu.Unlock()
	if repairedRefs0 != origRefs0 {
		t.Fatalf("expected repaired resource refs %v, got %v", origRefs0, repairedRefs0)
	}

	// 3. Explicitly verify storage.ErrNotFound fallback in appendResourceMetric.
	t3 := base.Add(2 * resourceBucketInterval)
	store.mu.Lock()
	mockApp := &errNotFoundOnRefAppender{Appender: store.db.Appender(context.Background())}
	gotRef, err := appendResourceMetric(mockApp, "rnode-0", 0, origRefs0[0], t3.UnixMilli(), 30.0)
	if err != nil {
		_ = mockApp.Rollback()
		store.mu.Unlock()
		t.Fatalf("appendResourceMetric ErrNotFound fallback failed: %v", err)
	}
	if err := mockApp.Commit(); err != nil {
		_ = mockApp.Rollback()
		store.mu.Unlock()
		t.Fatalf("mockApp.Commit failed: %v", err)
	}
	store.mu.Unlock()
	if mockApp.notFoundCalls != 1 || mockApp.relabelCalls != 1 || gotRef != origRefs0[0] {
		t.Fatalf("expected 1 ErrNotFound fallback + relabel returning %v, got nf=%d rl=%d ref=%v", origRefs0[0], mockApp.notFoundCalls, mockApp.relabelCalls, gotRef)
	}

	// 4. DeleteNode invalidates only rnode-0's cached refs.
	if err := store.DeleteNode("rnode-0"); err != nil {
		t.Fatalf("DeleteNode(rnode-0) failed: %v", err)
	}
	store.mu.Lock()
	_, hasR0 := store.seriesRefs["rnode-0"]
	_, hasR1 := store.seriesRefs["rnode-1"]
	store.mu.Unlock()
	if hasR0 || !hasR1 {
		t.Fatalf("expected DeleteNode to evict rnode-0 and keep rnode-1, got hasR0=%v hasR1=%v", hasR0, hasR1)
	}

	// 5. Clear invalidates all cached refs.
	if err := store.Clear(); err != nil {
		t.Fatalf("Clear failed: %v", err)
	}
	store.mu.Lock()
	refsAfterClear := len(store.seriesRefs)
	store.mu.Unlock()
	if refsAfterClear != 0 {
		t.Fatalf("expected Clear to empty resource seriesRefs, got %d", refsAfterClear)
	}

	// 6. Write fresh buckets, reopen, and verify continuity + fresh ref population.
	t4 := base.Add(4 * resourceBucketInterval)
	if err := store.Observe("rnode-1", makeStats(55, 65, 3000, 1500), t4); err != nil {
		t.Fatalf("Observe(t4) failed: %v", err)
	}
	if err := store.FlushExpired(t4.Add(resourceBucketInterval)); err != nil {
		t.Fatalf("FlushExpired(t4) failed: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}

	reopened, err := OpenResourceStore(dir, 7)
	if err != nil {
		t.Fatalf("reopen OpenResourceStore failed: %v", err)
	}
	defer reopened.Close()
	if len(reopened.seriesRefs) != 0 {
		t.Fatalf("expected empty seriesRefs on reopen, got %d", len(reopened.seriesRefs))
	}
	t5 := t4.Add(resourceBucketInterval)
	if err := reopened.Observe("rnode-1", makeStats(75, 85, 4000, 2000), t5); err != nil {
		t.Fatalf("Observe(t5) after reopen failed: %v", err)
	}
	if err := reopened.FlushExpired(t5.Add(resourceBucketInterval)); err != nil {
		t.Fatalf("FlushExpired(t5) after reopen failed: %v", err)
	}
	hist, err := reopened.QueryPublicRange(context.Background(), "rnode-1", t4.Add(-time.Minute), t5.Add(time.Minute))
	if err != nil || len(hist.Times) != 2 {
		t.Fatalf("expected 2 persisted resource buckets across reopen, got err=%v entry=%+v", err, hist)
	}
	if math.Abs(*hist.CPU[0]-55) > 1e-6 || math.Abs(*hist.CPU[1]-75) > 1e-6 {
		t.Fatalf("unexpected CPU values across reopen: %v, %v", *hist.CPU[0], *hist.CPU[1])
	}
}
