package history

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"cyber_monitor/internal/metrics"

	"github.com/prometheus/prometheus/model/labels"
	"github.com/prometheus/prometheus/storage"
)

func TestNilStoreReceivers(t *testing.T) {
	var ns *NetworkStore
	var os *OfflineStore
	var rs *ResourceStore
	if err := ns.Close(); err != nil {
		t.Fatalf("nil NetworkStore.Close() = %v, want nil", err)
	}
	if err := os.Close(); err != nil {
		t.Fatalf("nil OfflineStore.Close() = %v, want nil", err)
	}
	if err := rs.Close(); err != nil {
		t.Fatalf("nil ResourceStore.Close() = %v, want nil", err)
	}
	if err := ns.Clear(); !errors.Is(err, errNilNetworkStore) {
		t.Fatalf("nil NetworkStore.Clear() = %v, want errNilNetworkStore", err)
	}
	if err := ns.DeleteNode("n1"); !errors.Is(err, errNilNetworkStore) {
		t.Fatalf("nil NetworkStore.DeleteNode() = %v, want errNilNetworkStore", err)
	}
	if _, err := ns.HasNodeHistory("n1"); !errors.Is(err, errNilNetworkStore) {
		t.Fatalf("nil NetworkStore.HasNodeHistory() = %v, want errNilNetworkStore", err)
	}
	if err := os.Clear(); !errors.Is(err, errNilOfflineStore) {
		t.Fatalf("nil OfflineStore.Clear() = %v, want errNilOfflineStore", err)
	}
	if err := os.DeleteNode("n1"); !errors.Is(err, errNilOfflineStore) {
		t.Fatalf("nil OfflineStore.DeleteNode() = %v, want errNilOfflineStore", err)
	}
	if _, err := os.HasNodeHistory("n1"); !errors.Is(err, errNilOfflineStore) {
		t.Fatalf("nil OfflineStore.HasNodeHistory() = %v, want errNilOfflineStore", err)
	}
	if err := rs.Clear(); !errors.Is(err, errNilResourceStore) {
		t.Fatalf("nil ResourceStore.Clear() = %v, want errNilResourceStore", err)
	}
	if err := rs.DeleteNode("n1"); !errors.Is(err, errNilResourceStore) {
		t.Fatalf("nil ResourceStore.DeleteNode() = %v, want errNilResourceStore", err)
	}
	if _, err := rs.HasNodeHistory("n1"); !errors.Is(err, errNilResourceStore) {
		t.Fatalf("nil ResourceStore.HasNodeHistory() = %v, want errNilResourceStore", err)
	}
	if err := rs.FlushExpired(time.Now()); !errors.Is(err, errNilResourceStore) {
		t.Fatalf("nil ResourceStore.FlushExpired() = %v, want errNilResourceStore", err)
	}
	partial := &Manager{}
	if err := partial.Close(); err != nil {
		t.Fatalf("partial Manager.Close() = %v, want nil", err)
	}
	if err := partial.ClearNodes(); err != nil {
		t.Fatalf("partial Manager.ClearNodes() = %v, want nil", err)
	}
	if err := partial.DeleteNode("n1"); err != nil {
		t.Fatalf("partial Manager.DeleteNode() = %v, want nil", err)
	}
	if ok, _ := partial.HasNodeHistory("n1"); ok {
		t.Fatalf("partial Manager.HasNodeHistory() = true, want false")
	}
	// Verify empty-series + populated-series materialization (32-bit off[i] safety).
	acc := newResourceAccumulator(60_000)
	acc.cpu.observe(1700000100, 42)
	entry := buildResourceHistoryEntry(acc)
	if len(entry.Times) != 1 || entry.CPU[0] == nil || entry.Memory[0] != nil {
		t.Fatalf("unexpected sparse-column resource history entry: %+v", entry)
	}
}

func BenchmarkMetricSeriesDownsample20k(b *testing.B) {
	const (
		points  = 20160 // 7d @ 30s
		stepSec = 30
		baseSec = int64(1700000100)
		spanMs  = points * stepSec * 1000
	)
	bucketMs := resourceDownsampleBucketMillis(0, spanMs)
	times := make([]int64, 0, maxPointsPerSeries+4)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		s := newMetricSeries(bucketMs)
		for j := 0; j < points; j++ {
			s.observe(baseSec+int64(j)*stepSec, float64(j%100)+0.5)
		}
		times = times[:0]
		s.eachTime(func(ts int64) {
			times = append(times, ts)
		})
		vals := cloneHistorySeriesValues(s, times)
		if len(vals) == 0 || s.valueAt(times[0]) == nil {
			b.Fatal("unexpected empty downsampled series")
		}
	}
}

func BenchmarkMetricSeriesRaw20k(b *testing.B) {
	const (
		points  = 20160
		stepSec = 30
		baseSec = int64(1700000100)
	)
	times := make([]int64, 0, points)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		s := newMetricSeries(0)
		for j := 0; j < points; j++ {
			s.observe(baseSec+int64(j)*stepSec, float64(j%100)+0.5)
		}
		times = times[:0]
		s.eachTime(func(ts int64) {
			times = append(times, ts)
		})
		vals := cloneHistorySeriesValues(s, times)
		if len(vals) != points || vals[0] == nil {
			b.Fatalf("unexpected raw series len=%d", len(vals))
		}
	}
}

func BenchmarkBuildResourceHistoryEntry7d(b *testing.B) {
	const (
		points  = 20160 // 7d @ 30s
		stepSec = 30
		baseSec = int64(1700000100)
		spanMs  = points * stepSec * 1000
	)
	acc := newResourceAccumulator(resourceDownsampleBucketMillis(0, spanMs))
	for j := 0; j < points; j++ {
		ts := baseSec + int64(j)*stepSec
		v := float64(j%100) + 0.5
		acc.cpu.observe(ts, v)
		acc.memory.observe(ts, v*0.8)
		acc.rx.observe(ts, v*1024)
		acc.tx.observe(ts, v*512)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		entry := buildResourceHistoryEntry(acc)
		if len(entry.Times) == 0 || entry.CPU[0] == nil {
			b.Fatal("unexpected empty resource history entry")
		}
	}
}

func BenchmarkResourceAccumulatorBuild7d(b *testing.B) {
	const (
		points  = 20160 // 7d @ 30s
		stepSec = 30
		baseSec = int64(1700000100)
		spanMs  = points * stepSec * 1000
	)
	bucketMs := resourceDownsampleBucketMillis(0, spanMs)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		acc := newResourceAccumulator(bucketMs)
		for j := 0; j < points; j++ {
			ts := baseSec + int64(j)*stepSec
			v := float64(j%100) + 0.5
			acc.cpu.observe(ts, v)
			acc.memory.observe(ts, v*0.8)
			acc.rx.observe(ts, v*1024)
			acc.tx.observe(ts, v*512)
		}
		entry := buildResourceHistoryEntry(acc)
		if len(entry.Times) == 0 || entry.CPU[0] == nil {
			b.Fatal("unexpected empty resource history entry")
		}
	}
}

func BenchmarkResourceStoreQuery7d(b *testing.B) {
	store, err := OpenResourceStore(b.TempDir(), 7)
	if err != nil {
		b.Fatalf("OpenResourceStore failed: %v", err)
	}
	defer store.Close()

	const (
		points  = 20160 // 7d @ 30s
		stepSec = 30
	)
	to := time.Now().UTC().Truncate(time.Minute)
	from := to.Add(-time.Duration(points) * stepSec * time.Second)
	baseMs := from.UnixMilli()

	ctx := context.Background()
	app := store.db.Appender(ctx)
	lsets := [4]labels.Labels{
		labels.FromStrings(labels.MetricName, resourceCPUMetric, "node_id", "bench-node"),
		labels.FromStrings(labels.MetricName, resourceMemoryMetric, "node_id", "bench-node"),
		labels.FromStrings(labels.MetricName, resourceRxMetric, "node_id", "bench-node"),
		labels.FromStrings(labels.MetricName, resourceTxMetric, "node_id", "bench-node"),
	}
	var refs [4]storage.SeriesRef
	for j := 0; j < points; j++ {
		tsMs := baseMs + int64(j)*stepSec*1000
		v := float64(j%100) + 0.5
		vals := [4]float64{v, v * 0.8, v * 1024, v * 512}
		for m := 0; m < 4; m++ {
			ref, err := app.Append(refs[m], lsets[m], tsMs, vals[m])
			if err != nil {
				_ = app.Rollback()
				b.Fatalf("Append failed: %v", err)
			}
			refs[m] = ref
		}
	}
	if err := app.Commit(); err != nil {
		b.Fatalf("Commit failed: %v", err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		entry, err := store.QueryPublicRange(ctx, "bench-node", from, to)
		if err != nil {
			b.Fatalf("QueryPublicRange failed: %v", err)
		}
		if len(entry.Times) == 0 {
			b.Fatal("expected non-empty query result")
		}
	}
}

func BenchmarkNetworkStoreAppendBatch200Nodes(b *testing.B) {
	store, err := OpenNetworkStore(b.TempDir())
	if err != nil {
		b.Fatalf("OpenNetworkStore failed: %v", err)
	}
	defer store.Close()

	const (
		numNodes   = 200
		numTargets = 5
	)
	nodeIDs := make([]string, numNodes)
	batches := make([][]metrics.NetworkTestResult, numNodes)
	lats := make([]float64, numNodes*numTargets)
	base := time.Now().UTC().Truncate(time.Second).Add(-2 * time.Hour)

	for i := 0; i < numNodes; i++ {
		nodeIDs[i] = fmt.Sprintf("node-%03d", i)
		batch := make([]metrics.NetworkTestResult, numTargets)
		for j := 0; j < numTargets; j++ {
			idx := i*numTargets + j
			lats[idx] = 10.0 + float64((i+j)%50)
			kind, port := "icmp", 0
			if j%2 == 1 {
				kind, port = "tcp", 443
			}
			batch[j] = metrics.NetworkTestResult{
				Name:       fmt.Sprintf("Target-%02d", j),
				Type:       kind,
				Host:       fmt.Sprintf("198.51.100.%d", j+1),
				Port:       port,
				LatencyMs:  &lats[idx],
				PacketLoss: 0,
				Status:     "ok",
				CheckedAt:  base.Unix(),
			}
		}
		batches[i] = batch
		// Warm up series creation before steady-state benchmark.
		if err := store.AppendBatch(nodeIDs[i], batch, base); err != nil {
			b.Fatalf("warmup AppendBatch(%s) failed: %v", nodeIDs[i], err)
		}
	}

	b.ReportAllocs()
	b.ResetTimer()
	for iter := 0; iter < b.N; iter++ {
		ts := base.Add(time.Duration(iter+1) * time.Second)
		tsSec := ts.Unix()
		for i := 0; i < numNodes; i++ {
			batch := batches[i]
			for j := range batch {
				batch[j].CheckedAt = tsSec
			}
			if err := store.AppendBatch(nodeIDs[i], batch, ts); err != nil {
				b.Fatalf("AppendBatch(%s) failed: %v", nodeIDs[i], err)
			}
		}
	}
}

func BenchmarkNetworkStoreAppendBatches200Nodes(b *testing.B) {
	store, err := OpenNetworkStore(b.TempDir())
	if err != nil {
		b.Fatalf("OpenNetworkStore failed: %v", err)
	}
	defer store.Close()

	const (
		numNodes   = 200
		numTargets = 5
	)
	nodeBatches := make([]NetworkNodeBatch, numNodes)
	lats := make([]float64, numNodes*numTargets)
	base := time.Now().UTC().Truncate(time.Second).Add(-2 * time.Hour)

	for i := 0; i < numNodes; i++ {
		nodeID := fmt.Sprintf("node-%03d", i)
		batch := make([]metrics.NetworkTestResult, numTargets)
		for j := 0; j < numTargets; j++ {
			idx := i*numTargets + j
			lats[idx] = 10.0 + float64((i+j)%50)
			kind, port := "icmp", 0
			if j%2 == 1 {
				kind, port = "tcp", 443
			}
			batch[j] = metrics.NetworkTestResult{
				Name:       fmt.Sprintf("Target-%02d", j),
				Type:       kind,
				Host:       fmt.Sprintf("198.51.100.%d", j+1),
				Port:       port,
				LatencyMs:  &lats[idx],
				PacketLoss: 0,
				Status:     "ok",
				CheckedAt:  base.Unix(),
			}
		}
		nodeBatches[i] = NetworkNodeBatch{NodeID: nodeID, Tests: batch}
	}
	if err := store.AppendBatches(nodeBatches, base); err != nil {
		b.Fatalf("warmup AppendBatches failed: %v", err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for iter := 0; iter < b.N; iter++ {
		ts := base.Add(time.Duration(iter+1) * time.Second)
		tsSec := ts.Unix()
		for i := range nodeBatches {
			for j := range nodeBatches[i].Tests {
				nodeBatches[i].Tests[j].CheckedAt = tsSec
			}
		}
		if err := store.AppendBatches(nodeBatches, ts); err != nil {
			b.Fatalf("AppendBatches failed: %v", err)
		}
	}
}

func BenchmarkNetworkStoreAppendBatch200NodesConcurrent(b *testing.B) {
	store, err := OpenNetworkStore(b.TempDir())
	if err != nil {
		b.Fatalf("OpenNetworkStore failed: %v", err)
	}
	defer store.Close()

	const (
		numNodes   = 200
		numTargets = 5
	)
	nodeIDs := make([]string, numNodes)
	batches := make([][]metrics.NetworkTestResult, numNodes)
	lats := make([]float64, numNodes*numTargets)
	base := time.Now().UTC().Truncate(time.Second).Add(-2 * time.Hour)

	for i := 0; i < numNodes; i++ {
		nodeIDs[i] = fmt.Sprintf("node-%03d", i)
		batch := make([]metrics.NetworkTestResult, numTargets)
		for j := 0; j < numTargets; j++ {
			idx := i*numTargets + j
			lats[idx] = 10.0 + float64((i+j)%50)
			kind, port := "icmp", 0
			if j%2 == 1 {
				kind, port = "tcp", 443
			}
			batch[j] = metrics.NetworkTestResult{
				Name:       fmt.Sprintf("Target-%02d", j),
				Type:       kind,
				Host:       fmt.Sprintf("198.51.100.%d", j+1),
				Port:       port,
				LatencyMs:  &lats[idx],
				PacketLoss: 0,
				Status:     "ok",
				CheckedAt:  base.Unix(),
			}
		}
		batches[i] = batch
		if err := store.AppendBatch(nodeIDs[i], batch, base); err != nil {
			b.Fatalf("warmup AppendBatch(%s) failed: %v", nodeIDs[i], err)
		}
	}

	b.ReportAllocs()
	b.ResetTimer()
	for iter := 0; iter < b.N; iter++ {
		ts := base.Add(time.Duration(iter+1) * time.Second)
		tsSec := ts.Unix()
		for i := 0; i < numNodes; i++ {
			for j := range batches[i] {
				batches[i][j].CheckedAt = tsSec
			}
		}
		var wg sync.WaitGroup
		wg.Add(numNodes)
		for i := 0; i < numNodes; i++ {
			go func(idx int) {
				defer wg.Done()
				if err := store.AppendBatch(nodeIDs[idx], batches[idx], ts); err != nil {
					b.Errorf("AppendBatch(%s) failed: %v", nodeIDs[idx], err)
				}
			}(i)
		}
		wg.Wait()
	}
}

func BenchmarkResourceStoreFlushExpired200Nodes(b *testing.B) {
	store, err := OpenResourceStore(b.TempDir(), 7)
	if err != nil {
		b.Fatalf("OpenResourceStore failed: %v", err)
	}
	defer store.Close()

	const numNodes = 200
	nodeIDs := make([]string, numNodes)
	stats := make([]metrics.NodeStats, numNodes)
	for i := 0; i < numNodes; i++ {
		nodeIDs[i] = fmt.Sprintf("node-%03d", i)
		stats[i] = metrics.NodeStats{
			NodeID:  nodeIDs[i],
			CPU:     metrics.CPUInfo{UsagePercent: float64(15 + i%70)},
			Memory:  metrics.MemInfo{Total: 16 << 30, Used: 8 << 30, UsedPercent: float64(30 + i%50)},
			Network: metrics.NetworkIO{RxBytesPerSec: float64(1024 * (i + 1)), TxBytesPerSec: float64(512 * (i + 1))},
		}
	}
	base := time.Now().UTC().Truncate(resourceBucketInterval).Add(-24 * time.Hour)
	// Warm up series creation before steady-state benchmark.
	for i := 0; i < numNodes; i++ {
		if err := store.Observe(nodeIDs[i], stats[i], base); err != nil {
			b.Fatalf("warmup Observe(%s) failed: %v", nodeIDs[i], err)
		}
	}
	if err := store.FlushExpired(base.Add(resourceBucketInterval)); err != nil {
		b.Fatalf("warmup FlushExpired failed: %v", err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for iter := 0; iter < b.N; iter++ {
		b.StopTimer()
		t := base.Add(time.Duration(iter+1) * resourceBucketInterval)
		for i := 0; i < numNodes; i++ {
			if err := store.Observe(nodeIDs[i], stats[i], t); err != nil {
				b.Fatalf("Observe(%s) failed: %v", nodeIDs[i], err)
			}
		}
		flushAt := t.Add(resourceBucketInterval)
		b.StartTimer()
		if err := store.FlushExpired(flushAt); err != nil {
			b.Fatalf("FlushExpired failed: %v", err)
		}
	}
}
