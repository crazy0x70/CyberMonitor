package history

import (
	"context"
	"errors"
	"testing"
	"time"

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
