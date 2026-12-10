package history

import (
	"context"
	"math"
	"math/rand/v2"
	"reflect"
	"sync"
	"testing"
	"time"

	"cyber_monitor/internal/metrics"
)

func propFloatVal(v float64) *float64 { return &v }

func propAssertFiniteFloatPtrSlice(t *testing.T, label string, vals []*float64, wantLen int) {
	t.Helper()
	if len(vals) != wantLen {
		t.Fatalf("%s length=%d want=%d", label, len(vals), wantLen)
	}
	for i, p := range vals {
		if p != nil && (math.IsNaN(*p) || math.IsInf(*p, 0)) {
			t.Fatalf("%s[%d] non-finite: %v", label, i, *p)
		}
	}
}

func propAssertStrictlyIncreasing(t *testing.T, label string, times []int64) {
	t.Helper()
	for i := 1; i < len(times); i++ {
		if times[i] <= times[i-1] {
			t.Fatalf("%s times not strictly increasing at %d: %d <= %d", label, i, times[i], times[i-1])
		}
	}
}

func propNetworkEntriesEqual(a, b map[string]*NetworkHistoryEntry) bool {
	if len(a) != len(b) {
		return false
	}
	for k, ea := range a {
		eb, ok := b[k]
		if !ok || (ea == nil) != (eb == nil) {
			return false
		}
		if ea == nil {
			continue
		}
		if !reflect.DeepEqual(ea.Times, eb.Times) || ea.LastAt != eb.LastAt {
			return false
		}
		if !propFloatPtrSlicesClose(ea.Latency, eb.Latency) ||
			!propFloatPtrSlicesClose(ea.Loss, eb.Loss) ||
			!propFloatPtrSlicesClose(ea.Availability, eb.Availability) {
			return false
		}
	}
	return true
}

func propFloatPtrSlicesClose(a, b []*float64) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if (a[i] == nil) != (b[i] == nil) {
			return false
		}
		if a[i] != nil && math.Abs(*a[i]-*b[i]) > 1e-6 {
			return false
		}
	}
	return true
}

func propResourceEntriesEqual(a, b *ResourceHistoryEntry) bool {
	if (a == nil) != (b == nil) {
		return false
	}
	if a == nil {
		return true
	}
	return reflect.DeepEqual(a.Times, b.Times) &&
		propFloatPtrSlicesClose(a.CPU, b.CPU) &&
		propFloatPtrSlicesClose(a.Memory, b.Memory) &&
		propFloatPtrSlicesClose(a.RxBytesPerSec, b.RxBytesPerSec) &&
		propFloatPtrSlicesClose(a.TxBytesPerSec, b.TxBytesPerSec)
}

func TestPropNetworkStorePrewarmDedupAndRestart(t *testing.T) {
	dir := t.TempDir()
	store, err := OpenNetworkStore(dir)
	if err != nil {
		t.Fatalf("OpenNetworkStore: %v", err)
	}
	rng := rand.New(rand.NewPCG(0x17200001, 0x20261210))
	baseNow := time.Now().UTC().Truncate(time.Second)
	nodes := []string{"node-a", "node-b", "node-c"}
	targets := []struct {
		name, typ, host string
		port            int
	}{
		{"CF ICMP", "icmp", "1.1.1.1", 0},
		{"Google TCP", "tcp", "8.8.8.8", 443},
		{"DNS UDP", "tcp", "9.9.9.9", 53},
	}

	// Independent oracle tracking per (node, targetIdx, metricIdx) monotonic last timestamp.
	type key struct {
		node string
		ti   int
	}
	oracleMax := map[key][3]int64{}
	oracleTimes := map[key]map[int64]struct{}{}
	oracleLastLat := map[key]float64{}
	recordOracle := func(k key, ts int64, latPtr *float64) {
		m := oracleMax[k]
		if oracleTimes[k] == nil {
			oracleTimes[k] = map[int64]struct{}{}
		}
		if latPtr != nil && ts > m[0] {
			m[0] = ts
			oracleTimes[k][ts] = struct{}{}
			oracleLastLat[k] = *latPtr
		}
		if ts > m[1] {
			m[1] = ts
			oracleTimes[k][ts] = struct{}{}
		}
		if ts > m[2] {
			m[2] = ts
			oracleTimes[k][ts] = struct{}{}
		}
		oracleMax[k] = m
	}
	maxOf := func(m [3]int64) int64 { return max(m[0], max(m[1], m[2])) }

	// Phase 1: mix monotonic, duplicate, and stale timestamps across nodes/targets.
	curSec := baseNow.Add(-15 * time.Minute).Unix()
	for step := range 45 {
		for _, node := range nodes {
			var batch []metrics.NetworkTestResult
			for ti, tg := range targets {
				k := key{node, ti}
				curMax := maxOf(oracleMax[k])
				var ts int64
				switch rng.IntN(5) {
				case 0:
					// Duplicate of current max timestamp (must be deduped).
					ts = curMax
					if ts == 0 {
						ts = curSec
					}
				case 1:
					// Older timestamp (must be deduped once series exists).
					if curMax > 0 {
						ts = curMax - int64(1+rng.IntN(30))
					} else {
						ts = curSec
					}
				default:
					// Strictly advancing timestamp.
					ts = max(curSec, curMax) + int64(5+rng.IntN(10))
				}
				lat := math.Round((5+rng.Float64()*80)*100) / 100
				loss := float64(rng.IntN(3) * 10)
				status := "ok"
				var latPtr *float64 = &lat
				if step%11 == 0 && ti == 0 {
					// Timeout case with nil latency and 100% loss.
					status = "timeout"
					loss = 100
					latPtr = nil
				}
				batch = append(batch, metrics.NetworkTestResult{
					Name:       tg.name,
					Type:       tg.typ,
					Host:       tg.host,
					Port:       tg.port,
					LatencyMs:  latPtr,
					PacketLoss: loss,
					Status:     status,
					CheckedAt:  ts,
				})
				recordOracle(k, ts, latPtr)
			}
			if err := store.AppendBatch(node, batch, baseNow); err != nil {
				t.Fatalf("phase 1 AppendBatch(%s): %v", node, err)
			}
		}
		curSec += 12
	}

	if err := store.Close(); err != nil {
		t.Fatalf("Close before restart: %v", err)
	}

	// Phase 2: Cold reopen — pre-warm MUST restore latest timestamps across every metric series.
	reopened, err := OpenNetworkStore(dir)
	if err != nil {
		t.Fatalf("reopen OpenNetworkStore: %v", err)
	}
	defer func() { _ = reopened.Close() }()

	// Re-submit duplicate and stale timestamps (<= per-metric min maxTS) after restart: MUST be ignored.
	for _, node := range nodes {
		var staleBatch []metrics.NetworkTestResult
		for ti, tg := range targets {
			k := key{node, ti}
			m := oracleMax[k]
			minAll := min(m[0], min(m[1], m[2]))
			staleBatch = append(staleBatch,
				metrics.NetworkTestResult{
					Name: tg.name, Type: tg.typ, Host: tg.host, Port: tg.port,
					LatencyMs: propFloatVal(999.0), PacketLoss: 50, Status: "ok", CheckedAt: minAll,
				},
				metrics.NetworkTestResult{
					Name: tg.name, Type: tg.typ, Host: tg.host, Port: tg.port,
					LatencyMs: propFloatVal(888.0), PacketLoss: 50, Status: "ok", CheckedAt: minAll - 5,
				},
			)
		}
		if err := reopened.AppendBatch(node, staleBatch, baseNow); err != nil {
			t.Fatalf("post-restart stale AppendBatch(%s): %v", node, err)
		}
	}

	// Now submit one strictly newer sample per series after restart: MUST be accepted.
	for _, node := range nodes {
		var freshBatch []metrics.NetworkTestResult
		for ti, tg := range targets {
			k := key{node, ti}
			nextTS := maxOf(oracleMax[k]) + 10
			lat := 42.5
			freshBatch = append(freshBatch, metrics.NetworkTestResult{
				Name: tg.name, Type: tg.typ, Host: tg.host, Port: tg.port,
				LatencyMs: &lat, PacketLoss: 0, Status: "ok", CheckedAt: nextTS,
			})
			recordOracle(k, nextTS, &lat)
		}
		if err := reopened.AppendBatch(node, freshBatch, baseNow); err != nil {
			t.Fatalf("post-restart fresh AppendBatch(%s): %v", node, err)
		}
	}

	from := baseNow.Add(-30 * time.Minute)
	to := baseNow.Add(15 * time.Minute)
	for _, node := range nodes {
		got, err := reopened.QueryRangeRaw(context.Background(), node, from, to)
		if err != nil {
			t.Fatalf("QueryRangeRaw(%s): %v", node, err)
		}
		if len(got) != len(targets) {
			t.Fatalf("node %s series count=%d want=%d", node, len(got), len(targets))
		}
		for ti, tg := range targets {
			k := key{node, ti}
			seriesKey := BuildNetworkTestKey(metrics.NetworkTestResult{Name: tg.name, Type: tg.typ, Host: tg.host, Port: tg.port})
			entry := got[seriesKey]
			if entry == nil {
				t.Fatalf("missing series %q for node %s", seriesKey, node)
			}
			propAssertStrictlyIncreasing(t, seriesKey, entry.Times)
			if len(entry.Times) != len(oracleTimes[k]) {
				t.Fatalf("node=%s series=%s sample count=%d want=%d (dedup/prewarm drift)", node, seriesKey, len(entry.Times), len(oracleTimes[k]))
			}
			if entry.LastAt != maxOf(oracleMax[k]) {
				t.Fatalf("node=%s series=%s LastAt=%d want=%d", node, seriesKey, entry.LastAt, maxOf(oracleMax[k]))
			}
			lastLat := entry.Latency[len(entry.Latency)-1]
			if lastLat == nil || math.Abs(*lastLat-oracleLastLat[k]) > 1e-6 {
				t.Fatalf("node=%s series=%s last latency=%v want=%v", node, seriesKey, lastLat, oracleLastLat[k])
			}
		}
	}
}

func TestPropHistorySeriesRefBatchAndInvalidationParity(t *testing.T) {
	t.Run("network_batched_vs_unbatched_and_delete_recovery", func(t *testing.T) {
		seqStore, err := OpenNetworkStore(t.TempDir())
		if err != nil {
			t.Fatalf("open seqStore: %v", err)
		}
		defer func() { _ = seqStore.Close() }()

		batchStore, err := OpenNetworkStore(t.TempDir())
		if err != nil {
			t.Fatalf("open batchStore: %v", err)
		}
		defer func() { _ = batchStore.Close() }()

		rng := rand.New(rand.NewPCG(0x17290001, 0x20261210))
		base := time.Now().UTC().Truncate(time.Second).Add(-20 * time.Minute)
		nodes := []string{"n1", "n2", "n3", "n4"}

		for round := range 15 {
			ts := base.Add(time.Duration(round*15) * time.Second)
			var batches []NetworkNodeBatch
			for _, nid := range nodes {
				tests := []metrics.NetworkTestResult{
					{Name: "Ping", Type: "icmp", Host: "1.1.1.1", LatencyMs: propFloatVal(10 + rng.Float64()*30), PacketLoss: 0, Status: "ok", CheckedAt: ts.Unix()},
					{Name: "TCP", Type: "tcp", Host: "8.8.8.8", Port: 443, LatencyMs: propFloatVal(20 + rng.Float64()*50), PacketLoss: float64(rng.IntN(2) * 10), Status: "ok", CheckedAt: ts.Unix()},
				}
				batches = append(batches, NetworkNodeBatch{NodeID: nid, Tests: tests})
				if err := seqStore.AppendBatch(nid, tests, ts); err != nil {
					t.Fatalf("seq AppendBatch round %d: %v", round, err)
				}
			}
			// Alternate AppendBatches and concurrent AppendBatch (group-commit path).
			if round%2 == 0 {
				if err := batchStore.AppendBatches(batches, ts); err != nil {
					t.Fatalf("batch AppendBatches round %d: %v", round, err)
				}
			} else {
				var wg sync.WaitGroup
				errCh := make(chan error, len(batches))
				for _, b := range batches {
					wg.Add(1)
					go func(nb NetworkNodeBatch) {
						defer wg.Done()
						if err := batchStore.AppendBatch(nb.NodeID, nb.Tests, ts); err != nil {
							errCh <- err
						}
					}(b)
				}
				wg.Wait()
				close(errCh)
				for err := range errCh {
					t.Fatalf("concurrent AppendBatch round %d: %v", round, err)
				}
			}

			// Mid-stream SeriesRef cache invalidation via DeleteNode followed by re-append.
			if round == 6 {
				if err := seqStore.DeleteNode("n2"); err != nil {
					t.Fatalf("seq DeleteNode: %v", err)
				}
				if err := batchStore.DeleteNode("n2"); err != nil {
					t.Fatalf("batch DeleteNode: %v", err)
				}
			}
		}

		from := base.Add(-time.Minute)
		to := base.Add(30 * time.Minute)
		for _, nid := range nodes {
			rawSeq, err := seqStore.QueryRangeRaw(context.Background(), nid, from, to)
			if err != nil {
				t.Fatalf("seq QueryRangeRaw(%s): %v", nid, err)
			}
			rawBatch, err := batchStore.QueryRangeRaw(context.Background(), nid, from, to)
			if err != nil {
				t.Fatalf("batch QueryRangeRaw(%s): %v", nid, err)
			}
			if !propNetworkEntriesEqual(rawSeq, rawBatch) {
				t.Fatalf("NetworkStore raw parity mismatch for node %s", nid)
			}
			pubSeq, err := seqStore.QueryPublicRange(context.Background(), nid, from, to)
			if err != nil {
				t.Fatalf("seq QueryPublicRange(%s): %v", nid, err)
			}
			pubBatch, err := batchStore.QueryPublicRange(context.Background(), nid, from, to)
			if err != nil {
				t.Fatalf("batch QueryPublicRange(%s): %v", nid, err)
			}
			if !propNetworkEntriesEqual(pubSeq, pubBatch) {
				t.Fatalf("NetworkStore public parity mismatch for node %s", nid)
			}
		}
	})

	t.Run("resource_batched_vs_unbatched_and_invalidation_recovery", func(t *testing.T) {
		seqStore, err := OpenResourceStore(t.TempDir(), 7)
		if err != nil {
			t.Fatalf("open seq ResourceStore: %v", err)
		}
		defer func() { _ = seqStore.Close() }()

		batchStore, err := OpenResourceStore(t.TempDir(), 7)
		if err != nil {
			t.Fatalf("open batch ResourceStore: %v", err)
		}
		defer func() { _ = batchStore.Close() }()

		rng := rand.New(rand.NewPCG(0x17290002, 0x20261210))
		base := time.Now().UTC().Truncate(resourceBucketInterval).Add(-15 * time.Minute)
		nodes := []string{"r1", "r2", "r3", "r4"}

		for bucketIdx := range 10 {
			bTime := base.Add(time.Duration(bucketIdx) * resourceBucketInterval)
			for sub := range 2 {
				now := bTime.Add(time.Duration(sub*10) * time.Second)
				for _, nid := range nodes {
					st := metrics.NodeStats{
						NodeID:  nid,
						CPU:     metrics.CPUInfo{UsagePercent: math.Round(rng.Float64()*1000) / 10},
						Memory:  metrics.MemInfo{UsedPercent: math.Round(rng.Float64()*1000) / 10},
						Network: metrics.NetworkIO{RxBytesPerSec: math.Round(rng.Float64() * 1e6), TxBytesPerSec: math.Round(rng.Float64() * 1e6)},
					}
					if err := seqStore.Observe(nid, st, now); err != nil {
						t.Fatalf("seq Observe: %v", err)
					}
					if err := batchStore.Observe(nid, st, now); err != nil {
						t.Fatalf("batch Observe: %v", err)
					}
				}
			}
			// seqStore flushes every single bucket immediately; batchStore lets multiple buckets flush together via FlushExpired.
			if err := seqStore.FlushExpired(bTime.Add(resourceBucketInterval)); err != nil {
				t.Fatalf("seq FlushExpired: %v", err)
			}
			if bucketIdx%3 == 2 {
				if err := batchStore.FlushExpired(bTime.Add(resourceBucketInterval)); err != nil {
					t.Fatalf("batch FlushExpired: %v", err)
				}
			}
			// Exercise SeriesRef invalidation on DeleteNode + subsequent re-observation.
			if bucketIdx == 4 {
				if err := seqStore.FlushExpired(bTime.Add(resourceBucketInterval)); err != nil {
					t.Fatalf("seq FlushExpired pre-delete: %v", err)
				}
				if err := batchStore.FlushExpired(bTime.Add(resourceBucketInterval)); err != nil {
					t.Fatalf("batch FlushExpired pre-delete: %v", err)
				}
				if err := seqStore.DeleteNode("r2"); err != nil {
					t.Fatalf("seq DeleteNode: %v", err)
				}
				if err := batchStore.DeleteNode("r2"); err != nil {
					t.Fatalf("batch DeleteNode: %v", err)
				}
			}
		}
		finalFlush := base.Add(11 * resourceBucketInterval)
		if err := seqStore.FlushExpired(finalFlush); err != nil {
			t.Fatalf("seq final FlushExpired: %v", err)
		}
		if err := batchStore.FlushExpired(finalFlush); err != nil {
			t.Fatalf("batch final FlushExpired: %v", err)
		}

		from := base.Add(-time.Minute)
		to := finalFlush.Add(time.Minute)
		for _, nid := range nodes {
			gotSeq, err := seqStore.QueryPublicRange(context.Background(), nid, from, to)
			if err != nil {
				t.Fatalf("seq QueryPublicRange(%s): %v", nid, err)
			}
			gotBatch, err := batchStore.QueryPublicRange(context.Background(), nid, from, to)
			if err != nil {
				t.Fatalf("batch QueryPublicRange(%s): %v", nid, err)
			}
			if !propResourceEntriesEqual(gotSeq, gotBatch) {
				t.Fatalf("ResourceStore parity mismatch for node %s:\nseq=%+v\nbatch=%+v", nid, gotSeq, gotBatch)
			}
			stSeq, err := seqStore.QueryResourceStats(context.Background(), nid, from, to)
			if err != nil {
				t.Fatalf("seq QueryResourceStats(%s): %v", nid, err)
			}
			stBatch, err := batchStore.QueryResourceStats(context.Background(), nid, from, to)
			if err != nil {
				t.Fatalf("batch QueryResourceStats(%s): %v", nid, err)
			}
			if stSeq.CPU.Count != stBatch.CPU.Count || math.Abs(stSeq.CPU.Avg()-stBatch.CPU.Avg()) > 1e-6 ||
				stSeq.Memory.Count != stBatch.Memory.Count || math.Abs(stSeq.Memory.Avg()-stBatch.Memory.Avg()) > 1e-6 {
				t.Fatalf("ResourceStore stats parity mismatch for node %s: seq=%+v batch=%+v", nid, stSeq, stBatch)
			}
		}
	})
}

func TestPropHistoryQueryBoundsAndDownsampling(t *testing.T) {
	netStore, err := OpenNetworkStore(t.TempDir())
	if err != nil {
		t.Fatalf("OpenNetworkStore: %v", err)
	}
	defer func() { _ = netStore.Close() }()

	resStore, err := OpenResourceStore(t.TempDir(), 7)
	if err != nil {
		t.Fatalf("OpenResourceStore: %v", err)
	}
	defer func() { _ = resStore.Close() }()

	now := time.Now().UTC().Truncate(time.Second)
	rng := rand.New(rand.NewPCG(0x600d0001, 0x20261210))

	// Populate dense multi-hour points (including NaN/Inf inputs that must never leak to queries).
	start := now.Add(-6 * time.Hour).Truncate(resourceBucketInterval)
	for i := range 120 {
		ts := start.Add(time.Duration(i*180) * time.Second)
		lat := 5 + rng.Float64()*100
		loss := rng.Float64() * 10
		if i%17 == 0 {
			lat = math.NaN()
		}
		if err := netStore.AppendBatch("node-q", []metrics.NetworkTestResult{{
			Name: "Edge", Type: "icmp", Host: "1.1.1.1", LatencyMs: &lat, PacketLoss: loss, Status: "ok", CheckedAt: ts.Unix(),
		}}, now); err != nil {
			t.Fatalf("AppendBatch i=%d: %v", i, err)
		}
		cpu := rng.Float64() * 100
		if i%19 == 0 {
			cpu = math.Inf(1)
		}
		if err := resStore.Observe("node-q", metrics.NodeStats{
			NodeID:  "node-q",
			CPU:     metrics.CPUInfo{UsagePercent: cpu},
			Memory:  metrics.MemInfo{UsedPercent: rng.Float64() * 100},
			Network: metrics.NetworkIO{RxBytesPerSec: rng.Float64() * 1e5, TxBytesPerSec: rng.Float64() * 1e5},
		}, ts); err != nil {
			t.Fatalf("Observe i=%d: %v", i, err)
		}
	}
	if err := resStore.FlushExpired(now.Add(time.Minute)); err != nil {
		t.Fatalf("FlushExpired: %v", err)
	}

	// Probe wide range of edge and randomized query windows.
	windows := [][2]time.Time{
		{now, now},                                // empty zero-width
		{now, now.Add(-time.Hour)},                // inverted from > to
		{now.Add(-time.Minute), now},              // narrow window
		{now.Add(-2 * time.Hour), now},            // medium window
		{now.Add(-24 * time.Hour), now},           // downsampled 24h window
		{now.Add(-7 * 24 * time.Hour), now},       // downsampled 7d window
		{now.Add(-30 * 24 * time.Hour), now},      // beyond retention cutoff
		{time.Unix(0, 0), time.Unix(0, 0)},        // epoch zero
		{now.Add(time.Hour), now.Add(2 * time.Hour)}, // future window
	}
	for range 30 {
		offA := time.Duration(rng.IntN(10*3600)) * time.Second
		offB := time.Duration(rng.IntN(10*3600)) * time.Second
		windows = append(windows, [2]time.Time{now.Add(-offA), now.Add(-offB)})
	}

	for wi, w := range windows {
		from, to := w[0], w[1]
		// NetworkStore raw + public + overview
		rawMap, err := netStore.QueryRangeRaw(context.Background(), "node-q", from, to)
		if err != nil {
			t.Fatalf("win %d QueryRangeRaw: %v", wi, err)
		}
		for k, e := range rawMap {
			propAssertStrictlyIncreasing(t, "raw/"+k, e.Times)
			propAssertFiniteFloatPtrSlice(t, "raw.lat/"+k, e.Latency, len(e.Times))
			propAssertFiniteFloatPtrSlice(t, "raw.loss/"+k, e.Loss, len(e.Times))
			propAssertFiniteFloatPtrSlice(t, "raw.avail/"+k, e.Availability, len(e.Times))
			for _, ts := range e.Times {
				if ts < from.Unix() || ts > to.Unix() {
					t.Fatalf("win %d raw timestamp %d out of [%d, %d]", wi, ts, from.Unix(), to.Unix())
				}
			}
		}

		pubMap, err := netStore.QueryPublicRange(context.Background(), "node-q", from, to)
		if err != nil {
			t.Fatalf("win %d QueryPublicRange: %v", wi, err)
		}
		bucketSec := downsampleBucketMillis(from.UnixMilli(), to.UnixMilli()) / 1000
		for k, e := range pubMap {
			propAssertStrictlyIncreasing(t, "pub/"+k, e.Times)
			propAssertFiniteFloatPtrSlice(t, "pub.lat/"+k, e.Latency, len(e.Times))
			propAssertFiniteFloatPtrSlice(t, "pub.loss/"+k, e.Loss, len(e.Times))
			if bucketSec > 0 && len(e.Times) > maxPointsPerSeries+2 {
				t.Fatalf("win %d public downsampled len=%d exceeds bound %d", wi, len(e.Times), maxPointsPerSeries+2)
			}
			minAllowed := from.Unix() - bucketSec
			for _, ts := range e.Times {
				if ts < minAllowed || ts > to.Unix() {
					t.Fatalf("win %d public timestamp %d out of [%d, %d]", wi, ts, minAllowed, to.Unix())
				}
			}
		}

		ovMap, err := netStore.QueryOverviewStats(context.Background(), "node-q", from, to)
		if err != nil {
			t.Fatalf("win %d QueryOverviewStats: %v", wi, err)
		}
		for k, st := range ovMap {
			if math.IsNaN(st.LatencySum) || math.IsInf(st.LatencySum, 0) || math.IsNaN(st.LossSum) || math.IsInf(st.LossSum, 0) {
				t.Fatalf("win %d overview %s non-finite sums: %+v", wi, k, st)
			}
			if st.AvailOK > st.AvailSamples {
				t.Fatalf("win %d overview %s AvailOK=%d > AvailSamples=%d", wi, k, st.AvailOK, st.AvailSamples)
			}
		}

		// ResourceStore public + stats
		resEntry, err := resStore.QueryPublicRange(context.Background(), "node-q", from, to)
		if err != nil {
			t.Fatalf("win %d ResourceStore QueryPublicRange: %v", wi, err)
		}
		propAssertStrictlyIncreasing(t, "res", resEntry.Times)
		propAssertFiniteFloatPtrSlice(t, "res.cpu", resEntry.CPU, len(resEntry.Times))
		propAssertFiniteFloatPtrSlice(t, "res.mem", resEntry.Memory, len(resEntry.Times))
		propAssertFiniteFloatPtrSlice(t, "res.rx", resEntry.RxBytesPerSec, len(resEntry.Times))
		propAssertFiniteFloatPtrSlice(t, "res.tx", resEntry.TxBytesPerSec, len(resEntry.Times))
		resBucketSec := resourceDownsampleBucketMillis(from.UnixMilli(), to.UnixMilli()) / 1000
		if resBucketSec > 0 && len(resEntry.Times) > maxPointsPerSeries+2 {
			t.Fatalf("win %d resource downsampled len=%d exceeds bound %d", wi, len(resEntry.Times), maxPointsPerSeries+2)
		}
		resMinAllowed := from.Unix() - resBucketSec
		for _, ts := range resEntry.Times {
			if ts < resMinAllowed || ts > to.Unix() {
				t.Fatalf("win %d resource timestamp %d out of [%d, %d]", wi, ts, resMinAllowed, to.Unix())
			}
		}
		resStats, err := resStore.QueryResourceStats(context.Background(), "node-q", from, to)
		if err != nil {
			t.Fatalf("win %d QueryResourceStats: %v", wi, err)
		}
		for _, ss := range []ResourceSeriesStats{resStats.CPU, resStats.Memory, resStats.Rx, resStats.Tx} {
			avg := ss.Avg()
			if math.IsNaN(avg) || math.IsInf(avg, 0) || math.IsNaN(ss.Max) || math.IsInf(ss.Max, 0) {
				t.Fatalf("win %d non-finite resource stats: %+v", wi, ss)
			}
		}
	}

	// Edge node IDs must never panic.
	for _, badID := range []string{"", "   ", "../bad", "missing-node"} {
		if _, err := netStore.QueryPublicRange(context.Background(), badID, now.Add(-time.Hour), now); err != nil {
			t.Fatalf("netStore.QueryPublicRange(%q) unexpected error: %v", badID, err)
		}
		if _, err := resStore.QueryPublicRange(context.Background(), badID, now.Add(-time.Hour), now); err != nil {
			t.Fatalf("resStore.QueryPublicRange(%q) unexpected error: %v", badID, err)
		}
	}
}
