package server

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"cyber_monitor/internal/metrics"
	"cyber_monitor/internal/server/history"
)

func assertOverviewConservation(t *testing.T, targets []ProbeTargetOverview, nodes []ProbeNodeOverview) {
	t.Helper()
	var targetNodeSum, targetSampleSum, nodeTargetSum, nodeSampleSum int
	for _, tg := range targets {
		targetNodeSum += tg.Nodes
		targetSampleSum += tg.Samples
	}
	for _, nd := range nodes {
		nodeTargetSum += nd.Targets
		nodeSampleSum += nd.Samples
	}
	if targetNodeSum != nodeTargetSum {
		t.Fatalf("target/node count mismatch: sum(targets.Nodes)=%d != sum(nodes.Targets)=%d (targets=%+v nodes=%+v)", targetNodeSum, nodeTargetSum, targets, nodes)
	}
	if targetSampleSum != nodeSampleSum {
		t.Fatalf("sample total mismatch: sum(targets.Samples)=%d != sum(nodes.Samples)=%d (targets=%+v nodes=%+v)", targetSampleSum, nodeSampleSum, targets, nodes)
	}
}

func TestProbesOverviewNodeAndTargetConsistency(t *testing.T) {
	t.Run("non_catalog_agent_local_probes_counted_in_both_targets_and_nodes", func(t *testing.T) {
		hm, err := history.OpenManager(t.TempDir(), 7)
		if err != nil {
			t.Fatalf("OpenManager failed: %v", err)
		}
		defer hm.Close()

		store := newTestStore(t)
		store.historyManager = hm
		if _, _, err := store.updateNodeStats(metrics.NodeStats{NodeID: "node-local", Hostname: "local-host"}); err != nil {
			t.Fatalf("updateNodeStats failed: %v", err)
		}

		// Empty TestCatalog: agent ran local -net-tests (9 ok + 1 timeout = 90% availability).
		base := time.Now().UTC().Add(-10 * time.Minute)
		lat := 15.0
		for i := 0; i < 10; i++ {
			ts := base.Add(time.Duration(i*5) * time.Second)
			res := metrics.NetworkTestResult{
				Name:      "Local CF",
				Type:      "tcp",
				Host:      "1.1.1.1",
				Port:      443,
				Status:    "ok",
				LatencyMs: &lat,
				CheckedAt: ts.Unix(),
			}
			if i == 9 {
				res.Status = "timeout"
				res.LatencyMs = nil
				res.PacketLoss = 100
			}
			if err := hm.AppendNetworkBatch("node-local", []metrics.NetworkTestResult{res}, ts); err != nil {
				t.Fatalf("AppendNetworkBatch failed: %v", err)
			}
		}

		handler := handleAdminProbesOverview(store, make(chan struct{}, 2))
		rec := httptest.NewRecorder()
		handler(rec, httptest.NewRequest(http.MethodGet, "/api/v1/admin/probes/overview?range=1h", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
		}
		var resp ProbesOverviewResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("unmarshal failed: %v", err)
		}

		assertOverviewConservation(t, resp.Targets, resp.Nodes)
		if len(resp.Targets) != 1 || resp.Targets[0].Nodes != 1 || resp.Targets[0].Samples != 10 {
			t.Fatalf("unexpected targets: %+v", resp.Targets)
		}
		if len(resp.Nodes) != 1 || resp.Nodes[0].NodeID != "node-local" || resp.Nodes[0].Targets != 1 || resp.Nodes[0].Samples != 10 || math.Abs(resp.Nodes[0].AvailabilityPct-90.0) > 0.01 {
			t.Fatalf("expected node-local targets=1 samples=10 avail=90%%, got %+v", resp.Nodes)
		}
	})

	t.Run("mixed_catalog_and_removed_catalog_probes_match_totals", func(t *testing.T) {
		keyCF := history.BuildNetworkTestKey(metrics.NetworkTestResult{Name: "cf-raw", Type: "icmp", Host: "1.1.1.1"})
		keyRemoved := history.BuildNetworkTestKey(metrics.NetworkTestResult{Name: "Removed Google", Type: "icmp", Host: "8.8.8.8"})

		nodeStats := map[string]map[string]*history.NetworkOverviewStats{
			"node-1": {
				keyCF:      {AvailSamples: 10, AvailOK: 10, LatencyCount: 10, LatencySum: 100, Latencies: []float64{10}},
				keyRemoved: {AvailSamples: 10, AvailOK: 5, LatencyCount: 5, LatencySum: 100, Latencies: []float64{20}},
			},
			"node-2": {
				keyRemoved: {AvailSamples: 4, AvailOK: 4, LatencyCount: 4, LatencySum: 80, Latencies: []float64{20}},
			},
		}
		catalog := []TestCatalogItem{
			{ID: "t1", Name: "Cloudflare DNS", Type: "icmp", Host: "1.1.1.1"},
		}

		targets, nodes := sfAggregateProbeOverview(nodeStats, catalog, true)
		assertOverviewConservation(t, targets, nodes)

		if len(targets) != 2 {
			t.Fatalf("expected 2 targets, got %+v", targets)
		}
		if targets[0].Host != "1.1.1.1" || targets[0].Name != "Cloudflare DNS" || targets[0].Nodes != 1 || targets[0].Samples != 10 {
			t.Fatalf("unexpected catalog target[0]: %+v", targets[0])
		}
		if targets[1].Host != "8.8.8.8" || targets[1].Nodes != 2 || targets[1].Samples != 14 {
			t.Fatalf("unexpected removed-catalog target[1]: %+v", targets[1])
		}
		if len(nodes) != 2 {
			t.Fatalf("expected 2 node rows, got %+v", nodes)
		}
		if nodes[0].NodeID != "node-1" || nodes[0].Targets != 2 || nodes[0].Samples != 20 || math.Abs(nodes[0].AvailabilityPct-75.0) > 0.01 {
			t.Fatalf("unexpected node-1 overview: %+v", nodes[0])
		}
		if nodes[1].NodeID != "node-2" || nodes[1].Targets != 1 || nodes[1].Samples != 4 || math.Abs(nodes[1].AvailabilityPct-100.0) > 0.01 {
			t.Fatalf("unexpected node-2 overview: %+v", nodes[1])
		}
	})

	t.Run("renamed_series_same_canonical_target_deduplicated_consistently", func(t *testing.T) {
		keyOld := history.BuildNetworkTestKey(metrics.NetworkTestResult{Name: "OldCF", Type: "icmp", Host: "1.1.1.1"})
		keyNew := history.BuildNetworkTestKey(metrics.NetworkTestResult{Name: "NewCF", Type: "icmp", Host: "1.1.1.1"})

		nodeStats := map[string]map[string]*history.NetworkOverviewStats{
			"node-1": {
				keyOld: {AvailSamples: 5, AvailOK: 5, LatencyCount: 5, LatencySum: 50, Latencies: []float64{10}},
				keyNew: {AvailSamples: 5, AvailOK: 5, LatencyCount: 5, LatencySum: 50, Latencies: []float64{10}},
			},
		}
		targets, nodes := sfAggregateProbeOverview(nodeStats, nil, true)
		assertOverviewConservation(t, targets, nodes)
		if len(targets) != 1 || targets[0].Nodes != 1 || targets[0].Samples != 10 {
			t.Fatalf("expected deduplicated target with 10 samples, got %+v", targets)
		}
		if len(nodes) != 1 || nodes[0].Targets != 1 || nodes[0].Samples != 10 {
			t.Fatalf("expected deduplicated node with 1 target & 10 samples, got %+v", nodes)
		}
	})

	t.Run("hostless_distinct_names_counted_consistently", func(t *testing.T) {
		keyA := history.BuildNetworkTestKey(metrics.NetworkTestResult{Name: "Custom Alpha", Type: "icmp", Host: ""})
		keyB := history.BuildNetworkTestKey(metrics.NetworkTestResult{Name: "Custom Beta", Type: "icmp", Host: ""})

		nodeStats := map[string]map[string]*history.NetworkOverviewStats{
			"node-1": {
				keyA: {AvailSamples: 3, AvailOK: 3, LatencyCount: 3, LatencySum: 30, Latencies: []float64{10}},
				keyB: {AvailSamples: 2, AvailOK: 1, LatencyCount: 1, LatencySum: 20, Latencies: []float64{20}},
			},
		}
		targets, nodes := sfAggregateProbeOverview(nodeStats, nil, true)
		assertOverviewConservation(t, targets, nodes)
		if len(targets) != 2 || len(nodes) != 1 || nodes[0].Targets != 2 || nodes[0].Samples != 5 {
			t.Fatalf("expected 2 hostless targets & node targets=2 samples=5, got targets=%+v nodes=%+v", targets, nodes)
		}
	})

	t.Run("empty_zero_sample_series_ignored_consistently", func(t *testing.T) {
		keyEmpty := history.BuildNetworkTestKey(metrics.NetworkTestResult{Name: "Empty", Type: "icmp", Host: "1.1.1.1"})
		nodeStats := map[string]map[string]*history.NetworkOverviewStats{
			"node-1": {
				keyEmpty: {},
			},
		}
		targets, nodes := sfAggregateProbeOverview(nodeStats, nil, true)
		assertOverviewConservation(t, targets, nodes)
		if len(targets) != 0 || len(nodes) != 1 || nodes[0].Targets != 0 || nodes[0].Samples != 0 {
			t.Fatalf("expected 0 targets & 0 node samples, got targets=%+v nodes=%+v", targets, nodes)
		}
	})
}

func exactSortedP95(vals []float64) float64 {
	cp := slices.Clone(vals)
	slices.Sort(cp)
	idx := max(1, min(len(cp), int(math.Ceil(0.95*float64(len(cp))-1e-9)))) - 1
	return cp[idx]
}

func TestLatencyHistogramAccuracyAndEdgeCases(t *testing.T) {
	t.Run("empty_zero_and_single_constant_exact", func(t *testing.T) {
		var h sfLatencyHistogram
		if _, ok := h.quantile(0.95); ok {
			t.Fatalf("expected empty histogram quantile to return ok=false")
		}

		// Pure zeros (including -0.0).
		negZero := math.Copysign(0, -1)
		h.addWeighted([]float64{0, negZero, 0, 0}, 4)
		if got, ok := h.quantile(0.95); !ok || got != 0 {
			t.Fatalf("expected exact 0.0 for all-zero latencies, got (%v, %v)", got, ok)
		}

		// Exact constant / single sample across sub-ms, normal, and multi-second ranges.
		for _, v := range []float64{0.0005, 0.05, 0.5, 12.5, 123.456, 3500.25, 120000.0} {
			h.reset()
			h.addWeighted([]float64{v}, 1)
			if got, ok := h.quantile(0.95); !ok || got != v {
				t.Fatalf("single value %v: expected exact %v, got (%v, %v)", v, v, got, ok)
			}
			h.reset()
			h.addWeighted([]float64{v, v, v, v}, 4)
			if got, ok := h.quantile(0.95); !ok || got != v {
				t.Fatalf("constant value %v: expected exact %v, got (%v, %v)", v, v, got, ok)
			}
		}
	})

	t.Run("mixed_zero_subms_multisecond_and_invalid_ignored", func(t *testing.T) {
		var h sfLatencyHistogram
		// 95 zeros + 5 positive values -> 95th percentile is exact 0.0.
		vals := make([]float64, 100)
		for i := 95; i < 100; i++ {
			vals[i] = 25.0
		}
		// Mix in invalid NaN, ±Inf, negative -> must be ignored.
		vals = append(vals, math.NaN(), math.Inf(1), math.Inf(-1), -5.0)
		h.addWeighted(vals, len(vals))
		if h.total != 100 {
			t.Fatalf("expected 100 valid samples after filtering invalid values, got %d", h.total)
		}
		if got, ok := h.quantile(0.95); !ok || got != 0 {
			t.Fatalf("expected P95=0.0 for 95 zeros + 5 positives, got (%v, %v)", got, ok)
		}

		// Sub-ms distribution [0.02 ms .. 0.95 ms].
		h.reset()
		subms := make([]float64, 1000)
		for i := range subms {
			subms[i] = 0.02 + 0.93*float64(i)/999.0
		}
		h.addWeighted(subms, len(subms))
		wantSub := exactSortedP95(subms)
		gotSub, ok := h.quantile(0.95)
		if !ok || math.Abs(gotSub-wantSub)/wantSub > 0.016 {
			t.Fatalf("sub-ms P95 out of tolerance: got=%v want=%v relErr=%.4f", gotSub, wantSub, math.Abs(gotSub-wantSub)/wantSub)
		}

		// Multi-second distribution [500 ms .. 45000 ms].
		h.reset()
		multiSec := make([]float64, 1000)
		for i := range multiSec {
			multiSec[i] = 500.0 + 44500.0*float64(i)/999.0
		}
		h.addWeighted(multiSec, len(multiSec))
		wantSec := exactSortedP95(multiSec)
		gotSec, ok := h.quantile(0.95)
		if !ok || math.Abs(gotSec-wantSec)/wantSec > 0.016 {
			t.Fatalf("multi-second P95 out of tolerance: got=%v want=%v relErr=%.4f", gotSec, wantSec, math.Abs(gotSec-wantSec)/wantSec)
		}

		// Overflow (> 65536 ms) handled cleanly.
		h.reset()
		h.addWeighted([]float64{10.0, 20.0, 90000.0}, 3)
		if got, ok := h.quantile(0.95); !ok || got < latHistMaxVal || got > 90000.0 {
			t.Fatalf("overflow P95 out of expected range [%v, 90000]: got (%v, %v)", latHistMaxVal, got, ok)
		}
	})

	t.Run("uint16_overflow_promotion_weighted_and_merge_equivalence", func(t *testing.T) {
		var h sfLatencyHistogram
		// Trigger uint16 -> []uint64 promotion (> 65535 samples in one bin).
		h.addWeighted([]float64{15.0, 15.0, 15.0, 15.0}, 80000)
		h.addWeighted([]float64{250.0}, 1000)
		if h.bins64 == nil {
			t.Fatalf("expected lazy promotion to bins64 after >65535 samples in one bin")
		}
		if h.total != 81000 {
			t.Fatalf("expected total=81000, got %d", h.total)
		}
		if got, ok := h.quantile(0.95); !ok || math.Abs(got-15.0)/15.0 > 0.016 {
			t.Fatalf("expected promoted weighted P95 close to 15.0, got (%v, %v)", got, ok)
		}
		// Reset must cleanly clear promoted bins64 too.
		h.reset()
		h.addWeighted([]float64{42.0}, 1)
		if got, ok := h.quantile(0.95); !ok || got != 42.0 {
			t.Fatalf("expected exact 42.0 after reset of promoted histogram, got (%v, %v)", got, ok)
		}

		// Shard merge equivalence (including promotion across shards).
		rng := rand.New(rand.NewPCG(42, 99))
		var full sfLatencyHistogram
		var shards [4]sfLatencyHistogram
		allVals := make([]float64, 0, 4000)
		for i := 0; i < 4000; i++ {
			v := math.Exp(rng.NormFloat64()*0.9 + 3.0)
			if i%50 == 0 {
				v = 0
			}
			allVals = append(allVals, v)
			full.addWeighted([]float64{v}, 1)
			shards[i%4].addWeighted([]float64{v}, 1)
		}
		var merged sfLatencyHistogram
		for i := range shards {
			merged.mergeFrom(&shards[i])
		}
		qFull, _ := full.quantile(0.95)
		qMerged, _ := merged.quantile(0.95)
		qExact := exactSortedP95(allVals)
		if full.total != merged.total || qFull != qMerged {
			t.Fatalf("shard merge mismatch: full=(%d, %v) merged=(%d, %v)", full.total, qFull, merged.total, qMerged)
		}
		if relErr := math.Abs(qFull-qExact) / qExact; relErr > 0.016 {
			t.Fatalf("log-normal P95 relErr=%.4f > 1.6%% (got=%v exact=%v)", relErr, qFull, qExact)
		}
	})
}

func TestProbesOverviewRandomizedConservationAndOracleParity(t *testing.T) {
	rng := rand.New(rand.NewPCG(20261210, 7777))
	var sumRelErr float64
	var p95Checks int

	for trial := 0; trial < 50; trial++ {
		numNodes := 1 + rng.IntN(12)
		numTargets := 1 + rng.IntN(10)
		catalog := make([]TestCatalogItem, 0, numTargets)
		type targetSpec struct {
			kind, host, name string
			port             int
		}
		specs := make([]targetSpec, numTargets)
		for j := 0; j < numTargets; j++ {
			kind := "icmp"
			port := 0
			if j%3 == 1 {
				kind, port = "tcp", 443
			} else if j%3 == 2 {
				kind, port = "tcp", 80
			}
			host := fmt.Sprintf("198.51.100.%d", j+1)
			name := fmt.Sprintf("T-%d", j)
			if j == numTargets-1 && trial%2 == 0 {
				host = "" // hostless custom target
				name = fmt.Sprintf("Hostless-%d", j)
			}
			specs[j] = targetSpec{kind, host, name, port}
			if host != "" && j%2 == 0 {
				catalog = append(catalog, TestCatalogItem{
					ID: fmt.Sprintf("cat-%d", j), Name: fmt.Sprintf("Catalog-%d", j),
					Type: kind, Host: host, Port: port,
				})
			}
		}

		nodeStats := make(map[string]map[string]*history.NetworkOverviewStats, numNodes)
		// Independent oracle accumulators per node for exact verification.
		type oracleAcc struct {
			samples, ok, latCount, lossCount int
			latSum, lossSum                  float64
			lats                             []float64
		}
		nodeOracles := make(map[string]*oracleAcc, numNodes)

		for i := 0; i < numNodes; i++ {
			nodeID := fmt.Sprintf("node-%02d", i)
			perSeries := make(map[string]*history.NetworkOverviewStats)
			ora := &oracleAcc{}
			nodeOracles[nodeID] = ora

			for j, sp := range specs {
				if rng.IntN(4) == 0 {
					continue // node doesn't probe this target
				}
				// Sometimes emit 2 renamed series for the same canonical target.
				variants := 1
				if sp.host != "" && rng.IntN(5) == 0 {
					variants = 2
				}
				for vIdx := 0; vIdx < variants; vIdx++ {
					sName := sp.name
					if vIdx == 1 {
						sName = sp.name + "-renamed"
					}
					key := history.BuildNetworkTestKey(metrics.NetworkTestResult{
						Name: sName, Type: sp.kind, Host: sp.host, Port: sp.port,
					})
					if rng.IntN(10) == 0 {
						perSeries[key] = &history.NetworkOverviewStats{} // empty series
						continue
					}
					nSamples := 1 + rng.IntN(40)
					okSamples := rng.IntN(nSamples + 1)
					lats := make([]float64, okSamples)
					var latSum float64
					for k := range lats {
						val := math.Exp(rng.Float64()*8.0 - 2.0) // ~0.13 ms .. ~403 ms
						if (trial+i+j+k)%37 == 0 {
							val = 0
						}
						lats[k] = val
						latSum += val
					}
					lossSum := float64(nSamples-okSamples) * 100.0
					st := &history.NetworkOverviewStats{
						AvailSamples: nSamples,
						AvailOK:      okSamples,
						Latencies:    lats,
						LatencySum:   latSum,
						LatencyCount: len(lats),
						LossSum:      lossSum,
						LossCount:    nSamples,
					}
					if trial%5 == 0 && rng.IntN(3) == 0 {
						// Exercise fallback when AvailSamples == 0.
						st.AvailSamples, st.AvailOK = 0, 0
					}
					perSeries[key] = st

					tot := scIf(st.AvailSamples > 0, st.AvailSamples, max(st.LossCount, st.LatencyCount))
					ok := scIf(st.AvailSamples > 0, st.AvailOK, st.LatencyCount)
					ora.samples += tot
					ora.ok += ok
					ora.latCount += st.LatencyCount
					ora.latSum += st.LatencySum
					ora.lossCount += st.LossCount
					ora.lossSum += st.LossSum
					ora.lats = append(ora.lats, lats...)
				}
			}
			nodeStats[nodeID] = perSeries
		}

		targets, nodes := sfAggregateProbeOverview(nodeStats, catalog, true)
		assertOverviewConservation(t, targets, nodes)

		for _, nd := range nodes {
			ora := nodeOracles[nd.NodeID]
			if nd.Samples != ora.samples {
				t.Fatalf("trial %d node %s: samples=%d want=%d", trial, nd.NodeID, nd.Samples, ora.samples)
			}
			wantAvail := 0.0
			if ora.samples > 0 {
				wantAvail = float64(ora.ok) / float64(ora.samples) * 100
			}
			if math.Abs(nd.AvailabilityPct-wantAvail) > 1e-9 {
				t.Fatalf("trial %d node %s: avail=%v want=%v", trial, nd.NodeID, nd.AvailabilityPct, wantAvail)
			}
			if ora.latCount > 0 {
				wantAvg := ora.latSum / float64(ora.latCount)
				if nd.AvgLatencyMs == nil || math.Abs(*nd.AvgLatencyMs-wantAvg) > 1e-9 {
					t.Fatalf("trial %d node %s: avgLat=%v want=%v", trial, nd.NodeID, nd.AvgLatencyMs, wantAvg)
				}
				wantP95 := exactSortedP95(ora.lats)
				if nd.P95LatencyMs == nil {
					t.Fatalf("trial %d node %s: expected non-nil P95", trial, nd.NodeID)
				}
				if wantP95 == 0 {
					if *nd.P95LatencyMs != 0 {
						t.Fatalf("trial %d node %s: expected exact 0 P95, got %v", trial, nd.NodeID, *nd.P95LatencyMs)
					}
				} else {
					relErr := math.Abs(*nd.P95LatencyMs-wantP95) / wantP95
					if relErr > 0.016 {
						t.Fatalf("trial %d node %s: P95 relErr=%.4f > 1.6%% (got=%v want=%v)", trial, nd.NodeID, relErr, *nd.P95LatencyMs, wantP95)
					}
					sumRelErr += relErr
					p95Checks++
				}
			} else if nd.AvgLatencyMs != nil || nd.P95LatencyMs != nil {
				t.Fatalf("trial %d node %s: expected nil latencies when latCount=0", trial, nd.NodeID)
			}
			if ora.lossCount > 0 {
				wantLoss := ora.lossSum / float64(ora.lossCount)
				if nd.AvgLossPct == nil || math.Abs(*nd.AvgLossPct-wantLoss) > 1e-9 {
					t.Fatalf("trial %d node %s: avgLoss=%v want=%v", trial, nd.NodeID, nd.AvgLossPct, wantLoss)
				}
			}
		}
	}
	if p95Checks > 0 && sumRelErr/float64(p95Checks) > 0.01 {
		t.Fatalf("mean P95 relative error %.4f exceeded 1%% across %d randomized checks", sumRelErr/float64(p95Checks), p95Checks)
	}
}

func TestComputeProbesOverviewStreamingMatchesAggregateOracle(t *testing.T) {
	hm, err := history.OpenManager(t.TempDir(), 7)
	if err != nil {
		t.Fatalf("OpenManager failed: %v", err)
	}
	defer hm.Close()

	store := newTestStore(t)
	store.historyManager = hm
	now := time.Now().UTC().Truncate(time.Second)
	store.settings.TestCatalog = []TestCatalogItem{
		{ID: "c1", Name: "Cloudflare ICMP", Type: "icmp", Host: "1.1.1.1"},
		{ID: "c2", Name: "Google TCP", Type: "tcp", Host: "8.8.8.8", Port: 443},
	}

	nodeIDs := []string{"node-a", "node-b", "node-c", "node-d", "node-e", "node-empty"}
	for _, id := range nodeIDs {
		store.nodes[id] = NodeState{Stats: metrics.NodeStats{NodeID: id}, LastSeen: now}
		store.profiles[id] = &NodeProfile{Alias: id}
	}
	// Also write data for an unlisted node that MUST NOT appear in overview.
	unlistedLat := 999.0
	var samples []history.MigrationSample
	samples = append(samples, history.MigrationSample{
		NodeID: "node-unlisted",
		Test:   metrics.NetworkTestResult{Name: "Rogue", Type: "icmp", Host: "9.9.9.9", LatencyMs: &unlistedLat, Status: "ok", CheckedAt: now.Add(-5 * time.Minute).Unix()},
	})

	base := now.Add(-30 * time.Minute)
	for ni, id := range nodeIDs[:5] {
		for k := 0; k < 20; k++ {
			ts := base.Add(time.Duration(k*15) * time.Second).Unix()
			lat1 := 0.25 + float64(ni*5+k)*1.2
			lat2 := 15.0 + float64(ni*10+k*3)
			lat3 := 2500.0 + float64(k*50)
			// Renamed series on same canonical target (1.1.1.1) for node-a.
			name1 := "raw-cf"
			if ni == 0 && k >= 10 {
				name1 = "raw-cf-v2"
			}
			samples = append(samples,
				history.MigrationSample{
					NodeID: id,
					Test:   metrics.NetworkTestResult{Name: name1, Type: "icmp", Host: "1.1.1.1", LatencyMs: &lat1, PacketLoss: 0, Status: "ok", CheckedAt: ts},
				},
				history.MigrationSample{
					NodeID: id,
					Test:   metrics.NetworkTestResult{Name: "google", Type: "tcp", Host: "8.8.8.8", Port: 443, LatencyMs: scIf(k == 19, (*float64)(nil), &lat2), PacketLoss: scIf(k == 19, 100.0, 0.0), Status: scIf(k == 19, "timeout", "ok"), CheckedAt: ts},
				},
				history.MigrationSample{
					NodeID: id,
					Test:   metrics.NetworkTestResult{Name: "Hostless | Custom", Type: "icmp", Host: "", LatencyMs: &lat3, PacketLoss: 0, Status: "ok", CheckedAt: ts},
				},
			)
		}
	}
	if err := hm.NetworkStore().AppendMigrationSamples(samples); err != nil {
		t.Fatalf("AppendMigrationSamples failed: %v", err)
	}

	ctx := context.Background()
	from := now.Add(-time.Hour)
	resp, partialFail, ok := sfComputeProbesOverview(ctx, store, make(chan struct{}, probesOverviewConcurrency), "1h", from, now)
	if !ok || partialFail != 0 {
		t.Fatalf("sfComputeProbesOverview failed: ok=%v partialFail=%d", ok, partialFail)
	}
	assertOverviewConservation(t, resp.Targets, resp.Nodes)

	// Build reference via legacy per-node QueryOverviewStats + sfAggregateProbeOverview.
	refMap := make(map[string]map[string]*history.NetworkOverviewStats, len(nodeIDs))
	for _, id := range nodeIDs {
		st, err := store.QueryNodeProbeOverviewStats(ctx, id, from, now)
		if err != nil {
			t.Fatalf("QueryNodeProbeOverviewStats(%s) failed: %v", id, err)
		}
		refMap[id] = st
	}
	refTargets, refNodes := sfAggregateProbeOverview(refMap, store.settings.TestCatalog, true)

	gotJSON, _ := json.Marshal(struct {
		T []ProbeTargetOverview
		N []ProbeNodeOverview
	}{resp.Targets, resp.Nodes})
	refJSON, _ := json.Marshal(struct {
		T []ProbeTargetOverview
		N []ProbeNodeOverview
	}{refTargets, refNodes})
	if string(gotJSON) != string(refJSON) {
		t.Fatalf("streaming overview mismatch vs reference:\ngot: %s\nref: %s", gotJSON, refJSON)
	}
}
