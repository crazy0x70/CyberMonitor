package server

import (
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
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
