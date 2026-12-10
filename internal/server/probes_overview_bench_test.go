package server

import (
	"context"
	"fmt"
	"testing"
	"time"

	"cyber_monitor/internal/metrics"
	"cyber_monitor/internal/server/history"
)

func buildBenchProbeOverviewFixtures(numNodes, numTargets, samplesPerSeries int) (map[string]map[string]*history.NetworkOverviewStats, []TestCatalogItem) {
	catalog := make([]TestCatalogItem, numTargets)
	keys := make([]string, numTargets)
	for j := 0; j < numTargets; j++ {
		kind, port := "icmp", 0
		if j%2 == 1 {
			kind, port = "tcp", 443
		}
		catalog[j] = TestCatalogItem{
			ID:   fmt.Sprintf("probe-%02d", j),
			Name: fmt.Sprintf("Target-%02d", j),
			Type: kind,
			Host: fmt.Sprintf("198.51.100.%d", j+1),
			Port: port,
		}
		keys[j] = history.BuildNetworkTestKey(metrics.NetworkTestResult{
			Name: catalog[j].Name,
			Type: catalog[j].Type,
			Host: catalog[j].Host,
			Port: catalog[j].Port,
		})
	}

	nodeStats := make(map[string]map[string]*history.NetworkOverviewStats, numNodes)
	for i := 0; i < numNodes; i++ {
		nodeID := fmt.Sprintf("node-%03d", i)
		perTarget := make(map[string]*history.NetworkOverviewStats, numTargets)
		for j := 0; j < numTargets; j++ {
			lats := make([]float64, samplesPerSeries)
			var latSum float64
			base := 0.5 + float64((i*7+j*13)%180)
			for k := 0; k < samplesPerSeries; k++ {
				v := base + float64(k%25)*0.8
				if k%20 == 19 {
					v += 250.0 + float64((i+j+k)%100)
				}
				lats[k] = v
				latSum += v
			}
			perTarget[keys[j]] = &history.NetworkOverviewStats{
				AvailSamples: samplesPerSeries,
				AvailOK:      samplesPerSeries - (i+j)%3,
				Latencies:    lats,
				LatencySum:   latSum,
				LatencyCount: samplesPerSeries,
				LossSum:      float64((i + j) % 5),
				LossCount:    samplesPerSeries,
			}
		}
		nodeStats[nodeID] = perTarget
	}
	return nodeStats, catalog
}

func BenchmarkAggregateProbeOverview100Nodes(b *testing.B) {
	nodeStats, catalog := buildBenchProbeOverviewFixtures(100, 25, 360)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		targets, nodes := sfAggregateProbeOverview(nodeStats, catalog, true)
		if len(targets) != 25 || len(nodes) != 100 {
			b.Fatalf("unexpected overview shape: targets=%d nodes=%d", len(targets), len(nodes))
		}
	}
}

func BenchmarkComputeProbesOverview100NodesCacheMiss(b *testing.B) {
	hm, err := history.OpenManager(b.TempDir(), 7)
	if err != nil {
		b.Fatalf("OpenManager failed: %v", err)
	}
	defer hm.Close()

	store := sfBenchStore(b)
	store.historyManager = hm
	now := time.Now().UTC().Truncate(time.Second)

	const (
		numNodes         = 100
		numTargets       = 25
		samplesPerSeries = 60
	)
	catalog := make([]TestCatalogItem, numTargets)
	for j := 0; j < numTargets; j++ {
		kind, port := "icmp", 0
		if j%2 == 1 {
			kind, port = "tcp", 443
		}
		catalog[j] = TestCatalogItem{
			ID:   fmt.Sprintf("probe-%02d", j),
			Name: fmt.Sprintf("Target-%02d", j),
			Type: kind,
			Host: fmt.Sprintf("198.51.100.%d", j+1),
			Port: port,
		}
	}
	store.settings.TestCatalog = catalog

	start := now.Add(-50 * time.Minute)
	samples := make([]history.MigrationSample, 0, numNodes*numTargets*samplesPerSeries)
	for i := 0; i < numNodes; i++ {
		id := fmt.Sprintf("node-%03d", i)
		store.nodes[id] = NodeState{
			Stats:    metrics.NodeStats{NodeID: id, NodeName: id},
			LastSeen: now.Add(-5 * time.Second),
		}
		store.profiles[id] = &NodeProfile{Alias: id}
	}
	for k := 0; k < samplesPerSeries; k++ {
		tsSec := start.Add(time.Duration(k*30) * time.Second).Unix()
		for i := 0; i < numNodes; i++ {
			id := fmt.Sprintf("node-%03d", i)
			for j := 0; j < numTargets; j++ {
				lat := 8.0 + float64((i*5+j*11+k)%120)
				if k%20 == 19 {
					lat += 220.0
				}
				samples = append(samples, history.MigrationSample{
					NodeID: id,
					Test: metrics.NetworkTestResult{
						Name:       catalog[j].Name,
						Type:       catalog[j].Type,
						Host:       catalog[j].Host,
						Port:       catalog[j].Port,
						LatencyMs:  &lat,
						PacketLoss: 0,
						Status:     "ok",
						CheckedAt:  tsSec,
					},
				})
			}
		}
	}
	if err := hm.NetworkStore().AppendMigrationSamples(samples); err != nil {
		b.Fatalf("AppendMigrationSamples failed: %v", err)
	}

	ctx := context.Background()
	sem := make(chan struct{}, probesOverviewConcurrency)
	from := now.Add(-time.Hour)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		resp, partialFail, ok := sfComputeProbesOverview(ctx, store, sem, "1h", from, now)
		if !ok || partialFail != 0 || len(resp.Targets) != numTargets || len(resp.Nodes) != numNodes {
			b.Fatalf("unexpected overview result: ok=%v partialFail=%d targets=%d nodes=%d", ok, partialFail, len(resp.Targets), len(resp.Nodes))
		}
	}
}
