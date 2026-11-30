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
