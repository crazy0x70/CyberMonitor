package agent

import (
	"context"
	"math"
	"sync"
	"testing"
	"time"

	"cyber_monitor/internal/metrics"
)

type fakeControlPlane struct {
	mu            sync.Mutex
	reportedStats []metrics.NodeStats
	updateReports []fakeUpdateReport
	reportErr     error
}

type fakeUpdateReport struct {
	nodeID, token, updateID, state, version, message string
}

func (f *fakeControlPlane) RegisterNodeToken(context.Context, string, string) (string, error) {
	return "", nil
}

func (f *fakeControlPlane) FetchConfig(context.Context, string, string) (RemoteConfig, error) {
	return RemoteConfig{}, nil
}

func (f *fakeControlPlane) ReportStats(_ context.Context, stats metrics.NodeStats, _ string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.reportErr != nil {
		return false, f.reportErr
	}
	f.reportedStats = append(f.reportedStats, stats)
	return false, nil
}

func (f *fakeControlPlane) ReportUpdate(_ context.Context, nodeID, token, updateID, state, version, message string) error {
	f.mu.Lock()
	f.updateReports = append(f.updateReports, fakeUpdateReport{
		nodeID: nodeID, token: token, updateID: updateID, state: state, version: version, message: message,
	})
	f.mu.Unlock()
	return nil
}

func (f *fakeControlPlane) Close() error { return nil }

func TestParsePingOutputPartialLossAndTimeoutHostname(t *testing.T) {
	t.Run("macOS partial loss with Request timeout line", func(t *testing.T) {
		output := `PING 1.1.1.1 (1.1.1.1): 56 data bytes
Request timeout for icmp_seq 0
64 bytes from 1.1.1.1: icmp_seq=1 ttl=57 time=10.0 ms
64 bytes from 1.1.1.1: icmp_seq=2 ttl=57 time=14.0 ms

--- 1.1.1.1 ping statistics ---
3 packets transmitted, 2 packets received, 33.3% packet loss
round-trip min/avg/max/stddev = 10.0/12.0/14.0/2.0 ms`
		lat, loss, status, _ := parsePingOutput(output)
		if status != "ok" {
			t.Fatalf("expected status=ok for partial loss, got %q (loss=%.1f)", status, loss)
		}
		if math.Abs(loss-33.3) > 0.1 {
			t.Fatalf("expected loss≈33.3, got %.2f", loss)
		}
		if lat == nil || math.Abs(*lat-12.0) > 0.01 {
			t.Fatalf("expected latency=12.0, got %v", lat)
		}
	})

	t.Run("hostname containing timeout with 0% loss", func(t *testing.T) {
		output := `PING timeout-check.example.com (93.184.216.34): 56 data bytes
64 bytes from 93.184.216.34: icmp_seq=0 ttl=56 time=15.0 ms

--- timeout-check.example.com ping statistics ---
3 packets transmitted, 3 packets received, 0.0% packet loss
round-trip min/avg/max/stddev = 14.0/15.0/16.0/1.0 ms`
		lat, loss, status, _ := parsePingOutput(output)
		if status != "ok" || loss != 0 || lat == nil {
			t.Fatalf("expected ok/0%% loss for timeout hostname, got status=%q loss=%.1f lat=%v", status, loss, lat)
		}
	})

	t.Run("full 100% packet loss", func(t *testing.T) {
		output := `3 packets transmitted, 0 packets received, 100.0% packet loss`
		_, loss, status, _ := parsePingOutput(output)
		if status != "timeout" || loss != 100 {
			t.Fatalf("expected timeout/100, got status=%q loss=%.1f", status, loss)
		}
	})

	t.Run("unparsed timeout text without stats", func(t *testing.T) {
		_, loss, status, _ := parsePingOutput("Request timed out.\nRequest timed out.")
		if status != "timeout" || loss != 100 {
			t.Fatalf("expected timeout/100, got status=%q loss=%.1f", status, loss)
		}
	})

	t.Run("linux iputils-ping 100% packet loss summary time must not parse as RTT", func(t *testing.T) {
		output := `PING 198.51.100.1 (198.51.100.1) 56(84) bytes of data.

--- 198.51.100.1 ping statistics ---
3 packets transmitted, 0 received, 100% packet loss, time 2045ms`
		lat, loss, status, _ := parsePingOutput(output)
		if status != "timeout" || loss != 100 {
			t.Fatalf("expected timeout/100, got status=%q loss=%.1f", status, loss)
		}
		if lat != nil {
			t.Fatalf("expected nil latency on 100%% loss, got %v", *lat)
		}
	})

	t.Run("reply line time fallback without rtt summary", func(t *testing.T) {
		output := `PING 1.1.1.1 (1.1.1.1) 56(84) bytes of data.
64 bytes from 1.1.1.1: icmp_seq=1 ttl=57 time=12.5 ms

--- 1.1.1.1 ping statistics ---
1 packets transmitted, 1 received, 0% packet loss, time 0ms`
		lat, loss, status, _ := parsePingOutput(output)
		if status != "ok" || loss != 0 {
			t.Fatalf("expected ok/0, got status=%q loss=%.1f", status, loss)
		}
		if lat == nil || math.Abs(*lat-12.5) > 0.01 {
			t.Fatalf("expected latency=12.5, got %v", lat)
		}
	})
}

func TestCollectAndReportDoesNotBlockOnSlowProbe(t *testing.T) {
	origTestTCP := testTCP
	defer func() { testTCP = origTestTCP }()

	probeStarted := make(chan struct{}, 1)
	releaseProbe := make(chan struct{})
	testTCP = func(ctx context.Context, host string, port int) (*float64, string, string) {
		select {
		case probeStarted <- struct{}{}:
		default:
		}
		select {
		case <-releaseProbe:
			v := 8.5
			return &v, "ok", ""
		case <-ctx.Done():
			return nil, "timeout", ctx.Err().Error()
		}
	}

	transport := &fakeControlPlane{}
	cfg := Config{
		ServerURL: "https://monitor.example.com",
		NodeID:    "node-1",
		NodeName:  "node-1",
		NetTests: []metrics.NetworkTestConfig{
			{Name: "SlowTCP", Type: "tcp", Host: "1.1.1.1", Port: 443, IntervalSec: 5},
		},
	}
	runner := newAgentRunner(cfg, transport, metrics.NewCollector("node-1", "node-1", "", nil))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// First tick triggers async probe and must return immediately without waiting for releaseProbe.
	start := time.Now()
	runner.collectAndReport(ctx)
	elapsed := time.Since(start)
	if elapsed > 2*time.Second {
		t.Fatalf("collectAndReport unexpectedly blocked on slow probe: %v", elapsed)
	}

	select {
	case <-probeStarted:
	case <-time.After(2 * time.Second):
		t.Fatalf("expected background probe sweep to start")
	}

	// Release probe and wait for sweep completion.
	close(releaseProbe)
	runner.probeWG.Wait()

	// Next tick attaches the completed probe snapshot.
	runner.collectAndReport(ctx)
	transport.mu.Lock()
	defer transport.mu.Unlock()
	if len(transport.reportedStats) < 2 {
		t.Fatalf("expected at least 2 reported stats, got %d", len(transport.reportedStats))
	}
	second := transport.reportedStats[len(transport.reportedStats)-1]
	if !second.NetworkTestsChanged || len(second.NetworkTests) != 1 || second.NetworkTests[0].Status != "ok" {
		t.Fatalf("expected completed probe results delivered on next tick, got changed=%v tests=%+v", second.NetworkTestsChanged, second.NetworkTests)
	}
}

func TestApplyRemoteConfigReportsFailedWhenTokenNotDurable(t *testing.T) {
	transport := &fakeControlPlane{}
	cfg := Config{
		ServerURL:    "https://monitor.example.com",
		NodeID:       "node-1",
		AgentVersion: "v0.8.6",
		TokenFile:    "/nonexistent/token",
	}
	runner := newAgentRunner(cfg, transport, metrics.NewCollector("node-1", "node-1", "", nil))
	runner.agentTokenDurable = false

	remote := RemoteConfig{
		Update: &RemoteUpdateInstruction{
			ID:      "upd-1",
			Version: "v0.8.7",
		},
	}
	runner.applyRemoteConfig(context.Background(), remote)
	// Second identical call should be deduplicated by skipDuplicateReport.
	runner.applyRemoteConfig(context.Background(), remote)

	transport.mu.Lock()
	defer transport.mu.Unlock()
	if len(transport.updateReports) != 1 {
		t.Fatalf("expected exactly 1 failed update report, got %d", len(transport.updateReports))
	}
	if got := transport.updateReports[0]; got.state != "failed" || got.updateID != "upd-1" || got.message == "" {
		t.Fatalf("unexpected failed update report: %+v", got)
	}
}

func TestCollectAndReportAsyncDiskDetailsDeliveryAndAck(t *testing.T) {
	diskStarted := make(chan struct{}, 1)
	releaseDisk := make(chan struct{})
	hours := uint64(1234)
	readBytes := uint64(512000 * 100)
	writeBytes := uint64(512000 * 50)
	var sweepCount int
	var sweepMu sync.Mutex

	transport := &fakeControlPlane{}
	cfg := Config{
		ServerURL: "https://monitor.example.com",
		NodeID:    "node-disk-1",
		NodeName:  "node-disk-1",
	}
	runner := newAgentRunner(cfg, transport, metrics.NewCollector("node-disk-1", "node-disk-1", "", nil))
	runner.collectDiskDetails = func(ctx context.Context) ([]metrics.DiskDevice, string) {
		sweepMu.Lock()
		sweepCount++
		sweepMu.Unlock()
		select {
		case diskStarted <- struct{}{}:
		default:
		}
		select {
		case <-releaseDisk:
			return []metrics.DiskDevice{
				{
					Name:         "nvme0n1",
					Model:        "Samsung 980 PRO",
					Type:         "NVMe",
					System:       true,
					Total:        1_000_000_000_000,
					Used:         200_000_000_000,
					Free:         800_000_000_000,
					UsedPercent:  20,
					PowerOnHours: &hours,
					ReadBytes:    &readBytes,
					WriteBytes:   &writeBytes,
				},
			}, "NVMe"
		case <-ctx.Done():
			return nil, ""
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1st tick starts async disk sweep without blocking; payload omits DiskDetails.
	start := time.Now()
	runner.collectAndReport(ctx)
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("collectAndReport unexpectedly blocked on slow disk sweep: %v", elapsed)
	}

	select {
	case <-diskStarted:
	case <-time.After(2 * time.Second):
		t.Fatalf("expected async disk sweep to start on first tick")
	}

	close(releaseDisk)
	runner.diskWG.Wait()

	// Simulate transient ReportStats failure: dirty flag must stay set for retry.
	transport.mu.Lock()
	transport.reportErr = context.DeadlineExceeded
	transport.mu.Unlock()
	runner.collectAndReport(ctx)

	// Restore transport: next tick must deliver DiskDetails and then ack/clear dirty.
	transport.mu.Lock()
	transport.reportErr = nil
	transport.mu.Unlock()
	runner.collectAndReport(ctx)

	// Subsequent normal tick must NOT resend DiskDetails (0 wire overhead).
	runner.collectAndReport(ctx)

	transport.mu.Lock()
	defer transport.mu.Unlock()
	if len(transport.reportedStats) != 3 {
		t.Fatalf("expected 3 successful stats reports, got %d", len(transport.reportedStats))
	}
	first := transport.reportedStats[0]
	if first.DiskDetailsCollected || len(first.DiskDetails) != 0 {
		t.Fatalf("first tick should not carry unfinished disk details: collected=%v len=%d", first.DiskDetailsCollected, len(first.DiskDetails))
	}

	second := transport.reportedStats[1]
	if !second.DiskDetailsCollected || len(second.DiskDetails) != 1 || second.DiskDetailsUpdatedAt <= 0 {
		t.Fatalf("second tick should carry completed disk details: collected=%v updatedAt=%d details=%+v", second.DiskDetailsCollected, second.DiskDetailsUpdatedAt, second.DiskDetails)
	}
	if second.DiskDetails[0].Name != "nvme0n1" || !second.DiskDetails[0].System || second.DiskDetails[0].PowerOnHours == nil || *second.DiskDetails[0].PowerOnHours != 1234 {
		t.Fatalf("unexpected disk details payload: %+v", second.DiskDetails[0])
	}

	third := transport.reportedStats[2]
	if third.DiskDetailsCollected || third.DiskDetails != nil || third.DiskDetailsUpdatedAt != 0 {
		t.Fatalf("third tick after ack should omit disk details: collected=%v updatedAt=%d details=%+v", third.DiskDetailsCollected, third.DiskDetailsUpdatedAt, third.DiskDetails)
	}

	sweepMu.Lock()
	gotSweeps := sweepCount
	sweepMu.Unlock()
	if gotSweeps != 1 {
		t.Fatalf("expected exactly 1 disk sweep within interval, got %d", gotSweeps)
	}
}

func TestRemoteConfigDiskCheckIntervalNormalization(t *testing.T) {
	rc := newRuntimeConfig(Config{})
	if got := rc.DiskCheckInterval(); got != 86400*time.Second {
		t.Fatalf("expected default disk check interval 86400s, got %v", got)
	}

	rc.Update(RemoteConfig{DiskCheckIntervalSec: 604800})
	if got := rc.DiskCheckInterval(); got != 604800*time.Second {
		t.Fatalf("expected weekly disk check interval 604800s, got %v", got)
	}

	rc.Update(RemoteConfig{DiskCheckIntervalSec: 2592000})
	if got := rc.DiskCheckInterval(); got != 2592000*time.Second {
		t.Fatalf("expected monthly disk check interval 2592000s, got %v", got)
	}

	for _, invalid := range []int{-10, 0, 60, 3600, 999999} {
		rc.Update(RemoteConfig{DiskCheckIntervalSec: invalid})
		if got := rc.DiskCheckInterval(); got != 86400*time.Second {
			t.Fatalf("expected invalid disk_check_interval_sec=%d normalized to 86400s, got %v", invalid, got)
		}
	}
}

func TestStaticInfoRetriedUntilAckedAndEmptyDiskSweepPreservesSnapshot(t *testing.T) {
	transport := &fakeControlPlane{reportErr: context.DeadlineExceeded}
	cfg := Config{
		ServerURL: "https://monitor.example.com",
		NodeID:    "node-static-retry",
		NodeName:  "node-static-retry",
	}
	runner := newAgentRunner(cfg, transport, metrics.NewCollector("node-static-retry", "node-static-retry", "", nil))
	var emptySweep bool
	runner.collectDiskDetails = func(ctx context.Context) ([]metrics.DiskDevice, string) {
		if emptySweep {
			return nil, ""
		}
		return []metrics.DiskDevice{{Name: "nvme0n1", Type: "NVMe", System: true}}, "NVMe"
	}

	ctx := context.Background()
	// First tick fails to report; staticAcked must remain false so next successful tick still carries StaticInfo.
	runner.collectAndReport(ctx)
	runner.diskWG.Wait()
	if runner.staticAcked {
		t.Fatalf("expected staticAcked=false after failed ReportStats")
	}

	transport.mu.Lock()
	transport.reportErr = nil
	transport.mu.Unlock()
	runner.collectAndReport(ctx)
	if !runner.staticAcked {
		t.Fatalf("expected staticAcked=true after successful ReportStats with StaticInfo")
	}

	transport.mu.Lock()
	if len(transport.reportedStats) != 1 || !transport.reportedStats[0].StaticInfo {
		t.Fatalf("expected retried first successful report to carry StaticInfo=true, got %+v", transport.reportedStats)
	}
	transport.mu.Unlock()

	// Trigger a subsequent empty disk sweep: must not wipe existing snapshot and must retry in ~60s rather than 86400s.
	emptySweep = true
	runner.diskDetailsMu.Lock()
	runner.diskDetailsLastAt = time.Time{}
	runner.diskDetailsMu.Unlock()
	interval := 86400 * time.Second
	before := time.Now()
	runner.triggerDiskDetailsSweepIfNeeded(ctx, interval)
	runner.diskWG.Wait()

	runner.diskDetailsMu.Lock()
	defer runner.diskDetailsMu.Unlock()
	if len(runner.diskDetailsSnapshot) != 1 || runner.diskDetailsSnapshot[0].Name != "nvme0n1" {
		t.Fatalf("expected existing non-empty diskDetailsSnapshot preserved, got %+v", runner.diskDetailsSnapshot)
	}
	nextDue := runner.diskDetailsLastAt.Add(interval)
	delay := nextDue.Sub(before)
	if delay < 50*time.Second || delay > 75*time.Second {
		t.Fatalf("expected ~60s retry delay after empty disk sweep, got %v", delay)
	}
}
