package agent

import (
	"context"
	"errors"
	"math"
	"os"
	"path/filepath"
	"slices"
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
	if got := rc.DiskCheckInterval(); got != 604800*time.Second {
		t.Fatalf("expected default disk check interval 604800s, got %v", got)
	}

	rc.Update(RemoteConfig{DiskCheckIntervalSec: 86400})
	if got := rc.DiskCheckInterval(); got != 86400*time.Second {
		t.Fatalf("expected daily disk check interval 86400s, got %v", got)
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
		if got := rc.DiskCheckInterval(); got != 604800*time.Second {
			t.Fatalf("expected invalid disk_check_interval_sec=%d normalized to 604800s, got %v", invalid, got)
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

func TestParseWindowsPingChineseAndGBKOutput(t *testing.T) {
	t.Run("Chinese UTF-8 output with <1ms and 平均 summary", func(t *testing.T) {
		output := `正在 Ping 1.1.1.1 具有 32 字节的数据:
来自 1.1.1.1 的回复: 字节=32 时间<1ms TTL=57
来自 1.1.1.1 的回复: 字节=32 时间=12ms TTL=57
来自 1.1.1.1 的回复: 字节=32 时间=14ms TTL=57

1.1.1.1 的 Ping 统计信息:
    数据包: 已发送 = 3，已接收 = 3，丢失 = 0 (0% 丢失)，
往返行程的估计时间(以毫秒为单位):
    最短 = 0ms，最长 = 14ms，平均 = 8ms`
		lat, loss, status, _ := parsePingOutputForOS("windows", output)
		if status != "ok" || loss != 0 {
			t.Fatalf("expected ok/0%% loss, got status=%q loss=%.2f", status, loss)
		}
		if lat == nil || math.Abs(*lat-8.0) > 0.01 {
			t.Fatalf("expected latency=8.0, got %v", lat)
		}
	})

	t.Run("Chinese GBK garbled output with <1ms and =12ms replies", func(t *testing.T) {
		// Simulate raw GBK bytes where Chinese keywords do not match UTF-8 regexes.
		output := "\xc0\xb4\xd7\xd4 1.1.1.1 \xb5\xc4\xbb\xd8\xb8\xb4: \xd7\xd6\xbd\xda=32 \xca\xb1\xbc\xe4<1ms TTL=57\r\n" +
			"\xc0\xb4\xd7\xd4 1.1.1.1 \xb5\xc4\xbb\xd8\xb8\xb4: \xd7\xd6\xbd\xda=32 \xca\xb1\xbc\xe4=12ms TTL=57\r\n" +
			"\xc0\xb4\xd7\xd4 1.1.1.1 \xb5\xc4\xbb\xd8\xb8\xb4: \xd7\xd6\xbd\xda=32 \xca\xb1\xbc\xe4=12ms TTL=57\r\n" +
			"\r\n" +
			"    \xca\xfd\xbe\xdd\xb0\xfc: \xd2\xd1\xb7\xa2\xcb\xcd = 3\xa3\xac\xd2\xd1\xbd\xd3\xca\xd5 = 3\xa3\xac\xb6\xaa\xca\xa7 = 0 (0% \xb6\xaa\xca\xa7)\r\n" +
			"    \xd7\xee\xb6\xcc = 0ms\xa3\xac\xd7\xee\xb3\xa4 = 12ms\xa3\xac\xc6\xbd\xbe\xf9 = 8ms\r\n"
		lat, loss, status, _ := parsePingOutputForOS("windows", output)
		if status != "ok" || loss != 0 {
			t.Fatalf("expected ok/0%% loss for GBK replies, got status=%q loss=%.2f", status, loss)
		}
		wantAvg := (0.5 + 12.0 + 12.0) / 3.0
		if lat == nil || math.Abs(*lat-wantAvg) > 0.01 {
			t.Fatalf("expected avg latency≈%.2f, got %v", wantAvg, lat)
		}
	})

	t.Run("Chinese GBK partial packet loss falls back to reply count", func(t *testing.T) {
		output := "\xc0\xb4\xd7\xd4 1.1.1.1 \xb5\xc4\xbb\xd8\xb8\xb4: \xd7\xd6\xbd\xda=32 \xca\xb1\xbc\xe4=10ms TTL=57\r\n" +
			"\xc7\xeb\xc7\xf3\xb3\xac\xca\xb1\xa1\xa3\r\n" +
			"\xc0\xb4\xd7\xd4 1.1.1.1 \xb5\xc4\xbb\xd8\xb8\xb4: \xd7\xd6\xbd\xda=32 \xca\xb1\xbc\xe4=20ms TTL=57\r\n" +
			"    \xd7\xee\xb6\xcc = 10ms\xa3\xac\xd7\xee\xb3\xa4 = 20ms\xa3\xac\xc6\xbd\xbe\xf9 = 15ms\r\n"
		lat, loss, status, _ := parsePingOutputForOS("windows", output)
		if status != "ok" {
			t.Fatalf("expected ok for GBK partial loss, got status=%q loss=%.2f", status, loss)
		}
		if math.Abs(loss-33.33) > 0.1 {
			t.Fatalf("expected loss≈33.33%%, got %.2f", loss)
		}
		if lat == nil || math.Abs(*lat-15.0) > 0.01 {
			t.Fatalf("expected latency=15.0, got %v", lat)
		}
	})

	t.Run("Chinese GBK 100% timeout", func(t *testing.T) {
		output := "\xc7\xeb\xc7\xf3\xb3\xac\xca\xb1\xa1\xa3\r\n" +
			"\xc7\xeb\xc7\xf3\xb3\xac\xca\xb1\xa1\xa3\r\n" +
			"\xc7\xeb\xc7\xf3\xb3\xac\xca\xb1\xa1\xa3\r\n" +
			"    \xca\xfd\xbe\xdd\xb0\xfc: \xd2\xd1\xb7\xa2\xcb\xcd = 3\xa3\xac\xd2\xd1\xbd\xd3\xca\xd5 = 0\xa3\xac\xb6\xaa\xca\xa7 = 3 (100% \xb6\xaa\xca\xa7)\r\n"
		lat, loss, status, _ := parsePingOutputForOS("windows", output)
		if status != "timeout" || loss != 100 || lat != nil {
			t.Fatalf("expected timeout/100%%/nil, got status=%q loss=%.2f lat=%v", status, loss, lat)
		}
	})
}

func TestNewPingCommandForOSDarwinAndFreeBSD(t *testing.T) {
	ctx := context.Background()

	t.Run("darwin IPv4 uses -W 2000", func(t *testing.T) {
		cmd := newPingCommandForOS(ctx, "darwin", "/sbin/ping", "/sbin/ping6", "1.1.1.1")
		want := []string{"/sbin/ping", "-c", "3", "-W", "2000", "1.1.1.1"}
		if !slices.Equal(cmd.Args, want) {
			t.Fatalf("got args %v, want %v", cmd.Args, want)
		}
	})

	t.Run("darwin IPv6 uses ping6 without -W", func(t *testing.T) {
		cmd := newPingCommandForOS(ctx, "darwin", "/sbin/ping", "/sbin/ping6", "2606:4700:4700::1111")
		want := []string{"/sbin/ping6", "-c", "3", "2606:4700:4700::1111"}
		if !slices.Equal(cmd.Args, want) {
			t.Fatalf("got args %v, want %v", cmd.Args, want)
		}
	})

	t.Run("freebsd IPv4 uses -W 2000 milliseconds", func(t *testing.T) {
		cmd := newPingCommandForOS(ctx, "freebsd", "/sbin/ping", "", "1.1.1.1")
		want := []string{"/sbin/ping", "-c", "3", "-W", "2000", "1.1.1.1"}
		if !slices.Equal(cmd.Args, want) {
			t.Fatalf("got args %v, want %v", cmd.Args, want)
		}
	})

	t.Run("freebsd IPv6 uses -6 without -W", func(t *testing.T) {
		cmd := newPingCommandForOS(ctx, "freebsd", "/sbin/ping", "", "2606:4700:4700::1111")
		want := []string{"/sbin/ping", "-6", "-c", "3", "2606:4700:4700::1111"}
		if !slices.Equal(cmd.Args, want) {
			t.Fatalf("got args %v, want %v", cmd.Args, want)
		}
	})
}

func TestRemoteUpdateCapableRespectsCanCurrentDeployUpdate(t *testing.T) {
	orig := canCurrentDeployUpdate
	defer func() { canCurrentDeployUpdate = orig }()

	cfg := Config{
		ServerURL: "https://monitor.example.com",
		NodeID:    "node-cap",
	}

	canCurrentDeployUpdate = func() bool { return false }
	if remoteUpdateCapableForConfig(cfg) {
		t.Fatalf("expected remoteUpdateCapableForConfig=false when deployment cannot update")
	}
	runner := newAgentRunner(cfg, &fakeControlPlane{}, nil)
	if runner.updateCapable {
		t.Fatalf("expected runner.updateCapable=false when deployment cannot update")
	}

	canCurrentDeployUpdate = func() bool { return true }
	if !remoteUpdateCapableForConfig(cfg) {
		t.Fatalf("expected remoteUpdateCapableForConfig=true when deployment can update")
	}
	runner2 := newAgentRunner(cfg, &fakeControlPlane{}, nil)
	if !runner2.updateCapable {
		t.Fatalf("expected runner.updateCapable=true when deployment can update")
	}
}

func TestApplyBinarySelfUpdateRestoresBackupAndReportsFailedOnRestartError(t *testing.T) {
	origCanSelfUpdate := canSelfUpdate
	origApplyAsset := applyBinaryReleaseAsset
	origRestart := restartSelf
	origRestore := restoreExecutableBackup
	defer func() {
		canSelfUpdate = origCanSelfUpdate
		applyBinaryReleaseAsset = origApplyAsset
		restartSelf = origRestart
		restoreExecutableBackup = origRestore
	}()

	canSelfUpdate = func() bool { return true }
	applyBinaryReleaseAsset = func(context.Context, string, string, string, string) error {
		return nil
	}
	wantErr := errors.New("exec format error")
	restartSelf = func() error { return wantErr }
	restored := 0
	restoreExecutableBackup = func() error {
		restored++
		return nil
	}

	type reportedState struct {
		state   string
		version string
		message string
	}
	var states []reportedState
	report := func(_ context.Context, _ string, state, version, message string) error {
		states = append(states, reportedState{state: state, version: version, message: message})
		return nil
	}

	err := applyBinarySelfUpdate(
		context.Background(),
		report,
		&RemoteUpdateInstruction{ID: "upd-restart-fail", Version: "v1.2.3"},
		"v1.2.2",
		"v1.2.3",
	)
	if !errors.Is(err, wantErr) {
		t.Fatalf("expected restart error %v, got %v", wantErr, err)
	}
	if restored != 1 {
		t.Fatalf("expected RestoreExecutableBackup called once, got %d", restored)
	}
	if len(states) != 3 || states[0].state != "updating" || states[1].state != "restarting" || states[2].state != "failed" || states[2].message != wantErr.Error() {
		t.Fatalf("unexpected reported update states: %+v", states)
	}
}

func TestReadTrimmedFileStripsUTF8BOM(t *testing.T) {
	dir := t.TempDir()
	withBOM := filepath.Join(dir, "node-id")
	if err := os.WriteFile(withBOM, []byte("\ufeff  node-abc-123 \r\n"), 0o600); err != nil {
		t.Fatalf("write file: %v", err)
	}
	got, err := readTrimmedFile(withBOM)
	if err != nil || got != "node-abc-123" {
		t.Fatalf("expected BOM stripped to node-abc-123, got %q err=%v", got, err)
	}

	bomOnly := filepath.Join(dir, "bom-only")
	if err := os.WriteFile(bomOnly, []byte("\ufeff   \r\n"), 0o600); err != nil {
		t.Fatalf("write bom-only: %v", err)
	}
	if _, err := readTrimmedFile(bomOnly); !errors.Is(err, os.ErrInvalid) {
		t.Fatalf("expected os.ErrInvalid for BOM-only file, got %v", err)
	}
}

func TestReconcileDiskDetailsWithRemoteMountsHotAddAndRemove(t *testing.T) {
	poh := uint64(1200)
	base := []metrics.DiskDevice{
		{Name: "PhysicalDrive0", Model: "Samsung 990 PRO", Type: "NVMe", System: true, Total: 1_000_000_000_000, PowerOnHours: &poh},
	}

	// No remote mounts before or after -> no change (0 wire overhead).
	if _, changed := reconcileDiskDetailsWithRemoteMounts(base, nil); changed {
		t.Fatalf("expected unchanged when no remote mounts added")
	}

	// Hot-add a program-mounted local cloud drive Z: after agent startup.
	mounted := []metrics.DiskDevice{
		{Name: "Z:", Model: "115 · NTFS", Type: "Cloud", Total: 10_000_000_000_000, Used: 2_000_000_000_000, Free: 8_000_000_000_000, UsedPercent: 20},
	}
	added, changed := reconcileDiskDetailsWithRemoteMounts(base, mounted)
	if !changed || len(added) != 2 {
		t.Fatalf("expected Z: hot-added into DiskDetails, got changed=%v len=%d devs=%+v", changed, len(added), added)
	}
	if added[0].Name != "PhysicalDrive0" || added[0].PowerOnHours == nil || *added[0].PowerOnHours != 1200 {
		t.Fatalf("expected physical disk & SMART preserved first, got %+v", added[0])
	}
	if added[1].Name != "Z:" || added[1].Type != "Cloud" {
		t.Fatalf("expected mounted Z: Cloud drive second, got %+v", added[1])
	}

	// Same mount set -> no change.
	if _, changedAgain := reconcileDiskDetailsWithRemoteMounts(added, mounted); changedAgain {
		t.Fatalf("expected unchanged on identical mounted set")
	}

	// Significant usage percent shift (>= 1%) refreshes mounted drive usage in DiskDetails.
	mountedUpdated := []metrics.DiskDevice{
		{Name: "Z:", Model: "115 · NTFS", Type: "Cloud", Total: 10_000_000_000_000, Used: 3_500_000_000_000, Free: 6_500_000_000_000, UsedPercent: 35},
	}
	refreshed, changedUsage := reconcileDiskDetailsWithRemoteMounts(added, mountedUpdated)
	if !changedUsage || len(refreshed) != 2 || refreshed[1].Used != 3_500_000_000_000 {
		t.Fatalf("expected usage percent shift to refresh Z:, got changed=%v devs=%+v", changedUsage, refreshed)
	}

	// Unmounting Z: removes it while preserving PhysicalDrive0.
	removed, changedRemove := reconcileDiskDetailsWithRemoteMounts(refreshed, nil)
	if !changedRemove || len(removed) != 1 || removed[0].Name != "PhysicalDrive0" {
		t.Fatalf("expected Z: removed on unmount, got changed=%v devs=%+v", changedRemove, removed)
	}

	// Physical-diskless container (empty snapshot) still picks up newly mounted remote drives.
	fromEmpty, changedEmpty := reconcileDiskDetailsWithRemoteMounts(nil, mounted)
	if !changedEmpty || len(fromEmpty) != 1 || fromEmpty[0].Name != "Z:" {
		t.Fatalf("expected empty snapshot to adopt mounted remote drive, got changed=%v devs=%+v", changedEmpty, fromEmpty)
	}
}

func TestMarkDiskDetailsDirtyIfPresentRequeuesSnapshot(t *testing.T) {
	runner := newAgentRunner(Config{ServerURL: "https://monitor.example.com", NodeID: "n1"}, &fakeControlPlane{}, nil)
	runner.markDiskDetailsDirtyIfPresent()
	if _, _, _, ok := runner.peekPendingDiskDetails(); ok {
		t.Fatalf("empty snapshot should not be marked dirty")
	}

	runner.diskDetailsMu.Lock()
	runner.diskDetailsSnapshot = []metrics.DiskDevice{{Name: "PhysicalDrive0", Type: "NVMe", System: true}}
	runner.diskDetailsUpdatedAt = 12345
	runner.diskDetailsDirty = false
	runner.diskDetailsMu.Unlock()

	runner.markDiskDetailsDirtyIfPresent()
	snap, updatedAt, _, ok := runner.peekPendingDiskDetails()
	if !ok || len(snap) != 1 || snap[0].Name != "PhysicalDrive0" || updatedAt != 12345 {
		t.Fatalf("expected cached DiskDetails requeued after token refresh, got ok=%v updatedAt=%d snap=%+v", ok, updatedAt, snap)
	}
}

func TestSyncMountedRemoteDiskDetailsSkipsWhileSweepRunningAndPreservesCollectedMounts(t *testing.T) {
	collector := metrics.NewCollector("node-sync-race", "node-sync-race", "", nil)
	// First run Collect() to populate tick-1 remoteDiskAt, then CollectDiskDetails() so collector marks collectedOnce and syncs remote cache.
	_ = collector.Collect()
	devs, _ := collector.CollectDiskDetails(context.Background())

	runner := newAgentRunner(Config{ServerURL: "https://monitor.example.com", NodeID: "node-sync-race"}, &fakeControlPlane{}, collector)

	// While a CollectDiskDetails sweep is actively running, syncMountedRemoteDiskDetails must NOT write a partial snapshot.
	runner.diskDetailsMu.Lock()
	runner.diskDetailsRunning = true
	runner.diskDetailsSnapshot = nil
	runner.diskDetailsDirty = false
	runner.diskDetailsMu.Unlock()

	runner.syncMountedRemoteDiskDetails()

	runner.diskDetailsMu.Lock()
	if runner.diskDetailsDirty || len(runner.diskDetailsSnapshot) != 0 {
		t.Fatalf("expected syncMountedRemoteDiskDetails skipped while diskDetailsRunning=true, got dirty=%v snap=%+v", runner.diskDetailsDirty, runner.diskDetailsSnapshot)
	}
	// Finish sweep with collected devices (matching collector's freshly synced remote mounts).
	runner.diskDetailsRunning = false
	runner.diskDetailsSnapshot = cloneDiskDevices(devs)
	runner.diskDetailsDirty = false
	runner.diskDetailsMu.Unlock()

	// Subsequent tick sync must NOT regress or mark dirty when remote mounts match CollectDiskDetails results.
	runner.syncMountedRemoteDiskDetails()

	runner.diskDetailsMu.Lock()
	defer runner.diskDetailsMu.Unlock()
	if runner.diskDetailsDirty {
		t.Fatalf("expected no spurious regression/dirty when remote cache was synced from CollectDiskDetails, snap=%+v", runner.diskDetailsSnapshot)
	}
	if len(runner.diskDetailsSnapshot) != len(devs) {
		t.Fatalf("expected DiskDetails snapshot preserved (%d), got %d", len(devs), len(runner.diskDetailsSnapshot))
	}
}

func TestSyncMountedRemoteDiskDetailsConcurrentWithSweepCompletionNoDeadlockOrRegression(t *testing.T) {
	collector := metrics.NewCollector("node-sync-stress", "node-sync-stress", "", nil)
	_ = collector.Collect()
	_, _ = collector.CollectDiskDetails(context.Background())

	runner := newAgentRunner(Config{ServerURL: "https://monitor.example.com", NodeID: "node-sync-stress"}, &fakeControlPlane{}, collector)
	finalMount := metrics.DiskDevice{
		Name:        "/mnt/rclone-final",
		Model:       "gdrive:media",
		Type:        "Cloud",
		Total:       1_000_000_000_000,
		Used:        250_000_000_000,
		Free:        750_000_000_000,
		UsedPercent: 25,
	}
	basePhys := metrics.DiskDevice{
		Name:   "nvme0n1",
		Model:  "NVMe SSD",
		Type:   "NVMe",
		System: true,
		Total:  500_000_000_000,
	}
	runner.collectDiskDetails = func(ctx context.Context) ([]metrics.DiskDevice, string) {
		return []metrics.DiskDevice{basePhys, finalMount}, "NVMe"
	}

	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				runner.syncMountedRemoteDiskDetails()
			}
		}
	}()

	for i := 0; i < 20; i++ {
		runner.diskDetailsMu.Lock()
		runner.diskDetailsLastAt = time.Time{}
		runner.diskDetailsMu.Unlock()
		runner.triggerDiskDetailsSweepIfNeeded(context.Background(), time.Hour)
		runner.diskWG.Wait()
	}
	close(stop)
	wg.Wait()

	runner.diskDetailsMu.Lock()
	defer runner.diskDetailsMu.Unlock()
	if len(runner.diskDetailsSnapshot) == 0 || runner.diskDetailsSnapshot[0].Name != "nvme0n1" {
		t.Fatalf("expected physical disk preserved after concurrent sync/sweep, got %+v", runner.diskDetailsSnapshot)
	}
}
