package agentrpc

import (
	"reflect"
	"strings"
	"testing"

	"cyber_monitor/internal/metrics"

	"google.golang.org/grpc/encoding"
)

func sampleReportStatsRequest() *ReportStatsRequest {
	poh := uint64(12345)
	rb := uint64(9876543210)
	wb := uint64(4567890123)
	e3d := 42.5
	ecopy := 3.2
	eenc := 12.1
	edec := 8.4
	lat1 := 11.25
	lat2 := 24.75
	return &ReportStatsRequest{
		AgentToken: "cm_tok_a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6",
		Stats: metrics.NodeStats{
			NodeID:              "550e8400-e29b-41d4-a716-446655440000",
			NodeName:            "prod-web-01",
			NodeAlias:           "Tokyo Edge 01",
			NodeGroup:           "ap-northeast",
			Hostname:            "prod-web-01.example.com",
			PublicIPv4:          "203.0.113.10",
			PublicIPv6:          "2001:db8::10",
			OS:                  "Ubuntu 24.04.1 LTS",
			Arch:                "amd64",
			Virtualization:      "kvm",
			StaticInfo:          true,
			StaticUpdatedAt:     1733623200,
			DeployMode:          "systemd",
			DockerManagedUpdate: false,
			AgentVersion:        "v1.5.0",
			AgentRemoteUpdate:   true,
			UptimeSec:           864123,
			Timestamp:           1733623456,
			NetSpeedMbps:        10000,
			CPU: metrics.CPUInfo{
				UsagePercent: 23.45,
				Load1:        0.82,
				Load5:        0.76,
				Load15:       0.64,
				Model:        "AMD EPYC 9654 96-Core Processor",
				Cores:        16,
			},
			Memory: metrics.MemInfo{
				Total:       34359738368,
				Used:        12884901888,
				Free:        21474836480,
				UsedPercent: 37.5,
			},
			Disk: []metrics.DiskPartition{
				{Device: "/dev/nvme0n1p1", Mountpoint: "/", Fstype: "ext4", Total: 500000000000, Used: 150000000000, Free: 350000000000, UsedPercent: 30.0},
				{Device: "/dev/nvme1n1p1", Mountpoint: "/data", Fstype: "xfs", Total: 2000000000000, Used: 800000000000, Free: 1200000000000, UsedPercent: 40.0},
			},
			DiskType: "NVMe",
			DiskIO: metrics.DiskIO{
				ReadBytes:        112233445566,
				WriteBytes:       665544332211,
				ReadBytesPerSec:  12582912.5,
				WriteBytesPerSec: 8388608.25,
			},
			DiskDetails: []metrics.DiskDevice{
				{
					Name: "nvme0n1", Model: "Samsung 990 PRO 2TB", Type: "NVMe", System: true,
					Total: 2000398934016, Used: 600000000000, Free: 1400398934016, UsedPercent: 29.99,
					PowerOnHours: &poh, ReadBytes: &rb, WriteBytes: &wb,
					ReadBytesPerSec: 1024000, WriteBytesPerSec: 512000,
				},
			},
			DiskDetailsCollected: true,
			DiskDetailsUpdatedAt: 1733620000,
			Network: metrics.NetworkIO{
				BytesSent:     998877665544,
				BytesRecv:     445566778899,
				TxBytesPerSec: 52428800,
				RxBytesPerSec: 104857600,
			},
			GPU: []metrics.GPUInfo{
				{
					Index: 0, ID: "GPU-001", Name: "NVIDIA L40S", Vendor: "NVIDIA",
					DriverVersion: "550.90.07", DriverDate: "2024-05-30", DirectXVersion: "12.0",
					UtilizationPercent: 45.2,
					Engine3DPercent:    &e3d, EngineCopyPercent: &ecopy,
					EngineVideoEncodePercent: &eenc, EngineVideoDecodePercent: &edec,
					MemoryTotal: 48318382080, MemoryUsed: 16106127360, MemoryFree: 32212254720, MemoryUsedPercent: 33.33,
					SharedMemoryTotal: 1073741824, SharedMemoryUsed: 268435456,
					TemperatureC: 58.0, PowerW: 165.4,
				},
			},
			GPUCollected:        true,
			ProcessCount:        214,
			TCPConns:            1280,
			UDPConns:            42,
			NetworkTestsChanged: true,
			NetworkTests: []metrics.NetworkTestResult{
				{Name: "Cloudflare", Type: "icmp", Host: "1.1.1.1", LatencyMs: &lat1, PacketLoss: 0, Status: "ok", CheckedAt: 1733623455},
				{Name: "Google TCP", Type: "tcp", Host: "8.8.8.8", Port: 443, LatencyMs: &lat2, PacketLoss: 0, Status: "ok", CheckedAt: 1733623455},
			},
		},
	}
}

func activeRPCCodec() encoding.Codec {
	if c := encoding.GetCodec("cmbin"); c != nil {
		return c
	}
	return GobCodec{}
}

func TestBinCodecRoundTripAllMessages(t *testing.T) {
	c := encoding.GetCodec("cmbin")
	if c == nil {
		t.Skip("cmbin codec not registered")
	}

	cases := []struct {
		name string
		in   any
		out  func() any
	}{
		{"RegisterRequest", &RegisterRequest{NodeID: "n1", BootstrapToken: "boot-tok"}, func() any { return new(RegisterRequest) }},
		{"RegisterResponse", &RegisterResponse{NodeID: "n1", AgentToken: "agent-tok"}, func() any { return new(RegisterResponse) }},
		{"ConfigRequest", &ConfigRequest{NodeID: "n1", AgentToken: "tok", Capabilities: []string{AgentCapabilityDedicatedToken, AgentCapabilityRemoteUpdate}}, func() any { return new(ConfigRequest) }},
		{"ConfigRequestEmpty", &ConfigRequest{NodeID: "n1"}, func() any { return new(ConfigRequest) }},
		{"ConfigResponseFull", &ConfigResponse{
			Alias: "Edge", Group: "prod", AgentToken: "tok2",
			Tests:                []metrics.NetworkTestConfig{{Name: "DNS", Type: "tcp", Host: "1.1.1.1", Port: 443, IntervalSec: 5, PublicOnly: true}},
			TestIntervalSec:      10,
			DiskCheckIntervalSec: 86400,
			Update:               &UpdateInstruction{ID: "u1", Version: "v2.0.0", DownloadURL: "https://example.com/bin", ChecksumURL: "https://example.com/sum", RequestedAt: 1733623456},
		}, func() any { return new(ConfigResponse) }},
		{"ConfigResponseMinimal", &ConfigResponse{Alias: "A"}, func() any { return new(ConfigResponse) }},
		{"ReportStatsRequest", sampleReportStatsRequest(), func() any { return new(ReportStatsRequest) }},
		{"ReportStatsRequestMinimal", &ReportStatsRequest{AgentToken: "t", Stats: metrics.NodeStats{NodeID: "n1"}}, func() any { return new(ReportStatsRequest) }},
		{"ReportStatsResponse", &ReportStatsResponse{Status: "ok", RefreshConfig: true}, func() any { return new(ReportStatsResponse) }},
		{"ReportUpdateRequest", &ReportUpdateRequest{NodeID: "n1", AgentToken: "t", UpdateID: "u1", State: "updating", Version: "v2.0.0", Message: "downloading"}, func() any { return new(ReportUpdateRequest) }},
		{"ReportUpdateRequestLongStr", &ReportUpdateRequest{NodeID: "n1", Message: strings.Repeat("x", 300)}, func() any { return new(ReportUpdateRequest) }},
		{"ReportUpdateRequestLargePayload", &ReportUpdateRequest{NodeID: "n1", Message: strings.Repeat("z", 20000)}, func() any { return new(ReportUpdateRequest) }},
		{"ReportUpdateResponse", &ReportUpdateResponse{Status: "ok"}, func() any { return new(ReportUpdateResponse) }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := c.Marshal(tc.in)
			if err != nil {
				t.Fatalf("Marshal failed: %v", err)
			}
			dst := tc.out()
			if err := c.Unmarshal(raw, dst); err != nil {
				t.Fatalf("Unmarshal failed: %v", err)
			}
			if !reflect.DeepEqual(tc.in, dst) {
				t.Fatalf("round-trip mismatch:\ngot:  %#v\nwant: %#v", dst, tc.in)
			}
		})
	}

	// Verify malformed / truncated / wrong-tag / huge-length / trailing-byte frames fail safely without panic.
	badFrames := [][]byte{
		nil,
		{},
		{0x80},
		{2, 1},
		{0x80, 99},
		{0x80, 1, 255, 0xff, 0xff, 0xff, 0xff},
		{0x80, 3, 0, 0, 0xff, 0xff, 0xff, 0xff},
	}
	for _, raw := range badFrames {
		if err := c.Unmarshal(raw, new(ConfigRequest)); err == nil {
			t.Fatalf("expected error for malformed frame %x", raw)
		}
		if err := c.Unmarshal(raw, new(ReportStatsRequest)); err == nil {
			t.Fatalf("expected error for malformed ReportStatsRequest frame %x", raw)
		}
	}
	// Every strict prefix of a full ReportStatsRequest must fail cleanly without panic; trailing byte must also fail.
	fullRaw, err := c.Marshal(sampleReportStatsRequest())
	if err != nil {
		t.Fatalf("Marshal full ReportStatsRequest: %v", err)
	}
	for n := 0; n < len(fullRaw); n++ {
		if err := c.Unmarshal(fullRaw[:n], new(ReportStatsRequest)); err == nil {
			t.Fatalf("expected error for truncated ReportStatsRequest prefix len=%d/%d", n, len(fullRaw))
		}
	}
	if err := c.Unmarshal(append(append([]byte(nil), fullRaw...), 0), new(ReportStatsRequest)); err == nil {
		t.Fatalf("expected error for trailing byte on ReportStatsRequest")
	}
	// Verify GobCodec backward compatibility and that cmbin byte 0 fails GobCodec.
	gobCodec := encoding.GetCodec("cmgob")
	if gobCodec == nil {
		t.Fatal("cmgob codec not registered")
	}
	gobRaw, err := gobCodec.Marshal(sampleReportStatsRequest())
	if err != nil {
		t.Fatalf("GobCodec.Marshal failed: %v", err)
	}
	var gobDst ReportStatsRequest
	if err := gobCodec.Unmarshal(gobRaw, &gobDst); err != nil {
		t.Fatalf("GobCodec.Unmarshal failed: %v", err)
	}
	if !reflect.DeepEqual(sampleReportStatsRequest(), &gobDst) {
		t.Fatal("GobCodec round-trip mismatch")
	}
	if err := gobCodec.Unmarshal(fullRaw, new(ReportStatsRequest)); err == nil {
		t.Fatal("expected GobCodec to reject cmbin payload")
	}
	// Verify typed nil pointers are rejected cleanly and reused destination structs are reset.
	if _, err := c.Marshal((*ReportStatsRequest)(nil)); err == nil {
		t.Fatal("expected error marshaling nil *ReportStatsRequest")
	}
	if _, err := c.Marshal((*RegisterRequest)(nil)); err == nil {
		t.Fatal("expected error marshaling nil *RegisterRequest")
	}
	reused := sampleReportStatsRequest()
	minReq := &ReportStatsRequest{AgentToken: "t", Stats: metrics.NodeStats{NodeID: "n2"}}
	minRaw, err := c.Marshal(minReq)
	if err != nil {
		t.Fatalf("Marshal minimal ReportStatsRequest: %v", err)
	}
	if err := c.Unmarshal(minRaw, reused); err != nil {
		t.Fatalf("Unmarshal minimal into reused dst: %v", err)
	}
	if !reflect.DeepEqual(minReq, reused) {
		t.Fatalf("reused destination not reset:\ngot:  %#v\nwant: %#v", reused, minReq)
	}
}

func sampleHeartbeatStatsRequest() *ReportStatsRequest {
	lat1 := 11.25
	return &ReportStatsRequest{
		AgentToken: "cm_tok_a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6",
		Stats: metrics.NodeStats{
			NodeID:            "550e8400-e29b-41d4-a716-446655440000",
			NodeName:          "prod-web-01",
			NodeAlias:         "Tokyo Edge 01",
			NodeGroup:         "ap-northeast",
			Hostname:          "prod-web-01.example.com",
			PublicIPv4:        "203.0.113.10",
			DeployMode:        "systemd",
			AgentVersion:      "v1.5.0",
			AgentRemoteUpdate: true,
			UptimeSec:         864123,
			Timestamp:         1733623456,
			NetSpeedMbps:      10000,
			CPU: metrics.CPUInfo{
				UsagePercent: 23.45,
				Load1:        0.82,
				Load5:        0.76,
				Load15:       0.64,
				Cores:        16,
			},
			Memory: metrics.MemInfo{
				Total:       34359738368,
				Used:        12884901888,
				Free:        21474836480,
				UsedPercent: 37.5,
			},
			Disk: []metrics.DiskPartition{
				{Device: "/dev/nvme0n1p1", Mountpoint: "/", Fstype: "ext4", Total: 500000000000, Used: 150000000000, Free: 350000000000, UsedPercent: 30.0},
				{Device: "/dev/nvme1n1p1", Mountpoint: "/data", Fstype: "xfs", Total: 2000000000000, Used: 800000000000, Free: 1200000000000, UsedPercent: 40.0},
			},
			DiskIO: metrics.DiskIO{
				ReadBytes:        112233445566,
				WriteBytes:       665544332211,
				ReadBytesPerSec:  12582912.5,
				WriteBytesPerSec: 8388608.25,
			},
			Network: metrics.NetworkIO{
				BytesSent:     998877665544,
				BytesRecv:     445566778899,
				TxBytesPerSec: 52428800,
				RxBytesPerSec: 104857600,
			},
			ProcessCount:        214,
			TCPConns:            1280,
			UDPConns:            42,
			NetworkTestsChanged: true,
			NetworkTests: []metrics.NetworkTestResult{
				{Name: "Cloudflare", Type: "icmp", Host: "1.1.1.1", LatencyMs: &lat1, PacketLoss: 0, Status: "ok", CheckedAt: 1733623455},
			},
		},
	}
}

func benchCodecRoundTrip(b *testing.B, codec encoding.Codec, req *ReportStatsRequest) {
	var dst ReportStatsRequest
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		raw, err := codec.Marshal(req)
		if err != nil {
			b.Fatal(err)
		}
		if err := codec.Unmarshal(raw, &dst); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCodecReportStatsRoundTrip(b *testing.B) {
	req := sampleHeartbeatStatsRequest()
	b.Run("Active", func(b *testing.B) {
		benchCodecRoundTrip(b, activeRPCCodec(), req)
	})
	b.Run("GobCodec", func(b *testing.B) {
		benchCodecRoundTrip(b, GobCodec{}, req)
	})
	b.Run("BinCodec", func(b *testing.B) {
		c := encoding.GetCodec("cmbin")
		if c == nil {
			b.Skip("cmbin codec not registered")
		}
		benchCodecRoundTrip(b, c, req)
	})
	full := sampleReportStatsRequest()
	b.Run("FullGobCodec", func(b *testing.B) {
		benchCodecRoundTrip(b, GobCodec{}, full)
	})
	b.Run("FullBinCodec", func(b *testing.B) {
		c := encoding.GetCodec("cmbin")
		if c == nil {
			b.Skip("cmbin codec not registered")
		}
		benchCodecRoundTrip(b, c, full)
	})
}
