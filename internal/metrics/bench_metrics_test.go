package metrics

import (
	"bufio"
	"bytes"
	"fmt"
	"testing"
)

func makeBenchNodeStats() NodeStats {
	e3d, ecopy, eenc, edec := 42.5, 8.0, 15.2, 6.4
	lat1, lat2, lat3, lat4 := 12.4, 28.9, 45.1, 102.3
	poh, rb, wb := uint64(12345), uint64(50_000_000_000), uint64(80_000_000_000)
	return NodeStats{
		NodeID:       "node-bench-01",
		NodeName:     "prod-tokyo-01",
		Hostname:     "prod-tokyo-01.internal",
		OS:           "Ubuntu 24.04 LTS",
		Arch:         "amd64",
		NetSpeedMbps: 10000,
		CPU:          CPUInfo{UsagePercent: 37.5, Load1: 1.2, Load5: 1.1, Load15: 0.9, Model: "AMD EPYC 7763 64-Core Processor", Cores: 64},
		Memory:       MemInfo{Total: 128 << 30, Used: 64 << 30, Free: 64 << 30, UsedPercent: 50.0},
		Disk: []DiskPartition{
			{Device: "/dev/nvme0n1p1", Mountpoint: "/", Fstype: "ext4", Total: 1 << 40, Used: 400 << 30, Free: 600 << 30, UsedPercent: 39.1},
			{Device: "/dev/nvme1n1p1", Mountpoint: "/data", Fstype: "xfs", Total: 4 << 40, Used: 1 << 40, Free: 3 << 40, UsedPercent: 25.0},
		},
		DiskIO:  DiskIO{ReadBytes: 1 << 35, WriteBytes: 1 << 36, ReadBytesPerSec: 120e6, WriteBytesPerSec: 85e6},
		Network: NetworkIO{BytesSent: 1 << 38, BytesRecv: 1 << 39, TxBytesPerSec: 50e6, RxBytesPerSec: 90e6},
		DiskDetails: []DiskDevice{
			{Name: "nvme0n1", Model: "Samsung SSD 990 PRO 2TB", Type: "NVMe", System: true, Total: 2 << 40, Used: 800 << 30, Free: 1200 << 30, UsedPercent: 40, PowerOnHours: &poh, ReadBytes: &rb, WriteBytes: &wb, ReadBytesPerSec: 50e6, WriteBytesPerSec: 40e6},
			{Name: "nvme1n1", Model: "WD Black SN850X 4TB", Type: "NVMe", Total: 4 << 40, Used: 1 << 40, Free: 3 << 40, UsedPercent: 25, PowerOnHours: &poh, ReadBytes: &rb, WriteBytes: &wb, ReadBytesPerSec: 70e6, WriteBytesPerSec: 45e6},
			{Name: "sda", Model: "WDC WD140EDGZ-11B1PA0", Type: "HDD", Total: 14 << 40, Used: 8 << 40, Free: 6 << 40, UsedPercent: 57.1, PowerOnHours: &poh, ReadBytes: &rb, WriteBytes: &wb},
			{Name: "sdb", Model: "Seagate Exos X18 18TB", Type: "HDD", Total: 18 << 40, Used: 9 << 40, Free: 9 << 40, UsedPercent: 50, PowerOnHours: &poh, ReadBytes: &rb, WriteBytes: &wb},
			{Name: "/mnt/rclone-archive", Model: "rclone-s3:prod-backups", Type: "Cloud", Total: 100 << 40, Used: 20 << 40, Free: 80 << 40, UsedPercent: 20},
			{Name: "/mnt/nas-media", Model: "10.0.0.10:/volume1/media", Type: "Network", Total: 50 << 40, Used: 30 << 40, Free: 20 << 40, UsedPercent: 60},
		},
		GPU: []GPUInfo{
			{Index: 0, ID: "GPU-0001", Name: "NVIDIA RTX 4090", Vendor: "NVIDIA", DriverVersion: "576.80", UtilizationPercent: 62.5, Engine3DPercent: &e3d, EngineCopyPercent: &ecopy, EngineVideoEncodePercent: &eenc, EngineVideoDecodePercent: &edec, MemoryTotal: 24 << 30, MemoryUsed: 12 << 30, MemoryFree: 12 << 30, MemoryUsedPercent: 50, TemperatureC: 64, PowerW: 280.5},
			{Index: 1, ID: "GPU-0002", Name: "NVIDIA RTX 4090", Vendor: "NVIDIA", DriverVersion: "576.80", UtilizationPercent: 31.0, Engine3DPercent: &e3d, EngineCopyPercent: &ecopy, EngineVideoEncodePercent: &eenc, EngineVideoDecodePercent: &edec, MemoryTotal: 24 << 30, MemoryUsed: 6 << 30, MemoryFree: 18 << 30, MemoryUsedPercent: 25, TemperatureC: 55, PowerW: 190.2},
		},
		NetworkTests: []NetworkTestResult{
			{Name: "Tokyo-ICMP", Type: "icmp", Host: "1.1.1.1", LatencyMs: &lat1, PacketLoss: 0, Status: "ok"},
			{Name: "HK-TCP", Type: "tcp", Host: "8.8.8.8", Port: 443, LatencyMs: &lat2, PacketLoss: 0, Status: "ok"},
			{Name: "SG-ICMP", Type: "icmp", Host: "9.9.9.9", LatencyMs: &lat3, PacketLoss: 1.5, Status: "ok"},
			{Name: "US-TCP", Type: "tcp", Host: "208.67.222.222", Port: 443, LatencyMs: &lat4, PacketLoss: 0, Status: "ok"},
		},
	}
}

func makeProcNetPayload10k() []byte {
	var buf bytes.Buffer
	buf.Grow(10000 * 155)
	buf.WriteString("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n")
	for i := range 10000 {
		idx := i
		if i%20 == 0 && i > 0 {
			idx = i - 1
		}
		fmt.Fprintf(&buf, "%4d: %08X:%04X %08X:%04X %02X 00000000:00000000 00:00000000 00000000  1000        0 %d 1 0000000000000000 100 0 0 10 0\n",
			i, uint32(0x0100007F+idx/256), uint16(1024+idx%60000), uint32(0x0A000001+idx), uint16(443+idx%16), uint8(1+idx%11), 100000+i)
	}
	return buf.Bytes()
}

func countProcNetBaseline(data []byte) int {
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 16*1024), 1024*1024)
	first := true
	seen := make(map[string]struct{})
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		fields := bytes.Fields(sc.Bytes())
		if len(fields) < 10 {
			continue
		}
		key := string(fields[1]) + " " + string(fields[2]) + " " + string(fields[3])
		seen[key] = struct{}{}
	}
	return len(seen)
}

func TestCountProcNetReaderMatchesBaseline(t *testing.T) {
	payload := makeProcNetPayload10k()
	got, want := countProcNetReader(bytes.NewReader(payload)), countProcNetBaseline(payload)
	if got != want {
		t.Fatalf("10k ipv4 mismatch: got %d want %d", got, want)
	}
	v6 := "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\r\n" +
		"   0: 00000000000000000000000000000000:0050 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 100 1 0\r\n" +
		"   1: 00000000000000000000000000000000:0050 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 101 1 0\n" +
		"   2: 00000000000000000000000001000000:01BB 00000000000000000000000002000000:C001 01 00000000:00000000 00:00000000 00000000  1000        0 102 1 0\n" +
		"   3: SHORT LINE\n" +
		"   4: NONHEX:ZZZ OTHER:111 ZZ 0:0 0:0 0 0 0 103"
	if g, w := countProcNetReader(bytes.NewReader([]byte(v6))), countProcNetBaseline([]byte(v6)); g != w {
		t.Fatalf("v6/edge mismatch: got %d want %d", g, w)
	}
}

func BenchmarkSanitizeNodeStats(b *testing.B) {
	stats := makeBenchNodeStats()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		SanitizeNodeStats(&stats)
	}
}

func BenchmarkProcNetCount10k(b *testing.B) {
	payload := makeProcNetPayload10k()
	var r bytes.Reader
	r.Reset(payload)
	want := countProcNetReader(&r)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r.Reset(payload)
		if got := countProcNetReader(&r); got != want {
			b.Fatalf("got %d want %d", got, want)
		}
	}
}

func BenchmarkProcNetCount10kBaseline(b *testing.B) {
	payload := makeProcNetPayload10k()
	want := countProcNetBaseline(payload)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if got := countProcNetBaseline(payload); got != want {
			b.Fatalf("got %d want %d", got, want)
		}
	}
}
