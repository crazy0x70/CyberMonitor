package metrics

import (
	"encoding/json"
	"math"
	"math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"
)

func FuzzParseSmartctlJSON(f *testing.F) {
	seeds := [][]byte{
		[]byte(`{}`),
		[]byte(`{"model_name":"Samsung SSD 990 PRO 2TB","device":{"protocol":"NVMe","type":"nvme"},"user_capacity":{"bytes":2000398934016},"nvme_smart_health_information_log":{"power_on_hours":1234,"data_units_read":50000,"data_units_written":80000}}`),
		[]byte(`{"model_name":"WDC WD40EFAX","rotation_rate":5400,"logical_block_size":512,"power_on_time":{"hours":9001},"ata_smart_attributes":{"table":[{"id":9,"name":"Power_On_Hours","raw":{"value":9001,"string":"9001 (12 34)"}},{"id":241,"name":"Total_LBAs_Written","raw":{"value":1000000,"string":"1000000"}},{"id":242,"name":"Total_LBAs_Read","raw":{"value":2000000,"string":"2000000"}}]}}`),
		[]byte(`{"scsi_model_name":"PERC H730P","scsi_error_counter_log":{"read":{"gigabytes_processed":"123.45"},"write":{"gigabytes_processed":"67.89"}}}`),
		[]byte(`{"ata_device_statistics":{"pages":[{"table":[{"name":"Logical Sectors Written","value":42,"flags":{"valid":true}},{"name":"Logical Sectors Read","value":99,"flags":{"valid":false}}]}]}}`),
		[]byte(`{"model_name":"Overflow","nvme_smart_health_information_log":{"data_units_read":18446744073709551615,"data_units_written":18446744073709551615}}`),
		[]byte(`not json`),
		[]byte(``),
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		info, ok := parseSmartctlJSON(raw)
		if !ok {
			return
		}
		if utf8.RuneCountInString(info.Model) > 160 {
			t.Fatalf("parsed Model rune length %d exceeds 160", utf8.RuneCountInString(info.Model))
		}
		if info.Type != "" && info.Type != "NVMe" && info.Type != "SSD" && info.Type != "HDD" {
			t.Fatalf("unexpected smartctl media type %q", info.Type)
		}
	})
}

func FuzzParseMountInfo(f *testing.F) {
	seeds := []string{
		"22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw,errors=remount-ro\n",
		"35 22 0:30 / /mnt/with\\040space ro,nosuid - nfs4 10.0.0.1:/export ro,vers=4.2\n",
		"/dev/nvme0n1p2 / ext4 rw,noatime 0 0\n/dev/sdb1 /data\\040vol xfs ro 0 0\n",
		"malformed line without separator\n",
		"1 2 3:4 / /a - - - -\n",
		"\\777\\000\\040\\\\",
		"",
	}
	for _, s := range seeds {
		f.Add(s, true)
		f.Add(s, false)
	}
	dir := f.TempDir()
	path := filepath.Join(dir, "mountinfo")
	f.Fuzz(func(t *testing.T, content string, isMountInfo bool) {
		if len(content) > 1<<18 {
			content = content[:1<<18]
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatalf("write mount fixture: %v", err)
		}
		mounts, err := parseMountFile(path, isMountInfo)
		if err != nil {
			t.Fatalf("parseMountFile unexpected error: %v", err)
		}
		for _, m := range mounts {
			if m.Device == "" || m.Mountpoint == "" || m.Fstype == "" {
				t.Fatalf("parsed mount has empty required field: %+v", m)
			}
		}
	})
}

func FuzzParseWindowsDiskQueryJSON(f *testing.F) {
	seeds := [][]byte{
		[]byte(`{"PhysicalDisks":[{"DeviceId":"0","FriendlyName":"NVMe SSD","MediaType":"SSD","BusType":"NVMe","Size":512110190592,"DriveLetters":["C:"]}],"MountedDrives":[{"DriveLetter":"C:","FileSystem":"NTFS","DriveType":3}],"PhysicalAccessPaths":["\\\\?\\Volume{abc}\\"]}`),
		[]byte("\xEF\xBB\xBF" + `{"DeviceId":"1","FriendlyName":"Single Object","DriveLetters":"D:"}`),
		[]byte(`[{"DeviceId":"0","DriveLetters":["C:","D:"]}]`),
		[]byte(`null`),
		[]byte(``),
		[]byte(`{invalid`),
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		_, _ = parseWindowsDiskQueryJSON(raw)
	})
}

func propWildFloat(rng *rand.Rand) float64 {
	switch rng.IntN(10) {
	case 0:
		return math.NaN()
	case 1:
		return math.Inf(1)
	case 2:
		return math.Inf(-1)
	case 3:
		return -1e9
	case 4:
		return -0.001
	case 5:
		return 100.0001
	case 6:
		return 1e308
	case 7:
		return 0
	default:
		return (rng.Float64() - 0.5) * 400
	}
}

func propWildFloatPtr(rng *rand.Rand) *float64 {
	if rng.IntN(3) == 0 {
		return nil
	}
	v := propWildFloat(rng)
	return &v
}

func propWildText(rng *rand.Rand) string {
	parts := []string{
		"  Samsung   SSD\t990\nPRO  ",
		strings.Repeat("X", 220),
		"\t\r\n  NVMe\v\fSSD  ",
		"SN-ABC123\x00\x07\x1b[31m",
		"中文磁盘型号" + strings.Repeat("字", 180),
		"",
		"   ",
	}
	return parts[rng.IntN(len(parts))]
}

func propCheckFinitePct(t *testing.T, name string, v float64) {
	t.Helper()
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 || v > 100 {
		t.Fatalf("%s out of [0,100] finite range: %v", name, v)
	}
}

func propCheckFiniteNonNeg(t *testing.T, name string, v float64) {
	t.Helper()
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		t.Fatalf("%s not finite non-negative: %v", name, v)
	}
}

func propCheckCompactText(t *testing.T, name, v string, maxRunes int) {
	t.Helper()
	if utf8.RuneCountInString(v) > maxRunes {
		t.Fatalf("%s rune length %d > %d", name, utf8.RuneCountInString(v), maxRunes)
	}
	if v != strings.TrimSpace(v) || strings.Contains(v, "  ") || strings.ContainsAny(v, "\t\r\n") {
		t.Fatalf("%s not compact whitespace: %q", name, v)
	}
}

func TestPropSanitizeNodeStats(t *testing.T) {
	// Nil safety.
	SanitizeNodeStats(nil)

	rng := rand.New(rand.NewPCG(0x5a7171ce, 0x20261210))
	for iter := range 300 {
		nDisk := rng.IntN(6)
		disks := make([]DiskPartition, nDisk)
		for i := range disks {
			disks[i] = DiskPartition{
				Device:      "/dev/sda",
				Mountpoint:  "/",
				Fstype:      "ext4",
				Total:       rng.Uint64(),
				Used:        rng.Uint64(),
				Free:        rng.Uint64(),
				UsedPercent: propWildFloat(rng),
			}
		}
		nDD := rng.IntN(80) // Intentionally exceeds maxDiskDevices (64)
		dds := make([]DiskDevice, nDD)
		for i := range dds {
			dds[i] = DiskDevice{
				Name:             propWildText(rng),
				Model:            propWildText(rng),
				Type:             propWildText(rng),
				System:           rng.IntN(2) == 1,
				Total:            rng.Uint64(),
				Used:             rng.Uint64(),
				Free:             rng.Uint64(),
				UsedPercent:      propWildFloat(rng),
				ReadBytesPerSec:  propWildFloat(rng),
				WriteBytesPerSec: propWildFloat(rng),
			}
		}
		nGPU := rng.IntN(5)
		gpus := make([]GPUInfo, nGPU)
		for i := range gpus {
			gpus[i] = GPUInfo{
				Index:                    i,
				Name:                     propWildText(rng),
				UtilizationPercent:       propWildFloat(rng),
				MemoryUsedPercent:        propWildFloat(rng),
				TemperatureC:             propWildFloat(rng),
				PowerW:                   propWildFloat(rng),
				Engine3DPercent:          propWildFloatPtr(rng),
				EngineCopyPercent:        propWildFloatPtr(rng),
				EngineVideoEncodePercent: propWildFloatPtr(rng),
				EngineVideoDecodePercent: propWildFloatPtr(rng),
			}
		}
		nNT := rng.IntN(6)
		nts := make([]NetworkTestResult, nNT)
		for i := range nts {
			nts[i] = NetworkTestResult{
				Name:       "probe",
				Type:       "icmp",
				Host:       "1.1.1.1",
				LatencyMs:  propWildFloatPtr(rng),
				PacketLoss: propWildFloat(rng),
				Status:     "ok",
			}
		}

		stats := NodeStats{
			NodeID:       "node-prop",
			NetSpeedMbps: propWildFloat(rng),
			CPU: CPUInfo{
				UsagePercent: propWildFloat(rng),
				Load1:        propWildFloat(rng),
				Load5:        propWildFloat(rng),
				Load15:       propWildFloat(rng),
			},
			Memory:      MemInfo{UsedPercent: propWildFloat(rng)},
			Disk:        disks,
			DiskIO:      DiskIO{ReadBytesPerSec: propWildFloat(rng), WriteBytesPerSec: propWildFloat(rng)},
			DiskDetails: dds,
			Network:     NetworkIO{TxBytesPerSec: propWildFloat(rng), RxBytesPerSec: propWildFloat(rng)},
			GPU:         gpus,
			NetworkTests: nts,
		}

		SanitizeNodeStats(&stats)

		// All numeric invariants.
		propCheckFiniteNonNeg(t, "NetSpeedMbps", stats.NetSpeedMbps)
		propCheckFinitePct(t, "CPU.UsagePercent", stats.CPU.UsagePercent)
		propCheckFiniteNonNeg(t, "CPU.Load1", stats.CPU.Load1)
		propCheckFiniteNonNeg(t, "CPU.Load5", stats.CPU.Load5)
		propCheckFiniteNonNeg(t, "CPU.Load15", stats.CPU.Load15)
		propCheckFinitePct(t, "Memory.UsedPercent", stats.Memory.UsedPercent)
		propCheckFiniteNonNeg(t, "DiskIO.ReadBytesPerSec", stats.DiskIO.ReadBytesPerSec)
		propCheckFiniteNonNeg(t, "DiskIO.WriteBytesPerSec", stats.DiskIO.WriteBytesPerSec)
		propCheckFiniteNonNeg(t, "Network.TxBytesPerSec", stats.Network.TxBytesPerSec)
		propCheckFiniteNonNeg(t, "Network.RxBytesPerSec", stats.Network.RxBytesPerSec)
		for _, d := range stats.Disk {
			propCheckFinitePct(t, "Disk.UsedPercent", d.UsedPercent)
		}
		if len(stats.DiskDetails) > maxDiskDevices {
			t.Fatalf("iter %d: len(DiskDetails)=%d > %d", iter, len(stats.DiskDetails), maxDiskDevices)
		}
		for _, d := range stats.DiskDetails {
			propCheckCompactText(t, "DiskDevice.Name", d.Name, 64)
			propCheckCompactText(t, "DiskDevice.Model", d.Model, 160)
			propCheckCompactText(t, "DiskDevice.Type", d.Type, 32)
			propCheckFinitePct(t, "DiskDevice.UsedPercent", d.UsedPercent)
			propCheckFiniteNonNeg(t, "DiskDevice.ReadBytesPerSec", d.ReadBytesPerSec)
			propCheckFiniteNonNeg(t, "DiskDevice.WriteBytesPerSec", d.WriteBytesPerSec)
		}
		for _, g := range stats.GPU {
			propCheckFinitePct(t, "GPU.UtilizationPercent", g.UtilizationPercent)
			propCheckFinitePct(t, "GPU.MemoryUsedPercent", g.MemoryUsedPercent)
			propCheckFiniteNonNeg(t, "GPU.TemperatureC", g.TemperatureC)
			propCheckFiniteNonNeg(t, "GPU.PowerW", g.PowerW)
			for _, p := range []*float64{g.Engine3DPercent, g.EngineCopyPercent, g.EngineVideoEncodePercent, g.EngineVideoDecodePercent} {
				if p != nil {
					propCheckFinitePct(t, "GPU.EnginePercent", *p)
				}
			}
		}
		for _, nt := range stats.NetworkTests {
			propCheckFinitePct(t, "NetworkTest.PacketLoss", nt.PacketLoss)
			if nt.LatencyMs != nil {
				propCheckFiniteNonNeg(t, "NetworkTest.LatencyMs", *nt.LatencyMs)
			}
		}

		// JSON serializability invariant: sanitized stats never contain NaN/Inf.
		raw1, err := json.Marshal(stats)
		if err != nil {
			t.Fatalf("iter %d: json.Marshal failed after SanitizeNodeStats: %v", iter, err)
		}

		// Idempotence invariant: sanitizing twice is a no-op.
		SanitizeNodeStats(&stats)
		raw2, err := json.Marshal(stats)
		if err != nil {
			t.Fatalf("iter %d: second json.Marshal failed: %v", iter, err)
		}
		if !reflect.DeepEqual(raw1, raw2) {
			t.Fatalf("iter %d: SanitizeNodeStats is not idempotent", iter)
		}
	}
}
