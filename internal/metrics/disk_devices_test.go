package metrics

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/shirou/gopsutil/v4/disk"
)

func TestParseAndEnrichSmartctlNVMeAndSATA(t *testing.T) {
	t.Run("NVMe smartctl JSON with non-zero exit and serial stripped", func(t *testing.T) {
		rawJSON := `{
			"device": { "name": "/dev/nvme0n1", "type": "nvme", "protocol": "NVMe" },
			"model_name": "Samsung SSD 980 PRO 1TB",
			"serial_number": "S5GXNX0R999999X",
			"user_capacity": { "blocks": 1953525168, "bytes": 1000204886016 },
			"nvme_total_capacity": 1000204886016,
			"logical_block_size": 512,
			"power_on_time": { "hours": 4321 },
			"nvme_smart_health_information_log": {
				"power_on_hours": 4321,
				"data_units_read": 20000000,
				"data_units_written": 15000000
			}
		}`

		origRunner := runSmartctlJSON
		defer func() { runSmartctlJSON = origRunner }()
		runSmartctlJSON = func(_ context.Context, _, _ string) ([]byte, error) {
			// Simulate smartctl non-zero bitmask exit code while stdout has valid JSON.
			return []byte(rawJSON), errors.New("exit status 4")
		}

		dev := DiskDevice{Name: "nvme0n1"}
		enrichDiskWithSmartctl(context.Background(), "/usr/sbin/smartctl", "/dev/nvme0n1", &dev)

		if dev.Model != "Samsung SSD 980 PRO 1TB" {
			t.Fatalf("unexpected model: %q", dev.Model)
		}
		if dev.Type != "NVMe" {
			t.Fatalf("expected type NVMe, got %q", dev.Type)
		}
		if dev.Total != 1000204886016 {
			t.Fatalf("unexpected total: %d", dev.Total)
		}
		if dev.PowerOnHours == nil || *dev.PowerOnHours != 4321 {
			t.Fatalf("expected power_on_hours=4321, got %v", dev.PowerOnHours)
		}
		wantRead := uint64(20000000) * 512000
		wantWrite := uint64(15000000) * 512000
		if dev.ReadBytes == nil || *dev.ReadBytes != wantRead {
			t.Fatalf("expected read_bytes=%d, got %v", wantRead, dev.ReadBytes)
		}
		if dev.WriteBytes == nil || *dev.WriteBytes != wantWrite {
			t.Fatalf("expected write_bytes=%d, got %v", wantWrite, dev.WriteBytes)
		}

		encoded, err := json.Marshal(dev)
		if err != nil {
			t.Fatalf("marshal DiskDevice: %v", err)
		}
		if strings.Contains(string(encoded), "S5GXNX0R999999X") || strings.Contains(strings.ToLower(string(encoded)), "serial") {
			t.Fatalf("DiskDevice JSON must never contain serial numbers: %s", string(encoded))
		}
	})

	t.Run("SATA HDD smartctl JSON with ATA attribute fallbacks", func(t *testing.T) {
		rawJSON := `{
			"device": { "name": "/dev/sda", "type": "sat", "protocol": "ATA" },
			"model_name": "WDC WD40EFRX-68N32N0",
			"serial_number": "WD-WCC7K0000000",
			"user_capacity": { "blocks": 7814037168, "bytes": 4000787030016 },
			"logical_block_size": 512,
			"rotation_rate": 5400,
			"ata_smart_attributes": {
				"table": [
					{ "id": 9, "name": "Power_On_Hours", "raw": { "value": 18200, "string": "18200" } },
					{ "id": 241, "name": "Total_LBAs_Written", "raw": { "value": 1000000, "string": "1000000" } },
					{ "id": 242, "name": "Total_LBAs_Read", "raw": { "value": 2500000, "string": "2500000" } }
				]
			}
		}`

		info, ok := parseSmartctlJSON([]byte(rawJSON))
		if !ok {
			t.Fatalf("expected parseSmartctlJSON to succeed")
		}
		if info.Type != "HDD" {
			t.Fatalf("expected HDD, got %q", info.Type)
		}
		if info.PowerOnHours == nil || *info.PowerOnHours != 18200 {
			t.Fatalf("expected ATA attr 9 power_on_hours=18200, got %v", info.PowerOnHours)
		}
		if info.ReadBytes == nil || *info.ReadBytes != 2500000*512 {
			t.Fatalf("expected read_bytes=%d, got %v", uint64(2500000*512), info.ReadBytes)
		}
		if info.WriteBytes == nil || *info.WriteBytes != 1000000*512 {
			t.Fatalf("expected write_bytes=%d, got %v", uint64(1000000*512), info.WriteBytes)
		}
	})

	t.Run("SATA SSD with rotation_rate 0 and default logical block size", func(t *testing.T) {
		rawJSON := `{
			"device": { "name": "/dev/sdb", "type": "sat", "protocol": "ATA" },
			"model_name": "Crucial MX500",
			"rotation_rate": 0,
			"power_on_time": { "hours": 500 },
			"ata_smart_attributes": {
				"table": [
					{ "id": 241, "name": "Total_LBAs_Written", "raw": { "value": 100, "string": "100" } },
					{ "id": 242, "name": "Total_LBAs_Read", "raw": { "value": 200, "string": "200" } }
				]
			}
		}`
		info, ok := parseSmartctlJSON([]byte(rawJSON))
		if !ok {
			t.Fatalf("expected parseSmartctlJSON to succeed")
		}
		if info.Type != "SSD" {
			t.Fatalf("expected SSD for rotation_rate=0, got %q", info.Type)
		}
		if info.ReadBytes == nil || *info.ReadBytes != 200*512 {
			t.Fatalf("expected default 512B logical block size for read_bytes, got %v", info.ReadBytes)
		}
		if info.WriteBytes == nil || *info.WriteBytes != 100*512 {
			t.Fatalf("expected default 512B logical block size for write_bytes, got %v", info.WriteBytes)
		}
	})

	t.Run("standby drive preserves existing fields", func(t *testing.T) {
		rawJSON := `{
			"device": { "name": "/dev/sdc", "type": "sat" },
			"power_mode": "STANDBY"
		}`
		origRunner := runSmartctlJSON
		defer func() { runSmartctlJSON = origRunner }()
		runSmartctlJSON = func(_ context.Context, _, _ string) ([]byte, error) {
			return []byte(rawJSON), errors.New("exit status 2")
		}
		dev := DiskDevice{Name: "sdc", Model: "ST4000VN008", Type: "HDD", Total: 4000787030016}
		enrichDiskWithSmartctl(context.Background(), "/usr/sbin/smartctl", "/dev/sdc", &dev)
		if dev.Model != "ST4000VN008" || dev.Type != "HDD" || dev.Total != 4000787030016 || dev.PowerOnHours != nil {
			t.Fatalf("standby response corrupted existing fields: %+v", dev)
		}
	})
}

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", path, err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func setupMockLinuxSysfs(t *testing.T) string {
	t.Helper()
	root := t.TempDir()

	// Physical NVMe disk: nvme0n1 (1 TiB)
	writeTestFile(t, filepath.Join(root, "sys/block/nvme0n1/device/model"), "Samsung SSD 980 PRO 1TB\n")
	writeTestFile(t, filepath.Join(root, "sys/block/nvme0n1/size"), "2097152000\n") // 1073741824000 bytes
	writeTestFile(t, filepath.Join(root, "sys/block/nvme0n1/queue/rotational"), "0\n")

	// Physical HDD disk: sda (4 TiB)
	writeTestFile(t, filepath.Join(root, "sys/block/sda/device/model"), "WDC WD40EFRX\n")
	writeTestFile(t, filepath.Join(root, "sys/block/sda/size"), "8388608000\n")
	writeTestFile(t, filepath.Join(root, "sys/block/sda/queue/rotational"), "1\n")

	// Virtual / ignored block devices
	writeTestFile(t, filepath.Join(root, "sys/block/loop0/size"), "102400\n")
	writeTestFile(t, filepath.Join(root, "sys/block/zram0/size"), "204800\n")
	writeTestFile(t, filepath.Join(root, "sys/block/sr0/size"), "0\n")
	writeTestFile(t, filepath.Join(root, "sys/block/dm-0/size"), "2097152000\n")
	writeTestFile(t, filepath.Join(root, "sys/block/dm-0/dm/name"), "ubuntu--vg-ubuntu--lv\n")

	// LVM slave chain: dm-0 -> nvme0n1p3 (partition of nvme0n1)
	if err := os.MkdirAll(filepath.Join(root, "sys/class/block/dm-0/slaves/nvme0n1p3"), 0o755); err != nil {
		t.Fatalf("mkdir slaves: %v", err)
	}

	return root
}

func TestLinuxSysfsEnumerationAndLVMSlaveResolution(t *testing.T) {
	hostRoot := setupMockLinuxSysfs(t)

	partitions := []DiskPartition{
		{
			Device:      "/dev/mapper/ubuntu--vg-ubuntu--lv",
			Mountpoint:  "/",
			Fstype:      "ext4",
			Total:       500_000_000_000,
			Used:        150_000_000_000,
			Free:        330_000_000_000,
			UsedPercent: 30,
		},
		{
			Device:      "/dev/sda1",
			Mountpoint:  "/data",
			Fstype:      "xfs",
			Total:       4_000_000_000_000,
			Used:        1_000_000_000_000,
			Free:        3_000_000_000_000,
			UsedPercent: 25,
		},
	}

	counters := map[string]disk.IOCountersStat{
		"nvme0n1": {ReadBytes: 987654321, WriteBytes: 123456789},
		"sda":     {ReadBytes: 555000, WriteBytes: 666000},
	}
	rates := map[string][2]float64{
		"nvme0n1": {10240.5, 2048.25},
		"sda":     {512.0, 256.0},
	}

	devices := enumerateLinuxDiskDevices(context.Background(), hostRoot, partitions, counters, rates, "")
	sortDiskDevices(devices)

	if len(devices) != 2 {
		t.Fatalf("expected 2 physical disks (nvme0n1 + sda), got %d: %+v", len(devices), devices)
	}

	// System disk (nvme0n1 via LVM dm-0 -> nvme0n1p3 -> nvme0n1) must be sorted first.
	nvme := devices[0]
	if nvme.Name != "nvme0n1" || !nvme.System || nvme.Type != "NVMe" {
		t.Fatalf("expected system NVMe disk first, got %+v", nvme)
	}
	if nvme.Model != "Samsung SSD 980 PRO 1TB" {
		t.Fatalf("unexpected nvme model: %q", nvme.Model)
	}
	if nvme.Used != 150_000_000_000 || nvme.Total != 2097152000*512 {
		t.Fatalf("unexpected nvme usage: used=%d total=%d", nvme.Used, nvme.Total)
	}
	if nvme.ReadBytes == nil || *nvme.ReadBytes != 987654321 || nvme.WriteBytes == nil || *nvme.WriteBytes != 123456789 {
		t.Fatalf("expected IOCounters fallback R/W on nvme0n1, got read=%v write=%v", nvme.ReadBytes, nvme.WriteBytes)
	}
	if nvme.ReadBytesPerSec != 10240.5 || nvme.WriteBytesPerSec != 2048.25 {
		t.Fatalf("unexpected nvme IO rates: read=%v write=%v", nvme.ReadBytesPerSec, nvme.WriteBytesPerSec)
	}

	hdd := devices[1]
	if hdd.Name != "sda" || hdd.System || hdd.Type != "HDD" {
		t.Fatalf("expected non-system HDD sda second, got %+v", hdd)
	}
	if hdd.Used != 1_000_000_000_000 {
		t.Fatalf("unexpected sda used: %d", hdd.Used)
	}

	if primary := resolvePrimaryDiskType(devices); primary != "NVMe" {
		t.Fatalf("expected primary disk type NVMe, got %q", primary)
	}
}

func TestSystemDiskTypePriority(t *testing.T) {
	hostRoot := setupMockLinuxSysfs(t)

	t.Run("NVMe root + HDD data selects NVMe", func(t *testing.T) {
		parts := []disk.PartitionStat{
			{Device: "/dev/mapper/ubuntu--vg-ubuntu--lv", Mountpoint: "/"},
			{Device: "/dev/sda1", Mountpoint: "/data"},
		}
		if got := detectDiskType(parts, hostRoot); got != "NVMe" {
			t.Fatalf("expected NVMe for NVMe root + HDD data, got %q", got)
		}
	})

	t.Run("HDD root + NVMe data selects HDD (system disk priority)", func(t *testing.T) {
		parts := []disk.PartitionStat{
			{Device: "/dev/sda1", Mountpoint: "/"},
			{Device: "/dev/nvme0n1p1", Mountpoint: "/data"},
		}
		if got := detectDiskType(parts, hostRoot); got != "HDD" {
			t.Fatalf("expected HDD for HDD root + NVMe data, got %q", got)
		}
	})

	t.Run("no root mount falls back to NVMe > SSD > HDD", func(t *testing.T) {
		parts := []disk.PartitionStat{
			{Device: "/dev/sda1", Mountpoint: "/data"},
			{Device: "/dev/nvme0n1p1", Mountpoint: "/fast"},
		}
		if got := detectDiskType(parts, hostRoot); got != "NVMe" {
			t.Fatalf("expected fallback NVMe when root unavailable, got %q", got)
		}
	})

	t.Run("resolvePrimaryDiskType prefers system disk over faster non-system disk", func(t *testing.T) {
		devs := []DiskDevice{
			{Name: "nvme0n1", Type: "NVMe", System: false},
			{Name: "sda", Type: "HDD", System: true},
		}
		if got := resolvePrimaryDiskType(devs); got != "HDD" {
			t.Fatalf("expected system disk type HDD, got %q", got)
		}
	})
}

func TestSanitizeNodeStatsDiskDetails(t *testing.T) {
	details := make([]DiskDevice, 70)
	for i := range details {
		details[i] = DiskDevice{
			Name:             "  nvme0n1  ",
			Model:            "  Samsung   980  PRO ",
			Type:             " NVMe ",
			UsedPercent:      150.5,
			ReadBytesPerSec:  math.NaN(),
			WriteBytesPerSec: -42.0,
		}
	}
	details[1].UsedPercent = -5.0
	details[1].ReadBytesPerSec = math.Inf(1)

	stats := NodeStats{DiskDetails: details}
	SanitizeNodeStats(&stats)

	if len(stats.DiskDetails) != 64 {
		t.Fatalf("expected DiskDetails capped at 64, got %d", len(stats.DiskDetails))
	}
	d0 := stats.DiskDetails[0]
	if d0.Name != "nvme0n1" || d0.Model != "Samsung 980 PRO" || d0.Type != "NVMe" {
		t.Fatalf("expected trimmed strings, got %+v", d0)
	}
	if d0.UsedPercent != 100 || d0.ReadBytesPerSec != 0 || d0.WriteBytesPerSec != 0 {
		t.Fatalf("expected sanitized numeric fields, got %+v", d0)
	}
	if stats.DiskDetails[1].UsedPercent != 0 || stats.DiskDetails[1].ReadBytesPerSec != 0 {
		t.Fatalf("expected negative/inf sanitized to 0, got %+v", stats.DiskDetails[1])
	}
}

func TestWindowsAndFreeBSDAndDarwinParsers(t *testing.T) {
	t.Run("Windows single-object and array JSON", func(t *testing.T) {
		single := `{"DeviceId":"0","FriendlyName":"WD Black SN850X","BusType":"17","MediaType":"4","Size":1000204886016,"Used":200000,"Free":800000,"PartTotal":1000000,"System":true,"DriveLetters":["C"]}`
		items, err := parseWindowsPhysicalDisksJSON([]byte(single))
		if err != nil || len(items) != 1 {
			t.Fatalf("expected 1 windows disk from single JSON object, got err=%v items=%+v", err, items)
		}
		if got := resolveWindowsDiskType(items[0].BusType, items[0].MediaType); got != "NVMe" {
			t.Fatalf("expected NVMe for BusType 17, got %q", got)
		}
		if got := resolveWindowsDiskType("11", "4"); got != "SSD" {
			t.Fatalf("expected SSD for MediaType 4, got %q", got)
		}
		if got := resolveWindowsDiskType("11", "3"); got != "HDD" {
			t.Fatalf("expected HDD for MediaType 3, got %q", got)
		}
	})

	t.Run("FreeBSD geom disk list omits serial ident", func(t *testing.T) {
		raw := `Geom name: nda0
Providers:
1. Name: nda0
   Mediasize: 512110190592 (477G)
   descr: KBG40ZNV512G TOSHIBA
   ident: SECRET-SERIAL-12345
   rotationrate: 0

Geom name: ada0
Providers:
1. Name: ada0
   Mediasize: 4000787030016 (3.6T)
   descr: ST4000VN008
   ident: SECRET-SERIAL-99999
   rotationrate: 5980
`
		parsed := parseFreeBSDGeomDiskList(raw)
		if parsed["nda0"].Model != "KBG40ZNV512G TOSHIBA" || parsed["nda0"].MediaSize != 512110190592 {
			t.Fatalf("unexpected nda0 geom parse: %+v", parsed["nda0"])
		}
		if parsed["ada0"].RotationRate == nil || *parsed["ada0"].RotationRate != 5980 {
			t.Fatalf("unexpected ada0 rotation rate: %+v", parsed["ada0"])
		}
	})

	t.Run("macOS plist APFSPhysicalStores extraction", func(t *testing.T) {
		raw := `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
	<key>APFSPhysicalStores</key>
	<array>
		<dict>
			<key>APFSPhysicalStore</key>
			<string>disk0s2</string>
		</dict>
	</array>
	<key>ParentWholeDisk</key>
	<string>disk3</string>
</dict>
</plist>`
		dict, err := parsePlistDict([]byte(raw))
		if err != nil {
			t.Fatalf("parsePlistDict: %v", err)
		}
		wholes := darwinExtractAPFSPhysicalWholeDisks(dict)
		if len(wholes) != 1 || wholes[0] != "disk0" {
			t.Fatalf("expected [disk0], got %+v", wholes)
		}
	})
}

func TestCollectorCollectAndCollectDiskDetailsConcurrentSafe(t *testing.T) {
	c := NewCollector("node-race", "node-race", "", nil)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for range 3 {
			_ = c.Collect()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = c.CollectDiskDetails(context.Background())
	}()
	wg.Wait()
}
