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
	"time"

	"github.com/shirou/gopsutil/v4/disk"
	gnet "github.com/shirou/gopsutil/v4/net"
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

func TestWindowsSpannedVolumeAndMountedCloudDrives(t *testing.T) {
	raw := `{
		"PhysicalDisks": [
			{
				"DeviceId": "0",
				"FriendlyName": "Samsung 990 PRO",
				"BusType": "17",
				"MediaType": "4",
				"Size": 1000204886016,
				"Used": 250000000000,
				"Free": 750000000000,
				"PartTotal": 1000000000000,
				"System": true,
				"DriveLetters": ["C"],
				"PerfReadBytes": 111111,
				"PerfWriteBytes": 222222,
				"HasPerfIO": true,
				"Spanned": false
			},
			{
				"DeviceId": "1",
				"FriendlyName": "Msft Virtual Disk",
				"BusType": "10",
				"MediaType": "0",
				"Size": 536870912000,
				"Used": 0,
				"Free": 0,
				"PartTotal": 0,
				"System": false,
				"DriveLetters": ["D"],
				"PerfReadBytes": 333333333,
				"PerfWriteBytes": 444444444,
				"HasPerfIO": true,
				"Spanned": true
			},
			{
				"DeviceId": "2",
				"FriendlyName": "Msft Virtual Disk",
				"BusType": "10",
				"MediaType": "0",
				"Size": 536870912000,
				"Used": 0,
				"Free": 0,
				"PartTotal": 0,
				"System": false,
				"DriveLetters": ["D"],
				"PerfReadBytes": 555555555,
				"PerfWriteBytes": 666666666,
				"HasPerfIO": true,
				"Spanned": true
			}
		],
		"MountedDrives": [
			{
				"Name": "Z:",
				"VolumeName": "OneDrive",
				"FileSystem": "WinFsp",
				"ProviderName": "\\\\rclone\\onedrive",
				"DriveType": 3,
				"Total": 1099511627776,
				"Free": 549755813888
			},
			{
				"Name": "Y:",
				"VolumeName": "Media",
				"FileSystem": "NTFS",
				"ProviderName": "\\\\192.168.1.10\\media",
				"DriveType": 4,
				"Total": 4000000000000,
				"Free": 1000000000000
			}
		]
	}`

	parsed, err := parseWindowsDiskQueryJSON([]byte(raw))
	if err != nil {
		t.Fatalf("parseWindowsDiskQueryJSON failed: %v", err)
	}
	devices := buildWindowsDiskDevices(context.Background(), parsed, map[string]disk.IOCountersStat{
		"D:": {ReadBytes: 999999999, WriteBytes: 999999999},
	}, nil, "")
	sortDiskDevices(devices)

	if len(devices) != 5 {
		t.Fatalf("expected 5 devices (3 physical + 2 mounted), got %d: %+v", len(devices), devices)
	}
	// System disk first, then spanned physical disks, then mounted cloud/network drives.
	if devices[0].Name != "PhysicalDrive0" || !devices[0].System {
		t.Fatalf("expected PhysicalDrive0 system disk first, got %+v", devices[0])
	}
	if devices[1].Name != "PhysicalDrive1" || devices[1].ReadBytes == nil || *devices[1].ReadBytes != 333333333 || devices[1].WriteBytes == nil || *devices[1].WriteBytes != 444444444 {
		t.Fatalf("expected PhysicalDrive1 spanned PerfDisk IO, got %+v", devices[1])
	}
	if devices[2].Name != "PhysicalDrive2" || devices[2].ReadBytes == nil || *devices[2].ReadBytes != 555555555 || devices[2].WriteBytes == nil || *devices[2].WriteBytes != 666666666 {
		t.Fatalf("expected PhysicalDrive2 spanned PerfDisk IO, got %+v", devices[2])
	}
	if devices[3].Name != "Y:" || devices[3].Type != "Network" || devices[3].Used != 3000000000000 {
		t.Fatalf("expected Y: Network mount at index 3, got %+v", devices[3])
	}
	if devices[4].Name != "Z:" || devices[4].Type != "Cloud" || devices[4].Used != 549755813888 {
		t.Fatalf("expected Z: Cloud mount at index 4, got %+v", devices[4])
	}
	if primary := resolvePrimaryDiskType(devices); primary != "NVMe" {
		t.Fatalf("expected primary disk type NVMe (unaffected by Cloud/Network), got %q", primary)
	}
}

func TestClassifyMountedRemoteFilesystem(t *testing.T) {
	t.Run("rclone Linux FUSE mount detected as Cloud", func(t *testing.T) {
		dt, model, ok := classifyMountedRemoteFilesystem("onedrive:backup", "/mnt/onedrive", "fuse.rclone")
		if !ok || dt != "Cloud" || model != "onedrive:backup" {
			t.Fatalf("got ok=%v type=%q model=%q", ok, dt, model)
		}
	})

	t.Run("WebDAV credentials stripped from public model label", func(t *testing.T) {
		dt, model, ok := classifyMountedRemoteFilesystem("https://alice:supersecret@dav.example.com/files", "/mnt/dav", "davfs")
		if !ok || dt != "Cloud" || strings.Contains(model, "supersecret") || model != "https://dav.example.com/files" {
			t.Fatalf("expected sanitized WebDAV model, got ok=%v type=%q model=%q", ok, dt, model)
		}
	})

	t.Run("NFS and SMB mounts detected as Network", func(t *testing.T) {
		dt, _, ok := classifyMountedRemoteFilesystem("//10.0.0.5/share", "/mnt/nas", "cifs")
		if !ok || dt != "Network" {
			t.Fatalf("expected cifs -> Network, got ok=%v type=%q", ok, dt)
		}
	})

	t.Run("Local physical fuseblk NTFS and system fuse mounts ignored", func(t *testing.T) {
		ignored := [][3]string{
			{"/dev/sdb1", "/mnt/ntfs", "fuseblk"},
			{"/dev/sdc1", "/mnt/usb", "fuse.ntfs-3g"},
			{"lxcfs", "/var/lib/lxcfs", "fuse.lxcfs"},
			{"portal", "/run/user/1000/doc", "fuse.portal"},
			{"app.AppImage", "/tmp/.mount_App123", "fuse.appimage"},
			{"rclone:", "/", "fuse.rclone"},
		}
		for _, tc := range ignored {
			if dt, model, ok := classifyMountedRemoteFilesystem(tc[0], tc[1], tc[2]); ok {
				t.Errorf("expected ignored mount %v, got type=%q model=%q", tc, dt, model)
			}
		}
	})
}

func TestMergeMountedRemotePartitionsAndSystemDiskTypePreserved(t *testing.T) {
	local := []DiskPartition{
		{Device: "/dev/nvme0n1p2", Mountpoint: "/", Fstype: "ext4", Total: 500_000_000_000, Used: 200_000_000_000, Free: 300_000_000_000, UsedPercent: 40},
		{Device: "Z:", Mountpoint: `Z:\`, Fstype: "WinFsp", Total: 1_000_000_000_000, Used: 400_000_000_000, Free: 600_000_000_000, UsedPercent: 40},
	}
	remote := []DiskPartition{
		// Duplicate Windows drive letter with different slash format must be skipped.
		{Device: `\\rclone\onedrive`, Mountpoint: "z:", Fstype: "cloud", Total: 1_000_000_000_000, Used: 400_000_000_000, Free: 600_000_000_000, UsedPercent: 40},
		// New cloud mount and network mount must be appended.
		{Device: "gdrive:media", Mountpoint: "/mnt/gdrive/", Fstype: "cloud", Total: 2_000_000_000_000, Used: 1_000_000_000_000, Free: 1_000_000_000_000, UsedPercent: 50},
		// Duplicate Unix mountpoint with trailing slash normalized away must be skipped.
		{Device: "gdrive:media", Mountpoint: "/mnt/gdrive", Fstype: "cloud", Total: 2_000_000_000_000, Used: 1_000_000_000_000, Free: 1_000_000_000_000, UsedPercent: 50},
		{Device: "//192.168.1.10/nas", Mountpoint: "/mnt/nas", Fstype: "network", Total: 4_000_000_000_000, Used: 2_000_000_000_000, Free: 2_000_000_000_000, UsedPercent: 50},
	}

	merged := mergeMountedRemotePartitions(local, remote)
	if len(merged) != 4 {
		t.Fatalf("expected 4 deduplicated partitions, got %d: %+v", len(merged), merged)
	}
	var sumTotal, sumUsed uint64
	for _, p := range merged {
		sumTotal += p.Total
		sumUsed += p.Used
	}
	wantTotal := uint64(500_000_000_000 + 1_000_000_000_000 + 2_000_000_000_000 + 4_000_000_000_000)
	wantUsed := uint64(200_000_000_000 + 400_000_000_000 + 1_000_000_000_000 + 2_000_000_000_000)
	if sumTotal != wantTotal || sumUsed != wantUsed {
		t.Fatalf("unexpected merged totals: got used=%d total=%d, want used=%d total=%d", sumUsed, sumTotal, wantUsed, wantTotal)
	}

	// System disk type must still resolve strictly to the physical system disk, ignoring cloud/network mounts.
	hostRoot := setupMockLinuxSysfs(t)
	diskType := detectDiskType([]disk.PartitionStat{
		{Device: "/dev/sda1", Mountpoint: "/", Fstype: "ext4"},
		{Device: "gdrive:media", Mountpoint: "/mnt/gdrive", Fstype: "fuse.rclone"},
		{Device: "//192.168.1.10/nas", Mountpoint: "/mnt/nas", Fstype: "cifs"},
	}, hostRoot)
	if diskType != "HDD" {
		t.Fatalf("expected system disk type HDD unaffected by cloud/network mounts, got %q", diskType)
	}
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

func TestZFSMultiDatasetPoolCapacityDeduplication(t *testing.T) {
	origStat := statFilesystemUsage
	defer func() { statFilesystemUsage = origStat }()

	varDir := t.TempDir()
	rootDir := t.TempDir()
	homeDir := t.TempDir()
	bindVarDir := t.TempDir()
	extDir := t.TempDir()

	const gib = uint64(1024 * 1024 * 1024)
	usageByPath := map[string]filesystemUsage{
		varDir:     {Total: 750 * gib, Used: 50 * gib, Free: 700 * gib, Fstype: "zfs"},
		rootDir:    {Total: 800 * gib, Used: 100 * gib, Free: 700 * gib, Fstype: "zfs"},
		homeDir:    {Total: 850 * gib, Used: 150 * gib, Free: 700 * gib, Fstype: "zfs"},
		bindVarDir: {Total: 750 * gib, Used: 50 * gib, Free: 700 * gib, Fstype: "zfs"},
		extDir:     {Total: 500 * gib, Used: 200 * gib, Free: 300 * gib, Fstype: "ext4"},
	}
	statFilesystemUsage = func(path string) (filesystemUsage, error) {
		u, ok := usageByPath[path]
		if !ok {
			return filesystemUsage{}, os.ErrNotExist
		}
		return u, nil
	}

	candidates := []mountCandidate{
		{Device: "zroot/var", Mountpoint: "/var", Fstype: "zfs", StatPath: varDir},
		{Device: "zroot/ROOT/default", Mountpoint: "/", Fstype: "zfs", StatPath: rootDir},
		{Device: "zroot/home", Mountpoint: "/home", Fstype: "zfs", StatPath: homeDir},
		// Same ZFS dataset bind-mounted elsewhere must not double-count Used.
		{Device: "zroot/var", Mountpoint: "/mnt/var-bind", Fstype: "zfs", StatPath: bindVarDir},
		// Regular non-ZFS partition remains separate.
		{Device: "/dev/sda1", Mountpoint: "/data", Fstype: "ext4", StatPath: extDir},
	}

	got := collectPartitionUsageCached(candidates, "", make(map[string]bool), make(map[string]uint64))
	if len(got) != 2 {
		t.Fatalf("expected 2 deduplicated partitions (1 ZFS pool + 1 ext4), got %d: %+v", len(got), got)
	}

	zfsPool := got[0]
	if zfsPool.Device != "zfs:zroot" || zfsPool.Mountpoint != "/" || zfsPool.Fstype != "zfs" {
		t.Fatalf("unexpected ZFS pool metadata: %+v", zfsPool)
	}
	wantUsed := 300 * gib
	wantFree := 700 * gib
	wantTotal := 1000 * gib
	if zfsPool.Used != wantUsed || zfsPool.Free != wantFree || zfsPool.Total != wantTotal {
		t.Fatalf("unexpected ZFS pool capacity: got used=%d free=%d total=%d, want used=%d free=%d total=%d",
			zfsPool.Used, zfsPool.Free, zfsPool.Total, wantUsed, wantFree, wantTotal)
	}
	if math.Abs(zfsPool.UsedPercent-30.0) > 0.01 {
		t.Fatalf("expected ZFS pool UsedPercent≈30, got %.2f", zfsPool.UsedPercent)
	}
}

func TestShouldSkipPartitionFiltersBeforeStatAndCachesErrors(t *testing.T) {
	cache := make(map[string]bool)

	// Remote/FUSE filesystem must be skipped purely by fstype before os.Stat (cache stays empty).
	if !shouldSkipPartition(disk.PartitionStat{
		Device:     "onedrive:",
		Mountpoint: "/mnt/stale-fuse",
		Fstype:     "fuse.rclone",
	}, "/nonexistent/stale-fuse", cache) {
		t.Fatalf("expected fuse.rclone partition to be skipped")
	}
	if len(cache) != 0 {
		t.Fatalf("expected pure string filter to skip before os.Stat, got cache=%v", cache)
	}

	// Non-skipped fstype with inaccessible StatPath must cache false so it isn't re-statted every tick.
	missingPath := filepath.Join(t.TempDir(), "does-not-exist")
	if !shouldSkipPartition(disk.PartitionStat{
		Device:     "/dev/sdb1",
		Mountpoint: "/mnt/missing",
		Fstype:     "ext4",
	}, missingPath, cache) {
		t.Fatalf("expected inaccessible StatPath to be skipped")
	}
	isDir, cached := cache[missingPath]
	if !cached || isDir {
		t.Fatalf("expected missing StatPath cached as false, got cached=%v isDir=%v", cached, isDir)
	}
}

func TestStatRemoteMountUsageWithTimeoutDeduplicatesInFlight(t *testing.T) {
	origUsage := remoteMountUsageStat
	defer func() { remoteMountUsageStat = origUsage }()

	started := make(chan struct{}, 2)
	release := make(chan struct{})
	var calls int
	var mu sync.Mutex
	remoteMountUsageStat = func(path string) (*disk.UsageStat, error) {
		mu.Lock()
		calls++
		mu.Unlock()
		started <- struct{}{}
		<-release
		return &disk.UsageStat{Total: 1000, Used: 400, Free: 600}, nil
	}

	testPath := "/mnt/test-stuck-nfs-" + t.Name()
	// First call times out while leaving the goroutine stuck in remoteMountUsageStat.
	if _, err := statRemoteMountUsageWithTimeout(context.Background(), testPath, 40*time.Millisecond); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected first call DeadlineExceeded, got %v", err)
	}
	<-started

	// Second call for the same path must fail immediately without spawning a duplicate goroutine.
	startSecond := time.Now()
	if _, err := statRemoteMountUsageWithTimeout(context.Background(), testPath, time.Second); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected duplicate in-flight call DeadlineExceeded, got %v", err)
	}
	if elapsed := time.Since(startSecond); elapsed > 200*time.Millisecond {
		t.Fatalf("expected immediate return for in-flight mount, took %v", elapsed)
	}

	mu.Lock()
	gotCalls := calls
	mu.Unlock()
	if gotCalls != 1 {
		t.Fatalf("expected exactly 1 underlying disk.Usage call while stuck, got %d", gotCalls)
	}

	// Unblock stuck call and confirm in-flight map entry is cleaned up so subsequent call succeeds.
	close(release)
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		inFlightRemoteMountMu.Lock()
		_, busy := inFlightRemoteMountStats[testPath]
		inFlightRemoteMountMu.Unlock()
		if !busy {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	usage, err := statRemoteMountUsageWithTimeout(context.Background(), testPath, time.Second)
	if err != nil || usage == nil || usage.Total != 1000 {
		t.Fatalf("expected call after unblock to succeed, got usage=%+v err=%v", usage, err)
	}
}

func TestWindowsPlainLocalDriveNotMisclassifiedAsCloud(t *testing.T) {
	query := windowsDiskQueryPayload{
		MountedDrives: []windowsMountedDrivePayload{
			{
				Name:         "X:",
				VolumeName:   "Local Subst",
				FileSystem:   "NTFS",
				ProviderName: "",
				DriveType:    3,
				Total:        500_000_000_000,
				Free:         200_000_000_000,
			},
			{
				Name:         "U:",
				VolumeName:   "USB Stick",
				FileSystem:   "exFAT",
				ProviderName: "",
				DriveType:    2,
				Total:        64_000_000_000,
				Free:         32_000_000_000,
			},
			{
				Name:         "Z:",
				VolumeName:   "OpenList",
				FileSystem:   "WinFsp",
				ProviderName: `\\rclone\media`,
				DriveType:    3,
				Total:        1_000_000_000_000,
				Free:         500_000_000_000,
			},
			{
				Name:         "Y:",
				VolumeName:   "NAS",
				FileSystem:   "NTFS",
				ProviderName: `\\192.168.1.2\share`,
				DriveType:    4,
				Total:        2_000_000_000_000,
				Free:         1_000_000_000_000,
			},
		},
	}

	devs := buildWindowsDiskDevices(context.Background(), query, nil, nil, "")
	if len(devs) != 2 {
		t.Fatalf("expected plain local NTFS/exFAT DriveType 2/3 excluded, got %d devices: %+v", len(devs), devs)
	}
	if devs[0].Name != "Z:" || devs[0].Type != "Cloud" || devs[1].Name != "Y:" || devs[1].Type != "Network" {
		t.Fatalf("unexpected Windows mounted devices: %+v", devs)
	}
}

func TestDefaultInterfaceFilterKeepsOpenWrtBridgeSlave(t *testing.T) {
	counters := []gnet.IOCountersStat{
		{Name: "br-lan"},
		{Name: "eth0"},
		{Name: "bond0"},
		{Name: "eth1"},
	}
	readMaster := func(name string) string {
		switch name {
		case "eth0":
			return "br-lan"
		case "eth1":
			return "bond0"
		default:
			return ""
		}
	}
	isAggMaster := func(master string) bool {
		return master == "br-lan" || master == "bond0"
	}

	filter := buildDefaultInterfaceFilter(counters, readMaster, isAggMaster, nil)
	if _, ok := filter["eth0"]; !ok {
		t.Fatalf("expected eth0 kept when master br-lan is filtered as virtual, got filter=%v", filter)
	}
	if _, ok := filter["br-lan"]; ok {
		t.Fatalf("expected virtual br-lan excluded, got filter=%v", filter)
	}
	if _, ok := filter["bond0"]; !ok {
		t.Fatalf("expected bond0 kept, got filter=%v", filter)
	}
	if _, ok := filter["eth1"]; ok {
		t.Fatalf("expected bond0 slave eth1 excluded to avoid double counting, got filter=%v", filter)
	}
}

func TestStatRemoteMountUsageWithTimeoutSharesHealthyInFlight(t *testing.T) {
	origUsage := remoteMountUsageStat
	defer func() { remoteMountUsageStat = origUsage }()

	started := make(chan struct{}, 2)
	release := make(chan struct{})
	var calls int
	var mu sync.Mutex
	remoteMountUsageStat = func(path string) (*disk.UsageStat, error) {
		mu.Lock()
		calls++
		mu.Unlock()
		started <- struct{}{}
		<-release
		return &disk.UsageStat{Path: path, Total: 2000, Used: 500, Free: 1500}, nil
	}

	testPath := "/mnt/test-healthy-nfs-" + t.Name()
	var wg sync.WaitGroup
	results := make([]*disk.UsageStat, 2)
	errs := make([]error, 2)

	wg.Add(1)
	go func() {
		defer wg.Done()
		results[0], errs[0] = statRemoteMountUsageWithTimeout(context.Background(), testPath, time.Second)
	}()
	<-started

	wg.Add(1)
	go func() {
		defer wg.Done()
		results[1], errs[1] = statRemoteMountUsageWithTimeout(context.Background(), testPath, time.Second)
	}()
	time.Sleep(20 * time.Millisecond)
	close(release)
	wg.Wait()

	mu.Lock()
	gotCalls := calls
	mu.Unlock()
	if gotCalls != 1 {
		t.Fatalf("expected healthy concurrent callers to share 1 stat call, got %d", gotCalls)
	}
	for i := range 2 {
		if errs[i] != nil || results[i] == nil || results[i].Total != 2000 || results[i].Used != 500 {
			t.Fatalf("caller %d expected shared usage result, got usage=%+v err=%v", i, results[i], errs[i])
		}
	}
}

func TestDefaultRemoteMountUsageStatUsesStatFilesystemUsage(t *testing.T) {
	origStat := statFilesystemUsage
	defer func() { statFilesystemUsage = origStat }()

	statFilesystemUsage = func(path string) (filesystemUsage, error) {
		return filesystemUsage{
			Total:       1000,
			Used:        250,
			Free:        750,
			UsedPercent: 25,
			Fstype:      "nfs4",
		}, nil
	}

	got, err := defaultRemoteMountUsageStat("/mnt/nfs")
	if err != nil || got == nil {
		t.Fatalf("defaultRemoteMountUsageStat failed: got=%+v err=%v", got, err)
	}
	if got.Total != 1000 || got.Used != 250 || got.Free != 750 || got.Fstype != "nfs4" {
		t.Fatalf("unexpected usage from defaultRemoteMountUsageStat: %+v", got)
	}
}

func TestZFSQuotaDatasetDoesNotCapPoolFree(t *testing.T) {
	origStat := statFilesystemUsage
	defer func() { statFilesystemUsage = origStat }()

	quotaDir := t.TempDir()
	rootDir := t.TempDir()
	homeDir := t.TempDir()

	const gib = uint64(1024 * 1024 * 1024)
	usageByPath := map[string]filesystemUsage{
		// Earlier dataset has a 10 GiB quota (2 GiB used, 8 GiB free).
		quotaDir: {Total: 10 * gib, Used: 2 * gib, Free: 8 * gib, Fstype: "zfs"},
		// Uncapped datasets report the real 700 GiB pool Free.
		rootDir: {Total: 800 * gib, Used: 100 * gib, Free: 700 * gib, Fstype: "zfs"},
		homeDir: {Total: 750 * gib, Used: 50 * gib, Free: 700 * gib, Fstype: "zfs"},
	}
	statFilesystemUsage = func(path string) (filesystemUsage, error) {
		u, ok := usageByPath[path]
		if !ok {
			return filesystemUsage{}, os.ErrNotExist
		}
		return u, nil
	}

	candidates := []mountCandidate{
		{Device: "zroot/logs", Mountpoint: "/var/log", Fstype: "zfs", StatPath: quotaDir},
		{Device: "zroot/ROOT/default", Mountpoint: "/", Fstype: "zfs", StatPath: rootDir},
		{Device: "zroot/home", Mountpoint: "/home", Fstype: "zfs", StatPath: homeDir},
	}

	got := collectPartitionUsageCached(candidates, "", make(map[string]bool), make(map[string]uint64))
	if len(got) != 1 {
		t.Fatalf("expected 1 pooled ZFS partition, got %d: %+v", len(got), got)
	}
	pool := got[0]
	wantUsed := 152 * gib
	wantFree := 700 * gib
	wantTotal := wantUsed + wantFree
	if pool.Used != wantUsed || pool.Free != wantFree || pool.Total != wantTotal {
		t.Fatalf("quota dataset capped pool Free: got used=%d free=%d total=%d, want used=%d free=%d total=%d",
			pool.Used, pool.Free, pool.Total, wantUsed, wantFree, wantTotal)
	}
	if pool.Mountpoint != "/" {
		t.Fatalf("expected pool mountpoint '/', got %q", pool.Mountpoint)
	}
}
