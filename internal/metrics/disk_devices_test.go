package metrics

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf16"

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

func TestClassifyMountedRemoteFilesystemExcludesOrbStackAndLocalVirtualMounts(t *testing.T) {
	excluded := [][3]string{
		// macOS OrbStack virtual container disk (allocated from main APFS disk)
		{"OrbStack:/OrbStack", "/Users/repulse/OrbStack", "nfs"},
		{"OrbStack:/OrbStack", "/Users/crazy0x70/OrbStack", "nfs"},
		{"orbstack:/docker", "/Users/dev/OrbStack/docker", "nfs"},
		{"127.0.0.1:/OrbStack", "/Users/repulse/OrbStack", "nfs"},
		{"orbstack", "/home/alice/OrbStack", "fuse.orbstack"},
		{"orbstack:/data", "/var/lib/orbstack/data", "nfs"},
		// Hypervisor / VM shared folders & local encrypted/bind/union FUSE mounts
		{"hostshare", "/mnt/mac", "virtiofs"},
		{"hostshare", "/mnt/vm", "fuse.vmhgfs-fuse"},
		{"shared", "/mnt/vbox", "vboxsf"},
		{"prl", "/mnt/psf", "prl_fs"},
		{"/data/enc", "/mnt/decrypted", "fuse.gocryptfs"},
		{"/data/enc", "/mnt/encfs", "fuse.encfs"},
		{"/data/src", "/mnt/bind", "fuse.bindfs"},
		{"/mnt/disk1:/mnt/disk2", "/mnt/pool", "fuse.mergerfs"},
		{"/mnt/disk1:/mnt/disk2", "/mnt/pool", "mergerfs"},
		{"overlay", "/mnt/ov", "fuse.overlayfs"},
		{"image.squashfs", "/mnt/sq", "fuse.squashfuse"},
		// macOS Time Machine / Cryptex / WSL internal paths
		{"/dev/disk5s1", "/private/var/run/com.apple.security.cryptexd/mnt/tvOS", "apfs"},
		{"backup", "/Volumes/.timemachine/local", "nfs"},
		{"wsl", "/mnt/wsl/docker-desktop", "9p"},
	}
	for _, tc := range excluded {
		if dt, model, ok := classifyMountedRemoteFilesystem(tc[0], tc[1], tc[2]); ok {
			t.Errorf("expected local/virtual mount %v to be excluded, got type=%q model=%q", tc, dt, model)
		}
	}

	included := []struct {
		dev, mp, fs string
		wantType    string
	}{
		{"192.168.1.10:/volume1/media", "/Volumes/NAS", "nfs", "Network"},
		{"//192.168.1.10/share", "/Volumes/SMB", "smbfs", "Network"},
		{"onedrive:media", "/Volumes/OneDrive", "macfuse", "Cloud"},
		{"rclone:bucket", "/Volumes/Rclone", "fuse-t", "Cloud"},
		{"gdrive:", "/mnt/gdrive", "fuse.rclone", "Cloud"},
		{"s3fs", "/mnt/s3", "fuse.s3fs", "Cloud"},
		{"cloudfs", "/mnt/cd2", "fuse.cloudfs", "Cloud"},
		{"user@host:/data", "/mnt/ssh", "fuse.sshfs", "Network"},
	}
	for _, tc := range included {
		dt, _, ok := classifyMountedRemoteFilesystem(tc.dev, tc.mp, tc.fs)
		if !ok || dt != tc.wantType {
			t.Errorf("expected remote mount (%q,%q,%q) -> ok=true type=%q, got ok=%v type=%q", tc.dev, tc.mp, tc.fs, tc.wantType, ok, dt)
		}
	}
}

func TestWindowsProgramMountedLocalDrivesViaDosDeviceAndFallback(t *testing.T) {
	t.Run("Program-mounted local disks with NTFS/FAT32 and custom labels shown via DosDevice", func(t *testing.T) {
		// PowerShell returned PhysicalDrive0 (C:) only; native Win32 scanned all logical drives.
		psQuery := windowsDiskQueryPayload{
			PhysicalDisks: []windowsPhysicalDiskPayload{
				{
					DeviceID:     "0",
					FriendlyName: "Samsung SSD 990 PRO 1TB",
					BusType:      "17",
					MediaType:    "4",
					Size:         1_000_204_886_016,
					Used:         300_000_000_000,
					Free:         700_000_000_000,
					PartTotal:    1_000_000_000_000,
					System:       true,
					DriveLetters: []string{"C"},
				},
			},
			PhysicalAccessPaths: []string{`C:\PhysicalMount`},
		}

		scanned := []windowsLogicalDriveInfo{
			// System physical drive already in PhysicalDisks.
			{Name: "C:", VolumeName: "Windows", FileSystem: "NTFS", DosDevice: `\Device\HarddiskVolume3`, DriveType: 3, Total: 1_000_000_000_000, Free: 700_000_000_000, HasPhysicalDiskNum: true, PhysicalDiskNum: 0},
			// CloudDrive2 mounted as local disk with spoofed NTFS and Chinese label.
			{Name: "D:", VolumeName: "媒体库", FileSystem: "NTFS", DosDevice: `\Device\CloudFS0`, DriveType: 3, Total: 10_000_000_000_000, Free: 6_000_000_000_000},
			// rclone local mount via WinFsp with NTFS and custom label (generic \Device\Volume{GUID}).
			{Name: "Z:", VolumeName: "MyMovies", FileSystem: "NTFS", DosDevice: `\Device\Volume{11111111-2222-3333-4444-555555555555}`, DriveType: 3, Total: 2_000_000_000_000, Free: 500_000_000_000},
			// RaiDrive local disk via CBFS.
			{Name: "R:", VolumeName: "Work", FileSystem: "NTFS", DosDevice: `\Device\CbFs0`, DriveType: 3, Total: 500_000_000_000, Free: 400_000_000_000},
			// Google Drive for Desktop local disk.
			{Name: "G:", VolumeName: "Google Drive", FileSystem: "FAT32", DosDevice: `\Device\GoogleDriveFS`, DriveType: 3, Total: 1_000_000_000_000, Free: 800_000_000_000},
			// SMB network drive.
			{Name: "Y:", VolumeName: "NAS", FileSystem: "NTFS", ProviderName: `\\192.168.1.10\share`, DosDevice: `\Device\LanmanRedirector\;Y:0000\192.168.1.10\share`, DriveType: 4, Total: 4_000_000_000_000, Free: 1_000_000_000_000},
			// subst local directory alias must be excluded.
			{Name: "X:", VolumeName: "Windows", FileSystem: "NTFS", DosDevice: `\??\C:\Users\dev`, DriveType: 3, Total: 1_000_000_000_000, Free: 700_000_000_000},
			// Storage Spaces / Dynamic Disk volume not in physLetters must NOT be misclassified as Cloud.
			{Name: "S:", VolumeName: "SpannedData", FileSystem: "NTFS", DosDevice: `\Device\HarddiskDmVolumes\PhysicalDmVolumes\BlockVolume1`, DriveType: 3, Total: 2_000_000_000_000, Free: 1_000_000_000_000},
			// Physical folder mount already in PhysicalAccessPaths must be excluded from MountedDrives.
			{Name: `C:\PhysicalMount`, VolumeName: "Data", FileSystem: "NTFS", DosDevice: `\Device\HarddiskVolume4`, DriveType: 3, Total: 500_000_000_000, Free: 200_000_000_000, HasPhysicalDiskNum: true, PhysicalDiskNum: 0},
			// Program-mounted folder volume via WinFsp must be included.
			{Name: `C:\mnt\cloud`, VolumeName: "CloudFolder", FileSystem: "NTFS", DosDevice: `\Device\Volume{22222222-3333-4444-5555-666666666666}`, DriveType: 3, Total: 1_000_000_000_000, Free: 600_000_000_000},
		}

		reconciled := reconcileWindowsDiskQuery(psQuery, scanned, "C")
		devices := buildWindowsDiskDevices(context.Background(), reconciled, nil, nil, "")
		sortDiskDevices(devices)

		// Expect: PhysicalDrive0 + 6 mounted drives (C:\mnt\cloud, D:, G:, R:, Y:, Z:) = 7 devices.
		// X: (subst), S: (Dynamic Harddisk), C:\PhysicalMount (physical access path) must be excluded.
		if len(devices) != 7 {
			t.Fatalf("expected 7 devices (1 physical + 6 mounted), got %d: %+v", len(devices), devices)
		}
		if devices[0].Name != "PhysicalDrive0" || !devices[0].System || devices[0].Type != "NVMe" {
			t.Fatalf("expected PhysicalDrive0 NVMe system disk first, got %+v", devices[0])
		}
		byName := make(map[string]DiskDevice, len(devices))
		for _, d := range devices {
			byName[d.Name] = d
		}
		for _, want := range []struct {
			name     string
			wantType string
			wantUsed uint64
		}{
			{"D:", "Cloud", 4_000_000_000_000},
			{"Z:", "Cloud", 1_500_000_000_000},
			{"R:", "Cloud", 100_000_000_000},
			{"G:", "Cloud", 200_000_000_000},
			{"Y:", "Network", 3_000_000_000_000},
			{`C:\mnt\cloud`, "Cloud", 400_000_000_000},
		} {
			got, ok := byName[want.name]
			if !ok {
				t.Fatalf("missing expected mounted drive %q in devices: %+v", want.name, devices)
			}
			if got.Type != want.wantType || got.Used != want.wantUsed || got.System {
				t.Fatalf("unexpected device for %q: got %+v, want type=%q used=%d system=false", want.name, got, want.wantType, want.wantUsed)
			}
		}
		for _, forbidden := range []string{"X:", "S:", `C:\PhysicalMount`} {
			if _, exists := byName[forbidden]; exists {
				t.Fatalf("did not expect %q in disk devices, got %+v", forbidden, byName[forbidden])
			}
		}
		if primary := resolvePrimaryDiskType(devices); primary != "NVMe" {
			t.Fatalf("expected primary disk type NVMe unaffected by mounted drives, got %q", primary)
		}

		// Native remote partition builder must also include all 6 mounted drives and exclude C:/X:/S:/C:\PhysicalMount.
		parts, remoteDevs := collectWindowsMountedRemotePartitionsFromDrives(scanned)
		if len(parts) != 6 || len(remoteDevs) != 6 {
			t.Fatalf("expected 6 remote partitions & devices, got parts=%d devs=%d", len(parts), len(remoteDevs))
		}
	})

	t.Run("PowerShell failure falls back to native Win32 physical + mounted drives", func(t *testing.T) {
		scanned := []windowsLogicalDriveInfo{
			// Two partitions on PhysicalDrive0 + one USB stick on PhysicalDrive1 + one CloudDrive2 drive.
			{Name: "C:", VolumeName: "OS", FileSystem: "NTFS", DosDevice: `\Device\HarddiskVolume3`, DriveType: 3, Total: 200_000_000_000, Free: 100_000_000_000, HasPhysicalDiskNum: true, PhysicalDiskNum: 0},
			{Name: "D:", VolumeName: "Data", FileSystem: "NTFS", DosDevice: `\Device\HarddiskVolume4`, DriveType: 3, Total: 300_000_000_000, Free: 200_000_000_000, HasPhysicalDiskNum: true, PhysicalDiskNum: 0},
			{Name: "U:", VolumeName: "USB", FileSystem: "exFAT", DosDevice: `\Device\HarddiskVolume5`, DriveType: 2, Total: 64_000_000_000, Free: 32_000_000_000, HasPhysicalDiskNum: true, PhysicalDiskNum: 1},
			{Name: "Z:", VolumeName: "115", FileSystem: "NTFS", DosDevice: `\Device\CloudFS0`, DriveType: 3, Total: 10_000_000_000_000, Free: 8_000_000_000_000},
		}

		reconciled := reconcileWindowsDiskQuery(windowsDiskQueryPayload{}, scanned, "C")
		devices := buildWindowsDiskDevices(context.Background(), reconciled, nil, nil, "")
		sortDiskDevices(devices)

		if len(devices) != 3 {
			t.Fatalf("expected 3 devices (PhysicalDrive0 + PhysicalDrive1 + Z:), got %d: %+v", len(devices), devices)
		}
		if devices[0].Name != "PhysicalDrive0" || !devices[0].System || devices[0].Total != 500_000_000_000 || devices[0].Used != 200_000_000_000 {
			t.Fatalf("expected combined PhysicalDrive0 (C:+D:) system disk, got %+v", devices[0])
		}
		if devices[1].Name != "PhysicalDrive1" || devices[1].System || devices[1].Total != 64_000_000_000 {
			t.Fatalf("expected USB PhysicalDrive1 not misclassified as Cloud, got %+v", devices[1])
		}
		if devices[2].Name != "Z:" || devices[2].Type != "Cloud" || devices[2].Used != 2_000_000_000_000 {
			t.Fatalf("expected Z: Cloud drive at index 2, got %+v", devices[2])
		}
	})

	t.Run("UTF-8 BOM in PowerShell JSON output is stripped cleanly", func(t *testing.T) {
		rawWithBOM := append([]byte{0xEF, 0xBB, 0xBF}, []byte(`{"PhysicalDisks":[{"DeviceId":"0","FriendlyName":"NVMe0","BusType":"17","MediaType":"4","Size":512000000000,"System":true,"DriveLetters":["C"]}],"PhysicalAccessPaths":["C:\\Data"]}`)...)
		parsed, err := parseWindowsDiskQueryJSON(rawWithBOM)
		if err != nil {
			t.Fatalf("parseWindowsDiskQueryJSON with UTF-8 BOM failed: %v", err)
		}
		if len(parsed.PhysicalDisks) != 1 || parsed.PhysicalDisks[0].DeviceID != "0" || len(parsed.PhysicalAccessPaths) != 1 {
			t.Fatalf("unexpected parsed payload: %+v", parsed)
		}
	})
}

func TestBtrfsRootMountpointOwnershipAndMultiDeviceTotal(t *testing.T) {
	origStat := statFilesystemUsage
	defer func() { statFilesystemUsage = origStat }()

	homeDir := t.TempDir()
	rootDir := t.TempDir()
	hostRoot := t.TempDir()

	// Single member block size = 1 TiB, while multi-device Btrfs pool statfs reports 2 TiB.
	const tib = uint64(1024 * 1024 * 1024 * 1024)
	writeTestFile(t, filepath.Join(hostRoot, "sys/class/block/sda1/size"), "2147483648\n") // 1 TiB in 512B sectors

	statFilesystemUsage = func(path string) (filesystemUsage, error) {
		return filesystemUsage{
			Total:       2 * tib,
			Used:        500 * 1024 * 1024 * 1024,
			Free:        2*tib - 500*1024*1024*1024,
			UsedPercent: 25,
			Fstype:      "btrfs",
		}, nil
	}

	candidates := []mountCandidate{
		{Device: "/dev/sda1", Mountpoint: "/home", Fstype: "btrfs", StatPath: homeDir},
		{Device: "/dev/sda1", Mountpoint: "/", Fstype: "btrfs", StatPath: rootDir},
	}

	got := collectPartitionUsageCached(candidates, hostRoot, make(map[string]bool), make(map[string]uint64))
	if len(got) != 1 {
		t.Fatalf("expected 1 deduplicated btrfs entry, got %d: %+v", len(got), got)
	}
	if got[0].Mountpoint != "/" {
		t.Fatalf("expected '/' to claim mountpoint ownership over earlier '/home', got %q", got[0].Mountpoint)
	}
	if got[0].Total != 2*tib {
		t.Fatalf("expected multi-device btrfs statfs total %d preserved, got %d", 2*tib, got[0].Total)
	}
}

func TestVirtualInterfaceExcludesOrbStackAndWindowsVirtualAdapters(t *testing.T) {
	virtual := []string{
		"lo", "lo0", "lo1", "Loopback Pseudo-Interface 1",
		"vmenet0", "vmenet3", "nan0", "gif0", "stf0", "vnet0", "cni0", "flannel.1",
		"cali1234", "cilium_host", "podman0", "kube-ipvs0", "lxcbr0", "lxdbr0",
		"incusbr0", "dummy0", "ifb0",
		"vEthernet (WSL)", "vEthernet (Default Switch)",
		"VMware Network Adapter VMnet8", "VirtualBox Host-Only Network",
		"Npcap Loopback Adapter", "ZeroTier One [abc]", "Wintun Userspace Tunnel",
		"WireGuard Tunnel", "TAP-Windows Adapter V9",
		"Local Area Connection* 10", "本地连接* 10", "isatap.{1234}", "Teredo Tunneling Pseudo-Interface",
	}
	for _, iface := range virtual {
		if !isVirtualInterface(iface) {
			t.Errorf("expected virtual interface %q to be excluded", iface)
		}
	}

	realIfaces := []string{
		"en0", "eth0", "ens33", "enp3s0", "Ethernet", "Wi-Fi", "WLAN", "bond0", "nan_custom_nic",
		"Local Area Connection", "Local Area Connection 2", "本地连接",
	}
	for _, iface := range realIfaces {
		if isVirtualInterface(iface) {
			t.Errorf("expected physical interface %q to be included", iface)
		}
	}
}

func TestWindowsSubstVsUNCDosDeviceAndVirtualDiskIOCTLCollision(t *testing.T) {
	// True subst aliases must be rejected.
	for _, dos := range []string{`\??\C:\Users\dev`, `\??\D:`, `\Device\CdRom0`, `\Device\Ramdisk0`} {
		if !isWindowsSubstOrSystemDosDevice(dos) {
			t.Errorf("expected %q to be treated as subst/system device", dos)
		}
	}
	// \??\UNC\... and \??\Volume{...} (WebDAV / RaiDrive / WinFsp / Dokan) must NOT be treated as subst.
	for _, dos := range []string{`\??\UNC\127.0.0.1@5244\dav`, `\??\Volume{11111111-2222-3333-4444-555555555555}`, `\Device\ImDisk0`, `\Device\CloudFS0`} {
		if isWindowsSubstOrSystemDosDevice(dos) {
			t.Errorf("expected %q NOT to be treated as subst/system device", dos)
		}
	}

	psQuery := windowsDiskQueryPayload{
		PhysicalDisks: []windowsPhysicalDiskPayload{
			{
				DeviceID:     "0",
				FriendlyName: "Samsung SSD 990 PRO 1TB",
				BusType:      "17",
				MediaType:    "4",
				Size:         1_000_000_000_000,
				Used:         300_000_000_000,
				Free:         700_000_000_000,
				PartTotal:    1_000_000_000_000,
				System:       true,
				DriveLetters: windowsStringSlice{"C"},
			},
			// Physical disk claimed by PowerShell (e.g. Dynamic/RAID disk without \Device\Harddisk DosDevice).
			{
				DeviceID:     "1",
				FriendlyName: "RAID Array",
				BusType:      "RAID",
				MediaType:    "4",
				Size:         2_000_000_000_000,
				Used:         500_000_000_000,
				Free:         1_500_000_000_000,
				PartTotal:    2_000_000_000_000,
				DriveLetters: windowsStringSlice{"E"},
			},
		},
	}

	scanned := []windowsLogicalDriveInfo{
		{Name: "C:", VolumeName: "Windows", FileSystem: "NTFS", DosDevice: `\Device\HarddiskVolume3`, DriveType: 3, Total: 1_000_000_000_000, Free: 700_000_000_000, HasPhysicalDiskNum: true, PhysicalDiskNum: 0},
		// Custom RAID disk whose DosDevice is non-Harddisk but already claimed by PowerShell PhysicalDisk 1.
		{Name: "E:", VolumeName: "Array", FileSystem: "NTFS", DosDevice: `\Device\RaidVol0`, DriveType: 3, Total: 2_000_000_000_000, Free: 1_500_000_000_000},
		// ImDisk / virtual disk returning IOCTL DeviceNumber=0 must NOT be swallowed into PhysicalDrive0.
		{Name: "M:", VolumeName: "VirtualData", FileSystem: "NTFS", DosDevice: `\Device\ImDisk0`, DriveType: 3, Total: 500_000_000_000, Free: 200_000_000_000, HasPhysicalDiskNum: true, PhysicalDiskNum: 0},
		// WebDAV / OpenList mapped via \??\UNC\... must NOT be falsely skipped as subst.
		{Name: "W:", VolumeName: "OpenList", FileSystem: "WebDAV", DosDevice: `\??\UNC\127.0.0.1@5244\dav`, DriveType: 3, Total: 4_000_000_000_000, Free: 3_000_000_000_000},
		// WinFsp/Dokan volume mapped via \??\Volume{...} returning DRIVE_UNKNOWN (0).
		{Name: "V:", VolumeName: "CloudVol", FileSystem: "NTFS", DosDevice: `\??\Volume{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}`, DriveType: 0, Total: 1_000_000_000_000, Free: 400_000_000_000},
		// Real subst drive must be excluded.
		{Name: "X:", VolumeName: "Windows", FileSystem: "NTFS", DosDevice: `\??\C:\temp`, DriveType: 3, Total: 1_000_000_000_000, Free: 700_000_000_000},
	}

	reconciled := reconcileWindowsDiskQuery(psQuery, scanned, "C")
	devices := buildWindowsDiskDevices(context.Background(), reconciled, nil, nil, "")
	sortDiskDevices(devices)

	byName := make(map[string]DiskDevice, len(devices))
	for _, d := range devices {
		byName[d.Name] = d
	}
	if len(devices) != 5 {
		t.Fatalf("expected 5 devices (PhysicalDrive0, PhysicalDrive1, M:, V:, W:), got %d: %+v", len(devices), devices)
	}
	for _, want := range []string{"PhysicalDrive0", "PhysicalDrive1", "M:", "V:", "W:"} {
		if _, ok := byName[want]; !ok {
			t.Fatalf("missing expected device %q in %+v", want, devices)
		}
	}
	for _, forbidden := range []string{"E:", "X:"} {
		if _, exists := byName[forbidden]; exists {
			t.Fatalf("expected %q excluded from mounted devices, got %+v", forbidden, byName[forbidden])
		}
	}

	// Verify collector physical drive keys prevent E: from being duplicated during 30s remote sync.
	c := NewCollector("win", "win", "", nil)
	c.setWindowsPhysDriveKeys(reconciled)
	parts, remoteDevs := collectWindowsMountedRemotePartitionsExcluding(scanned, c.snapshotWindowsPhysDriveKeys())
	if len(parts) != 3 || len(remoteDevs) != 3 {
		t.Fatalf("expected 3 remote drives (M:, V:, W:) excluding E:/C:/X:, got parts=%d devs=%+v", len(parts), remoteDevs)
	}
}

func TestWindowsDiskQueryScriptEncodingAndSingleStringDriveLetters(t *testing.T) {
	if strings.Contains(windowsDiskQueryScript, `"`) {
		t.Fatalf("windowsDiskQueryScript must not contain double quotes that break Windows PowerShell quoting")
	}

	// Verify UTF-16LE Base64 round-trip of encodePowerShellCommand.
	sample := "Write-Output 'ok' # 中文"
	encoded := encodePowerShellCommand(sample)
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(raw)%2 != 0 {
		t.Fatalf("invalid base64 UTF-16LE output: err=%v len=%d", err, len(raw))
	}
	u16 := make([]uint16, len(raw)/2)
	for i := range u16 {
		u16[i] = uint16(raw[i*2]) | uint16(raw[i*2+1])<<8
	}
	if decoded := string(utf16.Decode(u16)); decoded != sample {
		t.Fatalf("UTF-16LE round-trip mismatch: got %q, want %q", decoded, sample)
	}

	// PowerShell 5.1 can emit a single string or null for DriveLetters.
	jsonRaw := []byte(`{"PhysicalDisks":{"DeviceId":"0","FriendlyName":"Disk0","Size":500000000000,"System":true,"DriveLetters":"C"},"PhysicalAccessPaths":"C:\\Data"}`)
	parsed, err := parseWindowsDiskQueryJSON(jsonRaw)
	if err != nil {
		t.Fatalf("parseWindowsDiskQueryJSON failed on single-string DriveLetters: %v", err)
	}
	if len(parsed.PhysicalDisks) != 1 || len(parsed.PhysicalDisks[0].DriveLetters) != 1 || parsed.PhysicalDisks[0].DriveLetters[0] != "C" {
		t.Fatalf("unexpected DriveLetters: %+v", parsed.PhysicalDisks)
	}
	if len(parsed.PhysicalAccessPaths) != 1 || parsed.PhysicalAccessPaths[0] != `C:\Data` {
		t.Fatalf("unexpected PhysicalAccessPaths: %+v", parsed.PhysicalAccessPaths)
	}
}

func TestMacOSTimeMachineLocalSnapshotsAndLocalVirtualMountsInShouldSkipPartition(t *testing.T) {
	tmSnapshot := "/Volumes/com.apple.TimeMachine.localsnapshots/Backups.backupdb/Mac/2026-01-01"
	if !shouldSkipPartition(disk.PartitionStat{
		Device:     "/dev/disk3s1",
		Mountpoint: tmSnapshot,
		Fstype:     "apfs",
	}, tmSnapshot, nil) {
		t.Fatalf("expected macOS Time Machine local snapshot to be skipped in shouldSkipPartition")
	}
	if _, _, ok := classifyMountedRemoteFilesystem("backup", tmSnapshot, "nfs"); ok {
		t.Fatalf("expected macOS Time Machine local snapshot to be skipped in classifyMountedRemoteFilesystem")
	}

	// localhost:/OrbStack mounted at a custom path must still be excluded.
	if _, _, ok := classifyMountedRemoteFilesystem("localhost:/OrbStack", "/Volumes/OrbStack", "nfs"); ok {
		t.Fatalf("expected localhost:/OrbStack at custom path to be excluded")
	}

	// Non-fuse local virtual/encrypted/union mounts must be skipped in shouldSkipPartition too.
	tempDir := t.TempDir()
	for _, tc := range []struct {
		dev, mp, fs string
	}{
		{"/home/.ecryptfs", "/home/alice", "ecryptfs"},
		{"/mnt/a:/mnt/b", "/mnt/pool", "mergerfs"},
		{"C:\\", "/mnt/c", "drvfs"},
		{"OrbStack:/OrbStack", "/Users/repulse/OrbStack", "nfs"},
	} {
		if !shouldSkipPartition(disk.PartitionStat{
			Device:     tc.dev,
			Mountpoint: tc.mp,
			Fstype:     tc.fs,
		}, tempDir, nil) {
			t.Errorf("expected local virtual mount %+v to be skipped in shouldSkipPartition", tc)
		}
	}
}

func TestConcurrentRemoteMountProbingDoesNotStarveHealthyMount(t *testing.T) {
	origUsage := remoteMountUsageStat

	hostRoot := t.TempDir()
	hungDir := filepath.Join(hostRoot, "mnt", "hung-nfs")
	healthyDir := filepath.Join(hostRoot, "mnt", "healthy-rclone")
	if err := os.MkdirAll(hungDir, 0o755); err != nil {
		t.Fatalf("mkdir hungDir: %v", err)
	}
	if err := os.MkdirAll(healthyDir, 0o755); err != nil {
		t.Fatalf("mkdir healthyDir: %v", err)
	}
	mountinfo := strings.Join([]string{
		"100 1 0:50 / /mnt/hung-nfs rw - nfs4 10.0.0.99:/export rw",
		"101 1 0:51 / /mnt/healthy-rclone rw - fuse.rclone gdrive:media rw",
	}, "\n") + "\n"
	writeTestFile(t, filepath.Join(hostRoot, "proc", "1", "mountinfo"), mountinfo)

	releaseHung := make(chan struct{})
	hungDone := make(chan struct{})
	var hungOnce sync.Once
	remoteMountUsageStat = func(path string) (*disk.UsageStat, error) {
		if strings.Contains(path, "hung-nfs") {
			<-releaseHung
			hungOnce.Do(func() { close(hungDone) })
			return nil, context.DeadlineExceeded
		}
		return &disk.UsageStat{Path: path, Total: 500_000_000_000, Used: 100_000_000_000, Free: 400_000_000_000}, nil
	}
	defer func() {
		close(releaseHung)
		select {
		case <-hungDone:
		case <-time.After(time.Second):
		}
		remoteMountUsageStat = origUsage
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	devs := collectMountedRemoteDiskDevices(ctx, hostRoot)
	if len(devs) != 1 || devs[0].Name != "/mnt/healthy-rclone" || devs[0].Type != "Cloud" {
		t.Fatalf("expected healthy mount to succeed concurrently despite hung mount ahead of it, got %+v", devs)
	}
}

func TestLiveDarwinHostExcludesOrbStack(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("darwin-only live check")
	}
	c := NewCollector("darwin-live", "darwin-live", "", nil)
	stats := c.Collect()
	for _, part := range stats.Disk {
		combined := strings.ToLower(part.Device + " " + part.Mountpoint)
		if strings.Contains(combined, "orbstack") {
			t.Fatalf("expected OrbStack excluded from stats.Disk, got %+v", part)
		}
	}
	devs, primary := c.CollectDiskDetails(context.Background())
	if len(devs) == 0 {
		t.Fatalf("expected at least 1 physical disk on macOS")
	}
	for _, d := range devs {
		combined := strings.ToLower(d.Name + " " + d.Model)
		if strings.Contains(combined, "orbstack") {
			t.Fatalf("expected OrbStack excluded from DiskDetails, got %+v", d)
		}
	}
	if primary == "" {
		t.Logf("note: primary disk type empty on this macOS host, devs=%+v", devs)
	}
}

func TestWindowsUserSessionHelpersAndLocalPhysicalFilter(t *testing.T) {
	t.Run("Logon LUID directory name validation", func(t *testing.T) {
		valid := []string{"00000000-000a1b2c", "00000000-000003e7", "1-a", "ABCDEF01-23456789"}
		for _, name := range valid {
			if !isWindowsLogonLUIDName(name) {
				t.Errorf("expected valid LUID %q", name)
			}
		}
		invalid := []string{"", "GLOBAL", "00000000", "00000000-", "-00000001", "000000000-00000001", "00000000-zzzz", "00000000-00000001-0000", `..\foo`}
		for _, name := range invalid {
			if isWindowsLogonLUIDName(name) {
				t.Errorf("expected invalid LUID %q", name)
			}
		}
	})

	t.Run("Extract UNC path and infer drive type from NT DosDevice", func(t *testing.T) {
		cases := []struct {
			dos      string
			wantUNC  string
			wantType int
		}{
			{`\??\UNC\127.0.0.1@5244\dav`, `\\127.0.0.1@5244\dav`, 4},
			{`\GLOBAL??\UNC\nas.local\share`, `\\nas.local\share`, 4},
			{`\Device\LanmanRedirector\;Y:00000000000a1b2c\192.168.1.10\media`, `\\192.168.1.10\media`, 4},
			{`\Device\WebDavRedirector\;W:00000000000a1b2c\dav.example.com@SSL\files`, `\\dav.example.com@SSL\files`, 4},
			{`\Device\Mup\;Z:00000000000a1b2c\rclone\onedrive`, `\\rclone\onedrive`, 4},
			{`\Device\Mup\10.0.0.5\share`, `\\10.0.0.5\share`, 4},
			{`\Device\WinFsp.Net\;R:00000000000a1b2c\cloud\bucket`, `\\cloud\bucket`, 4},
			{`\Device\LanmanRedirector\;Y:00000000`, "", 4},
			{`\Device\CloudFS0`, "", 3},
			{`\Device\Volume{11111111-2222-3333-4444-555555555555}`, "", 3},
			{"", "", 3},
		}
		for _, tc := range cases {
			if got := extractWindowsUNCFromDosDevice(tc.dos); got != tc.wantUNC {
				t.Errorf("extractWindowsUNCFromDosDevice(%q) = %q, want %q", tc.dos, got, tc.wantUNC)
			}
			if got := inferWindowsDriveTypeFromDosDevice(tc.dos); got != tc.wantType {
				t.Errorf("inferWindowsDriveTypeFromDosDevice(%q) = %d, want %d", tc.dos, got, tc.wantType)
			}
		}
	})

	t.Run("Local physical candidate excludes cloud, network, subst, and shadow copies from 1s heartbeat", func(t *testing.T) {
		physKeys := map[string]struct{}{
			"C:": {},
			"E:": {},
			"X:": {}, // Even if mistakenly present, subst must still be rejected.
		}
		physical := []struct {
			key string
			dos string
		}{
			{"C:", `\Device\HarddiskVolume3`},
			{"D:", `\Device\HarddiskVolume4`},
			{"F:", `\Device\Harddisk0\Partition1`},
			{"S:", `\Device\HarddiskDmVolumes\PhysicalDmVolumes\BlockVolume1`},
			{"E:", `\Device\RaidVol0`}, // Claimed by PowerShell PhysicalDisks.
		}
		for _, tc := range physical {
			if !isWindowsLocalPhysicalCandidate(tc.key, tc.dos, physKeys) {
				t.Errorf("expected local physical candidate (%q, %q) = true", tc.key, tc.dos)
			}
		}

		nonPhysical := []struct {
			key string
			dos string
		}{
			{"Z:", `\Device\CloudFS0`},
			{"R:", `\Device\Volume{11111111-2222-3333-4444-555555555555}`},
			{"M:", `\Device\CbFs0`},
			{"Y:", `\Device\LanmanRedirector\;Y:0000\192.168.1.10\media`},
			{"W:", `\??\UNC\127.0.0.1@5244\dav`},
			{"Q:", `\Device\HarddiskVirtual0`},
			{"K:", ""},
			{"X:", `\??\C:\Users\dev`},
			{"X:", `\GLOBAL??\C:\Users\dev`},
			{"V:", `\Device\HarddiskVolumeShadowCopy1`},
			{"O:", `\Device\CdRom0`},
			{"P:", `\Device\Ramdisk0`},
			{"E:", `\Device\RaidVol0`}, // Not physical before physKeys populated (checked with nil below).
		}
		for i, tc := range nonPhysical {
			keys := physKeys
			if i == len(nonPhysical)-1 {
				keys = nil
			}
			if isWindowsLocalPhysicalCandidate(tc.key, tc.dos, keys) {
				t.Errorf("expected non-physical candidate (%q, %q) = false", tc.key, tc.dos)
			}
		}
	})
}

func TestWindowsVerifiedUnownedAndZeroTotalMountedDrives(t *testing.T) {
	psQuery := windowsDiskQueryPayload{
		PhysicalDisks: []windowsPhysicalDiskPayload{
			{
				DeviceID:     "0",
				FriendlyName: "Samsung SSD 990 PRO 1TB",
				BusType:      "17",
				MediaType:    "4",
				Size:         1_000_000_000_000,
				Used:         300_000_000_000,
				Free:         700_000_000_000,
				PartTotal:    1_000_000_000_000,
				System:       true,
				DriveLetters: windowsStringSlice{"C"},
			},
		},
	}

	scanned := []windowsLogicalDriveInfo{
		// Owned physical drive.
		{Name: "C:", VolumeName: "Windows", FileSystem: "NTFS", DosDevice: `\Device\HarddiskVolume3`, DriveType: 3, Total: 1_000_000_000_000, Free: 700_000_000_000, HasPhysicalDiskNum: true, PhysicalDiskNum: 0},
		// Program-mounted DRIVE_FIXED with non-Harddisk DosDevice and custom NTFS label (no hardcoded keyword).
		{Name: "K:", VolumeName: "我的影音盘", FileSystem: "NTFS", DosDevice: `\Device\WinFsp.Disk0`, DriveType: 3, Total: 1_000_000_000_000, Free: 400_000_000_000},
		// Unowned \Device\HarddiskVolume99 without cloud markers (e.g. Windows dynamic/spanned/Storage Spaces volume whose IOCTL failed) -> must NOT become Cloud.
		{Name: "H:", VolumeName: "LocalDynamicVol", FileSystem: "NTFS", DosDevice: `\Device\HarddiskVolume99`, DriveType: 3, Total: 500_000_000_000, Free: 200_000_000_000},
		// Unowned empty-DosDevice DRIVE_FIXED without cloud markers -> must NOT blindly become Cloud.
		{Name: "J:", VolumeName: "UnmarkedLocal", FileSystem: "NTFS", DosDevice: "", DriveType: 3, Total: 500_000_000_000, Free: 200_000_000_000},
		// Program-mounted virtual disk using non-standard \Device\HarddiskVirtual0.
		{Name: "Q:", VolumeName: "CustomMount", FileSystem: "NTFS", DosDevice: `\Device\HarddiskVirtual0`, DriveType: 3, Total: 200_000_000_000, Free: 100_000_000_000},
		// Program-mounted DRIVE_REMOVABLE with Dokan DosDevice.
		{Name: "U:", VolumeName: "MountTool", FileSystem: "NTFS", DosDevice: `\Device\Dokan_1`, DriveType: 2, Total: 1_000_000_000_000, Free: 800_000_000_000},
		// Zero-total mounted cloud drive (e.g. quota-less S3/OpenList) with valid volume info -> show in DiskDetails, omit from stats.Disk.
		{Name: "Z:", VolumeName: "OpenList", FileSystem: "WinFsp", DosDevice: `\Device\Volume{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}`, DriveType: 3, Total: 0, Free: 0},
		{Name: "O:", VolumeName: "S3Mount", FileSystem: "NTFS", DosDevice: "", DriveType: 3, Total: 0, Free: 0},
		// Empty removable slots must NOT appear in DiskDetails or stats.Disk.
		{Name: "E:", VolumeName: "", FileSystem: "", DosDevice: "", DriveType: 2, Total: 0, Free: 0},
		{Name: "F:", VolumeName: "SDCard", FileSystem: "FAT32", DosDevice: `\Device\HarddiskVolume8`, DriveType: 2, Total: 0, Free: 0},
		{Name: "G:", VolumeName: "CardReader", FileSystem: "FAT32", DosDevice: "", DriveType: 2, Total: 0, Free: 0},
		// Dynamic disk and VSS shadow copy must remain excluded.
		{Name: "S:", VolumeName: "SpannedData", FileSystem: "NTFS", DosDevice: `\Device\HarddiskDmVolumes\PhysicalDmVolumes\BlockVolume1`, DriveType: 3, Total: 2_000_000_000_000, Free: 1_000_000_000_000},
		{Name: "V:", VolumeName: "Shadow", FileSystem: "NTFS", DosDevice: `\Device\HarddiskVolumeShadowCopy1`, DriveType: 3, Total: 1_000_000_000_000, Free: 500_000_000_000},
	}

	reconciled := reconcileWindowsDiskQuery(psQuery, scanned, "C")
	devices := buildWindowsDiskDevices(context.Background(), reconciled, nil, nil, "")
	sortDiskDevices(devices)

	byName := make(map[string]DiskDevice, len(devices))
	for _, d := range devices {
		byName[d.Name] = d
	}
	wantPresent := []string{"PhysicalDrive0", "K:", "Q:", "U:", "Z:", "O:"}
	if len(devices) != len(wantPresent) {
		t.Fatalf("expected %d devices (%v), got %d: %+v", len(wantPresent), wantPresent, len(devices), devices)
	}
	for _, name := range wantPresent {
		if _, ok := byName[name]; !ok {
			t.Fatalf("missing expected device %q in %+v", name, devices)
		}
	}
	for _, forbidden := range []string{"E:", "F:", "G:", "H:", "J:", "S:", "V:"} {
		if _, exists := byName[forbidden]; exists {
			t.Fatalf("did not expect %q in DiskDetails, got %+v", forbidden, byName[forbidden])
		}
	}
	if byName["Z:"].Total != 0 || byName["Z:"].Type != "Cloud" || byName["O:"].Total != 0 || byName["O:"].Type != "Cloud" {
		t.Fatalf("expected zero-total mounted cloud drives Z:/O: preserved in DiskDetails, got Z=%+v O=%+v", byName["Z:"], byName["O:"])
	}

	// Periodic 30s remote sync with windowsPhysDriveKeys must match DiskDetails mounted drives
	// and exclude zero-total drives (Z:, O:) from stats.Disk partitions.
	c := NewCollector("win-unowned", "win-unowned", "", nil)
	c.setWindowsPhysDriveKeys(reconciled)
	parts, remoteDevs := collectWindowsMountedRemotePartitionsExcluding(scanned, c.snapshotWindowsPhysDriveKeys())
	if len(remoteDevs) != 5 {
		t.Fatalf("expected 5 remote devices (K:, O:, Q:, U:, Z:), got %d: %+v", len(remoteDevs), remoteDevs)
	}
	if len(parts) != 3 {
		t.Fatalf("expected 3 non-zero partitions in stats.Disk (K:, Q:, U:), got %d: %+v", len(parts), parts)
	}
	for _, p := range parts {
		if p.Mountpoint == "Z:" || p.Mountpoint == "O:" || p.Mountpoint == "H:" || p.Mountpoint == "J:" {
			t.Fatalf("unexpected partition %q in stats.Disk remote list: %+v", p.Mountpoint, p)
		}
	}

	// When PowerShell failed completely (hadPhysInventory=false), an unowned \Device\HarddiskVolume99
	// without cloud markers must NOT be misclassified as Cloud, while \Device\HarddiskVirtual0 still is.
	psFailedReconciled := reconcileWindowsDiskQuery(windowsDiskQueryPayload{}, scanned, "C")
	psFailedDevs := buildWindowsDiskDevices(context.Background(), psFailedReconciled, nil, nil, "")
	psFailedByName := make(map[string]DiskDevice, len(psFailedDevs))
	for _, d := range psFailedDevs {
		psFailedByName[d.Name] = d
	}
	if _, exists := psFailedByName["H:"]; exists {
		t.Fatalf("when PowerShell failed, unowned \\Device\\HarddiskVolume99 without cloud markers should not be misclassified as Cloud: %+v", psFailedByName["H:"])
	}
	if _, exists := psFailedByName["Q:"]; !exists {
		t.Fatalf("expected non-standard \\Device\\HarddiskVirtual0 Q: still detected when PowerShell failed, got %+v", psFailedDevs)
	}
}

func TestSyncRemoteDiskCacheFromDetailsPreventsStaleOverwriteAndCancelledUpdate(t *testing.T) {
	c := NewCollector("sync-cache", "sync-cache", "", nil)
	t0 := time.Now().Add(-5 * time.Second)
	// Simulate tick-1 empty fast-probe result cached before CollectDiskDetails finishes.
	c.remoteDiskMu.Lock()
	c.remoteDiskAt = t0
	c.remoteDiskCache = nil
	c.remoteDiskDevices = nil
	c.remoteDiskMu.Unlock()

	freshMounted := []DiskDevice{
		{Name: "Z:", Model: "OpenList · NTFS", Type: "Cloud", Total: 2_000_000_000_000, Used: 500_000_000_000, Free: 1_500_000_000_000, UsedPercent: 25},
		{Name: "O:", Model: "S3 · WinFsp", Type: "Cloud", Total: 0, Used: 0, Free: 0, UsedPercent: 0},
	}
	t1 := time.Now()
	c.syncRemoteDiskCacheFromDetails(freshMounted, true, t1)

	if !c.HasCollectedDiskDetails() {
		t.Fatalf("expected HasCollectedDiskDetails=true after sync")
	}
	devs, ok := c.MountedRemoteDiskDevices()
	if !ok || len(devs) != 2 || devs[0].Name != "Z:" || devs[1].Name != "O:" {
		t.Fatalf("expected synced MountedRemoteDiskDevices [Z:, O:], got ok=%v devs=%+v", ok, devs)
	}
	parts := c.sampleMountedRemotePartitionsAt(t1.Add(time.Second))
	if len(parts) != 1 || parts[0].Mountpoint != "Z:" || parts[0].Total != 2_000_000_000_000 {
		t.Fatalf("expected stats.Disk remote cache immediately populated with Z: (excluding zero-total O:), got %+v", parts)
	}

	// Verify cancelled CollectDiskDetails does not overwrite fresh remote cache.
	cancelledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _ = c.CollectDiskDetails(cancelledCtx)
	devsAfterCancel, okAfterCancel := c.MountedRemoteDiskDevices()
	if !okAfterCancel || len(devsAfterCancel) != 2 {
		t.Fatalf("cancelled CollectDiskDetails must not wipe remoteDiskDevices, got ok=%v devs=%+v", okAfterCancel, devsAfterCancel)
	}

	// Verify an older in-flight async remote refresh cannot overwrite newer CollectDiskDetails results.
	origUsage := remoteMountUsageStat
	defer func() { remoteMountUsageStat = origUsage }()

	hostRoot := t.TempDir()
	staleDir := filepath.Join(hostRoot, "mnt", "stale-cloud")
	if err := os.MkdirAll(staleDir, 0o755); err != nil {
		t.Fatalf("mkdir staleDir: %v", err)
	}
	writeTestFile(t, filepath.Join(hostRoot, "proc", "1", "mountinfo"), "100 1 0:50 / /mnt/stale-cloud rw - fuse.rclone stale:bucket rw\n")

	probeStarted := make(chan struct{}, 1)
	releaseProbe := make(chan struct{})
	remoteMountUsageStat = func(path string) (*disk.UsageStat, error) {
		select {
		case probeStarted <- struct{}{}:
		default:
		}
		<-releaseProbe
		return &disk.UsageStat{Path: path, Total: 100_000_000, Used: 50_000_000, Free: 50_000_000}, nil
	}

	c2 := NewCollector("gen-race", "gen-race", hostRoot, nil)
	c2.remoteDiskMu.Lock()
	c2.remoteDiskAt = time.Now().Add(-2 * remoteDiskRefreshInterval)
	c2.remoteDiskMu.Unlock()

	// Kick off async background refresh (captures older remoteDiskGen).
	_ = c2.sampleMountedRemotePartitionsAt(time.Now())
	select {
	case <-probeStarted:
	case <-time.After(2 * time.Second):
		t.Fatalf("expected async remote refresh goroutine to start")
	}

	// CollectDiskDetails completes while older async refresh is still in flight.
	c2.syncRemoteDiskCacheFromDetails([]DiskDevice{
		{Name: "/mnt/fresh-cloud", Model: "fresh:bucket", Type: "Cloud", Total: 900_000_000, Used: 100_000_000, Free: 800_000_000, UsedPercent: 11.1},
	}, true, time.Now())

	// Release older async refresh and wait for it to finish.
	close(releaseProbe)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		c2.remoteDiskMu.RLock()
		refreshing := c2.remoteDiskRefreshing
		c2.remoteDiskMu.RUnlock()
		if !refreshing {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	gotDevs, gotOK := c2.MountedRemoteDiskDevices()
	if !gotOK || len(gotDevs) != 1 || gotDevs[0].Name != "/mnt/fresh-cloud" {
		t.Fatalf("stale async refresh overwrote newer CollectDiskDetails remote cache: ok=%v devs=%+v", gotOK, gotDevs)
	}
}

func TestCollectorMountpointIsDirNegativeCacheExpires(t *testing.T) {
	origStat := statFilesystemUsage
	defer func() { statFilesystemUsage = origStat }()

	baseDir := t.TempDir()
	lateMount := filepath.Join(baseDir, "late-mounted-disk")
	const gib = uint64(1024 * 1024 * 1024)
	statFilesystemUsage = func(path string) (filesystemUsage, error) {
		if path == lateMount {
			return filesystemUsage{
				Total:       100 * gib,
				Used:        25 * gib,
				Free:        75 * gib,
				UsedPercent: 25,
				Fstype:      "ext4",
			}, nil
		}
		return filesystemUsage{}, os.ErrNotExist
	}

	c := NewCollector("neg-cache", "neg-cache", "", nil)
	// Avoid hitting real host remote mounts during this isolated test.
	t0 := time.Now()
	c.remoteDiskMu.Lock()
	c.remoteDiskAt = t0
	c.remoteDiskMu.Unlock()

	parts := []disk.PartitionStat{
		{Device: "/dev/sdb1", Mountpoint: lateMount, Fstype: "ext4"},
	}

	// Mountpoint does not exist yet -> skipped and negatively cached.
	got1 := c.collectDiskUsage(t0, parts)
	if len(got1) != 0 {
		t.Fatalf("expected missing mountpoint skipped initially, got %+v", got1)
	}
	if isDir, cached := c.mountpointIsDir[lateMount]; !cached || isDir {
		t.Fatalf("expected negative cache entry for missing mountpoint, got cached=%v isDir=%v", cached, isDir)
	}

	// Mountpoint appears later on disk.
	if err := os.MkdirAll(lateMount, 0o755); err != nil {
		t.Fatalf("mkdir lateMount: %v", err)
	}

	// Within partitionsRefreshInterval, negative cache still prevents per-second os.Stat thrashing.
	got2 := c.collectDiskUsage(t0.Add(2*time.Second), parts)
	if len(got2) != 0 {
		t.Fatalf("expected negative cache still active within refresh window, got %+v", got2)
	}

	// After partitionsRefreshInterval, negative cache expires and late-mounted partition is discovered.
	got3 := c.collectDiskUsage(t0.Add(partitionsRefreshInterval+time.Second), parts)
	if len(got3) != 1 || got3[0].Mountpoint != lateMount || got3[0].Total != 100*gib || got3[0].Used != 25*gib {
		t.Fatalf("expected late-mounted partition discovered after cache expiry, got %+v", got3)
	}
}

func TestWindowsMUPDoublePrefixUNCExtractionAndUTF16LEDecoder(t *testing.T) {
	uncCases := []struct {
		dos  string
		want string
	}{
		{`\Device\Mup\;LanmanRedirector\;Y:00000000000a1b2c\192.168.1.10\media`, `\\192.168.1.10\media`},
		{`\Device\Mup\;WebDavRedirector\;W:00000000000a1b2c\dav.example.com@SSL\files`, `\\dav.example.com@SSL\files`},
		{`\Device\Mup\;WinFsp.Net\;Z:00000000000a1b2c\rclone\onedrive`, `\\rclone\onedrive`},
		{`\Device\Mup\;Dokan1\;R:00000000000a1b2c\alist\share`, `\\alist\share`},
		{`\Device\Mup\;LanmanRedirector\;Y:00000000`, ""},
	}
	for _, tc := range uncCases {
		if got := extractWindowsUNCFromDosDevice(tc.dos); got != tc.want {
			t.Errorf("extractWindowsUNCFromDosDevice(%q) = %q, want %q", tc.dos, got, tc.want)
		}
	}

	// Verify UTF-16LE byte decoder (ASCII, CJK, emoji surrogate pair, NUL stop, odd/empty safety).
	if got := decodeUTF16LEBytes([]byte{'Z', 0, ':', 0}); got != "Z:" {
		t.Fatalf("decodeUTF16LEBytes ASCII = %q, want Z:", got)
	}
	if got := decodeUTF16LEBytes([]byte{'A', 0, 0, 0, 'B', 0}); got != "A" {
		t.Fatalf("decodeUTF16LEBytes NUL stop = %q, want A", got)
	}
	// U+1F680 (🚀) = 0xD83D 0xDE80 in UTF-16LE.
	if got := decodeUTF16LEBytes([]byte{0x3D, 0xD8, 0x80, 0xDE}); got != "🚀" {
		t.Fatalf("decodeUTF16LEBytes surrogate = %q, want 🚀", got)
	}
	if got := decodeUTF16LEBytes(nil); got != "" {
		t.Fatalf("decodeUTF16LEBytes nil = %q, want empty", got)
	}
	if got := decodeUTF16LEBytes([]byte{'X'}); got != "" {
		t.Fatalf("decodeUTF16LEBytes single byte = %q, want empty", got)
	}

	// Verify LUID numeric parsing for descending (newest-first) session ordering.
	hi1, lo1, ok1 := parseWindowsLogonLUID("0-a")
	hi2, lo2, ok2 := parseWindowsLogonLUID("0-10")
	if !ok1 || !ok2 || hi1 != 0 || lo1 != 0xa || hi2 != 0 || lo2 != 0x10 || !(lo2 > lo1) {
		t.Fatalf("unexpected LUID parse results: (%d,%d,%v) vs (%d,%d,%v)", hi1, lo1, ok1, hi2, lo2, ok2)
	}
}

func TestWindowsSubstPhysicalVolumeSubpathAndCloudKeywordBoundaries(t *testing.T) {
	// Directory alias onto a physical volume (\Device\HarddiskVolume3\Users\dev) must be treated as subst, not a separate disk.
	subpathAlias := `\Device\HarddiskVolume3\Users\dev`
	if !isWindowsSubstOrSystemDosDevice(subpathAlias) {
		t.Fatalf("expected %q treated as subst/alias", subpathAlias)
	}
	if isWindowsPhysicalHarddiskDosDevice(subpathAlias) {
		t.Fatalf("expected %q NOT treated as whole physical volume", subpathAlias)
	}
	if isWindowsLocalPhysicalCandidate("X:", subpathAlias, map[string]struct{}{"C:": {}}) {
		t.Fatalf("expected %q NOT local physical candidate", subpathAlias)
	}
	if !isWindowsPhysicalHarddiskDosDevice(`\Device\HarddiskVolume3`) || isWindowsSubstOrSystemDosDevice(`\Device\HarddiskVolume3`) {
		t.Fatalf("expected whole \\Device\\HarddiskVolume3 to remain a valid physical volume")
	}

	// Verify subpath alias is rejected by reconcileWindowsDiskQuery even with authoritative PowerShell inventory.
	psQuery := windowsDiskQueryPayload{
		PhysicalDisks: []windowsPhysicalDiskPayload{
			{DeviceID: "0", FriendlyName: "NVMe", BusType: "17", MediaType: "4", Size: 1_000_000_000_000, System: true, DriveLetters: windowsStringSlice{"C"}},
		},
	}
	reconciled := reconcileWindowsDiskQuery(psQuery, []windowsLogicalDriveInfo{
		{Name: "C:", VolumeName: "Windows", FileSystem: "NTFS", DosDevice: `\Device\HarddiskVolume3`, DriveType: 3, Total: 1_000_000_000_000, Free: 500_000_000_000, HasPhysicalDiskNum: true, PhysicalDiskNum: 0},
		{Name: "X:", VolumeName: "Windows", FileSystem: "NTFS", DosDevice: subpathAlias, DriveType: 3, Total: 1_000_000_000_000, Free: 500_000_000_000},
	}, "C")
	devs := buildWindowsDiskDevices(context.Background(), reconciled, nil, nil, "")
	if len(devs) != 1 || devs[0].Name != "PhysicalDrive0" {
		t.Fatalf("expected physical-volume subpath alias X: excluded from DiskDetails, got %+v", devs)
	}

	// Short/numeric cloud keyword boundary checks (Unix).
	for _, tc := range []struct {
		device string
		mp     string
		fs     string
		want   string
	}{
		{"192.168.1.115:/export", "/mnt/nas", "nfs4", "Network"},
		{"//10.0.115.2/share", "/mnt/smb", "cifs", "Network"},
		{"115.28.1.2:/data", "/mnt/remote", "nfs", "Network"},
		{"115:media", "/mnt/115", "fuse.rclone", "Cloud"},
		{"115网盘", "/mnt/115pan", "fuse", "Cloud"},
	} {
		gotType, _, ok := classifyMountedRemoteFilesystem(tc.device, tc.mp, tc.fs)
		if !ok || gotType != tc.want {
			t.Errorf("classifyMountedRemoteFilesystem(%q, %q, %q) = (%q, %v), want (%q, true)", tc.device, tc.mp, tc.fs, gotType, ok, tc.want)
		}
	}

	// Short/numeric cloud keyword boundary checks (Windows markers & SMB classification).
	if hasWindowsCloudDriveMarker(windowsMountedDrivePayload{VolumeName: "Backup115", FileSystem: "NTFS", DosDevice: `\Device\HarddiskVolume115`}) {
		t.Fatalf("Backup115 / HarddiskVolume115 must NOT trigger hasWindowsCloudDriveMarker")
	}
	if !hasWindowsCloudDriveMarker(windowsMountedDrivePayload{VolumeName: "115", FileSystem: "NTFS"}) {
		t.Fatalf("standalone VolumeName 115 must trigger hasWindowsCloudDriveMarker")
	}
	if !hasWindowsCloudDriveMarker(windowsMountedDrivePayload{VolumeName: "115网盘", FileSystem: "NTFS"}) {
		t.Fatalf("115网盘 must trigger hasWindowsCloudDriveMarker")
	}
	for _, tc := range []struct {
		item windowsMountedDrivePayload
		want string
	}{
		{windowsMountedDrivePayload{DriveType: 4, ProviderName: `\\nas\boss\files`, FileSystem: "NTFS"}, "Network"},
		{windowsMountedDrivePayload{DriveType: 4, ProviderName: `\\nas\macos\backup`, FileSystem: "NTFS"}, "Network"},
		{windowsMountedDrivePayload{DriveType: 4, ProviderName: `\\nas\nas3\share`, FileSystem: "NTFS"}, "Network"},
		{windowsMountedDrivePayload{DriveType: 4, ProviderName: `\\nas\costs\2026`, FileSystem: "NTFS"}, "Network"},
		{windowsMountedDrivePayload{DriveType: 4, ProviderName: `\\192.168.1.115\share`, FileSystem: "NTFS"}, "Network"},
		{windowsMountedDrivePayload{DriveType: 4, ProviderName: `\\minio\s3\bucket`, FileSystem: "NTFS"}, "Cloud"},
		{windowsMountedDrivePayload{DriveType: 4, ProviderName: `\\gateway\aliyun-oss`, FileSystem: "NTFS"}, "Cloud"},
		{windowsMountedDrivePayload{DriveType: 4, ProviderName: `\\gateway\tencent_cos`, FileSystem: "NTFS"}, "Cloud"},
		{windowsMountedDrivePayload{DriveType: 4, VolumeName: "115", ProviderName: `\\127.0.0.1\dav`, FileSystem: "NTFS"}, "Cloud"},
	} {
		gotType, _ := classifyWindowsMountedDrive(tc.item)
		if gotType != tc.want {
			t.Errorf("classifyWindowsMountedDrive(%+v) = %q, want %q", tc.item, gotType, tc.want)
		}
	}
}

func TestWindowsPowerShellFailureAuthoritativeInventoryConsistency(t *testing.T) {
	// Scenario 1: PowerShell failed, C: has empty DosDevice and failed IOCTL -> must NOT be misclassified as Cloud.
	degradedScanned := []windowsLogicalDriveInfo{
		{Name: "C:", VolumeName: "Windows", FileSystem: "NTFS", DosDevice: "", DriveType: 3, Total: 500_000_000_000, Free: 200_000_000_000},
		{Name: "Z:", VolumeName: "MyCloud", FileSystem: "NTFS", DosDevice: `\Device\CloudFS0`, DriveType: 3, Total: 2_000_000_000_000, Free: 1_000_000_000_000},
	}
	reconciledDegraded := reconcileWindowsDiskQuery(windowsDiskQueryPayload{}, degradedScanned, "C")
	if reconciledDegraded.HasAuthoritativePhysicalInventory {
		t.Fatalf("expected HasAuthoritativePhysicalInventory=false when PowerShell failed")
	}
	degradedDevs := buildWindowsDiskDevices(context.Background(), reconciledDegraded, nil, nil, "")
	if len(degradedDevs) != 1 || degradedDevs[0].Name != "Z:" {
		t.Fatalf("expected C: with empty DosDevice NOT misclassified as Cloud when PowerShell failed; got %+v", degradedDevs)
	}

	// Scenario 2: PowerShell failed, C: succeeded IOCTL (synthesizing PhysicalDrive0), H: has \Device\HarddiskVolume99
	// with failed IOCTL and no cloud markers -> neither CollectDiskDetails nor subsequent 30s remote sync may misclassify H:.
	mixedScanned := []windowsLogicalDriveInfo{
		{Name: "C:", VolumeName: "Windows", FileSystem: "NTFS", DosDevice: `\Device\HarddiskVolume3`, DriveType: 3, Total: 1_000_000_000_000, Free: 700_000_000_000, HasPhysicalDiskNum: true, PhysicalDiskNum: 0},
		{Name: "H:", VolumeName: "LocalPartition", FileSystem: "NTFS", DosDevice: `\Device\HarddiskVolume99`, DriveType: 3, Total: 500_000_000_000, Free: 200_000_000_000},
		{Name: "Q:", VolumeName: "CustomMount", FileSystem: "NTFS", DosDevice: `\Device\HarddiskVirtual0`, DriveType: 3, Total: 200_000_000_000, Free: 100_000_000_000},
	}
	reconciledFallback := reconcileWindowsDiskQuery(windowsDiskQueryPayload{}, mixedScanned, "C")
	if reconciledFallback.HasAuthoritativePhysicalInventory {
		t.Fatalf("expected HasAuthoritativePhysicalInventory=false for IOCTL-synthesized fallback")
	}
	c := NewCollector("win-ps-fail", "win-ps-fail", "", nil)
	c.setWindowsPhysDriveKeys(reconciledFallback)
	keys, auth, _ := c.snapshotWindowsPhysDriveState()
	if auth {
		t.Fatalf("expected collector authoritative flag=false after PowerShell failure, keys=%v", keys)
	}
	if _, hasC := keys["C:"]; !hasC {
		t.Fatalf("expected synthesized physical drive C: still recorded in windowsPhysDriveKeys, got %v", keys)
	}
	parts, remoteDevs := collectWindowsMountedRemotePartitionsWithInventory(mixedScanned, keys, auth)
	if len(remoteDevs) != 1 || remoteDevs[0].Name != "Q:" || len(parts) != 1 || parts[0].Mountpoint != "Q:" {
		t.Fatalf("expected 30s remote sync consistent with PowerShell-failed DiskDetails (only Q:, not H:), got parts=%+v devs=%+v", parts, remoteDevs)
	}
}

func TestWindowsSpannedVolumeNeverMisclassifiedAsCloud(t *testing.T) {
	// 1. Byte-level parser check for Win32 VOLUME_DISK_EXTENTS (x86/x64/ARM64 invariant layout).
	makeExtentsBuf := func(count uint32, diskNums ...uint32) []byte {
		buf := make([]byte, 8+len(diskNums)*24)
		binary.LittleEndian.PutUint32(buf[0:4], count)
		for i, n := range diskNums {
			binary.LittleEndian.PutUint32(buf[8+i*24:12+i*24], n)
		}
		return buf
	}
	bufMulti := makeExtentsBuf(3, 1, 2, 1)
	nums, needed, ok := parseWindowsVolumeDiskExtents(bufMulti, uint32(len(bufMulti)))
	if !ok || needed != 3 || len(nums) != 2 || nums[0] != 1 || nums[1] != 2 {
		t.Fatalf("parseWindowsVolumeDiskExtents multi-disk = (%v, %d, %v), want ([1 2], 3, true)", nums, needed, ok)
	}
	// ERROR_MORE_DATA case: header advertises 20 extents, buffer only holds 1.
	bufOverflow := makeExtentsBuf(20, 1)
	nums, needed, ok = parseWindowsVolumeDiskExtents(bufOverflow, uint32(len(bufOverflow)))
	if ok || needed != 20 || len(nums) != 0 {
		t.Fatalf("parseWindowsVolumeDiskExtents overflow = (%v, %d, %v), want ([], 20, false)", nums, needed, ok)
	}
	if nums, needed, ok := parseWindowsVolumeDiskExtents([]byte{1, 0}, 2); ok || needed != 0 || len(nums) != 0 {
		t.Fatalf("parseWindowsVolumeDiskExtents short buf = (%v, %d, %v), want ([], 0, false)", nums, needed, ok)
	}

	// 2. Modern Windows (volmgrx.sys) Spanned Volume D: spanning Disk 1 + Disk 2:
	//    - PowerShell Get-Partition returns no DriveLetter on LDM dynamic disks.
	//    - QueryDosDevice("D:") returns \Device\HarddiskVolume5.
	//    - IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS returns [1, 2].
	psQuery := windowsDiskQueryPayload{
		PhysicalDisks: []windowsPhysicalDiskPayload{
			{DeviceID: "0", FriendlyName: "NVMe System", BusType: "17", MediaType: "4", Size: 256_000_000_000, Used: 80_000_000_000, Free: 176_000_000_000, PartTotal: 256_000_000_000, System: true, DriveLetters: windowsStringSlice{"C"}},
			{DeviceID: "1", FriendlyName: "WDC WD10EZEX", BusType: "11", MediaType: "3", Size: 1_000_000_000_000},
			{DeviceID: "2", FriendlyName: "ST2000DM008", BusType: "11", MediaType: "3", Size: 2_000_000_000_000},
		},
	}
	scannedWithExtents := []windowsLogicalDriveInfo{
		{Name: "C:", VolumeName: "Windows", FileSystem: "NTFS", DosDevice: `\Device\HarddiskVolume3`, DriveType: 3, Total: 256_000_000_000, Free: 176_000_000_000, HasPhysicalDiskNum: true, PhysicalDiskNum: 0, PhysicalDiskNums: []uint32{0}},
		{Name: "D:", VolumeName: "新加卷", FileSystem: "NTFS", DosDevice: `\Device\HarddiskVolume5`, DriveType: 3, Total: 3_000_000_000_000, Free: 1_800_000_000_000, HasPhysicalDiskNum: true, PhysicalDiskNum: 1, PhysicalDiskNums: []uint32{1, 2}},
	}
	reconciled := reconcileWindowsDiskQuery(psQuery, scannedWithExtents, "C")
	devs := buildWindowsDiskDevices(context.Background(), reconciled, nil, nil, "")
	if len(devs) != 3 {
		t.Fatalf("expected only 3 physical disks (no fake Cloud entry for spanned D:), got %d: %+v", len(devs), devs)
	}
	for _, d := range devs {
		if isMountedRemoteDiskType(d.Type) || d.Name == "D:" {
			t.Fatalf("spanned volume D: must never be misclassified as Cloud/Network: %+v", devs)
		}
		if d.Name == "PhysicalDrive1" || d.Name == "PhysicalDrive2" {
			if d.Used != 0 || d.Total == 0 {
				t.Fatalf("expected spanned member %s to report physical Total with Used=0, got %+v", d.Name, d)
			}
		}
	}
	c := NewCollector("win-spanned", "win-spanned", "", nil)
	c.setWindowsPhysDriveKeys(reconciled)
	keys, auth, _ := c.snapshotWindowsPhysDriveState()
	if _, hasD := keys["D:"]; !hasD {
		t.Fatalf("expected spanned volume D: recorded in windowsPhysDriveKeys, got %v", keys)
	}
	parts, remoteDevs := collectWindowsMountedRemotePartitionsWithInventory(scannedWithExtents, keys, auth)
	if len(parts) != 0 || len(remoteDevs) != 0 {
		t.Fatalf("expected 0 remote mounts for spanned volume D:, got parts=%+v devs=%+v", parts, remoteDevs)
	}

	// 3. Even if IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS failed (PhysicalDiskNums=nil) on \Device\HarddiskVolume5
	//    while PowerShell succeeded (HasAuthoritativePhysicalInventory=true), D: must STILL NOT become Cloud.
	scannedIOCTLFailed := []windowsLogicalDriveInfo{
		{Name: "C:", VolumeName: "Windows", FileSystem: "NTFS", DosDevice: `\Device\HarddiskVolume3`, DriveType: 3, Total: 256_000_000_000, Free: 176_000_000_000, HasPhysicalDiskNum: true, PhysicalDiskNum: 0},
		{Name: "D:", VolumeName: "新加卷", FileSystem: "NTFS", DosDevice: `\Device\HarddiskVolume5`, DriveType: 3, Total: 3_000_000_000_000, Free: 1_800_000_000_000},
	}
	reconciledNoIOCTL := reconcileWindowsDiskQuery(psQuery, scannedIOCTLFailed, "C")
	devsNoIOCTL := buildWindowsDiskDevices(context.Background(), reconciledNoIOCTL, nil, nil, "")
	if len(devsNoIOCTL) != 3 {
		t.Fatalf("spanned volume D: with failed IOCTL must still NOT be misclassified as Cloud, got %+v", devsNoIOCTL)
	}
	c2 := NewCollector("win-spanned-no-ioctl", "win-spanned-no-ioctl", "", nil)
	c2.setWindowsPhysDriveKeys(reconciledNoIOCTL)
	keys2, auth2, _ := c2.snapshotWindowsPhysDriveState()
	parts2, remoteDevs2 := collectWindowsMountedRemotePartitionsWithInventory(scannedIOCTLFailed, keys2, auth2)
	if len(parts2) != 0 || len(remoteDevs2) != 0 {
		t.Fatalf("expected 0 remote mounts when IOCTL failed on \\Device\\HarddiskVolume5, got parts=%+v devs=%+v", parts2, remoteDevs2)
	}

	// 4. Multi-disk \Device\Volume{GUID} spanned volume (2+ extents) is treated as physical spanned,
	//    while single-mount Dokan/WinFsp \Device\Volume{GUID} remains Cloud.
	scannedGuidSpannedAndCloud := []windowsLogicalDriveInfo{
		{Name: "C:", VolumeName: "Windows", FileSystem: "NTFS", DosDevice: `\Device\HarddiskVolume3`, DriveType: 3, Total: 256_000_000_000, Free: 176_000_000_000, HasPhysicalDiskNum: true, PhysicalDiskNum: 0, PhysicalDiskNums: []uint32{0}},
		{Name: "D:", VolumeName: "DataPool", FileSystem: "NTFS", DosDevice: `\Device\Volume{11111111-2222-3333-4444-555555555555}`, DriveType: 3, Total: 3_000_000_000_000, Free: 1_800_000_000_000, HasPhysicalDiskNum: true, PhysicalDiskNum: 1, PhysicalDiskNums: []uint32{1, 2}},
		{Name: "Z:", VolumeName: "MyCloud", FileSystem: "NTFS", DosDevice: `\Device\Volume{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}`, DriveType: 3, Total: 10_000_000_000_000, Free: 9_000_000_000_000},
	}
	reconciledMixed := reconcileWindowsDiskQuery(psQuery, scannedGuidSpannedAndCloud, "C")
	devsMixed := buildWindowsDiskDevices(context.Background(), reconciledMixed, nil, nil, "")
	if len(devsMixed) != 4 {
		t.Fatalf("expected 3 physical disks + 1 Cloud drive Z: (not spanned D:), got %d: %+v", len(devsMixed), devsMixed)
	}
	var sawZ bool
	for _, d := range devsMixed {
		if d.Name == "D:" {
			t.Fatalf("multi-disk \\Device\\Volume{GUID} spanned volume D: must not appear as Cloud: %+v", devsMixed)
		}
		if d.Name == "Z:" && d.Type == "Cloud" {
			sawZ = true
		}
	}
	if !sawZ {
		t.Fatalf("expected real Cloud mount Z: preserved in DiskDetails, got %+v", devsMixed)
	}
}

func TestParseSmartctlJSONExtendedATADevStatUnitsAndSCSI(t *testing.T) {
	t.Run("ATA Device Statistics GP Log 0x04 supplies lifetime R/W when 241/242 are absent", func(t *testing.T) {
		raw := `{
			"device": { "type": "sat", "protocol": "ATA" },
			"model_name": "WDC WD40EFZX-68AWUN0",
			"logical_block_size": 512,
			"rotation_rate": 5400,
			"power_on_time": { "hours": 12000 },
			"ata_device_statistics": {
				"pages": [
					{
						"number": 1,
						"name": "General Statistics",
						"table": [
							{ "name": "Power-on Hours", "value": 12000, "flags": { "valid": true } },
							{ "name": "Logical Sectors Written", "value": 20000000000, "flags": { "valid": true } },
							{ "name": "Logical Sectors Read", "value": 50000000000, "flags": { "valid": true } }
						]
					}
				]
			},
			"ata_smart_attributes": {
				"table": [
					{ "id": 9, "name": "Power_On_Hours", "raw": { "value": 12000, "string": "12000" } }
				]
			}
		}`
		info, ok := parseSmartctlJSON([]byte(raw))
		if !ok {
			t.Fatalf("parseSmartctlJSON failed")
		}
		if info.Type != "HDD" {
			t.Fatalf("expected HDD, got %q", info.Type)
		}
		if info.WriteBytes == nil || *info.WriteBytes != 20000000000*512 {
			t.Fatalf("expected WriteBytes=%d, got %v", uint64(20000000000*512), info.WriteBytes)
		}
		if info.ReadBytes == nil || *info.ReadBytes != 50000000000*512 {
			t.Fatalf("expected ReadBytes=%d, got %v", uint64(50000000000*512), info.ReadBytes)
		}
	})

	t.Run("SATA SSD 32MiB / GiB / Crucial 246 / drivedb size hint attributes", func(t *testing.T) {
		raw32MiB := `{
			"device": { "type": "sat", "protocol": "ATA" },
			"model_name": "INTEL SSDSC2KB960G8",
			"logical_block_size": 512,
			"rotation_rate": 0,
			"ata_smart_attributes": {
				"table": [
					{ "id": 9, "name": "Power_On_Hours", "raw": { "value": 4500, "string": "4500" } },
					{ "id": 241, "name": "Host_Writes_32MiB", "raw": { "value": 10000, "string": "10000" } },
					{ "id": 242, "name": "Host_Reads_32MiB", "raw": { "value": 8000, "string": "8000" } }
				]
			}
		}`
		info32, ok := parseSmartctlJSON([]byte(raw32MiB))
		if !ok {
			t.Fatalf("parseSmartctlJSON 32MiB failed")
		}
		const mib32 = uint64(32 * 1024 * 1024)
		if info32.WriteBytes == nil || *info32.WriteBytes != 10000*mib32 {
			t.Fatalf("expected 32MiB WriteBytes=%d, got %v", 10000*mib32, info32.WriteBytes)
		}
		if info32.ReadBytes == nil || *info32.ReadBytes != 8000*mib32 {
			t.Fatalf("expected 32MiB ReadBytes=%d, got %v", 8000*mib32, info32.ReadBytes)
		}

		rawGiB := `{
			"device": { "type": "sat", "protocol": "ATA" },
			"model_name": "SanDisk SDSSDH3 1T00",
			"logical_block_size": 512,
			"rotation_rate": 0,
			"ata_smart_attributes": {
				"table": [
					{ "id": 241, "name": "Total_Writes_GiB", "raw": { "value": 1500, "string": "1500" } },
					{ "id": 242, "name": "Total_Reads_GiB", "raw": { "value": 2400, "string": "2400" } }
				]
			}
		}`
		infoGiB, ok := parseSmartctlJSON([]byte(rawGiB))
		if !ok {
			t.Fatalf("parseSmartctlJSON GiB failed")
		}
		const gib = uint64(1024 * 1024 * 1024)
		if infoGiB.WriteBytes == nil || *infoGiB.WriteBytes != 1500*gib {
			t.Fatalf("expected GiB WriteBytes=%d, got %v", 1500*gib, infoGiB.WriteBytes)
		}
		if infoGiB.ReadBytes == nil || *infoGiB.ReadBytes != 2400*gib {
			t.Fatalf("expected GiB ReadBytes=%d, got %v", 2400*gib, infoGiB.ReadBytes)
		}

		rawCrucialAndHint := `{
			"device": { "type": "sat", "protocol": "ATA" },
			"model_name": "CT1000MX500SSD1",
			"logical_block_size": 512,
			"rotation_rate": 0,
			"ata_smart_attributes": {
				"table": [
					{ "id": 246, "name": "Total_LBAs_Written", "raw": { "value": 4000000000, "string": "4000000000" } },
					{ "id": 242, "name": "Total_LBAs_Read", "raw": { "value": 10000, "string": "10000 [327 GB]" } }
				]
			}
		}`
		infoCH, ok := parseSmartctlJSON([]byte(rawCrucialAndHint))
		if !ok {
			t.Fatalf("parseSmartctlJSON Crucial/hint failed")
		}
		if infoCH.WriteBytes == nil || *infoCH.WriteBytes != 4000000000*512 {
			t.Fatalf("expected Crucial 246 WriteBytes=%d, got %v", uint64(4000000000*512), infoCH.WriteBytes)
		}
		if infoCH.ReadBytes == nil || *infoCH.ReadBytes != 327_000_000_000 {
			t.Fatalf("expected drivedb hint ReadBytes=327GB, got %v", infoCH.ReadBytes)
		}
	})

	t.Run("SAS/SCSI error counter log gigabytes_processed string", func(t *testing.T) {
		rawSCSI := `{
			"device": { "type": "scsi", "protocol": "SCSI" },
			"scsi_model_name": "ST12000NM0027",
			"rotation_rate": 7200,
			"power_on_time": { "hours": 22000 },
			"scsi_error_counter_log": {
				"read": { "gigabytes_processed": "36537.378" },
				"write": { "gigabytes_processed": "2811.293" }
			}
		}`
		infoSCSI, ok := parseSmartctlJSON([]byte(rawSCSI))
		if !ok {
			t.Fatalf("parseSmartctlJSON SCSI failed")
		}
		if infoSCSI.ReadBytes == nil || *infoSCSI.ReadBytes != 36537378000000 {
			t.Fatalf("expected SCSI ReadBytes=36537378000000, got %v", infoSCSI.ReadBytes)
		}
		if infoSCSI.WriteBytes == nil || *infoSCSI.WriteBytes != 2811293000000 {
			t.Fatalf("expected SCSI WriteBytes=2811293000000, got %v", infoSCSI.WriteBytes)
		}
	})
}
