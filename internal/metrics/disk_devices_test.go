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
)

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
	writeTestFile(t, filepath.Join(root, "sys/block/nvme0n1/device/model"), "Samsung SSD 980 PRO 1TB\n")
	writeTestFile(t, filepath.Join(root, "sys/block/nvme0n1/size"), "2097152000\n")
	writeTestFile(t, filepath.Join(root, "sys/block/nvme0n1/queue/rotational"), "0\n")
	writeTestFile(t, filepath.Join(root, "sys/block/sda/device/model"), "WDC WD40EFRX\n")
	writeTestFile(t, filepath.Join(root, "sys/block/sda/size"), "8388608000\n")
	writeTestFile(t, filepath.Join(root, "sys/block/sda/queue/rotational"), "1\n")
	writeTestFile(t, filepath.Join(root, "sys/block/loop0/size"), "102400\n")
	writeTestFile(t, filepath.Join(root, "sys/block/zram0/size"), "204800\n")
	writeTestFile(t, filepath.Join(root, "sys/block/sr0/size"), "0\n")
	writeTestFile(t, filepath.Join(root, "sys/block/dm-0/size"), "2097152000\n")
	writeTestFile(t, filepath.Join(root, "sys/block/dm-0/dm/name"), "ubuntu--vg-ubuntu--lv\n")
	if err := os.MkdirAll(filepath.Join(root, "sys/class/block/dm-0/slaves/nvme0n1p3"), 0o755); err != nil {
		t.Fatalf("mkdir slaves: %v", err)
	}
	return root
}

func TestSmartctlEnrichmentAndParsersBehavioral(t *testing.T) {
	origRunner := runSmartctlJSON
	defer func() { runSmartctlJSON = origRunner }()

	// 1. NVMe non-zero bitmask exit enriches disk and never leaks serial numbers into JSON.
	nvmeJSON := `{"device":{"name":"/dev/nvme0n1","type":"nvme","protocol":"NVMe"},"model_name":"Samsung SSD 980 PRO 1TB","serial_number":"S5GXNX0R999999X","user_capacity":{"blocks":1953525168,"bytes":1000204886016},"nvme_total_capacity":1000204886016,"logical_block_size":512,"power_on_time":{"hours":4321},"nvme_smart_health_information_log":{"power_on_hours":4321,"data_units_read":20000000,"data_units_written":15000000}}`
	runSmartctlJSON = func(_ context.Context, _, _ string) ([]byte, error) { return []byte(nvmeJSON), errors.New("exit status 4") }
	dev := DiskDevice{Name: "nvme0n1"}
	enrichDiskWithSmartctl(context.Background(), "/usr/sbin/smartctl", "/dev/nvme0n1", &dev)
	encoded, err := json.Marshal(dev)
	if err != nil || dev.Model != "Samsung SSD 980 PRO 1TB" || dev.Type != "NVMe" || dev.Total != 1000204886016 ||
		dev.PowerOnHours == nil || *dev.PowerOnHours != 4321 ||
		dev.ReadBytes == nil || *dev.ReadBytes != 20000000*512000 ||
		dev.WriteBytes == nil || *dev.WriteBytes != 15000000*512000 ||
		strings.Contains(string(encoded), "S5GXNX0R999999X") || strings.Contains(strings.ToLower(string(encoded)), "serial") {
		t.Fatalf("NVMe enrichment/serial check failed: dev=%+v json=%s err=%v", dev, string(encoded), err)
	}

	// 2. Standby drive preserves existing device fields untouched.
	runSmartctlJSON = func(_ context.Context, _, _ string) ([]byte, error) {
		return []byte(`{"device":{"name":"/dev/sdc","type":"sat"},"power_mode":"STANDBY"}`), errors.New("exit status 2")
	}
	standby := DiskDevice{Name: "sdc", Model: "ST4000VN008", Type: "HDD", Total: 4000787030016}
	enrichDiskWithSmartctl(context.Background(), "/usr/sbin/smartctl", "/dev/sdc", &standby)
	if standby.Model != "ST4000VN008" || standby.Type != "HDD" || standby.Total != 4000787030016 || standby.PowerOnHours != nil {
		t.Fatalf("standby response corrupted fields: %+v", standby)
	}

	// 3. Table-driven smartctl protocol/unit/hint variants + malformed JSON safety.
	const (
		mib32 = uint64(32 * 1024 * 1024)
		gib   = uint64(1024 * 1024 * 1024)
	)
	for _, tc := range []struct {
		name              string
		raw               string
		wantType          string
		wantPOH           uint64
		wantRead, wantWrt uint64
	}{
		{"SATA HDD ATA attrs", `{"device":{"type":"sat","protocol":"ATA"},"model_name":"WDC WD40EFRX","logical_block_size":512,"rotation_rate":5400,"ata_smart_attributes":{"table":[{"id":9,"name":"Power_On_Hours","raw":{"value":18200}},{"id":241,"name":"Total_LBAs_Written","raw":{"value":1000000}},{"id":242,"name":"Total_LBAs_Read","raw":{"value":2500000}}]}}`, "HDD", 18200, 2500000 * 512, 1000000 * 512},
		{"SATA SSD rot=0 default 512B", `{"device":{"type":"sat","protocol":"ATA"},"model_name":"Crucial MX500","rotation_rate":0,"power_on_time":{"hours":500},"ata_smart_attributes":{"table":[{"id":241,"name":"Total_LBAs_Written","raw":{"value":100}},{"id":242,"name":"Total_LBAs_Read","raw":{"value":200}}]}}`, "SSD", 500, 200 * 512, 100 * 512},
		{"ATA GP Log 0x04", `{"device":{"type":"sat","protocol":"ATA"},"model_name":"WDC WD40EFZX","logical_block_size":512,"rotation_rate":5400,"power_on_time":{"hours":12000},"ata_device_statistics":{"pages":[{"number":1,"name":"General Statistics","table":[{"name":"Power-on Hours","value":12000,"flags":{"valid":true}},{"name":"Logical Sectors Written","value":20000000000,"flags":{"valid":true}},{"name":"Logical Sectors Read","value":50000000000,"flags":{"valid":true}}]}]}}`, "HDD", 12000, 50000000000 * 512, 20000000000 * 512},
		{"SATA SSD 32MiB", `{"device":{"type":"sat","protocol":"ATA"},"model_name":"INTEL SSDSC2KB960G8","logical_block_size":512,"rotation_rate":0,"ata_smart_attributes":{"table":[{"id":9,"name":"Power_On_Hours","raw":{"value":4500}},{"id":241,"name":"Host_Writes_32MiB","raw":{"value":10000}},{"id":242,"name":"Host_Reads_32MiB","raw":{"value":8000}}]}}`, "SSD", 4500, 8000 * mib32, 10000 * mib32},
		{"SATA SSD GiB", `{"device":{"type":"sat","protocol":"ATA"},"model_name":"SanDisk SDSSDH3","logical_block_size":512,"rotation_rate":0,"ata_smart_attributes":{"table":[{"id":241,"name":"Total_Writes_GiB","raw":{"value":1500}},{"id":242,"name":"Total_Reads_GiB","raw":{"value":2400}}]}}`, "SSD", 0, 2400 * gib, 1500 * gib},
		{"Crucial 246 + drivedb hint", `{"device":{"type":"sat","protocol":"ATA"},"model_name":"CT1000MX500SSD1","logical_block_size":512,"rotation_rate":0,"ata_smart_attributes":{"table":[{"id":246,"name":"Total_LBAs_Written","raw":{"value":4000000000}},{"id":242,"name":"Total_LBAs_Read","raw":{"value":10000,"string":"10000 [327 GB]"}}]}}`, "SSD", 0, 327_000_000_000, 4000000000 * 512},
		{"SAS/SCSI error counter log", `{"device":{"type":"scsi","protocol":"SCSI"},"scsi_model_name":"ST12000NM0027","rotation_rate":7200,"power_on_time":{"hours":22000},"scsi_error_counter_log":{"read":{"gigabytes_processed":"36537.378"},"write":{"gigabytes_processed":"2811.293"}}}`, "HDD", 22000, 36537378000000, 2811293000000},
	} {
		info, ok := parseSmartctlJSON([]byte(tc.raw))
		if !ok || info.Type != tc.wantType ||
			(tc.wantPOH > 0 && (info.PowerOnHours == nil || *info.PowerOnHours != tc.wantPOH)) ||
			info.ReadBytes == nil || *info.ReadBytes != tc.wantRead ||
			info.WriteBytes == nil || *info.WriteBytes != tc.wantWrt {
			t.Fatalf("%s: got ok=%v info=%+v", tc.name, ok, info)
		}
	}
	if _, ok := parseSmartctlJSON([]byte("{truncated")); ok {
		t.Fatalf("expected malformed smartctl JSON rejected")
	}
}

func TestLinuxSysfsDiskEnumerationAndPartitionDeduplicationBehavioral(t *testing.T) {
	hostRoot := setupMockLinuxSysfs(t)

	// 1. Linux sysfs enumeration resolves LVM dm-0 -> nvme0n1p3 -> nvme0n1, sorts system disk first, and attaches IO counters/rates.
	partitions := []DiskPartition{
		{Device: "/dev/mapper/ubuntu--vg-ubuntu--lv", Mountpoint: "/", Fstype: "ext4", Total: 500e9, Used: 150e9, Free: 330e9, UsedPercent: 30},
		{Device: "/dev/sda1", Mountpoint: "/data", Fstype: "xfs", Total: 4000e9, Used: 1000e9, Free: 3000e9, UsedPercent: 25},
	}
	devices := enumerateLinuxDiskDevices(context.Background(), hostRoot, partitions,
		map[string]disk.IOCountersStat{"nvme0n1": {ReadBytes: 987654321, WriteBytes: 123456789}, "sda": {ReadBytes: 555000, WriteBytes: 666000}},
		map[string][2]float64{"nvme0n1": {10240.5, 2048.25}, "sda": {512.0, 256.0}}, "")
	sortDiskDevices(devices)
	if len(devices) != 2 || devices[0].Name != "nvme0n1" || !devices[0].System || devices[0].Type != "NVMe" ||
		devices[0].Model != "Samsung SSD 980 PRO 1TB" || devices[0].Used != 150e9 || devices[0].Total != 2097152000*512 ||
		devices[0].ReadBytes == nil || *devices[0].ReadBytes != 987654321 || devices[0].WriteBytes == nil || *devices[0].WriteBytes != 123456789 ||
		devices[0].ReadBytesPerSec != 10240.5 || devices[0].WriteBytesPerSec != 2048.25 ||
		devices[1].Name != "sda" || devices[1].System || devices[1].Type != "HDD" || devices[1].Used != 1000e9 ||
		resolvePrimaryDiskType(devices) != "NVMe" {
		t.Fatalf("unexpected Linux sysfs enumeration: %+v", devices)
	}

	// 2. System disk type priority: root disk wins over faster data disk, remote mounts never override, fallback is NVMe > SSD > HDD.
	for _, tc := range []struct {
		name  string
		parts []disk.PartitionStat
		want  string
	}{
		{"NVMe root + HDD data", []disk.PartitionStat{{Device: "/dev/mapper/ubuntu--vg-ubuntu--lv", Mountpoint: "/"}, {Device: "/dev/sda1", Mountpoint: "/data"}}, "NVMe"},
		{"HDD root + NVMe data", []disk.PartitionStat{{Device: "/dev/sda1", Mountpoint: "/"}, {Device: "/dev/nvme0n1p1", Mountpoint: "/data"}}, "HDD"},
		{"HDD root ignores remote mounts", []disk.PartitionStat{{Device: "/dev/sda1", Mountpoint: "/", Fstype: "ext4"}, {Device: "gdrive:media", Mountpoint: "/mnt/gdrive", Fstype: "fuse.rclone"}, {Device: "//192.168.1.10/nas", Mountpoint: "/mnt/nas", Fstype: "cifs"}}, "HDD"},
		{"no root falls back to NVMe", []disk.PartitionStat{{Device: "/dev/sda1", Mountpoint: "/data"}, {Device: "/dev/nvme0n1p1", Mountpoint: "/fast"}}, "NVMe"},
	} {
		if got := detectDiskType(tc.parts, hostRoot); got != tc.want {
			t.Fatalf("%s: detectDiskType = %q, want %q", tc.name, got, tc.want)
		}
	}
	if got := resolvePrimaryDiskType([]DiskDevice{{Name: "nvme0n1", Type: "NVMe"}, {Name: "sda", Type: "HDD", System: true}}); got != "HDD" {
		t.Fatalf("expected system HDD preferred over non-system NVMe, got %q", got)
	}

	// 3. ZFS multi-dataset pool deduplication + quota dataset does not cap pool Free + Btrfs root ownership & multi-device total.
	origStat := statFilesystemUsage
	defer func() { statFilesystemUsage = origStat }()
	const (
		gib = uint64(1 << 30)
		tib = uint64(1 << 40)
	)
	varDir, rootDir, homeDir, bindVarDir, extDir, quotaDir := t.TempDir(), t.TempDir(), t.TempDir(), t.TempDir(), t.TempDir(), t.TempDir()
	usageByPath := map[string]filesystemUsage{
		varDir:     {Total: 750 * gib, Used: 50 * gib, Free: 700 * gib, Fstype: "zfs"},
		rootDir:    {Total: 800 * gib, Used: 100 * gib, Free: 700 * gib, Fstype: "zfs"},
		homeDir:    {Total: 850 * gib, Used: 150 * gib, Free: 700 * gib, Fstype: "zfs"},
		bindVarDir: {Total: 750 * gib, Used: 50 * gib, Free: 700 * gib, Fstype: "zfs"},
		extDir:     {Total: 500 * gib, Used: 200 * gib, Free: 300 * gib, Fstype: "ext4"},
		quotaDir:   {Total: 10 * gib, Used: 2 * gib, Free: 8 * gib, Fstype: "zfs"},
	}
	statFilesystemUsage = func(p string) (filesystemUsage, error) {
		if u, ok := usageByPath[p]; ok {
			return u, nil
		}
		return filesystemUsage{}, os.ErrNotExist
	}
	zfsGot := collectPartitionUsageCached([]mountCandidate{
		{Device: "zroot/var", Mountpoint: "/var", Fstype: "zfs", StatPath: varDir},
		{Device: "zroot/ROOT/default", Mountpoint: "/", Fstype: "zfs", StatPath: rootDir},
		{Device: "zroot/home", Mountpoint: "/home", Fstype: "zfs", StatPath: homeDir},
		{Device: "zroot/var", Mountpoint: "/mnt/var-bind", Fstype: "zfs", StatPath: bindVarDir},
		{Device: "/dev/sda1", Mountpoint: "/data", Fstype: "ext4", StatPath: extDir},
	}, "", map[string]bool{}, map[string]uint64{})
	if len(zfsGot) != 2 || zfsGot[0].Device != "zfs:zroot" || zfsGot[0].Mountpoint != "/" ||
		zfsGot[0].Used != 300*gib || zfsGot[0].Free != 700*gib || zfsGot[0].Total != 1000*gib || math.Abs(zfsGot[0].UsedPercent-30.0) > 0.01 {
		t.Fatalf("unexpected ZFS pool dedup: %+v", zfsGot)
	}
	quotaGot := collectPartitionUsageCached([]mountCandidate{
		{Device: "zroot/logs", Mountpoint: "/var/log", Fstype: "zfs", StatPath: quotaDir},
		{Device: "zroot/ROOT/default", Mountpoint: "/", Fstype: "zfs", StatPath: rootDir},
		{Device: "zroot/home", Mountpoint: "/home", Fstype: "zfs", StatPath: homeDir},
	}, "", map[string]bool{}, map[string]uint64{})
	if len(quotaGot) != 1 || quotaGot[0].Mountpoint != "/" || quotaGot[0].Used != 252*gib || quotaGot[0].Free != 700*gib || quotaGot[0].Total != 952*gib {
		t.Fatalf("quota dataset capped ZFS pool Free: %+v", quotaGot)
	}

	btrfsHost := t.TempDir()
	writeTestFile(t, filepath.Join(btrfsHost, "sys/class/block/sda1/size"), "2147483648\n") // 1 TiB single member
	statFilesystemUsage = func(string) (filesystemUsage, error) {
		return filesystemUsage{Total: 2 * tib, Used: 500 * gib, Free: 2*tib - 500*gib, UsedPercent: 25, Fstype: "btrfs"}, nil
	}
	btrfsGot := collectPartitionUsageCached([]mountCandidate{
		{Device: "/dev/sda1", Mountpoint: "/home", Fstype: "btrfs", StatPath: homeDir},
		{Device: "/dev/sda1", Mountpoint: "/", Fstype: "btrfs", StatPath: rootDir},
	}, btrfsHost, map[string]bool{}, map[string]uint64{})
	if len(btrfsGot) != 1 || btrfsGot[0].Mountpoint != "/" || btrfsGot[0].Total != 2*tib {
		t.Fatalf("unexpected btrfs multi-device dedup: %+v", btrfsGot)
	}
}

func TestSanitizeNodeStatsDiskDetails(t *testing.T) {
	details := make([]DiskDevice, 70)
	for i := range details {
		details[i] = DiskDevice{
			Name: "  nvme0n1  ", Model: "  Samsung   980  PRO ", Type: " NVMe ",
			UsedPercent: 150.5, ReadBytesPerSec: math.NaN(), WriteBytesPerSec: -42.0,
		}
	}
	details[1].UsedPercent, details[1].ReadBytesPerSec = -5.0, math.Inf(1)

	stats := NodeStats{DiskDetails: details}
	SanitizeNodeStats(&stats)
	if len(stats.DiskDetails) != 64 {
		t.Fatalf("expected DiskDetails capped at 64, got %d", len(stats.DiskDetails))
	}
	if d0 := stats.DiskDetails[0]; d0.Name != "nvme0n1" || d0.Model != "Samsung 980 PRO" || d0.Type != "NVMe" || d0.UsedPercent != 100 || d0.ReadBytesPerSec != 0 || d0.WriteBytesPerSec != 0 {
		t.Fatalf("unexpected sanitized DiskDetails[0]: %+v", d0)
	}
	if d1 := stats.DiskDetails[1]; d1.UsedPercent != 0 || d1.ReadBytesPerSec != 0 {
		t.Fatalf("expected negative/inf sanitized to 0, got %+v", d1)
	}
}

func TestRemoteMountClassificationSkipAndMergeBehavioral(t *testing.T) {
	// 1. Remote mount classification, WebDAV credential redaction, cloud keyword boundaries, and local/virtual exclusion.
	dt, model, ok := classifyMountedRemoteFilesystem("https://alice:supersecret@dav.example.com/files", "/mnt/dav", "davfs")
	if !ok || dt != "Cloud" || strings.Contains(model, "supersecret") || model != "https://dav.example.com/files" {
		t.Fatalf("expected sanitized WebDAV model, got ok=%v type=%q model=%q", ok, dt, model)
	}
	for _, tc := range []struct {
		dev, mp, fs, wantType string
	}{
		{"onedrive:backup", "/mnt/onedrive", "fuse.rclone", "Cloud"},
		{"//10.0.0.5/share", "/mnt/nas", "cifs", "Network"},
		{"192.168.1.10:/volume1/media", "/Volumes/NAS", "nfs", "Network"},
		{"//192.168.1.10/share", "/Volumes/SMB", "smbfs", "Network"},
		{"onedrive:media", "/Volumes/OneDrive", "macfuse", "Cloud"},
		{"rclone:bucket", "/Volumes/Rclone", "fuse-t", "Cloud"},
		{"gdrive:", "/mnt/gdrive", "fuse.rclone", "Cloud"},
		{"s3fs", "/mnt/s3", "fuse.s3fs", "Cloud"},
		{"cloudfs", "/mnt/cd2", "fuse.cloudfs", "Cloud"},
		{"user@host:/data", "/mnt/ssh", "fuse.sshfs", "Network"},
		{"192.168.1.115:/export", "/mnt/nas", "nfs4", "Network"},
		{"//10.0.115.2/share", "/mnt/smb", "cifs", "Network"},
		{"115.28.1.2:/data", "/mnt/remote", "nfs", "Network"},
		{"115:media", "/mnt/115", "fuse.rclone", "Cloud"},
		{"115网盘", "/mnt/115pan", "fuse", "Cloud"},
	} {
		if got, _, ok := classifyMountedRemoteFilesystem(tc.dev, tc.mp, tc.fs); !ok || got != tc.wantType {
			t.Errorf("classifyMountedRemoteFilesystem(%q,%q,%q) = (%q,%v), want (%q,true)", tc.dev, tc.mp, tc.fs, got, ok, tc.wantType)
		}
	}
	for _, tc := range [][3]string{
		{"/dev/sdb1", "/mnt/ntfs", "fuseblk"}, {"/dev/sdc1", "/mnt/usb", "fuse.ntfs-3g"},
		{"lxcfs", "/var/lib/lxcfs", "fuse.lxcfs"}, {"portal", "/run/user/1000/doc", "fuse.portal"},
		{"app.AppImage", "/tmp/.mount_App123", "fuse.appimage"}, {"rclone:", "/", "fuse.rclone"},
		{"OrbStack:/OrbStack", "/Users/repulse/OrbStack", "nfs"}, {"orbstack:/docker", "/Users/dev/OrbStack/docker", "nfs"},
		{"127.0.0.1:/OrbStack", "/Users/repulse/OrbStack", "nfs"}, {"localhost:/OrbStack", "/Volumes/OrbStack", "nfs"},
		{"orbstack", "/home/alice/OrbStack", "fuse.orbstack"}, {"orbstack:/data", "/var/lib/orbstack/data", "nfs"},
		{"hostshare", "/mnt/mac", "virtiofs"}, {"hostshare", "/mnt/vm", "fuse.vmhgfs-fuse"},
		{"shared", "/mnt/vbox", "vboxsf"}, {"prl", "/mnt/psf", "prl_fs"},
		{"/data/enc", "/mnt/decrypted", "fuse.gocryptfs"}, {"/data/enc", "/mnt/encfs", "fuse.encfs"},
		{"/data/src", "/mnt/bind", "fuse.bindfs"}, {"/mnt/disk1:/mnt/disk2", "/mnt/pool", "fuse.mergerfs"},
		{"/mnt/disk1:/mnt/disk2", "/mnt/pool", "mergerfs"}, {"overlay", "/mnt/ov", "fuse.overlayfs"},
		{"image.squashfs", "/mnt/sq", "fuse.squashfuse"},
		{"/dev/disk5s1", "/private/var/run/com.apple.security.cryptexd/mnt/tvOS", "apfs"},
		{"backup", "/Volumes/.timemachine/local", "nfs"}, {"wsl", "/mnt/wsl/docker-desktop", "9p"},
		{"backup", "/Volumes/com.apple.TimeMachine.localsnapshots/Backups.backupdb/Mac/2026-01-01", "nfs"},
	} {
		if dt, m, ok := classifyMountedRemoteFilesystem(tc[0], tc[1], tc[2]); ok {
			t.Errorf("expected excluded mount %v, got type=%q model=%q", tc, dt, m)
		}
	}

	// 2. shouldSkipPartition skips by fstype before os.Stat, caches missing StatPath, and filters TimeMachine/virtual mounts.
	cache := map[string]bool{}
	if !shouldSkipPartition(disk.PartitionStat{Device: "onedrive:", Mountpoint: "/mnt/stale-fuse", Fstype: "fuse.rclone"}, "/nonexistent/stale-fuse", cache) || len(cache) != 0 {
		t.Fatalf("expected fuse.rclone skipped before os.Stat, cache=%v", cache)
	}
	missing := filepath.Join(t.TempDir(), "does-not-exist")
	if !shouldSkipPartition(disk.PartitionStat{Device: "/dev/sdb1", Mountpoint: "/mnt/missing", Fstype: "ext4"}, missing, cache) {
		t.Fatalf("expected missing StatPath skipped")
	}
	if isDir, cached := cache[missing]; !cached || isDir {
		t.Fatalf("expected missing path negatively cached, got cached=%v isDir=%v", cached, isDir)
	}
	existingDir := t.TempDir()
	for _, p := range []disk.PartitionStat{
		{Device: "/dev/disk3s1", Mountpoint: "/Volumes/com.apple.TimeMachine.localsnapshots/Backups.backupdb/Mac/2026-01-01", Fstype: "apfs"},
		{Device: "/home/.ecryptfs", Mountpoint: "/home/alice", Fstype: "ecryptfs"},
		{Device: "/mnt/a:/mnt/b", Mountpoint: "/mnt/pool", Fstype: "mergerfs"},
		{Device: `C:\`, Mountpoint: "/mnt/c", Fstype: "drvfs"},
		{Device: "OrbStack:/OrbStack", Mountpoint: "/Users/repulse/OrbStack", Fstype: "nfs"},
	} {
		if !shouldSkipPartition(p, existingDir, nil) {
			t.Errorf("expected local virtual/snapshot mount skipped: %+v", p)
		}
	}

	// 3. mergeMountedRemotePartitions deduplicates Windows case-insensitive drive letters and Unix trailing slashes.
	merged := mergeMountedRemotePartitions(
		[]DiskPartition{
			{Device: "/dev/nvme0n1p2", Mountpoint: "/", Fstype: "ext4", Total: 500e9, Used: 200e9, Free: 300e9},
			{Device: "Z:", Mountpoint: `Z:\`, Fstype: "WinFsp", Total: 1000e9, Used: 400e9, Free: 600e9},
		},
		[]DiskPartition{
			{Device: `\\rclone\onedrive`, Mountpoint: "z:", Fstype: "cloud", Total: 1000e9, Used: 400e9},
			{Device: "gdrive:media", Mountpoint: "/mnt/gdrive/", Fstype: "cloud", Total: 2000e9, Used: 1000e9},
			{Device: "gdrive:media", Mountpoint: "/mnt/gdrive", Fstype: "cloud", Total: 2000e9, Used: 1000e9},
			{Device: "//192.168.1.10/nas", Mountpoint: "/mnt/nas", Fstype: "network", Total: 4000e9, Used: 2000e9},
		},
	)
	var sumTotal, sumUsed uint64
	for _, p := range merged {
		sumTotal, sumUsed = sumTotal+p.Total, sumUsed+p.Used
	}
	if len(merged) != 4 || sumTotal != 7500e9 || sumUsed != 3600e9 {
		t.Fatalf("unexpected merged remote partitions: len=%d total=%d used=%d", len(merged), sumTotal, sumUsed)
	}
}

func TestWindowsDiskDiscoveryReconciliationAndRemoteSyncBehavioral(t *testing.T) {
	t.Run("PowerShell JSON parsing, BOM, single-string fields, UTF-16LE encoding, and script quoting", func(t *testing.T) {
		if strings.Contains(windowsDiskQueryScript, `"`) {
			t.Fatalf("windowsDiskQueryScript must not contain double quotes")
		}
		sample := "Write-Output 'ok' # 中文"
		rawB64, err := base64.StdEncoding.DecodeString(encodePowerShellCommand(sample))
		if err != nil || len(rawB64)%2 != 0 {
			t.Fatalf("invalid base64 UTF-16LE output: err=%v len=%d", err, len(rawB64))
		}
		u16 := make([]uint16, len(rawB64)/2)
		for i := range u16 {
			u16[i] = uint16(rawB64[i*2]) | uint16(rawB64[i*2+1])<<8
		}
		if decoded := string(utf16.Decode(u16)); decoded != sample {
			t.Fatalf("UTF-16LE round-trip mismatch: got %q", decoded)
		}

		// Legacy single-object payload & UTF-8 BOM + single-string DriveLetters/PhysicalAccessPaths.
		single, err := parseWindowsDiskQueryJSON([]byte(`{"DeviceId":"0","FriendlyName":"WD Black SN850X","BusType":"17","MediaType":"4","Size":1000204886016,"Used":200000,"Free":800000,"PartTotal":1000000,"System":true,"DriveLetters":["C"]}`))
		if err != nil || len(single.PhysicalDisks) != 1 || resolveWindowsDiskType(single.PhysicalDisks[0].BusType, single.PhysicalDisks[0].MediaType) != "NVMe" ||
			resolveWindowsDiskType("11", "4") != "SSD" || resolveWindowsDiskType("11", "3") != "HDD" {
			t.Fatalf("unexpected single-object Windows disk parse: err=%v parsed=%+v", err, single)
		}
		withBOM := append([]byte{0xEF, 0xBB, 0xBF}, []byte(`{"PhysicalDisks":{"DeviceId":"0","FriendlyName":"Disk0","Size":500000000000,"System":true,"DriveLetters":"C"},"PhysicalAccessPaths":"C:\\Data"}`)...)
		parsedBOM, err := parseWindowsDiskQueryJSON(withBOM)
		if err != nil || len(parsedBOM.PhysicalDisks) != 1 || len(parsedBOM.PhysicalDisks[0].DriveLetters) != 1 || parsedBOM.PhysicalDisks[0].DriveLetters[0] != "C" || len(parsedBOM.PhysicalAccessPaths) != 1 {
			t.Fatalf("unexpected BOM/single-string parse: err=%v parsed=%+v", err, parsedBOM)
		}
	})

	t.Run("spanned volumes, plain local drive filtering, and cloud/network mount ordering", func(t *testing.T) {
		raw := `{"PhysicalDisks":[
			{"DeviceId":"0","FriendlyName":"Samsung 990 PRO","BusType":"17","MediaType":"4","Size":1000204886016,"Used":250000000000,"Free":750000000000,"PartTotal":1000000000000,"System":true,"DriveLetters":["C"],"PerfReadBytes":111111,"PerfWriteBytes":222222,"HasPerfIO":true},
			{"DeviceId":"1","FriendlyName":"Msft Virtual Disk","BusType":"10","MediaType":"0","Size":536870912000,"DriveLetters":["D"],"PerfReadBytes":333333333,"PerfWriteBytes":444444444,"HasPerfIO":true,"Spanned":true},
			{"DeviceId":"2","FriendlyName":"Msft Virtual Disk","BusType":"10","MediaType":"0","Size":536870912000,"DriveLetters":["D"],"PerfReadBytes":555555555,"PerfWriteBytes":666666666,"HasPerfIO":true,"Spanned":true}
		],"MountedDrives":[
			{"Name":"X:","VolumeName":"Local Subst","FileSystem":"NTFS","DriveType":3,"Total":500000000000,"Free":200000000000},
			{"Name":"U:","VolumeName":"USB Stick","FileSystem":"exFAT","DriveType":2,"Total":64000000000,"Free":32000000000},
			{"Name":"Z:","VolumeName":"OneDrive","FileSystem":"WinFsp","ProviderName":"\\\\rclone\\onedrive","DriveType":3,"Total":1099511627776,"Free":549755813888},
			{"Name":"Y:","VolumeName":"Media","FileSystem":"NTFS","ProviderName":"\\\\192.168.1.10\\media","DriveType":4,"Total":4000000000000,"Free":1000000000000}
		]}`
		parsed, err := parseWindowsDiskQueryJSON([]byte(raw))
		if err != nil {
			t.Fatalf("parseWindowsDiskQueryJSON: %v", err)
		}
		devs := buildWindowsDiskDevices(context.Background(), parsed, map[string]disk.IOCountersStat{"D:": {ReadBytes: 999999999, WriteBytes: 999999999}}, nil, "")
		sortDiskDevices(devs)
		if len(devs) != 5 || devs[0].Name != "PhysicalDrive0" || !devs[0].System ||
			devs[1].Name != "PhysicalDrive1" || *devs[1].ReadBytes != 333333333 || *devs[1].WriteBytes != 444444444 ||
			devs[2].Name != "PhysicalDrive2" || *devs[2].ReadBytes != 555555555 || *devs[2].WriteBytes != 666666666 ||
			devs[3].Name != "Y:" || devs[3].Type != "Network" || devs[3].Used != 3e12 ||
			devs[4].Name != "Z:" || devs[4].Type != "Cloud" || devs[4].Used != 549755813888 ||
			resolvePrimaryDiskType(devs) != "NVMe" {
			t.Fatalf("unexpected Windows spanned/mounted devices: %+v", devs)
		}
	})

	t.Run("program-mounted drives, subst/RAID/IOCTL collision, zero-total cloud, and PowerShell failure consistency", func(t *testing.T) {
		psQuery := windowsDiskQueryPayload{
			PhysicalDisks: []windowsPhysicalDiskPayload{
				{DeviceID: "0", FriendlyName: "Samsung SSD 990 PRO 1TB", BusType: "17", MediaType: "4", Size: 1e12, Used: 300e9, Free: 700e9, PartTotal: 1e12, System: true, DriveLetters: windowsStringSlice{"C"}},
				{DeviceID: "1", FriendlyName: "RAID Array", BusType: "RAID", MediaType: "4", Size: 2e12, Used: 500e9, Free: 1500e9, PartTotal: 2e12, DriveLetters: windowsStringSlice{"E"}},
			},
			PhysicalAccessPaths: []string{`C:\PhysicalMount`},
		}
		scanned := []windowsLogicalDriveInfo{
			{Name: "C:", VolumeName: "Windows", FileSystem: "NTFS", DosDevice: `\Device\HarddiskVolume3`, DriveType: 3, Total: 1e12, Free: 700e9, HasPhysicalDiskNum: true, PhysicalDiskNum: 0},
			{Name: "E:", VolumeName: "Array", FileSystem: "NTFS", DosDevice: `\Device\RaidVol0`, DriveType: 3, Total: 2e12, Free: 1500e9},
			{Name: "D:", VolumeName: "媒体库", FileSystem: "NTFS", DosDevice: `\Device\CloudFS0`, DriveType: 3, Total: 10e12, Free: 6e12},
			{Name: "Z:", VolumeName: "MyMovies", FileSystem: "NTFS", DosDevice: `\Device\Volume{11111111-2222-3333-4444-555555555555}`, DriveType: 3, Total: 2e12, Free: 500e9},
			{Name: "R:", VolumeName: "Work", FileSystem: "NTFS", DosDevice: `\Device\CbFs0`, DriveType: 3, Total: 500e9, Free: 400e9},
			{Name: "G:", VolumeName: "Google Drive", FileSystem: "FAT32", DosDevice: `\Device\GoogleDriveFS`, DriveType: 3, Total: 1e12, Free: 800e9},
			{Name: "Y:", VolumeName: "NAS", FileSystem: "NTFS", ProviderName: `\\192.168.1.10\share`, DosDevice: `\Device\LanmanRedirector\;Y:0000\192.168.1.10\share`, DriveType: 4, Total: 4e12, Free: 1e12},
			{Name: "M:", VolumeName: "VirtualData", FileSystem: "NTFS", DosDevice: `\Device\ImDisk0`, DriveType: 3, Total: 500e9, Free: 200e9, HasPhysicalDiskNum: true, PhysicalDiskNum: 0},
			{Name: "W:", VolumeName: "OpenList", FileSystem: "WebDAV", DosDevice: `\??\UNC\127.0.0.1@5244\dav`, DriveType: 3, Total: 4e12, Free: 3e12},
			{Name: "V:", VolumeName: "CloudVol", FileSystem: "NTFS", DosDevice: `\??\Volume{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}`, DriveType: 0, Total: 1e12, Free: 400e9},
			{Name: `C:\mnt\cloud`, VolumeName: "CloudFolder", FileSystem: "NTFS", DosDevice: `\Device\Volume{22222222-3333-4444-5555-666666666666}`, DriveType: 3, Total: 1e12, Free: 600e9},
			{Name: "K:", VolumeName: "我的影音盘", FileSystem: "NTFS", DosDevice: `\Device\WinFsp.Disk0`, DriveType: 3, Total: 1e12, Free: 400e9},
			{Name: "Q:", VolumeName: "CustomMount", FileSystem: "NTFS", DosDevice: `\Device\HarddiskVirtual0`, DriveType: 3, Total: 200e9, Free: 100e9},
			{Name: "U:", VolumeName: "MountTool", FileSystem: "NTFS", DosDevice: `\Device\Dokan_1`, DriveType: 2, Total: 1e12, Free: 800e9},
			// Zero-total cloud drives -> shown in DiskDetails, omitted from stats.Disk partitions.
			{Name: "O:", VolumeName: "S3Mount", FileSystem: "NTFS", DosDevice: "", DriveType: 3, Total: 0, Free: 0},
			// Must be excluded: subst, physical subpath alias, dynamic disk, shadow copy, physical folder mount, unowned HarddiskVolume99, empty removable slots.
			{Name: "X:", VolumeName: "Windows", FileSystem: "NTFS", DosDevice: `\??\C:\Users\dev`, DriveType: 3, Total: 1e12, Free: 700e9},
			{Name: "P:", VolumeName: "SubpathSubst", FileSystem: "NTFS", DosDevice: `\Device\HarddiskVolume3\Users\dev`, DriveType: 3, Total: 1e12, Free: 500e9},
			{Name: "S:", VolumeName: "SpannedData", FileSystem: "NTFS", DosDevice: `\Device\HarddiskDmVolumes\PhysicalDmVolumes\BlockVolume1`, DriveType: 3, Total: 2e12, Free: 1e12},
			{Name: "B:", VolumeName: "Shadow", FileSystem: "NTFS", DosDevice: `\Device\HarddiskVolumeShadowCopy1`, DriveType: 3, Total: 1e12, Free: 500e9},
			{Name: `C:\PhysicalMount`, VolumeName: "Data", FileSystem: "NTFS", DosDevice: `\Device\HarddiskVolume4`, DriveType: 3, Total: 500e9, Free: 200e9, HasPhysicalDiskNum: true, PhysicalDiskNum: 0},
			{Name: "H:", VolumeName: "LocalDynamicVol", FileSystem: "NTFS", DosDevice: `\Device\HarddiskVolume99`, DriveType: 3, Total: 500e9, Free: 200e9},
			{Name: "J:", VolumeName: "UnmarkedLocal", FileSystem: "NTFS", DosDevice: "", DriveType: 3, Total: 500e9, Free: 200e9},
			{Name: "F:", VolumeName: "SDCard", FileSystem: "FAT32", DosDevice: `\Device\HarddiskVolume8`, DriveType: 2, Total: 0, Free: 0},
			{Name: "N:", VolumeName: "", FileSystem: "", DosDevice: "", DriveType: 2, Total: 0, Free: 0},
		}

		reconciled := reconcileWindowsDiskQuery(psQuery, scanned, "C")
		devs := buildWindowsDiskDevices(context.Background(), reconciled, nil, nil, "")
		sortDiskDevices(devs)
		byName := make(map[string]DiskDevice, len(devs))
		for _, d := range devs {
			byName[d.Name] = d
		}
		wantPresent := []string{"PhysicalDrive0", "PhysicalDrive1", "D:", "Z:", "R:", "G:", "Y:", "M:", "W:", "V:", `C:\mnt\cloud`, "K:", "Q:", "U:", "O:"}
		if len(devs) != len(wantPresent) {
			t.Fatalf("expected %d devices, got %d: %+v", len(wantPresent), len(devs), devs)
		}
		for _, name := range wantPresent {
			if _, ok := byName[name]; !ok {
				t.Fatalf("missing expected device %q", name)
			}
		}
		for _, forbidden := range []string{"E:", "X:", "P:", "S:", "B:", `C:\PhysicalMount`, "H:", "J:", "F:", "N:"} {
			if _, exists := byName[forbidden]; exists {
				t.Fatalf("forbidden device %q leaked into DiskDetails", forbidden)
			}
		}
		if byName["Y:"].Type != "Network" || byName["O:"].Type != "Cloud" || byName["O:"].Total != 0 {
			t.Fatalf("unexpected Y:/O: classification: Y=%+v O=%+v", byName["Y:"], byName["O:"])
		}

		// 30s remote sync excludes physical drive keys (C:, E:, C:\PhysicalMount) and omits zero-total O: from stats.Disk partitions.
		c := NewCollector("win-sync", "win-sync", "", nil)
		c.setWindowsPhysDriveKeys(reconciled)
		keys, auth, _ := c.snapshotWindowsPhysDriveState()
		parts, remoteDevs := collectWindowsMountedRemotePartitionsWithInventory(scanned, keys, auth)
		if !auth || len(remoteDevs) != 13 || len(parts) != 12 {
			t.Fatalf("expected auth=true remoteDevs=13 parts=12, got auth=%v remoteDevs=%d parts=%d", auth, len(remoteDevs), len(parts))
		}
		for _, p := range parts {
			if p.Mountpoint == "O:" || p.Mountpoint == "E:" || p.Mountpoint == "H:" || p.Mountpoint == "J:" {
				t.Fatalf("unexpected partition %q in remote stats.Disk", p.Mountpoint)
			}
		}

		// PowerShell failure fallback: synthesizes physical disks from IOCTL, keeps real Cloud mounts, never misclassifies unowned C:/H:.
		psFailScanned := []windowsLogicalDriveInfo{
			{Name: "C:", VolumeName: "OS", FileSystem: "NTFS", DosDevice: `\Device\HarddiskVolume3`, DriveType: 3, Total: 200e9, Free: 100e9, HasPhysicalDiskNum: true, PhysicalDiskNum: 0},
			{Name: "D:", VolumeName: "Data", FileSystem: "NTFS", DosDevice: `\Device\HarddiskVolume4`, DriveType: 3, Total: 300e9, Free: 200e9, HasPhysicalDiskNum: true, PhysicalDiskNum: 0},
			{Name: "U:", VolumeName: "USB", FileSystem: "exFAT", DosDevice: `\Device\HarddiskVolume5`, DriveType: 2, Total: 64e9, Free: 32e9, HasPhysicalDiskNum: true, PhysicalDiskNum: 1},
			{Name: "H:", VolumeName: "LocalPartition", FileSystem: "NTFS", DosDevice: `\Device\HarddiskVolume99`, DriveType: 3, Total: 500e9, Free: 200e9},
			{Name: "Q:", VolumeName: "CustomMount", FileSystem: "NTFS", DosDevice: `\Device\HarddiskVirtual0`, DriveType: 3, Total: 200e9, Free: 100e9},
		}
		recFail := reconcileWindowsDiskQuery(windowsDiskQueryPayload{}, psFailScanned, "C")
		devsFail := buildWindowsDiskDevices(context.Background(), recFail, nil, nil, "")
		sortDiskDevices(devsFail)
		if recFail.HasAuthoritativePhysicalInventory || len(devsFail) != 3 ||
			devsFail[0].Name != "PhysicalDrive0" || !devsFail[0].System || devsFail[0].Total != 500e9 || devsFail[0].Used != 200e9 ||
			devsFail[1].Name != "PhysicalDrive1" || devsFail[2].Name != "Q:" || devsFail[2].Type != "Cloud" {
			t.Fatalf("unexpected PowerShell-failure fallback: auth=%v devs=%+v", recFail.HasAuthoritativePhysicalInventory, devsFail)
		}
		cFail := NewCollector("win-ps-fail", "win-ps-fail", "", nil)
		cFail.setWindowsPhysDriveKeys(recFail)
		fKeys, fAuth, _ := cFail.snapshotWindowsPhysDriveState()
		if fAuth || len(fKeys) == 0 {
			t.Fatalf("expected non-authoritative keys with C:/D:/U:, got auth=%v keys=%v", fAuth, fKeys)
		}
		if fParts, fDevs := collectWindowsMountedRemotePartitionsWithInventory(psFailScanned, fKeys, fAuth); len(fDevs) != 1 || fDevs[0].Name != "Q:" || len(fParts) != 1 {
			t.Fatalf("expected only Q: in PowerShell-failure remote sync, got parts=%+v devs=%+v", fParts, fDevs)
		}
		// Degraded C: with empty DosDevice + failed IOCTL must not become Cloud.
		recDeg := reconcileWindowsDiskQuery(windowsDiskQueryPayload{}, []windowsLogicalDriveInfo{
			{Name: "C:", VolumeName: "Windows", FileSystem: "NTFS", DriveType: 3, Total: 500e9, Free: 200e9},
			{Name: "Z:", VolumeName: "MyCloud", FileSystem: "NTFS", DosDevice: `\Device\CloudFS0`, DriveType: 3, Total: 2e12, Free: 1e12},
		}, "C")
		if d := buildWindowsDiskDevices(context.Background(), recDeg, nil, nil, ""); len(d) != 1 || d[0].Name != "Z:" {
			t.Fatalf("empty-DosDevice C: misclassified as Cloud: %+v", d)
		}
	})

	t.Run("VOLUME_DISK_EXTENTS binary parser and spanned dynamic/GUID volume invariants", func(t *testing.T) {
		makeExtents := func(count uint32, nums ...uint32) []byte {
			buf := make([]byte, 8+len(nums)*24)
			binary.LittleEndian.PutUint32(buf[0:4], count)
			for i, n := range nums {
				binary.LittleEndian.PutUint32(buf[8+i*24:12+i*24], n)
			}
			return buf
		}
		bufMulti := makeExtents(3, 1, 2, 1)
		if nums, needed, ok := parseWindowsVolumeDiskExtents(bufMulti, uint32(len(bufMulti))); !ok || needed != 3 || len(nums) != 2 || nums[0] != 1 || nums[1] != 2 {
			t.Fatalf("multi-disk extents parse mismatch: (%v, %d, %v)", nums, needed, ok)
		}
		bufOver := makeExtents(20, 1)
		if nums, needed, ok := parseWindowsVolumeDiskExtents(bufOver, uint32(len(bufOver))); ok || needed != 20 || len(nums) != 0 {
			t.Fatalf("overflow extents parse mismatch: (%v, %d, %v)", nums, needed, ok)
		}
		if nums, needed, ok := parseWindowsVolumeDiskExtents([]byte{1, 0}, 2); ok || needed != 0 || len(nums) != 0 {
			t.Fatalf("short extents buf mismatch: (%v, %d, %v)", nums, needed, ok)
		}

		psSpan := windowsDiskQueryPayload{
			PhysicalDisks: []windowsPhysicalDiskPayload{
				{DeviceID: "0", FriendlyName: "NVMe System", BusType: "17", MediaType: "4", Size: 256e9, Used: 80e9, Free: 176e9, PartTotal: 256e9, System: true, DriveLetters: windowsStringSlice{"C"}},
				{DeviceID: "1", FriendlyName: "WDC WD10EZEX", BusType: "11", MediaType: "3", Size: 1e12},
				{DeviceID: "2", FriendlyName: "ST2000DM008", BusType: "11", MediaType: "3", Size: 2e12},
			},
		}
		// Spanned D: with extents [1,2], with failed IOCTL, and multi-disk \Device\Volume{GUID} vs single-mount Cloud Z:.
		for _, tc := range []struct {
			name     string
			scanned  []windowsLogicalDriveInfo
			wantLen  int
			wantZ    bool
			wantRemN int
		}{
			{"spanned with extents", []windowsLogicalDriveInfo{
				{Name: "C:", FileSystem: "NTFS", DosDevice: `\Device\HarddiskVolume3`, DriveType: 3, Total: 256e9, Free: 176e9, HasPhysicalDiskNum: true, PhysicalDiskNums: []uint32{0}},
				{Name: "D:", VolumeName: "新加卷", FileSystem: "NTFS", DosDevice: `\Device\HarddiskVolume5`, DriveType: 3, Total: 3e12, Free: 1800e9, HasPhysicalDiskNum: true, PhysicalDiskNum: 1, PhysicalDiskNums: []uint32{1, 2}},
			}, 3, false, 0},
			{"spanned with failed IOCTL", []windowsLogicalDriveInfo{
				{Name: "C:", FileSystem: "NTFS", DosDevice: `\Device\HarddiskVolume3`, DriveType: 3, Total: 256e9, Free: 176e9, HasPhysicalDiskNum: true},
				{Name: "D:", VolumeName: "新加卷", FileSystem: "NTFS", DosDevice: `\Device\HarddiskVolume5`, DriveType: 3, Total: 3e12, Free: 1800e9},
			}, 3, false, 0},
			{"multi-disk Volume{GUID} spanned + real Cloud Z:", []windowsLogicalDriveInfo{
				{Name: "C:", FileSystem: "NTFS", DosDevice: `\Device\HarddiskVolume3`, DriveType: 3, Total: 256e9, Free: 176e9, HasPhysicalDiskNum: true, PhysicalDiskNums: []uint32{0}},
				{Name: "D:", VolumeName: "DataPool", FileSystem: "NTFS", DosDevice: `\Device\Volume{11111111-2222-3333-4444-555555555555}`, DriveType: 3, Total: 3e12, Free: 1800e9, HasPhysicalDiskNum: true, PhysicalDiskNum: 1, PhysicalDiskNums: []uint32{1, 2}},
				{Name: "Z:", VolumeName: "MyCloud", FileSystem: "NTFS", DosDevice: `\Device\Volume{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}`, DriveType: 3, Total: 10e12, Free: 9e12},
			}, 4, true, 1},
		} {
			rec := reconcileWindowsDiskQuery(psSpan, tc.scanned, "C")
			devs := buildWindowsDiskDevices(context.Background(), rec, nil, nil, "")
			if len(devs) != tc.wantLen {
				t.Fatalf("%s: expected %d devices, got %d: %+v", tc.name, tc.wantLen, len(devs), devs)
			}
			sawZ := false
			for _, d := range devs {
				if d.Name == "D:" {
					t.Fatalf("%s: spanned D: misclassified as remote: %+v", tc.name, devs)
				}
				if d.Name == "Z:" && d.Type == "Cloud" {
					sawZ = true
				}
			}
			if sawZ != tc.wantZ {
				t.Fatalf("%s: sawZ=%v want %v", tc.name, sawZ, tc.wantZ)
			}
			c := NewCollector("span", "span", "", nil)
			c.setWindowsPhysDriveKeys(rec)
			k, a, _ := c.snapshotWindowsPhysDriveState()
			if _, rem := collectWindowsMountedRemotePartitionsWithInventory(tc.scanned, k, a); len(rem) != tc.wantRemN {
				t.Fatalf("%s: expected %d remote mounts, got %+v", tc.name, tc.wantRemN, rem)
			}
		}
	})

	t.Run("NT DosDevice UNC/LUID/UTF16LE/local-physical and cloud keyword boundary checks", func(t *testing.T) {
		for _, okName := range []string{"00000000-000a1b2c", "00000000-000003e7", "1-a", "ABCDEF01-23456789"} {
			if _, _, ok := parseWindowsLogonLUID(okName); !ok {
				t.Errorf("expected valid LUID %q", okName)
			}
		}
		for _, badName := range []string{"", "GLOBAL", "00000000", "00000000-", "-00000001", "000000000-00000001", "00000000-zzzz", "00000000-00000001-0000", `..\foo`} {
			if _, _, ok := parseWindowsLogonLUID(badName); ok {
				t.Errorf("expected invalid LUID %q", badName)
			}
		}
		if hi1, lo1, ok1 := parseWindowsLogonLUID("0-a"); !ok1 || hi1 != 0 || lo1 != 0xa {
			t.Fatalf("unexpected LUID 0-a: %d,%d,%v", hi1, lo1, ok1)
		}
		if _, lo2, ok2 := parseWindowsLogonLUID("0-10"); !ok2 || lo2 != 0x10 {
			t.Fatalf("unexpected LUID 0-10: %d,%v", lo2, ok2)
		}

		for _, tc := range []struct {
			dos, wantUNC string
			wantType     int
		}{
			{`\??\UNC\127.0.0.1@5244\dav`, `\\127.0.0.1@5244\dav`, 4},
			{`\GLOBAL??\UNC\nas.local\share`, `\\nas.local\share`, 4},
			{`\Device\LanmanRedirector\;Y:00000000000a1b2c\192.168.1.10\media`, `\\192.168.1.10\media`, 4},
			{`\Device\WebDavRedirector\;W:00000000000a1b2c\dav.example.com@SSL\files`, `\\dav.example.com@SSL\files`, 4},
			{`\Device\Mup\;Z:00000000000a1b2c\rclone\onedrive`, `\\rclone\onedrive`, 4},
			{`\Device\Mup\10.0.0.5\share`, `\\10.0.0.5\share`, 4},
			{`\Device\WinFsp.Net\;R:00000000000a1b2c\cloud\bucket`, `\\cloud\bucket`, 4},
			{`\Device\Mup\;LanmanRedirector\;Y:00000000000a1b2c\192.168.1.10\media`, `\\192.168.1.10\media`, 4},
			{`\Device\Mup\;WebDavRedirector\;W:00000000000a1b2c\dav.example.com@SSL\files`, `\\dav.example.com@SSL\files`, 4},
			{`\Device\Mup\;WinFsp.Net\;Z:00000000000a1b2c\rclone\onedrive`, `\\rclone\onedrive`, 4},
			{`\Device\Mup\;Dokan1\;R:00000000000a1b2c\alist\share`, `\\alist\share`, 4},
			{`\Device\Mup\;LanmanRedirector\;Y:00000000`, "", 4},
			{`\Device\LanmanRedirector\;Y:00000000`, "", 4},
			{`\Device\CloudFS0`, "", 3},
			{`\Device\Volume{11111111-2222-3333-4444-555555555555}`, "", 3},
			{"", "", 3},
		} {
			if got := extractWindowsUNCFromDosDevice(tc.dos); got != tc.wantUNC {
				t.Errorf("extractWindowsUNCFromDosDevice(%q) = %q, want %q", tc.dos, got, tc.wantUNC)
			}
			if got := inferWindowsDriveTypeFromDosDevice(tc.dos); got != tc.wantType {
				t.Errorf("inferWindowsDriveTypeFromDosDevice(%q) = %d, want %d", tc.dos, got, tc.wantType)
			}
		}

		if decodeUTF16LEBytes([]byte{'Z', 0, ':', 0}) != "Z:" || decodeUTF16LEBytes([]byte{'A', 0, 0, 0, 'B', 0}) != "A" ||
			decodeUTF16LEBytes([]byte{0x3D, 0xD8, 0x80, 0xDE}) != "🚀" || decodeUTF16LEBytes(nil) != "" || decodeUTF16LEBytes([]byte{'X'}) != "" {
			t.Fatalf("decodeUTF16LEBytes contract failed")
		}

		physKeys := map[string]struct{}{"C:": {}, "E:": {}, "X:": {}}
		for _, tc := range []struct {
			k, dos string
			keys   map[string]struct{}
			want   bool
		}{
			{"C:", `\Device\HarddiskVolume3`, physKeys, true},
			{"F:", `\Device\Harddisk0\Partition1`, physKeys, true},
			{"S:", `\Device\HarddiskDmVolumes\PhysicalDmVolumes\BlockVolume1`, physKeys, true},
			{"E:", `\Device\RaidVol0`, physKeys, true},
			{"E:", `\Device\RaidVol0`, nil, false},
			{"X:", `\Device\HarddiskVolume3\Users\dev`, physKeys, false},
			{"X:", `\??\C:\Users\dev`, physKeys, false},
			{"X:", `\GLOBAL??\C:\Users\dev`, physKeys, false},
			{"Z:", `\Device\CloudFS0`, physKeys, false},
			{"Q:", `\Device\HarddiskVirtual0`, physKeys, false},
			{"V:", `\Device\HarddiskVolumeShadowCopy1`, physKeys, false},
			{"O:", `\Device\CdRom0`, physKeys, false},
			{"P:", `\Device\Ramdisk0`, physKeys, false},
			{"K:", "", physKeys, false},
		} {
			if got := isWindowsLocalPhysicalCandidate(tc.k, tc.dos, tc.keys); got != tc.want {
				t.Errorf("isWindowsLocalPhysicalCandidate(%q,%q) = %v, want %v", tc.k, tc.dos, got, tc.want)
			}
		}

		if hasWindowsCloudDriveMarker(windowsMountedDrivePayload{VolumeName: "Backup115", FileSystem: "NTFS", DosDevice: `\Device\HarddiskVolume115`}) ||
			!hasWindowsCloudDriveMarker(windowsMountedDrivePayload{VolumeName: "115", FileSystem: "NTFS"}) ||
			!hasWindowsCloudDriveMarker(windowsMountedDrivePayload{VolumeName: "115网盘", FileSystem: "NTFS"}) {
			t.Fatalf("Windows 115 cloud keyword boundary mismatch")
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
			if got, _ := classifyWindowsMountedDrive(tc.item); got != tc.want {
				t.Errorf("classifyWindowsMountedDrive(%+v) = %q, want %q", tc.item, got, tc.want)
			}
		}
	})
}

func TestCrossPlatformFreeBSDAndDarwinDiskParsersBehavioral(t *testing.T) {
	geomRaw := "Geom name: nda0\nProviders:\n1. Name: nda0\n   Mediasize: 512110190592 (477G)\n   descr: KBG40ZNV512G TOSHIBA\n   ident: SECRET-SERIAL-12345\n   rotationrate: 0\n\n" +
		"Geom name: ada0\nProviders:\n1. Name: ada0\n   Mediasize: 4000787030016 (3.6T)\n   descr: ST4000VN008\n   ident: SECRET-SERIAL-99999\n   rotationrate: 5980\n"
	parsed := parseFreeBSDGeomDiskList(geomRaw)
	if parsed["nda0"].Model != "KBG40ZNV512G TOSHIBA" || parsed["nda0"].MediaSize != 512110190592 ||
		parsed["ada0"].RotationRate == nil || *parsed["ada0"].RotationRate != 5980 {
		t.Fatalf("unexpected FreeBSD geom parse: %+v", parsed)
	}

	plistRaw := `<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>APFSPhysicalStores</key><array><dict><key>APFSPhysicalStore</key><string>disk0s2</string></dict></array><key>ParentWholeDisk</key><string>disk3</string></dict></plist>`
	dict, err := parsePlistDict([]byte(plistRaw))
	if err != nil {
		t.Fatalf("parsePlistDict: %v", err)
	}
	if wholes := darwinExtractAPFSPhysicalWholeDisks(dict); len(wholes) != 1 || wholes[0] != "disk0" {
		t.Fatalf("expected [disk0], got %+v", wholes)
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

func TestRemoteMountStatTimeoutDedupAndSharingSafety(t *testing.T) {
	origUsage, origStat := remoteMountUsageStat, statFilesystemUsage
	defer func() { remoteMountUsageStat, statFilesystemUsage = origUsage, origStat }()

	// 1. Default remote mount stat delegates to statFilesystemUsage.
	statFilesystemUsage = func(string) (filesystemUsage, error) {
		return filesystemUsage{Total: 1000, Used: 250, Free: 750, UsedPercent: 25, Fstype: "nfs4"}, nil
	}
	if got, err := defaultRemoteMountUsageStat("/mnt/nfs"); err != nil || got == nil || got.Total != 1000 || got.Used != 250 || got.Free != 750 || got.Fstype != "nfs4" {
		t.Fatalf("unexpected defaultRemoteMountUsageStat: got=%+v err=%v", got, err)
	}

	// 2. Stuck remote mount times out, deduplicates duplicate caller without spawning goroutines, and recovers after unblock.
	started, release := make(chan struct{}, 2), make(chan struct{})
	var mu sync.Mutex
	calls := 0
	remoteMountUsageStat = func(path string) (*disk.UsageStat, error) {
		mu.Lock()
		calls++
		mu.Unlock()
		started <- struct{}{}
		<-release
		return &disk.UsageStat{Path: path, Total: 1000, Used: 400, Free: 600}, nil
	}
	stuckPath := "/mnt/test-stuck-nfs-" + t.Name()
	if _, err := statRemoteMountUsageWithTimeout(context.Background(), stuckPath, 40*time.Millisecond); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded, got %v", err)
	}
	<-started
	tDup := time.Now()
	if _, err := statRemoteMountUsageWithTimeout(context.Background(), stuckPath, time.Second); !errors.Is(err, context.DeadlineExceeded) || time.Since(tDup) > 200*time.Millisecond {
		t.Fatalf("expected immediate duplicate failure, err=%v elapsed=%v", err, time.Since(tDup))
	}
	mu.Lock()
	gotCalls := calls
	mu.Unlock()
	if gotCalls != 1 {
		t.Fatalf("expected 1 underlying call while stuck, got %d", gotCalls)
	}
	close(release)
	for deadline := time.Now().Add(time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		inFlightRemoteMountMu.Lock()
		_, busy := inFlightRemoteMountStats[stuckPath]
		inFlightRemoteMountMu.Unlock()
		if !busy {
			break
		}
	}
	if u, err := statRemoteMountUsageWithTimeout(context.Background(), stuckPath, time.Second); err != nil || u == nil || u.Total != 1000 {
		t.Fatalf("expected recovery after unblock, got u=%+v err=%v", u, err)
	}

	// 3. Healthy concurrent callers share a single stat call.
	started2, release2 := make(chan struct{}, 2), make(chan struct{})
	calls = 0
	remoteMountUsageStat = func(path string) (*disk.UsageStat, error) {
		mu.Lock()
		calls++
		mu.Unlock()
		started2 <- struct{}{}
		<-release2
		return &disk.UsageStat{Path: path, Total: 2000, Used: 500, Free: 1500}, nil
	}
	healthyPath := "/mnt/test-healthy-nfs-" + t.Name()
	var wg sync.WaitGroup
	results := make([]*disk.UsageStat, 2)
	errs := make([]error, 2)
	wg.Add(1)
	go func() { defer wg.Done(); results[0], errs[0] = statRemoteMountUsageWithTimeout(context.Background(), healthyPath, time.Second) }()
	<-started2
	wg.Add(1)
	go func() { defer wg.Done(); results[1], errs[1] = statRemoteMountUsageWithTimeout(context.Background(), healthyPath, time.Second) }()
	time.Sleep(20 * time.Millisecond)
	close(release2)
	wg.Wait()
	mu.Lock()
	sharedCalls := calls
	mu.Unlock()
	if sharedCalls != 1 || errs[0] != nil || errs[1] != nil || results[0].Total != 2000 || results[1].Total != 2000 {
		t.Fatalf("expected 1 shared healthy call, calls=%d errs=%v results=%+v", sharedCalls, errs, results)
	}
}

func TestConcurrentRemoteMountProbingDoesNotStarveHealthyMount(t *testing.T) {
	origUsage := remoteMountUsageStat
	hostRoot := t.TempDir()
	for _, rel := range []string{"mnt/hung-nfs", "mnt/healthy-rclone"} {
		if err := os.MkdirAll(filepath.Join(hostRoot, rel), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeTestFile(t, filepath.Join(hostRoot, "proc", "1", "mountinfo"),
		"100 1 0:50 / /mnt/hung-nfs rw - nfs4 10.0.0.99:/export rw\n101 1 0:51 / /mnt/healthy-rclone rw - fuse.rclone gdrive:media rw\n")

	releaseHung, hungDone := make(chan struct{}), make(chan struct{})
	var hungOnce sync.Once
	remoteMountUsageStat = func(path string) (*disk.UsageStat, error) {
		if strings.Contains(path, "hung-nfs") {
			<-releaseHung
			hungOnce.Do(func() { close(hungDone) })
			return nil, context.DeadlineExceeded
		}
		return &disk.UsageStat{Path: path, Total: 500e9, Used: 100e9, Free: 400e9}, nil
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
	if devs := collectMountedRemoteDiskDevices(ctx, hostRoot); len(devs) != 1 || devs[0].Name != "/mnt/healthy-rclone" || devs[0].Type != "Cloud" {
		t.Fatalf("expected healthy mount to succeed despite hung mount, got %+v", devs)
	}
}

func TestLiveDarwinHostExcludesOrbStack(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("darwin-only live check")
	}
	c := NewCollector("darwin-live", "darwin-live", "", nil)
	for _, part := range c.Collect().Disk {
		if strings.Contains(strings.ToLower(part.Device+" "+part.Mountpoint), "orbstack") {
			t.Fatalf("expected OrbStack excluded from stats.Disk, got %+v", part)
		}
	}
	devs, _ := c.CollectDiskDetails(context.Background())
	if len(devs) == 0 {
		t.Fatalf("expected at least 1 physical disk on macOS")
	}
	for _, d := range devs {
		if strings.Contains(strings.ToLower(d.Name+" "+d.Model), "orbstack") {
			t.Fatalf("expected OrbStack excluded from DiskDetails, got %+v", d)
		}
	}
}

func TestSyncRemoteDiskCacheFromDetailsPreventsStaleOverwriteAndCancelledUpdate(t *testing.T) {
	c := NewCollector("sync-cache", "sync-cache", "", nil)
	t1 := time.Now()
	c.syncRemoteDiskCacheFromDetails([]DiskDevice{
		{Name: "Z:", Model: "OpenList · NTFS", Type: "Cloud", Total: 2e12, Used: 500e9, Free: 1500e9, UsedPercent: 25},
		{Name: "O:", Model: "S3 · WinFsp", Type: "Cloud", Total: 0},
	}, true, t1)
	if !c.HasCollectedDiskDetails() {
		t.Fatalf("expected HasCollectedDiskDetails=true")
	}
	if devs, ok := c.MountedRemoteDiskDevices(); !ok || len(devs) != 2 || devs[0].Name != "Z:" || devs[1].Name != "O:" {
		t.Fatalf("unexpected synced MountedRemoteDiskDevices: ok=%v devs=%+v", ok, devs)
	}
	if parts := c.sampleMountedRemotePartitionsAt(t1.Add(time.Second)); len(parts) != 1 || parts[0].Mountpoint != "Z:" {
		t.Fatalf("expected stats.Disk remote cache to include Z: and omit zero-total O:, got %+v", parts)
	}

	// Cancelled CollectDiskDetails must not wipe fresh remote cache.
	cancelledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _ = c.CollectDiskDetails(cancelledCtx)
	if devs, ok := c.MountedRemoteDiskDevices(); !ok || len(devs) != 2 {
		t.Fatalf("cancelled CollectDiskDetails wiped remoteDiskDevices: ok=%v devs=%+v", ok, devs)
	}

	// Older in-flight async remote refresh cannot overwrite newer CollectDiskDetails results.
	origUsage := remoteMountUsageStat
	defer func() { remoteMountUsageStat = origUsage }()
	hostRoot := t.TempDir()
	if err := os.MkdirAll(filepath.Join(hostRoot, "mnt", "stale-cloud"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(hostRoot, "proc", "1", "mountinfo"), "100 1 0:50 / /mnt/stale-cloud rw - fuse.rclone stale:bucket rw\n")

	probeStarted, releaseProbe := make(chan struct{}, 1), make(chan struct{})
	remoteMountUsageStat = func(path string) (*disk.UsageStat, error) {
		select {
		case probeStarted <- struct{}{}:
		default:
		}
		<-releaseProbe
		return &disk.UsageStat{Path: path, Total: 100e6, Used: 50e6, Free: 50e6}, nil
	}
	c2 := NewCollector("gen-race", "gen-race", hostRoot, nil)
	c2.remoteDiskMu.Lock()
	c2.remoteDiskAt = time.Now().Add(-2 * remoteDiskRefreshInterval)
	c2.remoteDiskMu.Unlock()
	_ = c2.sampleMountedRemotePartitionsAt(time.Now())
	select {
	case <-probeStarted:
	case <-time.After(2 * time.Second):
		t.Fatalf("expected async remote refresh to start")
	}
	c2.syncRemoteDiskCacheFromDetails([]DiskDevice{{Name: "/mnt/fresh-cloud", Model: "fresh:bucket", Type: "Cloud", Total: 900e6, Used: 100e6, Free: 800e6}}, true, time.Now())
	close(releaseProbe)
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		c2.remoteDiskMu.RLock()
		busy := c2.remoteDiskRefreshing
		c2.remoteDiskMu.RUnlock()
		if !busy {
			break
		}
	}
	if gotDevs, gotOK := c2.MountedRemoteDiskDevices(); !gotOK || len(gotDevs) != 1 || gotDevs[0].Name != "/mnt/fresh-cloud" {
		t.Fatalf("stale async refresh overwrote fresh remote cache: ok=%v devs=%+v", gotOK, gotDevs)
	}
}

func TestCollectorMountpointIsDirNegativeCacheExpires(t *testing.T) {
	origStat := statFilesystemUsage
	defer func() { statFilesystemUsage = origStat }()

	lateMount := filepath.Join(t.TempDir(), "late-mounted-disk")
	const gib = uint64(1 << 30)
	statFilesystemUsage = func(path string) (filesystemUsage, error) {
		if path == lateMount {
			return filesystemUsage{Total: 100 * gib, Used: 25 * gib, Free: 75 * gib, UsedPercent: 25, Fstype: "ext4"}, nil
		}
		return filesystemUsage{}, os.ErrNotExist
	}
	c := NewCollector("neg-cache", "neg-cache", "", nil)
	t0 := time.Now()
	c.remoteDiskMu.Lock()
	c.remoteDiskAt = t0
	c.remoteDiskMu.Unlock()
	parts := []disk.PartitionStat{{Device: "/dev/sdb1", Mountpoint: lateMount, Fstype: "ext4"}}

	if got := c.collectDiskUsage(t0, parts); len(got) != 0 {
		t.Fatalf("expected missing mountpoint skipped initially, got %+v", got)
	}
	if err := os.MkdirAll(lateMount, 0o755); err != nil {
		t.Fatal(err)
	}
	if got := c.collectDiskUsage(t0.Add(2*time.Second), parts); len(got) != 0 {
		t.Fatalf("expected negative cache active within refresh window, got %+v", got)
	}
	if got := c.collectDiskUsage(t0.Add(partitionsRefreshInterval+time.Second), parts); len(got) != 1 || got[0].Mountpoint != lateMount || got[0].Total != 100*gib {
		t.Fatalf("expected late-mounted partition discovered after cache expiry, got %+v", got)
	}
}
