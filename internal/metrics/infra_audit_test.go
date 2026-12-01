package metrics

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCollectPartitionUsageDeduplicatesMajorMinorAndPreservesDisplayDevice(t *testing.T) {
	origStat := statFilesystemUsage
	defer func() { statFilesystemUsage = origStat }()

	statFilesystemUsage = func(path string) (filesystemUsage, error) {
		return filesystemUsage{
			Total:       100 * 1024 * 1024 * 1024,
			Used:        40 * 1024 * 1024 * 1024,
			Free:        60 * 1024 * 1024 * 1024,
			UsedPercent: 40,
		}, nil
	}

	rootDir := t.TempDir()
	bindDir := filepath.Join(rootDir, "var-data")
	if err := os.MkdirAll(bindDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Simulate bind mount appearing before root with different /dev alias (/dev/nvme0n1p1 vs /dev/root)
	// sharing the same kernel major:minor (259:1).
	candidates := []mountCandidate{
		{Device: "/dev/nvme0n1p1", Mountpoint: "/var/data", Fstype: "ext4", MajorMinor: "259:1", StatPath: bindDir},
		{Device: "/dev/root", Mountpoint: "/", Fstype: "ext4", MajorMinor: "259:1", StatPath: rootDir},
	}

	got := collectPartitionUsageCached(candidates, "", nil, nil)
	if len(got) != 1 {
		t.Fatalf("expected 1 deduplicated partition for shared major:minor, got %d: %+v", len(got), got)
	}
	if got[0].Mountpoint != "/" {
		t.Fatalf("expected root mountpoint promoted to /, got %q", got[0].Mountpoint)
	}
	if strings.HasPrefix(got[0].Device, "devmm:") || strings.HasPrefix(got[0].Device, "devblk:") {
		t.Fatalf("internal dedupe key leaked into display Device: %q", got[0].Device)
	}
}

func TestParseMountInfoFileHandlesLongOverlayLineAndMajorMinor(t *testing.T) {
	dir := t.TempDir()
	mountInfoPath := filepath.Join(dir, "mountinfo")
	longOpts := "lowerdir=" + strings.Repeat("/var/lib/containerd/layer,", 4000)
	content := "28 1 259:1 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p1 rw\n" +
		"99 28 0:55 / /var/lib/docker/overlay2/abc/merged rw,relatime - overlay overlay rw," + longOpts + "\n" +
		"100 28 8:16 / /data rw,relatime - xfs /dev/sdb rw\n"
	if err := os.WriteFile(mountInfoPath, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	mounts, err := parseMountInfoFile(mountInfoPath)
	if err != nil {
		t.Fatalf("parseMountInfoFile failed on >64KB line: %v", err)
	}
	if len(mounts) != 3 {
		t.Fatalf("expected 3 mounts parsed, got %d", len(mounts))
	}
	if mounts[0].MajorMinor != "259:1" || mounts[0].Device != "/dev/nvme0n1p1" || mounts[0].Mountpoint != "/" {
		t.Fatalf("unexpected first mount: %+v", mounts[0])
	}
	if mounts[2].MajorMinor != "8:16" || mounts[2].Device != "/dev/sdb" || mounts[2].Mountpoint != "/data" {
		t.Fatalf("unexpected third mount: %+v", mounts[2])
	}
}

func TestIsVirtualInterfaceCoversContainerProxmoxOVSAndTunnels(t *testing.T) {
	ignored := []string{
		"lo", "lo0", "docker0", "veth1a2b3c", "br-1234abcd", "virbr0",
		"cni0", "flannel.1", "cali12345", "cilium_host", "weave",
		"fwbr100i0", "fwpr100p0", "fwln100i0", "ovs-system", "ovs-br0",
		"vxlan.calico", "genev_sys_6081", "macvtap0", "ipvtap0",
		"sit0", "gre0", "gretap0", "ip6tnl0", "ip6gre0", "tunl0",
		"wg0", "tailscale0", "utun3",
	}
	for _, name := range ignored {
		if !isVirtualInterface(name) {
			t.Errorf("isVirtualInterface(%q) = false, want true", name)
		}
	}

	physicalOrAgg := []string{"eth0", "ens18", "enp3s0", "en0", "eno1", "wlan0", "bond0", "vmbr0"}
	for _, name := range physicalOrAgg {
		if isVirtualInterface(name) {
			t.Errorf("isVirtualInterface(%q) = true, want false", name)
		}
	}
}

func TestDetectVirtualizationLinuxARM64KVMDeviceTreeOverridesQEMU(t *testing.T) {
	root := t.TempDir()
	writeFakeFile(t, root, "sys/class/dmi/id/sys_vendor", "QEMU\n")
	writeFakeFile(t, root, "sys/class/dmi/id/product_name", "QEMU Virtual Machine\n")
	writeFakeFile(t, root, "sys/devices/system/clocksource/clocksource0/current_clocksource", "arch_sys_counter\n")
	writeFakeFile(t, root, "proc/device-tree/hypervisor/compatible", "linux,kvm\x00")
	if got := detectVirtualizationLinux(root, nil); got != "KVM" {
		t.Fatalf("expected ARM64 KVM guest classified as KVM, got %q", got)
	}
}
