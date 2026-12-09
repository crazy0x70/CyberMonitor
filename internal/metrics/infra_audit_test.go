package metrics

import (
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	gnet "github.com/shirou/gopsutil/v4/net"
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

func TestLoopbackInterfaceExcludedEvenWithExplicitNetIfaces(t *testing.T) {
	loopbacks := []string{
		"lo", "lo0", "lo1", "LO@NONE",
		"Loopback Pseudo-Interface 1", "loopback0", "Npcap Loopback Adapter",
	}
	for _, name := range loopbacks {
		if !isLoopbackInterface(name) {
			t.Errorf("isLoopbackInterface(%q) = false, want true", name)
		}
		if !isVirtualInterface(name) {
			t.Errorf("isVirtualInterface(%q) = false, want true", name)
		}
	}

	nonLoopbacks := []string{
		"eth0", "en0", "Local Area Connection", "Local Area Connection 2", "本地连接", "lo_custom",
	}
	for _, name := range nonLoopbacks {
		if isLoopbackInterface(name) {
			t.Errorf("isLoopbackInterface(%q) = true, want false", name)
		}
	}

	// NewCollector strips loopback interfaces from explicit netIfaces config.
	c := NewCollector("n-lo", "n-lo", "", []string{"lo", "lo0", "Loopback Pseudo-Interface 1", "eth0"})
	if len(c.netIfaces) != 1 {
		t.Fatalf("expected only eth0 retained in c.netIfaces, got %v", c.netIfaces)
	}
	if _, ok := c.netIfaces["eth0"]; !ok {
		t.Fatalf("expected eth0 in c.netIfaces, got %v", c.netIfaces)
	}

	cOnlyLo := NewCollector("n-lo-only", "n-lo-only", "", []string{"lo", "Npcap Loopback Adapter"})
	if len(cOnlyLo.netIfaces) != 0 {
		t.Fatalf("expected empty c.netIfaces when only loopbacks configured, got %v", cOnlyLo.netIfaces)
	}

	// Even if a caller passes a filter map directly containing loopback names, shouldCollectInterface rejects them.
	explicitFilter := map[string]struct{}{
		"lo":                          {},
		"lo0":                         {},
		"loopback pseudo-interface 1": {},
		"npcap loopback adapter":      {},
		"eth0":                        {},
	}
	for _, name := range []string{"lo", "lo0", "Loopback Pseudo-Interface 1", "Npcap Loopback Adapter"} {
		if shouldCollectInterface(name, explicitFilter) {
			t.Errorf("shouldCollectInterface(%q, explicitFilter) = true, want false", name)
		}
	}
	if !shouldCollectInterface("eth0", explicitFilter) {
		t.Fatalf("shouldCollectInterface(eth0, explicitFilter) = false, want true")
	}

	counters := []gnet.IOCountersStat{
		{Name: "lo", BytesSent: 999_999, BytesRecv: 888_888},
		{Name: "lo0", BytesSent: 777_777, BytesRecv: 666_666},
		{Name: "eth0", BytesSent: 1200, BytesRecv: 3400},
	}
	summed := sumNetCounters(counters, explicitFilter)
	if summed.BytesSent != 1200 || summed.BytesRecv != 3400 {
		t.Fatalf("expected loopback excluded from sumNetCounters even when in explicitFilter, got %+v", summed)
	}
}

func TestIsVirtualInterfaceExpandedProxyCaptureAndAppleVirtual(t *testing.T) {
	ignored := []string{
		"Meta", "meta", "META@NONE",
		"pktap0", "pktap1", "iptap0",
		"anpi0", "anpi1", "ap1", "xhc20", "vhc0",
		"ipsec0", "enc0", "pflog0", "pfsync0", "ppp0",
		"mihomo0", "singbox0", "singbox_tun", "sb-tun0", "clash0",
		"netbird0", "nebula1",
	}
	for _, name := range ignored {
		if !isVirtualInterface(name) {
			t.Errorf("isVirtualInterface(%q) = false, want true", name)
		}
	}

	kept := []string{
		"en0", "eth0", "ens18", "ens33", "enp3s0", "eno1", "wlan0",
		"bond0", "vmbr0", "Ethernet", "Wi-Fi", "WLAN", "nan_custom_nic",
		"Local Area Connection", "Local Area Connection 2", "本地连接",
		"pppoe-wan", "apple0",
	}
	for _, name := range kept {
		if isVirtualInterface(name) {
			t.Errorf("isVirtualInterface(%q) = true, want false", name)
		}
	}
}

func TestLinuxSysfsKernelTruthInterfaceFiltering(t *testing.T) {
	makeSysIface := func(t *testing.T, root, name string) string {
		t.Helper()
		dir := filepath.Join(root, "sys", "class", "net", name)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
		return dir
	}

	t.Run("excludes custom tun_flags, uevent DEVTYPE, ARPHRD_NONE/PPP/LOOPBACK while keeping eth0", func(t *testing.T) {
		root := t.TempDir()
		writeFakeFile(t, root, "sys/class/net/eth0/type", "1\n")
		writeFakeFile(t, root, "sys/class/net/myproxy0/type", "1\n")
		writeFakeFile(t, root, "sys/class/net/myproxy0/tun_flags", "0x1001\n")
		writeFakeFile(t, root, "sys/class/net/corp0/type", "1\n")
		writeFakeFile(t, root, "sys/class/net/corp0/uevent", "DEVTYPE=wireguard\nINTERFACE=corp0\n")
		writeFakeFile(t, root, "sys/class/net/vxlan_custom/type", "1\n")
		writeFakeFile(t, root, "sys/class/net/vxlan_custom/uevent", "DEVTYPE=vxlan\n")
		writeFakeFile(t, root, "sys/class/net/rawtun0/type", "65534\n")
		writeFakeFile(t, root, "sys/class/net/dial0/type", "512\n")
		writeFakeFile(t, root, "sys/class/net/customlo/type", "772\n")

		c := NewCollector("n-sys-tun", "n-sys-tun", root, nil)
		counters := []gnet.IOCountersStat{
			{Name: "eth0"},
			{Name: "myproxy0"},
			{Name: "corp0"},
			{Name: "vxlan_custom"},
			{Name: "rawtun0"},
			{Name: "dial0"},
			{Name: "customlo"},
		}
		filter := c.resolveNetFilterAt(time.Now(), counters)
		if len(filter) != 1 {
			t.Fatalf("expected only eth0 retained, got filter=%v", filter)
		}
		if _, ok := filter["eth0"]; !ok {
			t.Fatalf("expected eth0 in filter, got %v", filter)
		}
	})

	t.Run("excludes custom Docker bridge panel_br0 when physical NIC exists", func(t *testing.T) {
		root := t.TempDir()
		writeFakeFile(t, root, "sys/class/net/eth0/type", "1\n")
		writeFakeFile(t, root, "sys/class/net/panel_br0/type", "1\n")
		if err := os.MkdirAll(filepath.Join(root, "sys/class/net/panel_br0/bridge"), 0o755); err != nil {
			t.Fatal(err)
		}

		c := NewCollector("n-docker-br", "n-docker-br", root, nil)
		counters := []gnet.IOCountersStat{
			{Name: "lo"},
			{Name: "eth0"},
			{Name: "panel_br0"},
			{Name: "veth1a2b3c"},
		}
		filter := c.resolveNetFilterAt(time.Now(), counters)
		if len(filter) != 1 || func() bool { _, ok := filter["eth0"]; return !ok }() {
			t.Fatalf("expected only eth0 retained (panel_br0 excluded), got filter=%v", filter)
		}
	})

	t.Run("Proxmox eno1 + vmbr0 keeps physical eno1 and excludes vmbr0", func(t *testing.T) {
		root := t.TempDir()
		eno1Dir := makeSysIface(t, root, "eno1")
		vmbr0Dir := makeSysIface(t, root, "vmbr0")
		writeFakeFile(t, root, "sys/class/net/eno1/type", "1\n")
		writeFakeFile(t, root, "sys/class/net/vmbr0/type", "1\n")
		if err := os.MkdirAll(filepath.Join(vmbr0Dir, "bridge"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(vmbr0Dir, filepath.Join(eno1Dir, "master")); err != nil {
			t.Fatal(err)
		}

		c := NewCollector("n-pve", "n-pve", root, nil)
		if c.isAggregatingMaster("vmbr0") {
			t.Fatalf("isAggregatingMaster(vmbr0) = true, want false (bridges must not suppress physical uplink)")
		}
		counters := []gnet.IOCountersStat{
			{Name: "lo"},
			{Name: "eno1"},
			{Name: "vmbr0"},
			{Name: "tap100i0"},
			{Name: "fwbr100i0"},
		}
		filter := c.resolveNetFilterAt(time.Now(), counters)
		if len(filter) != 1 || func() bool { _, ok := filter["eno1"]; return !ok }() {
			t.Fatalf("expected Proxmox filter to keep only eno1, got filter=%v", filter)
		}
	})

	t.Run("Proxmox bonded uplink eno1+eno2 -> bond0 -> vmbr0 keeps only bond0", func(t *testing.T) {
		root := t.TempDir()
		eno1Dir := makeSysIface(t, root, "eno1")
		eno2Dir := makeSysIface(t, root, "eno2")
		bond0Dir := makeSysIface(t, root, "bond0")
		vmbr0Dir := makeSysIface(t, root, "vmbr0")
		for _, n := range []string{"eno1", "eno2", "bond0", "vmbr0"} {
			writeFakeFile(t, root, "sys/class/net/"+n+"/type", "1\n")
		}
		if err := os.MkdirAll(filepath.Join(bond0Dir, "bonding"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(vmbr0Dir, "bridge"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(bond0Dir, filepath.Join(eno1Dir, "master")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(bond0Dir, filepath.Join(eno2Dir, "master")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(vmbr0Dir, filepath.Join(bond0Dir, "master")); err != nil {
			t.Fatal(err)
		}

		c := NewCollector("n-pve-bond", "n-pve-bond", root, nil)
		if !c.isAggregatingMaster("bond0") {
			t.Fatalf("expected bond0 recognized as aggregating master")
		}
		counters := []gnet.IOCountersStat{
			{Name: "eno1"},
			{Name: "eno2"},
			{Name: "bond0"},
			{Name: "vmbr0"},
		}
		filter := c.resolveNetFilterAt(time.Now(), counters)
		if len(filter) != 1 || func() bool { _, ok := filter["bond0"]; return !ok }() {
			t.Fatalf("expected only bond0 retained, got filter=%v", filter)
		}
	})

	t.Run("team aggregating master keeps team0 and excludes slave", func(t *testing.T) {
		root := t.TempDir()
		eth0Dir := makeSysIface(t, root, "eth0")
		team0Dir := makeSysIface(t, root, "team0")
		writeFakeFile(t, root, "sys/class/net/eth0/type", "1\n")
		writeFakeFile(t, root, "sys/class/net/team0/type", "1\n")
		if err := os.MkdirAll(filepath.Join(team0Dir, "team"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(team0Dir, filepath.Join(eth0Dir, "master")); err != nil {
			t.Fatal(err)
		}

		c := NewCollector("n-team", "n-team", root, nil)
		if !c.isAggregatingMaster("team0") {
			t.Fatalf("expected team0 recognized as aggregating master")
		}
		filter := c.resolveNetFilterAt(time.Now(), []gnet.IOCountersStat{{Name: "eth0"}, {Name: "team0"}})
		if len(filter) != 1 || func() bool { _, ok := filter["team0"]; return !ok }() {
			t.Fatalf("expected only team0 retained, got filter=%v", filter)
		}
	})

	t.Run("sole bridge fallback keeps vmbr0 when no other physical uplink exists", func(t *testing.T) {
		root := t.TempDir()
		vmbr0Dir := makeSysIface(t, root, "vmbr0")
		writeFakeFile(t, root, "sys/class/net/vmbr0/type", "1\n")
		if err := os.MkdirAll(filepath.Join(vmbr0Dir, "bridge"), 0o755); err != nil {
			t.Fatal(err)
		}
		writeFakeFile(t, root, "sys/class/net/myproxy0/tun_flags", "0x1001\n")

		c := NewCollector("n-sole-br", "n-sole-br", root, nil)
		counters := []gnet.IOCountersStat{
			{Name: "lo"},
			{Name: "vmbr0"},
			{Name: "myproxy0"},
		}
		filter := c.resolveNetFilterAt(time.Now(), counters)
		if len(filter) != 1 || func() bool { _, ok := filter["vmbr0"]; return !ok }() {
			t.Fatalf("expected sole bridge vmbr0 retained as fallback, got filter=%v", filter)
		}
	})

	t.Run("OpenVZ venet0 fallback vs eth0 precedence", func(t *testing.T) {
		root := t.TempDir()
		writeFakeFile(t, root, "sys/class/net/venet0/type", "65534\n")
		writeFakeFile(t, root, "sys/class/net/myproxy0/type", "65534\n")
		writeFakeFile(t, root, "sys/class/net/myproxy0/tun_flags", "0x1001\n")

		cOnlyVenet := NewCollector("n-ovz", "n-ovz", root, nil)
		filterOnly := cOnlyVenet.resolveNetFilterAt(time.Now(), []gnet.IOCountersStat{
			{Name: "lo"},
			{Name: "venet0"},
			{Name: "myproxy0"},
		})
		if len(filterOnly) != 1 || func() bool { _, ok := filterOnly["venet0"]; return !ok }() {
			t.Fatalf("expected venet0 retained when sole uplink, got filter=%v", filterOnly)
		}

		writeFakeFile(t, root, "sys/class/net/eth0/type", "1\n")
		cWithEth := NewCollector("n-ovz-eth", "n-ovz-eth", root, nil)
		filterWithEth := cWithEth.resolveNetFilterAt(time.Now(), []gnet.IOCountersStat{
			{Name: "lo"},
			{Name: "venet0"},
			{Name: "eth0"},
		})
		if len(filterWithEth) != 1 || func() bool { _, ok := filterWithEth["eth0"]; return !ok }() {
			t.Fatalf("expected eth0 preferred over venet0, got filter=%v", filterWithEth)
		}
	})
}

func TestCollectorPerNICMonotonicAccumulationHotplugFlapAndWrap32(t *testing.T) {
	// 1. Direct helper checks: interfaceCounterDelta and saturatingAddUint64.
	if got := interfaceCounterDelta(2500, 1000); got != 1500 {
		t.Fatalf("normal delta = %d, want 1500", got)
	}
	if got := interfaceCounterDelta(1000, 1000); got != 0 {
		t.Fatalf("equal delta = %d, want 0", got)
	}
	if got := interfaceCounterDelta(512, uint64(math.MaxUint32)-1024); got != 1537 {
		t.Fatalf("32-bit wrap delta = %d, want 1537", got)
	}
	if got := interfaceCounterDelta(0, uint64(math.MaxUint32)); got != 1 {
		t.Fatalf("32-bit exact boundary wrap delta = %d, want 1", got)
	}
	if got := interfaceCounterDelta(100, 50_000); got != 0 {
		t.Fatalf("non-wrap low driver reset delta = %d, want 0", got)
	}
	if got := interfaceCounterDelta(100, 5_000_000_000); got != 0 {
		t.Fatalf("non-wrap 64-bit driver reset delta = %d, want 0", got)
	}
	if got := interfaceCounterDelta(uint64(2)<<30, uint64(math.MaxUint32)-10); got != 0 {
		t.Fatalf("non-wrap regression above 1GiB delta = %d, want 0", got)
	}
	if got := saturatingAddUint64(math.MaxUint64-10, 50); got != math.MaxUint64 {
		t.Fatalf("saturatingAddUint64 overflow = %d, want MaxUint64", got)
	}

	// 2. Multi-tick per-NIC monotonic accumulation: loopback exclusion, detach/flap, hotplug, read error, 32-bit wrap, driver reset.
	c := NewCollector("n-mono", "n-mono", "", nil)
	explicitWithLoopback := map[string]struct{}{"eth0": {}, "eth1": {}, "lo": {}}

	// Tick 1: initial baseline (loopback must be ignored).
	sent, recv, txD, rxD := c.accumulateNetCounters([]gnet.IOCountersStat{
		{Name: "eth0", BytesSent: 1000, BytesRecv: 2000},
		{Name: "eth1", BytesSent: 500, BytesRecv: 600},
		{Name: "lo", BytesSent: 999_999, BytesRecv: 888_888},
	}, nil, explicitWithLoopback)
	if sent != 1500 || recv != 2600 || txD != 0 || rxD != 0 {
		t.Fatalf("tick1 got (%d,%d,%d,%d), want (1500,2600,0,0)", sent, recv, txD, rxD)
	}

	// Tick 2: eth1 detaches while eth0 grows (+250/+400) -> monotonic total MUST NOT drop.
	sent, recv, txD, rxD = c.accumulateNetCounters([]gnet.IOCountersStat{
		{Name: "eth0", BytesSent: 1250, BytesRecv: 2400},
	}, nil, explicitWithLoopback)
	if sent != 1750 || recv != 3000 || txD != 250 || rxD != 400 {
		t.Fatalf("tick2 detach got (%d,%d,%d,%d), want (1750,3000,250,400)", sent, recv, txD, rxD)
	}

	// Tick 3: eth1 hotplugs back with huge historical counter (80k/90k) -> baselines with 0 delta on appearance tick.
	sent, recv, txD, rxD = c.accumulateNetCounters([]gnet.IOCountersStat{
		{Name: "eth0", BytesSent: 1300, BytesRecv: 2500},
		{Name: "eth1", BytesSent: 80_000, BytesRecv: 90_000},
	}, nil, explicitWithLoopback)
	if sent != 1800 || recv != 3100 || txD != 50 || rxD != 100 {
		t.Fatalf("tick3 hotplug got (%d,%d,%d,%d), want (1800,3100,50,100)", sent, recv, txD, rxD)
	}

	// Tick 4: both NICs grow normally (+100/+100 on eth0, +200/+300 on eth1).
	sent, recv, txD, rxD = c.accumulateNetCounters([]gnet.IOCountersStat{
		{Name: "eth0", BytesSent: 1400, BytesRecv: 2600},
		{Name: "eth1", BytesSent: 80_200, BytesRecv: 90_300},
	}, nil, explicitWithLoopback)
	if sent != 2100 || recv != 3500 || txD != 300 || rxD != 400 {
		t.Fatalf("tick4 dual growth got (%d,%d,%d,%d), want (2100,3500,300,400)", sent, recv, txD, rxD)
	}

	// Tick 5: transient read error preserves monotonic totals and prevPerNet baseline.
	sent, recv, txD, rxD = c.accumulateNetCounters(nil, errors.New("read failed"), explicitWithLoopback)
	if sent != 2100 || recv != 3500 || txD != 0 || rxD != 0 {
		t.Fatalf("tick5 error got (%d,%d,%d,%d), want (2100,3500,0,0)", sent, recv, txD, rxD)
	}

	// Tick 6: read recovers and accounts cleanly for deltas accrued across the error tick.
	sent, recv, txD, rxD = c.accumulateNetCounters([]gnet.IOCountersStat{
		{Name: "eth0", BytesSent: 1450, BytesRecv: 2700},
		{Name: "eth1", BytesSent: 80_250, BytesRecv: 90_400},
	}, nil, explicitWithLoopback)
	if sent != 2200 || recv != 3700 || txD != 100 || rxD != 200 {
		t.Fatalf("tick6 recovery got (%d,%d,%d,%d), want (2200,3700,100,200)", sent, recv, txD, rxD)
	}

	// Tick 7: 32-bit wrap on eth0 adds exact wrapped delta without losing bytes.
	c.prevPerNet["eth0"] = gnet.IOCountersStat{
		Name:      "eth0",
		BytesSent: uint64(math.MaxUint32) - 100,
		BytesRecv: uint64(math.MaxUint32) - 200,
	}
	sent, recv, txD, rxD = c.accumulateNetCounters([]gnet.IOCountersStat{
		{Name: "eth0", BytesSent: 300, BytesRecv: 400},
		{Name: "eth1", BytesSent: 80_250, BytesRecv: 90_400},
	}, nil, explicitWithLoopback)
	if sent != 2601 || recv != 4301 || txD != 401 || rxD != 601 {
		t.Fatalf("tick7 32-bit wrap got (%d,%d,%d,%d), want (2601,4301,401,601)", sent, recv, txD, rxD)
	}

	// Tick 8: non-wrap driver reset on eth0 yields 0 delta and preserves monotonic totals.
	sent, recv, txD, rxD = c.accumulateNetCounters([]gnet.IOCountersStat{
		{Name: "eth0", BytesSent: 10, BytesRecv: 20},
		{Name: "eth1", BytesSent: 80_250, BytesRecv: 90_400},
	}, nil, explicitWithLoopback)
	if sent != 2601 || recv != 4301 || txD != 0 || rxD != 0 {
		t.Fatalf("tick8 driver reset got (%d,%d,%d,%d), want (2601,4301,0,0)", sent, recv, txD, rxD)
	}
}
