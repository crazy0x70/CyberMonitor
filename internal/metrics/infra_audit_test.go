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

func TestMountInfoAndPartitionDeduplicationBehavioral(t *testing.T) {
	origStat := statFilesystemUsage
	defer func() { statFilesystemUsage = origStat }()
	statFilesystemUsage = func(string) (filesystemUsage, error) {
		return filesystemUsage{Total: 100 << 30, Used: 40 << 30, Free: 60 << 30, UsedPercent: 40}, nil
	}

	// 1. Long >64KB overlay mountinfo line parses cleanly with major:minor preserved.
	dir := t.TempDir()
	mountInfoPath := filepath.Join(dir, "mountinfo")
	longOpts := "lowerdir=" + strings.Repeat("/var/lib/containerd/layer,", 4000)
	content := "28 1 259:1 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p1 rw\n" +
		"99 28 0:55 / /var/lib/docker/overlay2/abc/merged rw,relatime - overlay overlay rw," + longOpts + "\n" +
		"100 28 8:16 / /data rw,relatime - xfs /dev/sdb rw\n"
	if err := os.WriteFile(mountInfoPath, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	mounts, err := parseMountFile(mountInfoPath, true)
	if err != nil || len(mounts) != 3 ||
		mounts[0].MajorMinor != "259:1" || mounts[0].Device != "/dev/nvme0n1p1" || mounts[0].Mountpoint != "/" ||
		mounts[2].MajorMinor != "8:16" || mounts[2].Device != "/dev/sdb" || mounts[2].Mountpoint != "/data" {
		t.Fatalf("unexpected mountinfo parse: err=%v mounts=%+v", err, mounts)
	}

	// 2. Bind mount sharing major:minor promotes '/' without leaking internal dedupe key into Device.
	rootDir := t.TempDir()
	bindDir := filepath.Join(rootDir, "var-data")
	if err := os.MkdirAll(bindDir, 0o755); err != nil {
		t.Fatal(err)
	}
	got := collectPartitionUsageCached([]mountCandidate{
		{Device: "/dev/nvme0n1p1", Mountpoint: "/var/data", Fstype: "ext4", MajorMinor: "259:1", StatPath: bindDir},
		{Device: "/dev/root", Mountpoint: "/", Fstype: "ext4", MajorMinor: "259:1", StatPath: rootDir},
	}, "", nil, nil)
	if len(got) != 1 || got[0].Mountpoint != "/" || strings.HasPrefix(got[0].Device, "devmm:") || strings.HasPrefix(got[0].Device, "devblk:") {
		t.Fatalf("unexpected major:minor dedup result: %+v", got)
	}

	// 3. hostRoot sysfs block size overrides partition stat total when resolving block totals.
	hostRoot := t.TempDir()
	writeFakeFile(t, hostRoot, "sys/class/block/vda1/size", "2048\n")
	if sz := resolvePartitionTotalCached("/dev/vda1", hostRoot, 500000, map[string]uint64{}); sz != 2048*512 {
		t.Fatalf("expected hostRoot block size %d, got %d", 2048*512, sz)
	}
}

func TestCollectorNetworkInterfaceFilteringAndLoopbackExclusion(t *testing.T) {
	virtual := []string{
		"lo", "lo0", "lo1", "LO@NONE", "Loopback Pseudo-Interface 1", "loopback0", "Npcap Loopback Adapter",
		"docker0", "veth1a2b3c", "br-1234abcd", "virbr0", "cni0", "flannel.1", "cali12345", "cilium_host", "weave",
		"fwbr100i0", "fwpr100p0", "fwln100i0", "ovs-system", "ovs-br0", "vxlan.calico", "genev_sys_6081",
		"macvtap0", "ipvtap0", "sit0", "gre0", "gretap0", "ip6tnl0", "ip6gre0", "tunl0", "wg0", "tailscale0", "utun3",
		"Meta", "meta", "META@NONE", "pktap0", "pktap1", "iptap0", "anpi0", "anpi1", "ap1", "xhc20", "vhc0",
		"ipsec0", "enc0", "pflog0", "pfsync0", "ppp0", "mihomo0", "singbox0", "singbox_tun", "sb-tun0", "clash0", "netbird0", "nebula1",
		"vmenet0", "vmenet3", "nan0", "gif0", "stf0", "vnet0", "podman0", "kube-ipvs0", "lxcbr0", "lxdbr0", "incusbr0", "dummy0", "ifb0",
		"vEthernet (WSL)", "vEthernet (Default Switch)", "VMware Network Adapter VMnet8", "VirtualBox Host-Only Network",
		"ZeroTier One [abc]", "Wintun Userspace Tunnel", "WireGuard Tunnel", "TAP-Windows Adapter V9",
		"Local Area Connection* 10", "本地连接* 10", "isatap.{1234}", "Teredo Tunneling Pseudo-Interface",
	}
	for _, name := range virtual {
		if !isVirtualInterface(name) {
			t.Errorf("isVirtualInterface(%q) = false, want true", name)
		}
	}
	physical := []string{
		"en0", "eth0", "ens18", "ens33", "enp3s0", "eno1", "wlan0", "bond0", "vmbr0",
		"Ethernet", "Wi-Fi", "WLAN", "nan_custom_nic", "Local Area Connection", "Local Area Connection 2",
		"本地连接", "pppoe-wan", "apple0", "lo_custom",
	}
	for _, name := range physical {
		if isVirtualInterface(name) || isLoopbackInterface(name) {
			t.Errorf("physical interface %q erroneously flagged virtual/loopback", name)
		}
	}

	// NewCollector strips loopbacks from explicit netIfaces AND accumulateNetCounters excludes loopbacks even if injected in filter.
	c := NewCollector("n-lo", "n-lo", "", []string{"lo", "lo0", "Loopback Pseudo-Interface 1", "eth0"})
	if len(c.netIfaces) != 1 {
		t.Fatalf("expected only eth0 retained in c.netIfaces, got %v", c.netIfaces)
	}
	if cOnly := NewCollector("n-lo-only", "n-lo-only", "", []string{"lo", "Npcap Loopback Adapter"}); len(cOnly.netIfaces) != 0 {
		t.Fatalf("expected empty netIfaces when only loopbacks configured, got %v", cOnly.netIfaces)
	}
	explicitFilter := map[string]struct{}{"lo": {}, "lo0": {}, "loopback pseudo-interface 1": {}, "npcap loopback adapter": {}, "eth0": {}}
	sent, recv, _, _ := c.accumulateNetCounters([]gnet.IOCountersStat{
		{Name: "lo", BytesSent: 999_999, BytesRecv: 888_888},
		{Name: "lo0", BytesSent: 777_777, BytesRecv: 666_666},
		{Name: "Loopback Pseudo-Interface 1", BytesSent: 555_555, BytesRecv: 444_444},
		{Name: "eth0", BytesSent: 1200, BytesRecv: 3400},
	}, nil, explicitFilter)
	if sent != 1200 || recv != 3400 {
		t.Fatalf("expected loopback excluded from accumulateNetCounters, got sent=%d recv=%d", sent, recv)
	}
}

func TestLinuxSysfsKernelTruthInterfaceFiltering(t *testing.T) {
	type sysfsCase struct {
		name     string
		files    map[string]string
		dirs     []string
		symlinks map[string]string
		ifaces   []string
		want     []string
	}
	cases := []sysfsCase{
		{
			name: "excludes tun_flags, uevent DEVTYPE, ARPHRD_NONE/PPP/LOOPBACK while keeping eth0",
			files: map[string]string{
				"sys/class/net/eth0/type": "1\n", "sys/class/net/myproxy0/type": "1\n", "sys/class/net/myproxy0/tun_flags": "0x1001\n",
				"sys/class/net/corp0/type": "1\n", "sys/class/net/corp0/uevent": "DEVTYPE=wireguard\nINTERFACE=corp0\n",
				"sys/class/net/vxlan_custom/type": "1\n", "sys/class/net/vxlan_custom/uevent": "DEVTYPE=vxlan\n",
				"sys/class/net/rawtun0/type": "65534\n", "sys/class/net/dial0/type": "512\n", "sys/class/net/customlo/type": "772\n",
			},
			ifaces: []string{"eth0", "myproxy0", "corp0", "vxlan_custom", "rawtun0", "dial0", "customlo"},
			want:   []string{"eth0"},
		},
		{
			name:   "excludes custom Docker bridge panel_br0 when physical NIC exists",
			files:  map[string]string{"sys/class/net/eth0/type": "1\n", "sys/class/net/panel_br0/type": "1\n"},
			dirs:   []string{"sys/class/net/panel_br0/bridge"},
			ifaces: []string{"lo", "eth0", "panel_br0", "veth1a2b3c"},
			want:   []string{"eth0"},
		},
		{
			name:     "OpenWrt br-lan slave eth0 kept while bond0 slave eth1 excluded",
			files:    map[string]string{"sys/class/net/eth0/type": "1\n", "sys/class/net/br-lan/type": "1\n", "sys/class/net/bond0/type": "1\n", "sys/class/net/eth1/type": "1\n"},
			dirs:     []string{"sys/class/net/br-lan/bridge", "sys/class/net/bond0/bonding"},
			symlinks: map[string]string{"sys/class/net/eth0/master": "sys/class/net/br-lan", "sys/class/net/eth1/master": "sys/class/net/bond0"},
			ifaces:   []string{"br-lan", "eth0", "bond0", "eth1"},
			want:     []string{"eth0", "bond0"},
		},
		{
			name:     "Proxmox eno1 + vmbr0 keeps physical eno1 and excludes vmbr0",
			files:    map[string]string{"sys/class/net/eno1/type": "1\n", "sys/class/net/vmbr0/type": "1\n"},
			dirs:     []string{"sys/class/net/vmbr0/bridge"},
			symlinks: map[string]string{"sys/class/net/eno1/master": "sys/class/net/vmbr0"},
			ifaces:   []string{"lo", "eno1", "vmbr0", "tap100i0", "fwbr100i0"},
			want:     []string{"eno1"},
		},
		{
			name:     "Proxmox bonded uplink eno1+eno2 -> bond0 -> vmbr0 keeps only bond0",
			files:    map[string]string{"sys/class/net/eno1/type": "1\n", "sys/class/net/eno2/type": "1\n", "sys/class/net/bond0/type": "1\n", "sys/class/net/vmbr0/type": "1\n"},
			dirs:     []string{"sys/class/net/bond0/bonding", "sys/class/net/vmbr0/bridge"},
			symlinks: map[string]string{"sys/class/net/eno1/master": "sys/class/net/bond0", "sys/class/net/eno2/master": "sys/class/net/bond0", "sys/class/net/bond0/master": "sys/class/net/vmbr0"},
			ifaces:   []string{"eno1", "eno2", "bond0", "vmbr0"},
			want:     []string{"bond0"},
		},
		{
			name:     "team aggregating master keeps team0 and excludes slave",
			files:    map[string]string{"sys/class/net/eth0/type": "1\n", "sys/class/net/team0/type": "1\n"},
			dirs:     []string{"sys/class/net/team0/team"},
			symlinks: map[string]string{"sys/class/net/eth0/master": "sys/class/net/team0"},
			ifaces:   []string{"eth0", "team0"},
			want:     []string{"team0"},
		},
		{
			name:   "sole bridge fallback keeps vmbr0 when no other physical uplink exists",
			files:  map[string]string{"sys/class/net/vmbr0/type": "1\n", "sys/class/net/myproxy0/tun_flags": "0x1001\n"},
			dirs:   []string{"sys/class/net/vmbr0/bridge"},
			ifaces: []string{"lo", "vmbr0", "myproxy0"},
			want:   []string{"vmbr0"},
		},
		{
			name:   "OpenVZ venet0 fallback when sole uplink",
			files:  map[string]string{"sys/class/net/venet0/type": "65534\n", "sys/class/net/myproxy0/type": "65534\n", "sys/class/net/myproxy0/tun_flags": "0x1001\n"},
			ifaces: []string{"lo", "venet0", "myproxy0"},
			want:   []string{"venet0"},
		},
		{
			name:   "OpenVZ eth0 preferred over venet0",
			files:  map[string]string{"sys/class/net/venet0/type": "65534\n", "sys/class/net/eth0/type": "1\n"},
			ifaces: []string{"lo", "venet0", "eth0"},
			want:   []string{"eth0"},
		},
	}

	for _, tc := range cases {
		root := t.TempDir()
		for rel, content := range tc.files {
			writeFakeFile(t, root, rel, content)
		}
		for _, rel := range tc.dirs {
			if err := os.MkdirAll(filepath.Join(root, rel), 0o755); err != nil {
				t.Fatalf("%s mkdir %s: %v", tc.name, rel, err)
			}
		}
		for link, target := range tc.symlinks {
			if err := os.Symlink(filepath.Join(root, target), filepath.Join(root, link)); err != nil {
				t.Fatalf("%s symlink %s: %v", tc.name, link, err)
			}
		}
		counters := make([]gnet.IOCountersStat, len(tc.ifaces))
		for i, n := range tc.ifaces {
			counters[i] = gnet.IOCountersStat{Name: n}
		}
		filter := NewCollector("n-sys", "n-sys", root, nil).resolveNetFilterAt(time.Now(), counters)
		if len(filter) != len(tc.want) {
			t.Fatalf("%s: got filter=%v, want %v", tc.name, filter, tc.want)
		}
		for _, w := range tc.want {
			if _, ok := filter[w]; !ok {
				t.Fatalf("%s: missing %q in filter=%v", tc.name, w, filter)
			}
		}
	}
}

func TestCollectorPerNICMonotonicAccumulationHotplugFlapAndWrap32(t *testing.T) {
	// 1. Direct helper checks: interfaceCounterDelta and saturatingAddUint64.
	for _, tc := range []struct {
		cur, prev, want uint64
	}{
		{2500, 1000, 1500},
		{1000, 1000, 0},
		{512, uint64(math.MaxUint32) - 1024, 1537},
		{0, uint64(math.MaxUint32), 1},
		{100, 50_000, 0},
		{100, 5_000_000_000, 0},
		{uint64(2) << 30, uint64(math.MaxUint32) - 10, 0},
	} {
		if got := interfaceCounterDelta(tc.cur, tc.prev); got != tc.want {
			t.Fatalf("interfaceCounterDelta(%d, %d) = %d, want %d", tc.cur, tc.prev, got, tc.want)
		}
	}
	if got := saturatingAddUint64(math.MaxUint64-10, 50); got != math.MaxUint64 {
		t.Fatalf("saturatingAddUint64 overflow = %d, want MaxUint64", got)
	}

	// 2. Multi-tick per-NIC monotonic accumulation: loopback exclusion, detach/flap, hotplug, read error, 32-bit wrap, driver reset.
	c := NewCollector("n-mono", "n-mono", "", nil)
	explicit := map[string]struct{}{"eth0": {}, "eth1": {}, "lo": {}}
	check := func(step string, stats []gnet.IOCountersStat, err error, ws, wr, wtx, wrx uint64) {
		t.Helper()
		s, r, tx, rx := c.accumulateNetCounters(stats, err, explicit)
		if s != ws || r != wr || tx != wtx || rx != wrx {
			t.Fatalf("%s: got (%d,%d,%d,%d), want (%d,%d,%d,%d)", step, s, r, tx, rx, ws, wr, wtx, wrx)
		}
	}
	check("tick1-baseline", []gnet.IOCountersStat{{Name: "eth0", BytesSent: 1000, BytesRecv: 2000}, {Name: "eth1", BytesSent: 500, BytesRecv: 600}, {Name: "lo", BytesSent: 999_999, BytesRecv: 888_888}}, nil, 1500, 2600, 0, 0)
	check("tick2-detach", []gnet.IOCountersStat{{Name: "eth0", BytesSent: 1250, BytesRecv: 2400}}, nil, 1750, 3000, 250, 400)
	check("tick3-hotplug", []gnet.IOCountersStat{{Name: "eth0", BytesSent: 1300, BytesRecv: 2500}, {Name: "eth1", BytesSent: 80_000, BytesRecv: 90_000}}, nil, 1800, 3100, 50, 100)
	check("tick4-dual-growth", []gnet.IOCountersStat{{Name: "eth0", BytesSent: 1400, BytesRecv: 2600}, {Name: "eth1", BytesSent: 80_200, BytesRecv: 90_300}}, nil, 2100, 3500, 300, 400)
	check("tick5-read-error", nil, errors.New("read failed"), 2100, 3500, 0, 0)
	check("tick6-recovery", []gnet.IOCountersStat{{Name: "eth0", BytesSent: 1450, BytesRecv: 2700}, {Name: "eth1", BytesSent: 80_250, BytesRecv: 90_400}}, nil, 2200, 3700, 100, 200)
	c.prevPerNet["eth0"] = gnet.IOCountersStat{Name: "eth0", BytesSent: uint64(math.MaxUint32) - 100, BytesRecv: uint64(math.MaxUint32) - 200}
	check("tick7-wrap32", []gnet.IOCountersStat{{Name: "eth0", BytesSent: 300, BytesRecv: 400}, {Name: "eth1", BytesSent: 80_250, BytesRecv: 90_400}}, nil, 2601, 4301, 401, 601)
	check("tick8-driver-reset", []gnet.IOCountersStat{{Name: "eth0", BytesSent: 10, BytesRecv: 20}, {Name: "eth1", BytesSent: 80_250, BytesRecv: 90_400}}, nil, 2601, 4301, 0, 0)
}
