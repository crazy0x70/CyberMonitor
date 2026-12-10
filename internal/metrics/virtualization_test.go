package metrics

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/shirou/gopsutil/v4/host"
)

func writeFakeFile(t *testing.T, root, rel, content string) {
	t.Helper()
	full := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", full, err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", full, err)
	}
}

func TestVirtualizationLabelAndPhysicalMarkerContract(t *testing.T) {
	for _, s := range []string{"none", "NONE", "physical", "baremetal", "bare-metal", "bare metal", "host", "dom0", "xen-dom0", "无", "物理机", "物理主机", "  None "} {
		if !IsPhysicalHostMarker(s) {
			t.Errorf("IsPhysicalHostMarker(%q) = false, want true", s)
		}
	}
	for _, s := range []string{"", "KVM", "Xen", "LXC", "VMware", "Hyper-V"} {
		if IsPhysicalHostMarker(s) {
			t.Errorf("IsPhysicalHostMarker(%q) = true, want false", s)
		}
	}
	labelCases := map[string]string{
		"": "", "none": "", "physical": "", "物理机": "", "unknown-vendor": "", "Dell Inc.": "",
		"kvm": "KVM", "Proxmox": "KVM", "pve": "KVM", "huawei cloud": "KVM", "volcengine": "KVM",
		"xen-hvm": "Xen", "lxc": "LXC", "LXC-libvirt": "LXC", "lxd": "LXD", "openvz": "OpenVZ",
		"vmware": "VMware", "microsoft": "Hyper-V", "hyper-v": "Hyper-V", "azure": "Hyper-V",
		"oracle": "VirtualBox", "vbox": "VirtualBox", "qemu": "QEMU", "parallels": "Parallels",
		"bhyve": "bhyve", "docker": "Docker", "podman": "Podman", "wsl": "WSL", "wsl2": "WSL",
		"jail": "Jail", "apple virtualization": "Apple Virtualization", "incus": "Incus",
		"firecracker": "Firecracker", "cloud-hypervisor": "Cloud Hypervisor", "acrn": "ACRN",
		"gvisor": "gVisor", "runsc": "gVisor", "kata": "Kata", "containerd": "containerd",
		"zone": "Zone", "vmm": "OpenBSD VMM", "nvmm": "NVMM",
	}
	for input, want := range labelCases {
		if got := NormalizeVirtualizationLabel(input); got != want {
			t.Errorf("NormalizeVirtualizationLabel(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestDetectVirtualizationLinuxFixtures(t *testing.T) {
	cases := []struct {
		name     string
		files    map[string]string
		dirs     []string
		hostInfo *host.InfoStat
		want     string
	}{
		{
			name:     "bare metal Dell PowerEdge",
			files:    map[string]string{"sys/class/dmi/id/sys_vendor": "Dell Inc.\n", "sys/class/dmi/id/product_name": "PowerEdge R750\n", "sys/devices/system/clocksource/clocksource0/current_clocksource": "tsc\n"},
			hostInfo: &host.InfoStat{VirtualizationRole: "host", VirtualizationSystem: "kvm"},
		},
		{
			name:  "Microsoft Surface physical laptop",
			files: map[string]string{"sys/class/dmi/id/sys_vendor": "Microsoft Corporation\n", "sys/class/dmi/id/product_name": "Surface Pro 9\n", "sys/class/dmi/id/bios_vendor": "Microsoft Corporation\n"},
		},
		{
			name:  "Xen Dom0 physical host",
			files: map[string]string{"sys/hypervisor/type": "xen\n", "proc/xen/capabilities": "control_d\n"},
		},
		{
			name:  "Xen DomU guest",
			files: map[string]string{"sys/hypervisor/type": "xen\n", "proc/xen/capabilities": "\n"},
			want:  "Xen",
		},
		{
			name:  "QEMU with kvm-clock",
			files: map[string]string{"sys/class/dmi/id/sys_vendor": "QEMU\n", "sys/class/dmi/id/product_name": "Standard PC (i440FX + PIIX, 1996)\n", "sys/devices/system/clocksource/clocksource0/current_clocksource": "kvm-clock\n"},
			want:  "KVM",
		},
		{
			name:  "ARM64 KVM device-tree overrides QEMU",
			files: map[string]string{"sys/class/dmi/id/sys_vendor": "QEMU\n", "sys/class/dmi/id/product_name": "QEMU Virtual Machine\n", "sys/devices/system/clocksource/clocksource0/current_clocksource": "arch_sys_counter\n", "proc/device-tree/hypervisor/compatible": "linux,kvm\x00"},
			want:  "KVM",
		},
		{
			name:  "pure QEMU without kvm-clock",
			files: map[string]string{"sys/class/dmi/id/sys_vendor": "QEMU\n", "sys/class/dmi/id/product_name": "Standard PC (Q35 + ICH9, 2009)\n", "sys/devices/system/clocksource/clocksource0/current_clocksource": "tsc\n"},
			want:  "QEMU",
		},
		{name: "LXC via proc 1 environ", files: map[string]string{"proc/1/environ": "PATH=/usr/bin\x00container=lxc\x00HOME=/root\x00"}, want: "LXC"},
		{name: "OpenVZ via proc/vz without proc/bc", dirs: []string{"proc/vz"}, want: "OpenVZ"},
		{name: "VMware DMI", files: map[string]string{"sys/class/dmi/id/sys_vendor": "VMware, Inc.\n", "sys/class/dmi/id/product_name": "VMware Virtual Platform\n"}, want: "VMware"},
		{name: "Hyper-V DMI", files: map[string]string{"sys/class/dmi/id/sys_vendor": "Microsoft Corporation\n", "sys/class/dmi/id/product_name": "Virtual Machine\n"}, want: "Hyper-V"},
		{name: "Hyper-V Gen2 UEFI BIOS", files: map[string]string{"sys/class/dmi/id/sys_vendor": "Custom Vendor\n", "sys/class/dmi/id/product_name": "Custom VM\n", "sys/class/dmi/id/bios_version": "Hyper-V UEFI Release v4.1\n"}, want: "Hyper-V"},
		{name: "Azure Hyper-V chassis tag", files: map[string]string{"sys/class/dmi/id/chassis_asset_tag": "7783-7084-3265-9085-8269-3286-77\n"}, want: "Hyper-V"},
		{name: "Hyper-V VMBus sysfs", dirs: []string{"sys/bus/vmbus/devices/00000000-0001-8899-0000-000000000000"}, want: "Hyper-V"},
		{name: "Incus systemd container", files: map[string]string{"run/systemd/container": "incus\n"}, want: "Incus"},
		{name: "gVisor proc version", files: map[string]string{"proc/version": "Linux version 4.4.0 (gVisor) #1 SMP\n"}, want: "gVisor"},
		{name: "Firecracker DMI", files: map[string]string{"sys/class/dmi/id/product_name": "Firecracker\n"}, want: "Firecracker"},
		{name: "Custom SMBIOS KVM via VirtIO PCI", files: map[string]string{"sys/class/dmi/id/sys_vendor": "CustomVPS\n", "sys/class/dmi/id/product_name": "Cloud Server\n", "sys/bus/pci/devices/0000:00:03.0/vendor": "0x1af4\n"}, want: "KVM"},
		{
			name:     "Docker agent hostRoot bare-metal ignores container hostInfo",
			files:    map[string]string{"sys/class/dmi/id/sys_vendor": "Supermicro\n", "sys/class/dmi/id/product_name": "X12DPi-N6\n"},
			hostInfo: &host.InfoStat{VirtualizationRole: "guest", VirtualizationSystem: "docker"},
		},
	}
	for _, tc := range cases {
		root := t.TempDir()
		for rel, content := range tc.files {
			writeFakeFile(t, root, rel, content)
		}
		for _, dir := range tc.dirs {
			if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
				t.Fatalf("%s mkdir %s: %v", tc.name, dir, err)
			}
		}
		if got := detectVirtualizationLinux(root, tc.hostInfo); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestClassifyWindowsVirtualizationContract(t *testing.T) {
	cases := []struct {
		name  string
		probe windowsVirtProbe
		want  string
	}{
		{"Hyper-V KVP", windowsVirtProbe{HyperVGuestKVP: true}, "Hyper-V"},
		{"Hyper-V Gen2 UEFI", windowsVirtProbe{DMI: dmiSnapshot{SysVendor: "Microsoft Corporation", BIOSVendor: "Microsoft Corporation", BIOSVersion: "Hyper-V UEFI Release v4.1", BoardName: "Virtual Machine"}}, "Hyper-V"},
		{"Hyper-V Gen1 VRTUAL", windowsVirtProbe{DMI: dmiSnapshot{BIOSVendor: "American Megatrends Inc.", BIOSVersion: "VRTUAL - 5001223"}}, "Hyper-V"},
		{"Physical Surface", windowsVirtProbe{DMI: dmiSnapshot{SysVendor: "Microsoft Corporation", ProductName: "Surface Pro 9", BIOSVendor: "Microsoft Corporation", BIOSVersion: "12.200.143", BoardName: "Surface Pro 9"}}, ""},
		{"PCI KVM", windowsVirtProbe{DMI: dmiSnapshot{SysVendor: "CustomHost", ProductName: "Server"}, PCIDeviceIDs: []string{"VEN_8086&DEV_1237", "VEN_1AF4&DEV_1000"}}, "KVM"},
		{"PCI VMware", windowsVirtProbe{DMI: dmiSnapshot{SysVendor: "CustomHost"}, PCIDeviceIDs: []string{"VEN_15AD&DEV_0405"}}, "VMware"},
		{"PCI VirtualBox", windowsVirtProbe{DMI: dmiSnapshot{SysVendor: "CustomHost"}, PCIDeviceIDs: []string{"VEN_80EE&DEV_CAFE"}}, "VirtualBox"},
		{"PCI Xen", windowsVirtProbe{DMI: dmiSnapshot{SysVendor: "CustomHost"}, PCIDeviceIDs: []string{"VEN_5853&DEV_0001"}}, "Xen"},
		{"PCI Parallels", windowsVirtProbe{DMI: dmiSnapshot{SysVendor: "CustomHost"}, PCIDeviceIDs: []string{"VEN_1AB8&DEV_4000"}}, "Parallels"},
	}
	for _, tc := range cases {
		if got := classifyWindowsVirtualization(tc.probe); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}
