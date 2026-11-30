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

func TestIsPhysicalHostMarker(t *testing.T) {
	positives := []string{"none", "NONE", "physical", "baremetal", "bare-metal", "bare metal", "host", "dom0", "xen-dom0", "无", "物理机", "物理主机", "  None "}
	for _, s := range positives {
		if !IsPhysicalHostMarker(s) {
			t.Errorf("IsPhysicalHostMarker(%q) = false, want true", s)
		}
	}
	negatives := []string{"", "KVM", "Xen", "LXC", "VMware", "Hyper-V"}
	for _, s := range negatives {
		if IsPhysicalHostMarker(s) {
			t.Errorf("IsPhysicalHostMarker(%q) = true, want false", s)
		}
	}
}

func TestNormalizeVirtualizationLabel(t *testing.T) {
	cases := map[string]string{
		"":                      "",
		"none":                  "",
		"physical":              "",
		"物理机":                  "",
		"unknown-vendor":        "",
		"Dell Inc.":             "",
		"kvm":                   "KVM",
		"Proxmox":               "KVM",
		"xen-hvm":               "Xen",
		"lxc":                   "LXC",
		"LXC-libvirt":           "LXC",
		"lxd":                   "LXD",
		"openvz":                "OpenVZ",
		"vmware":                "VMware",
		"microsoft":             "Hyper-V",
		"hyper-v":               "Hyper-V",
		"oracle":                "VirtualBox",
		"vbox":                  "VirtualBox",
		"qemu":                  "QEMU",
		"parallels":             "Parallels",
		"bhyve":                 "bhyve",
		"docker":                "Docker",
		"podman":                "Podman",
		"wsl":                   "WSL",
		"wsl2":                  "WSL",
		"jail":                  "Jail",
		"apple virtualization":  "Apple Virtualization",
		"incus":                 "Incus",
		"firecracker":           "Firecracker",
		"cloud-hypervisor":      "Cloud Hypervisor",
		"acrn":                  "ACRN",
		"gvisor":                "gVisor",
		"runsc":                 "gVisor",
		"kata":                  "Kata",
		"containerd":            "containerd",
		"zone":                  "Zone",
		"vmm":                   "OpenBSD VMM",
		"nvmm":                  "NVMM",
		"azure":                 "Hyper-V",
		"pve":                   "KVM",
		"huawei cloud":          "KVM",
		"volcengine":            "KVM",
	}
	for input, want := range cases {
		if got := NormalizeVirtualizationLabel(input); got != want {
			t.Errorf("NormalizeVirtualizationLabel(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestDetectVirtualizationLinux(t *testing.T) {
	t.Run("bare metal Dell PowerEdge returns empty", func(t *testing.T) {
		root := t.TempDir()
		writeFakeFile(t, root, "sys/class/dmi/id/sys_vendor", "Dell Inc.\n")
		writeFakeFile(t, root, "sys/class/dmi/id/product_name", "PowerEdge R750\n")
		writeFakeFile(t, root, "sys/devices/system/clocksource/clocksource0/current_clocksource", "tsc\n")
		if got := detectVirtualizationLinux(root, &host.InfoStat{VirtualizationRole: "host", VirtualizationSystem: "kvm"}); got != "" {
			t.Fatalf("got %q, want empty", got)
		}
	})

	t.Run("Microsoft Surface physical laptop returns empty", func(t *testing.T) {
		root := t.TempDir()
		writeFakeFile(t, root, "sys/class/dmi/id/sys_vendor", "Microsoft Corporation\n")
		writeFakeFile(t, root, "sys/class/dmi/id/product_name", "Surface Pro 9\n")
		writeFakeFile(t, root, "sys/class/dmi/id/bios_vendor", "Microsoft Corporation\n")
		if got := detectVirtualizationLinux(root, nil); got != "" {
			t.Fatalf("got %q, want empty for physical Surface", got)
		}
	})

	t.Run("Xen Dom0 physical host returns empty", func(t *testing.T) {
		root := t.TempDir()
		writeFakeFile(t, root, "sys/hypervisor/type", "xen\n")
		writeFakeFile(t, root, "proc/xen/capabilities", "control_d\n")
		if got := detectVirtualizationLinux(root, nil); got != "" {
			t.Fatalf("got %q, want empty for Xen Dom0", got)
		}
	})

	t.Run("Xen DomU guest returns Xen", func(t *testing.T) {
		root := t.TempDir()
		writeFakeFile(t, root, "sys/hypervisor/type", "xen\n")
		writeFakeFile(t, root, "proc/xen/capabilities", "\n")
		if got := detectVirtualizationLinux(root, nil); got != "Xen" {
			t.Fatalf("got %q, want Xen", got)
		}
	})

	t.Run("QEMU with kvm-clock returns KVM", func(t *testing.T) {
		root := t.TempDir()
		writeFakeFile(t, root, "sys/class/dmi/id/sys_vendor", "QEMU\n")
		writeFakeFile(t, root, "sys/class/dmi/id/product_name", "Standard PC (i440FX + PIIX, 1996)\n")
		writeFakeFile(t, root, "sys/devices/system/clocksource/clocksource0/current_clocksource", "kvm-clock\n")
		if got := detectVirtualizationLinux(root, nil); got != "KVM" {
			t.Fatalf("got %q, want KVM", got)
		}
	})

	t.Run("pure QEMU without kvm-clock returns QEMU", func(t *testing.T) {
		root := t.TempDir()
		writeFakeFile(t, root, "sys/class/dmi/id/sys_vendor", "QEMU\n")
		writeFakeFile(t, root, "sys/class/dmi/id/product_name", "Standard PC (Q35 + ICH9, 2009)\n")
		writeFakeFile(t, root, "sys/devices/system/clocksource/clocksource0/current_clocksource", "tsc\n")
		if got := detectVirtualizationLinux(root, nil); got != "QEMU" {
			t.Fatalf("got %q, want QEMU", got)
		}
	})

	t.Run("LXC container via proc 1 environ", func(t *testing.T) {
		root := t.TempDir()
		writeFakeFile(t, root, "proc/1/environ", "PATH=/usr/bin\x00container=lxc\x00HOME=/root\x00")
		if got := detectVirtualizationLinux(root, nil); got != "LXC" {
			t.Fatalf("got %q, want LXC", got)
		}
	})

	t.Run("OpenVZ container via proc/vz without proc/bc", func(t *testing.T) {
		root := t.TempDir()
		if err := os.MkdirAll(filepath.Join(root, "proc", "vz"), 0o755); err != nil {
			t.Fatal(err)
		}
		if got := detectVirtualizationLinux(root, nil); got != "OpenVZ" {
			t.Fatalf("got %q, want OpenVZ", got)
		}
	})

	t.Run("VMware guest via DMI", func(t *testing.T) {
		root := t.TempDir()
		writeFakeFile(t, root, "sys/class/dmi/id/sys_vendor", "VMware, Inc.\n")
		writeFakeFile(t, root, "sys/class/dmi/id/product_name", "VMware Virtual Platform\n")
		if got := detectVirtualizationLinux(root, nil); got != "VMware" {
			t.Fatalf("got %q, want VMware", got)
		}
	})

	t.Run("Hyper-V guest via DMI", func(t *testing.T) {
		root := t.TempDir()
		writeFakeFile(t, root, "sys/class/dmi/id/sys_vendor", "Microsoft Corporation\n")
		writeFakeFile(t, root, "sys/class/dmi/id/product_name", "Virtual Machine\n")
		if got := detectVirtualizationLinux(root, nil); got != "Hyper-V" {
			t.Fatalf("got %q, want Hyper-V", got)
		}
	})

	t.Run("Hyper-V Gen2 UEFI guest via bios_version and board_name", func(t *testing.T) {
		root := t.TempDir()
		writeFakeFile(t, root, "sys/class/dmi/id/sys_vendor", "Custom Vendor\n")
		writeFakeFile(t, root, "sys/class/dmi/id/product_name", "Custom VM\n")
		writeFakeFile(t, root, "sys/class/dmi/id/bios_version", "Hyper-V UEFI Release v4.1\n")
		if got := detectVirtualizationLinux(root, nil); got != "Hyper-V" {
			t.Fatalf("got %q, want Hyper-V", got)
		}
	})

	t.Run("Azure Hyper-V guest via chassis_asset_tag", func(t *testing.T) {
		root := t.TempDir()
		writeFakeFile(t, root, "sys/class/dmi/id/chassis_asset_tag", "7783-7084-3265-9085-8269-3286-77\n")
		if got := detectVirtualizationLinux(root, nil); got != "Hyper-V" {
			t.Fatalf("got %q, want Hyper-V", got)
		}
	})

	t.Run("Linux Hyper-V guest via VMBus sysfs devices", func(t *testing.T) {
		root := t.TempDir()
		if err := os.MkdirAll(filepath.Join(root, "sys/bus/vmbus/devices/00000000-0001-8899-0000-000000000000"), 0o755); err != nil {
			t.Fatal(err)
		}
		if got := detectVirtualizationLinux(root, nil); got != "Hyper-V" {
			t.Fatalf("got %q, want Hyper-V", got)
		}
	})

	t.Run("Incus container via systemd container file", func(t *testing.T) {
		root := t.TempDir()
		writeFakeFile(t, root, "run/systemd/container", "incus\n")
		if got := detectVirtualizationLinux(root, nil); got != "Incus" {
			t.Fatalf("got %q, want Incus", got)
		}
	})

	t.Run("gVisor sandbox via /proc/version", func(t *testing.T) {
		root := t.TempDir()
		writeFakeFile(t, root, "proc/version", "Linux version 4.4.0 (gVisor) #1 SMP\n")
		if got := detectVirtualizationLinux(root, nil); got != "gVisor" {
			t.Fatalf("got %q, want gVisor", got)
		}
	})

	t.Run("Firecracker microVM via DMI", func(t *testing.T) {
		root := t.TempDir()
		writeFakeFile(t, root, "sys/class/dmi/id/product_name", "Firecracker\n")
		if got := detectVirtualizationLinux(root, nil); got != "Firecracker" {
			t.Fatalf("got %q, want Firecracker", got)
		}
	})

	t.Run("Custom-SMBIOS KVM VPS via VirtIO PCI vendor", func(t *testing.T) {
		root := t.TempDir()
		writeFakeFile(t, root, "sys/class/dmi/id/sys_vendor", "CustomVPS\n")
		writeFakeFile(t, root, "sys/class/dmi/id/product_name", "Cloud Server\n")
		writeFakeFile(t, root, "sys/bus/pci/devices/0000:00:03.0/vendor", "0x1af4\n")
		if got := detectVirtualizationLinux(root, nil); got != "KVM" {
			t.Fatalf("got %q, want KVM", got)
		}
	})

	t.Run("Docker agent with hostRoot pointing at bare-metal host ignores container hostInfo", func(t *testing.T) {
		root := t.TempDir()
		writeFakeFile(t, root, "sys/class/dmi/id/sys_vendor", "Supermicro\n")
		writeFakeFile(t, root, "sys/class/dmi/id/product_name", "X12DPi-N6\n")
		containerHostInfo := &host.InfoStat{
			VirtualizationRole:   "guest",
			VirtualizationSystem: "docker",
		}
		if got := detectVirtualizationLinux(root, containerHostInfo); got != "" {
			t.Fatalf("got %q, want empty when hostRoot points at bare-metal host", got)
		}
	})
}

func TestClassifyWindowsVirtualization(t *testing.T) {
	t.Run("Hyper-V guest KVP returns Hyper-V", func(t *testing.T) {
		got := classifyWindowsVirtualization(windowsVirtProbe{HyperVGuestKVP: true})
		if got != "Hyper-V" {
			t.Fatalf("got %q, want Hyper-V", got)
		}
	})

	t.Run("Hyper-V Gen2 UEFI BIOSVersion returns Hyper-V", func(t *testing.T) {
		got := classifyWindowsVirtualization(windowsVirtProbe{
			DMI: dmiSnapshot{
				SysVendor:   "Microsoft Corporation",
				BIOSVendor:  "Microsoft Corporation",
				BIOSVersion: "Hyper-V UEFI Release v4.1",
				BoardName:   "Virtual Machine",
			},
		})
		if got != "Hyper-V" {
			t.Fatalf("got %q, want Hyper-V", got)
		}
	})

	t.Run("Hyper-V Gen1 VRTUAL BIOS returns Hyper-V", func(t *testing.T) {
		got := classifyWindowsVirtualization(windowsVirtProbe{
			DMI: dmiSnapshot{
				BIOSVendor:  "American Megatrends Inc.",
				BIOSVersion: "VRTUAL - 5001223",
			},
		})
		if got != "Hyper-V" {
			t.Fatalf("got %q, want Hyper-V", got)
		}
	})

	t.Run("Physical Microsoft Surface returns empty", func(t *testing.T) {
		got := classifyWindowsVirtualization(windowsVirtProbe{
			DMI: dmiSnapshot{
				SysVendor:   "Microsoft Corporation",
				ProductName: "Surface Pro 9",
				BIOSVendor:  "Microsoft Corporation",
				BIOSVersion: "12.200.143",
				BoardName:   "Surface Pro 9",
			},
		})
		if got != "" {
			t.Fatalf("got %q, want empty for physical Surface", got)
		}
	})

	t.Run("Custom SMBIOS Windows VPS detected via PCI VEN IDs", func(t *testing.T) {
		cases := []struct {
			ids  []string
			want string
		}{
			{[]string{"VEN_8086&DEV_1237", "VEN_1AF4&DEV_1000"}, "KVM"},
			{[]string{"VEN_15AD&DEV_0405"}, "VMware"},
			{[]string{"VEN_80EE&DEV_CAFE"}, "VirtualBox"},
			{[]string{"VEN_5853&DEV_0001"}, "Xen"},
			{[]string{"VEN_1AB8&DEV_4000"}, "Parallels"},
		}
		for _, tc := range cases {
			got := classifyWindowsVirtualization(windowsVirtProbe{
				DMI:          dmiSnapshot{SysVendor: "CustomHost", ProductName: "Server"},
				PCIDeviceIDs: tc.ids,
			})
			if got != tc.want {
				t.Errorf("PCI %v -> got %q, want %q", tc.ids, got, tc.want)
			}
		}
	})
}
