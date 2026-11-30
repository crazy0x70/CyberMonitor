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
		"jail":                  "Jail",
		"apple virtualization":  "Apple Virtualization",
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
