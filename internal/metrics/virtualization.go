package metrics

import (
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"cyber_monitor/internal/cmdutil"

	"github.com/shirou/gopsutil/v4/host"
)

const virtCmdTimeout = 1500 * time.Millisecond

// IsPhysicalHostMarker reports whether raw represents an explicit "physical / bare-metal / none"
// value that should hide virtualization on the public status page.
func IsPhysicalHostMarker(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "none", "physical", "baremetal", "bare-metal", "bare metal", "host", "dom0", "xen-dom0", "无", "物理机", "物理主机":
		return true
	default:
		return false
	}
}

// NormalizeVirtualizationLabel maps known hypervisor / container identifiers to canonical display labels.
// Returns "" for empty strings, physical host markers, or unrecognized strings.
func NormalizeVirtualizationLabel(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || IsPhysicalHostMarker(trimmed) {
		return ""
	}
	lower := strings.ToLower(trimmed)
	switch lower {
	case "kvm", "kvm-clock", "proxmox", "ovirt", "rhev", "openstack", "nutanix", "ahv",
		"google", "gce", "google compute engine", "amazon", "amazon ec2",
		"alibaba", "alibaba cloud", "aliyun", "tencent", "tencent cloud",
		"digitalocean", "vultr", "linode", "akamai", "hetzner":
		return "KVM"
	case "xen", "xen-hvm", "xen-pv", "xen-domu", "xenhvm", "hvm domu":
		return "Xen"
	case "lxc", "lxc-libvirt":
		return "LXC"
	case "lxd":
		return "LXD"
	case "openvz", "vz", "virtuozzo":
		return "OpenVZ"
	case "vmware", "esxi", "vsphere":
		return "VMware"
	case "microsoft", "hyperv", "hyper-v", "hv", "virtualpc":
		return "Hyper-V"
	case "oracle", "vbox", "virtualbox", "innotek":
		return "VirtualBox"
	case "qemu", "bochs", "tcg":
		return "QEMU"
	case "parallels":
		return "Parallels"
	case "bhyve":
		return "bhyve"
	case "docker":
		return "Docker"
	case "podman", "containerenv":
		return "Podman"
	case "kubepods", "kubernetes":
		return "Kubernetes"
	case "systemd-nspawn", "nspawn":
		return "systemd-nspawn"
	case "wsl":
		return "WSL"
	case "jail", "freebsd-jail":
		return "Jail"
	case "apple", "apple virtualization", "virtualmac", "vz-macos":
		return "Apple Virtualization"
	case "uml":
		return "UML"
	case "zvm", "z/vm":
		return "z/VM"
	case "powervm", "pseries":
		return "PowerVM"
	default:
		return ""
	}
}

func detectVirtualization(hostRoot string, hostInfo *host.InfoStat) string {
	switch runtime.GOOS {
	case "linux":
		return detectVirtualizationLinux(hostRoot, hostInfo)
	case "darwin":
		return detectVirtualizationDarwin()
	case "windows":
		return detectVirtualizationWindows(hostInfo)
	case "freebsd":
		return detectVirtualizationFreeBSD()
	default:
		if hostInfo != nil && strings.EqualFold(strings.TrimSpace(hostInfo.VirtualizationRole), "guest") {
			return NormalizeVirtualizationLabel(hostInfo.VirtualizationSystem)
		}
		return ""
	}
}

func detectVirtualizationLinux(hostRoot string, hostInfo *host.InfoStat) string {
	root := strings.TrimSpace(hostRoot)
	hasHostRoot := root != ""
	if !hasHostRoot {
		root = "/"
	}

	// 1. OS-level container virtualization under root.
	if virt := detectLinuxContainer(root); virt != "" {
		return virt
	}

	// 2. Xen guest vs Dom0 check.
	xenCaps := strings.ToLower(readSmallTextFile(filepath.Join(root, "proc", "xen", "capabilities"), 4096))
	if strings.Contains(xenCaps, "control_d") {
		return ""
	}
	if strings.EqualFold(strings.TrimSpace(readSmallTextFile(filepath.Join(root, "sys", "hypervisor", "type"), 256)), "xen") {
		return "Xen"
	}

	// 3. DMI / SMBIOS + clocksource inspection.
	productName := readLinuxDMIField(root, "product_name")
	sysVendor := readLinuxDMIField(root, "sys_vendor")
	boardVendor := readLinuxDMIField(root, "board_vendor")
	biosVendor := readLinuxDMIField(root, "bios_vendor")
	chassisVendor := readLinuxDMIField(root, "chassis_vendor")
	clocksource := strings.ToLower(
		readSmallTextFile(filepath.Join(root, "sys", "devices", "system", "clocksource", "clocksource0", "current_clocksource"), 512) + " " +
			readSmallTextFile(filepath.Join(root, "sys", "devices", "system", "clocksource", "clocksource0", "available_clocksource"), 1024),
	)
	if virt := classifyDMIAndClocksource(productName, sysVendor, boardVendor, biosVendor, chassisVendor, clocksource); virt != "" {
		return virt
	}

	// 4. ARM64 / Device-Tree hypervisor node.
	if dt := strings.ToLower(readSmallTextFile(filepath.Join(root, "proc", "device-tree", "hypervisor", "compatible"), 4096)); dt != "" {
		switch {
		case strings.Contains(dt, "kvm"):
			return "KVM"
		case strings.Contains(dt, "xen"):
			return "Xen"
		case strings.Contains(dt, "vmware"):
			return "VMware"
		case strings.Contains(dt, "microsoft,hyperv") || strings.Contains(dt, "hyperv"):
			return "Hyper-V"
		}
	}

	// 5. Clocksource fallback.
	switch {
	case strings.Contains(clocksource, "kvm-clock"):
		return "KVM"
	case strings.Contains(clocksource, "hyperv_clocksource"):
		return "Hyper-V"
	case strings.Contains(clocksource, "xen"):
		return "Xen"
	}

	// 6. Native-only fallbacks (never run inside -host-root container so container markers cannot leak onto host).
	if !hasHostRoot {
		if bin, err := exec.LookPath("systemd-detect-virt"); err == nil && bin != "" {
			out, _ := runQuickCommand(virtCmdTimeout, bin)
			trimmed := strings.TrimSpace(out)
			if trimmed != "" {
				if IsPhysicalHostMarker(trimmed) {
					return ""
				}
				if label := NormalizeVirtualizationLabel(trimmed); label != "" {
					return label
				}
			}
		}
		if hostInfo != nil && strings.EqualFold(strings.TrimSpace(hostInfo.VirtualizationRole), "guest") {
			return NormalizeVirtualizationLabel(hostInfo.VirtualizationSystem)
		}
	}

	return ""
}

func detectLinuxContainer(root string) string {
	// Check PID 1 environ for container=<val>.
	if envBytes := readSmallBytes(filepath.Join(root, "proc", "1", "environ"), 16384); len(envBytes) > 0 {
		for _, entry := range strings.Split(string(envBytes), "\x00") {
			if strings.HasPrefix(entry, "container=") {
				val := strings.TrimPrefix(entry, "container=")
				if label := NormalizeVirtualizationLabel(val); label != "" {
					return label
				}
			}
		}
	}

	// OpenVZ: /proc/vz exists without /proc/bc.
	if pathExists(filepath.Join(root, "proc", "vz")) && !pathExists(filepath.Join(root, "proc", "bc")) {
		return "OpenVZ"
	}

	// WSL: kernel osrelease or /proc/version mentions microsoft/wsl.
	osRelease := strings.ToLower(readSmallTextFile(filepath.Join(root, "proc", "sys", "kernel", "osrelease"), 512))
	procVersion := strings.ToLower(readSmallTextFile(filepath.Join(root, "proc", "version"), 1024))
	if strings.Contains(osRelease, "microsoft") || strings.Contains(osRelease, "wsl") ||
		strings.Contains(procVersion, "microsoft") || strings.Contains(procVersion, "wsl") {
		return "WSL"
	}

	// systemd container marker.
	if sc := strings.TrimSpace(readSmallTextFile(filepath.Join(root, "run", "systemd", "container"), 256)); sc != "" {
		if label := NormalizeVirtualizationLabel(sc); label != "" {
			return label
		}
	}

	// Docker / Podman marker files.
	if pathExists(filepath.Join(root, ".dockerenv")) {
		return "Docker"
	}
	if pathExists(filepath.Join(root, "run", ".containerenv")) {
		return "Podman"
	}

	// PID 1 cgroup patterns.
	if cgroup := strings.ToLower(readSmallTextFile(filepath.Join(root, "proc", "1", "cgroup"), 16384)); cgroup != "" {
		switch {
		case strings.Contains(cgroup, "lxc.payload") || strings.Contains(cgroup, "/lxc/"):
			return "LXC"
		case strings.Contains(cgroup, "/lxd/"):
			return "LXD"
		case strings.Contains(cgroup, "/kubepods"):
			return "Kubernetes"
		case strings.Contains(cgroup, "/libpod-"):
			return "Podman"
		case strings.Contains(cgroup, "/docker/") || strings.Contains(cgroup, "/docker-"):
			return "Docker"
		}
	}

	return ""
}

func readLinuxDMIField(root, field string) string {
	if v := strings.TrimSpace(readSmallTextFile(filepath.Join(root, "sys", "class", "dmi", "id", field), 512)); v != "" {
		return v
	}
	return strings.TrimSpace(readSmallTextFile(filepath.Join(root, "sys", "devices", "virtual", "dmi", "id", field), 512))
}

func classifyDMIAndClocksource(productName, sysVendor, boardVendor, biosVendor, chassisVendor, clocksource string) string {
	prodLower := strings.ToLower(strings.TrimSpace(productName))
	biosLower := strings.ToLower(strings.TrimSpace(biosVendor))
	combined := strings.ToLower(strings.Join([]string{productName, sysVendor, boardVendor, biosVendor, chassisVendor}, " "))
	if strings.TrimSpace(combined) == "" {
		return ""
	}

	switch {
	case strings.Contains(combined, "vmware"):
		return "VMware"
	case strings.Contains(combined, "virtualbox") || strings.Contains(combined, "innotek"):
		return "VirtualBox"
	case strings.Contains(combined, "parallels"):
		return "Parallels"
	case strings.Contains(combined, "bhyve"):
		return "bhyve"
	case strings.Contains(combined, "hvm domu") || containsWord(combined, "xen"):
		return "Xen"
	case strings.Contains(combined, "microsoft corporation") &&
		(strings.Contains(prodLower, "virtual machine") || strings.Contains(biosLower, "hyper-v")):
		return "Hyper-V"
	case strings.Contains(combined, "apple") &&
		(strings.Contains(prodLower, "virtual") || strings.Contains(prodLower, "virtualmac")):
		return "Apple Virtualization"
	case strings.Contains(combined, "kvm") ||
		strings.Contains(combined, "ovirt") ||
		strings.Contains(combined, "rhev") ||
		strings.Contains(combined, "proxmox") ||
		strings.Contains(combined, "openstack") ||
		strings.Contains(combined, "nutanix") ||
		strings.Contains(combined, "google compute engine") ||
		strings.Contains(combined, "alibaba cloud") ||
		strings.Contains(combined, "tencent cloud") ||
		strings.Contains(combined, "digitalocean") ||
		strings.Contains(combined, "vultr") ||
		strings.Contains(combined, "linode"):
		return "KVM"
	case strings.Contains(combined, "amazon ec2"):
		if strings.Contains(biosLower, "xen") || strings.Contains(clocksource, "xen") {
			return "Xen"
		}
		return "KVM"
	case strings.Contains(combined, "qemu") ||
		strings.Contains(combined, "bochs") ||
		strings.Contains(prodLower, "standard pc ("):
		if strings.Contains(clocksource, "kvm") {
			return "KVM"
		}
		return "QEMU"
	default:
		return ""
	}
}

func containsWord(text, word string) bool {
	if text == "" || word == "" {
		return false
	}
	for _, token := range strings.FieldsFunc(text, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < '0' || r > '9')
	}) {
		if token == word {
			return true
		}
	}
	return false
}

func detectVirtualizationDarwin() string {
	out, err := runQuickCommand(virtCmdTimeout, "sysctl", "-n", "kern.hv_vmm_present")
	if err != nil || strings.TrimSpace(out) != "1" {
		return ""
	}
	ioregOut, _ := runQuickCommand(virtCmdTimeout, "ioreg", "-rd1", "-c", "IOPlatformExpertDevice")
	lower := strings.ToLower(ioregOut)
	switch {
	case strings.Contains(lower, "vmware"):
		return "VMware"
	case strings.Contains(lower, "parallels"):
		return "Parallels"
	case strings.Contains(lower, "virtualbox"):
		return "VirtualBox"
	case strings.Contains(lower, "qemu"):
		return "QEMU"
	default:
		return "Apple Virtualization"
	}
}

func detectVirtualizationWindows(hostInfo *host.InfoStat) string {
	out, err := runQuickCommand(virtCmdTimeout, "reg", "query", `HKLM\HARDWARE\DESCRIPTION\System\BIOS`)
	if err == nil && strings.TrimSpace(out) != "" {
		var manufacturer, product, biosVendor string
		for _, line := range strings.Split(out, "\n") {
			fields := strings.Fields(line)
			if len(fields) < 3 {
				continue
			}
			key := strings.ToLower(fields[0])
			val := strings.Join(fields[2:], " ")
			switch key {
			case "systemmanufacturer":
				manufacturer = val
			case "systemproductname":
				product = val
			case "biosvendor":
				biosVendor = val
			}
		}
		if virt := classifyWindowsBIOS(product, manufacturer, biosVendor); virt != "" {
			return virt
		}
	}
	if hostInfo != nil && strings.EqualFold(strings.TrimSpace(hostInfo.VirtualizationRole), "guest") {
		return NormalizeVirtualizationLabel(hostInfo.VirtualizationSystem)
	}
	return ""
}

func classifyWindowsBIOS(product, manufacturer, biosVendor string) string {
	if virt := classifyDMIAndClocksource(product, manufacturer, "", biosVendor, "", ""); virt != "" {
		// On Windows VMs hosted on Proxmox / libvirt / cloud KVM, QEMU/Red Hat BIOS strings indicate KVM.
		if virt == "QEMU" {
			combined := strings.ToLower(manufacturer + " " + product + " " + biosVendor)
			if strings.Contains(combined, "red hat") || strings.Contains(combined, "seabios") || strings.Contains(combined, "edk ii") {
				return "KVM"
			}
		}
		return virt
	}
	combined := strings.ToLower(manufacturer + " " + product + " " + biosVendor)
	if strings.Contains(combined, "red hat") {
		return "KVM"
	}
	return ""
}

func detectVirtualizationFreeBSD() string {
	if jailed, err := runQuickCommand(virtCmdTimeout, "sysctl", "-n", "security.jail.jailed"); err == nil && strings.TrimSpace(jailed) == "1" {
		return "Jail"
	}
	if guest, err := runQuickCommand(virtCmdTimeout, "sysctl", "-n", "kern.vm_guest"); err == nil {
		return NormalizeVirtualizationLabel(guest)
	}
	return ""
}

func runQuickCommand(timeout time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmdutil.HideWindow(cmd)
	out, err := cmd.Output()
	return string(out), err
}

func readSmallBytes(path string, maxBytes int64) []byte {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes))
	if err != nil {
		return nil
	}
	return data
}

func readSmallTextFile(path string, maxBytes int64) string {
	return string(readSmallBytes(path, maxBytes))
}

func pathExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
