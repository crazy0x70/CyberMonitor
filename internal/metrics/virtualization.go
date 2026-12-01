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

const azureHyperVChassisAssetTag = "7783-7084-3265-9085-8269-3286-77"

type dmiSnapshot struct {
	ProductName     string
	ProductFamily   string
	SysVendor       string
	BoardVendor     string
	BoardName       string
	BIOSVendor      string
	BIOSVersion     string
	ChassisVendor   string
	ChassisAssetTag string
	Clocksource     string
}

type windowsVirtProbe struct {
	HyperVGuestKVP    bool
	HyperVGenCounter  bool
	DMI               dmiSnapshot
	PCIDeviceIDs      []string
}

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
	case "kvm", "kvm-clock", "proxmox", "pve", "ovirt", "rhev", "openstack", "nutanix", "ahv",
		"google", "gce", "google compute engine", "amazon", "amazon ec2",
		"alibaba", "alibaba cloud", "aliyun", "tencent", "tencent cloud",
		"huawei", "huawei cloud", "volcengine", "bytedance", "ucloud", "baidu cloud", "oracle cloud",
		"digitalocean", "vultr", "linode", "akamai", "hetzner", "ovh", "scaleway", "upcloud", "contabo":
		return "KVM"
	case "xen", "xen-hvm", "xen-pv", "xen-domu", "xenhvm", "hvm domu", "xenserver", "xcp-ng":
		return "Xen"
	case "lxc", "lxc-libvirt":
		return "LXC"
	case "lxd":
		return "LXD"
	case "incus":
		return "Incus"
	case "openvz", "vz", "virtuozzo":
		return "OpenVZ"
	case "vmware", "esxi", "vsphere", "vmware workstation", "vmware fusion":
		return "VMware"
	case "microsoft", "hyperv", "hyper-v", "hv", "virtualpc", "azure", "microsoft azure":
		return "Hyper-V"
	case "oracle", "vbox", "virtualbox", "innotek":
		return "VirtualBox"
	case "qemu", "bochs", "tcg":
		return "QEMU"
	case "parallels", "prl_hyperv":
		return "Parallels"
	case "bhyve":
		return "bhyve"
	case "docker":
		return "Docker"
	case "podman", "containerenv":
		return "Podman"
	case "kubepods", "kubernetes":
		return "Kubernetes"
	case "containerd":
		return "containerd"
	case "systemd-nspawn", "nspawn":
		return "systemd-nspawn"
	case "wsl", "wsl2":
		return "WSL"
	case "jail", "freebsd-jail":
		return "Jail"
	case "zone", "solaris-zone", "smartos-zone":
		return "Zone"
	case "apple", "apple virtualization", "virtualmac", "vz-macos", "utm", "tart":
		return "Apple Virtualization"
	case "firecracker":
		return "Firecracker"
	case "cloud-hypervisor", "cloud hypervisor":
		return "Cloud Hypervisor"
	case "acrn":
		return "ACRN"
	case "vmm", "openbsd vmm":
		return "OpenBSD VMM"
	case "nvmm":
		return "NVMM"
	case "gvisor", "runsc":
		return "gVisor"
	case "kata", "kata-containers":
		return "Kata"
	case "uml":
		return "UML"
	case "zvm", "z/vm":
		return "z/VM"
	case "powervm", "pseries", "ibm powervm":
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
	clocksource := strings.ToLower(
		readSmallTextFile(filepath.Join(root, "sys", "devices", "system", "clocksource", "clocksource0", "current_clocksource"), 512) + " " +
			readSmallTextFile(filepath.Join(root, "sys", "devices", "system", "clocksource", "clocksource0", "available_clocksource"), 1024),
	)
	snap := dmiSnapshot{
		ProductName:     readLinuxDMIField(root, "product_name"),
		ProductFamily:   readLinuxDMIField(root, "product_family"),
		SysVendor:       readLinuxDMIField(root, "sys_vendor"),
		BoardVendor:     readLinuxDMIField(root, "board_vendor"),
		BoardName:       readLinuxDMIField(root, "board_name"),
		BIOSVendor:      readLinuxDMIField(root, "bios_vendor"),
		BIOSVersion:     readLinuxDMIField(root, "bios_version"),
		ChassisVendor:   readLinuxDMIField(root, "chassis_vendor"),
		ChassisAssetTag: readLinuxDMIField(root, "chassis_asset_tag"),
		Clocksource:     clocksource,
	}
	if virt := classifyDMIInfo(snap); virt != "" {
		// ARM64 KVM guests typically use arch_sys_counter instead of x86 kvm-clock,
		// so DMI may look like generic QEMU while device-tree explicitly reports linux,kvm.
		if virt == "QEMU" {
			if dt := strings.ToLower(readSmallTextFile(filepath.Join(root, "proc", "device-tree", "hypervisor", "compatible"), 4096)); strings.Contains(dt, "kvm") {
				return "KVM"
			}
		}
		return virt
	}

	// 4. Hyper-V VMBus sysfs check (Linux is never a Hyper-V Root Partition).
	if hasNonEmptyDir(filepath.Join(root, "sys", "bus", "vmbus", "devices")) {
		return "Hyper-V"
	}

	// 5. ARM64 / Device-Tree hypervisor node.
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
		case strings.Contains(dt, "apple"):
			return "Apple Virtualization"
		}
	}

	// 6. Clocksource fallback.
	switch {
	case strings.Contains(clocksource, "kvm-clock"):
		return "KVM"
	case strings.Contains(clocksource, "hyperv_clocksource"):
		return "Hyper-V"
	case strings.Contains(clocksource, "xen"):
		return "Xen"
	}

	// 7. PCI hypervisor vendor fallback (covers VPS providers that overwrite SMBIOS strings).
	if virt := detectLinuxPCIVirtualization(root); virt != "" {
		return virt
	}

	// 8. IBM PowerVM / z/VM / UML fallbacks via /proc/cpuinfo & /proc/sysinfo.
	if cpuinfo := strings.ToLower(readSmallTextFile(filepath.Join(root, "proc", "cpuinfo"), 16384)); cpuinfo != "" {
		switch {
		case strings.Contains(cpuinfo, "powervm") || strings.Contains(cpuinfo, "ibm pseries"):
			return "PowerVM"
		case strings.Contains(cpuinfo, "ibm/s390"):
			if sysinfo := strings.ToLower(readSmallTextFile(filepath.Join(root, "proc", "sysinfo"), 8192)); strings.Contains(sysinfo, "z/vm") {
				return "z/VM"
			}
		case strings.Contains(cpuinfo, "user mode linux"):
			return "UML"
		}
	}

	// 9. Native-only fallbacks (never run inside -host-root container so container markers cannot leak onto host).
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

func detectLinuxPCIVirtualization(root string) string {
	pciDir := filepath.Join(root, "sys", "bus", "pci", "devices")
	entries, err := os.ReadDir(pciDir)
	if err != nil || len(entries) == 0 {
		return ""
	}
	vendors := make([]string, 0, len(entries))
	for _, entry := range entries {
		v := strings.TrimSpace(readSmallTextFile(filepath.Join(pciDir, entry.Name(), "vendor"), 64))
		if v != "" {
			vendors = append(vendors, v)
		}
	}
	return classifyPCIVendorIDs(vendors)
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

	// WSL & gVisor: inspect kernel osrelease and /proc/version.
	osRelease := strings.ToLower(readSmallTextFile(filepath.Join(root, "proc", "sys", "kernel", "osrelease"), 512))
	procVersion := strings.ToLower(readSmallTextFile(filepath.Join(root, "proc", "version"), 1024))
	if strings.Contains(procVersion, "gvisor") || strings.Contains(osRelease, "gvisor") {
		return "gVisor"
	}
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
		case strings.Contains(cgroup, "incus.payload") || strings.Contains(cgroup, "/incus/"):
			return "Incus"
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
		case strings.Contains(cgroup, "/containerd/"):
			return "containerd"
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
	return classifyDMIInfo(dmiSnapshot{
		ProductName:   productName,
		SysVendor:     sysVendor,
		BoardVendor:   boardVendor,
		BIOSVendor:    biosVendor,
		ChassisVendor: chassisVendor,
		Clocksource:   clocksource,
	})
}

func classifyDMIInfo(snap dmiSnapshot) string {
	assetTag := strings.TrimSpace(snap.ChassisAssetTag)
	if assetTag == azureHyperVChassisAssetTag {
		return "Hyper-V"
	}

	prodLower := strings.ToLower(strings.TrimSpace(snap.ProductName))
	familyLower := strings.ToLower(strings.TrimSpace(snap.ProductFamily))
	boardNameLower := strings.ToLower(strings.TrimSpace(snap.BoardName))
	biosLower := strings.ToLower(strings.TrimSpace(snap.BIOSVendor + " " + snap.BIOSVersion))
	clockLower := strings.ToLower(strings.TrimSpace(snap.Clocksource))
	combined := strings.ToLower(strings.Join([]string{
		snap.ProductName,
		snap.ProductFamily,
		snap.SysVendor,
		snap.BoardVendor,
		snap.BoardName,
		snap.BIOSVendor,
		snap.BIOSVersion,
		snap.ChassisVendor,
		snap.ChassisAssetTag,
	}, " "))
	if strings.TrimSpace(combined) == "" {
		return ""
	}

	switch {
	case strings.Contains(combined, "firecracker"):
		return "Firecracker"
	case strings.Contains(combined, "cloud-hypervisor") || strings.Contains(combined, "cloud hypervisor"):
		return "Cloud Hypervisor"
	case containsWord(combined, "acrn"):
		return "ACRN"
	case strings.Contains(combined, "kata"):
		return "Kata"
	case strings.Contains(combined, "vmware"):
		return "VMware"
	case strings.Contains(combined, "virtualbox") || strings.Contains(combined, "innotek"):
		return "VirtualBox"
	case strings.Contains(combined, "parallels"):
		return "Parallels"
	case strings.Contains(combined, "bhyve"):
		return "bhyve"
	case strings.Contains(combined, "openbsd") && containsWord(combined, "vmm"):
		return "OpenBSD VMM"
	case strings.Contains(combined, "hvm domu") || containsWord(combined, "xen"):
		return "Xen"
	case strings.Contains(biosLower, "hyper-v") || strings.Contains(biosLower, "vrtual"):
		return "Hyper-V"
	case strings.Contains(combined, "microsoft") &&
		(strings.Contains(prodLower, "virtual machine") ||
			strings.Contains(familyLower, "virtual machine") ||
			strings.Contains(boardNameLower, "virtual machine")):
		return "Hyper-V"
	case strings.Contains(combined, "apple") &&
		(strings.Contains(prodLower, "virtual") || strings.Contains(prodLower, "virtualmac") || strings.Contains(combined, "utm")):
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
		strings.Contains(combined, "huawei cloud") ||
		strings.Contains(combined, "volcengine") ||
		strings.Contains(combined, "ucloud") ||
		strings.Contains(combined, "oraclecloud") ||
		strings.Contains(combined, "digitalocean") ||
		strings.Contains(combined, "vultr") ||
		strings.Contains(combined, "linode") ||
		strings.Contains(combined, "hetzner") ||
		strings.Contains(combined, "ovh") ||
		strings.Contains(combined, "scaleway") ||
		strings.Contains(combined, "upcloud") ||
		strings.Contains(combined, "contabo"):
		return "KVM"
	case strings.Contains(combined, "amazon ec2"):
		if strings.Contains(biosLower, "xen") || strings.Contains(clockLower, "xen") {
			return "Xen"
		}
		return "KVM"
	case strings.Contains(combined, "qemu") ||
		strings.Contains(combined, "bochs") ||
		strings.Contains(prodLower, "standard pc ("):
		if strings.Contains(clockLower, "kvm") {
			return "KVM"
		}
		return "QEMU"
	default:
		return ""
	}
}

func classifyPCIVendorIDs(vendors []string) string {
	hasKVM := false
	for _, raw := range vendors {
		v := strings.ToLower(strings.TrimSpace(raw))
		switch v {
		case "0x15ad", "15ad":
			return "VMware"
		case "0x80ee", "80ee":
			return "VirtualBox"
		case "0x1ab8", "1ab8":
			return "Parallels"
		case "0x5853", "5853":
			return "Xen"
		case "0x1af4", "1af4", "0x1b36", "1b36", "0x1d0f", "1d0f":
			hasKVM = true
		}
	}
	if hasKVM {
		return "KVM"
	}
	return ""
}

func classifyPCIDeviceIDs(deviceIDs []string) string {
	hasKVM := false
	for _, raw := range deviceIDs {
		upper := strings.ToUpper(strings.TrimSpace(raw))
		switch {
		case strings.Contains(upper, "VEN_15AD"):
			return "VMware"
		case strings.Contains(upper, "VEN_80EE"):
			return "VirtualBox"
		case strings.Contains(upper, "VEN_1AB8"):
			return "Parallels"
		case strings.Contains(upper, "VEN_5853"):
			return "Xen"
		case strings.Contains(upper, "VEN_1AF4") || strings.Contains(upper, "VEN_1B36") || strings.Contains(upper, "VEN_1D0F"):
			hasKVM = true
		}
	}
	if hasKVM {
		return "KVM"
	}
	return ""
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
	case strings.Contains(lower, "utm") || strings.Contains(lower, "tart") || strings.Contains(lower, "virtualization"):
		return "Apple Virtualization"
	default:
		return "Apple Virtualization"
	}
}

func detectVirtualizationWindows(hostInfo *host.InfoStat) string {
	probe := readWindowsVirtualizationProbe()
	if virt := classifyWindowsVirtualization(probe); virt != "" {
		return virt
	}
	if hostInfo != nil && strings.EqualFold(strings.TrimSpace(hostInfo.VirtualizationRole), "guest") {
		return NormalizeVirtualizationLabel(hostInfo.VirtualizationSystem)
	}
	return ""
}

func classifyWindowsVirtualization(probe windowsVirtProbe) string {
	if probe.HyperVGuestKVP || probe.HyperVGenCounter {
		return "Hyper-V"
	}
	if virt := classifyWindowsDMI(probe.DMI); virt != "" {
		return virt
	}
	if virt := classifyPCIDeviceIDs(probe.PCIDeviceIDs); virt != "" {
		return virt
	}
	return ""
}

func classifyWindowsDMI(snap dmiSnapshot) string {
	if virt := classifyDMIInfo(snap); virt != "" {
		// On Windows VMs hosted on Proxmox / libvirt / cloud KVM, QEMU/Red Hat BIOS strings indicate KVM.
		if virt == "QEMU" {
			combined := strings.ToLower(snap.SysVendor + " " + snap.ProductName + " " + snap.BIOSVendor + " " + snap.BIOSVersion)
			if strings.Contains(combined, "red hat") || strings.Contains(combined, "seabios") || strings.Contains(combined, "edk ii") {
				return "KVM"
			}
		}
		return virt
	}
	combined := strings.ToLower(snap.SysVendor + " " + snap.ProductName + " " + snap.BoardVendor + " " + snap.BoardName + " " + snap.BIOSVendor + " " + snap.BIOSVersion)
	if strings.Contains(combined, "red hat") {
		return "KVM"
	}
	return ""
}

func classifyWindowsBIOS(product, manufacturer, biosVendor string) string {
	return classifyWindowsDMI(dmiSnapshot{
		ProductName: product,
		SysVendor:   manufacturer,
		BIOSVendor:  biosVendor,
	})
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

func hasNonEmptyDir(path string) bool {
	entries, err := os.ReadDir(path)
	return err == nil && len(entries) > 0
}
