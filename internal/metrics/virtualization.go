package metrics

import (
	"cmp"
	"context"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/shirou/gopsutil/v4/host"
)

const (
	virtCmdTimeout             = 1500 * time.Millisecond
	azureHyperVChassisAssetTag = "7783-7084-3265-9085-8269-3286-77"
)

type (
	dmiSnapshot struct {
		ProductName, ProductFamily, SysVendor, BoardVendor, BoardName, BIOSVendor, BIOSVersion, ChassisVendor, ChassisAssetTag, Clocksource string
	}
	windowsVirtProbe struct {
		HyperVGuestKVP, HyperVGenCounter bool
		DMI                              dmiSnapshot
		PCIDeviceIDs                     []string
	}
	virtRule struct {
		label string
		keys  []string
	}
)

var (
	physicalHostMarkers = makeStringSet("none physical baremetal bare-metal host dom0 xen-dom0 无 物理机 物理主机")
	virtLabelMap        = func() map[string]string {
		specs := []string{
			"KVM=kvm|kvm-clock|proxmox|pve|ovirt|rhev|openstack|nutanix|ahv|google|gce|google compute engine|amazon|amazon ec2|alibaba|alibaba cloud|aliyun|tencent|tencent cloud|huawei|huawei cloud|volcengine|bytedance|ucloud|baidu cloud|oracle cloud|digitalocean|vultr|linode|akamai|hetzner|ovh|scaleway|upcloud|contabo",
			"Xen=xen|xen-hvm|xen-pv|xen-domu|xenhvm|hvm domu|xenserver|xcp-ng", "LXC=lxc|lxc-libvirt", "LXD=lxd", "Incus=incus", "OpenVZ=openvz|vz|virtuozzo", "VMware=vmware|esxi|vsphere|vmware workstation|vmware fusion",
			"Hyper-V=microsoft|hyperv|hyper-v|hv|virtualpc|azure|microsoft azure", "VirtualBox=oracle|vbox|virtualbox|innotek", "QEMU=qemu|bochs|tcg", "Parallels=parallels|prl_hyperv", "bhyve=bhyve", "Docker=docker",
			"Podman=podman|containerenv", "Kubernetes=kubepods|kubernetes", "containerd=containerd", "systemd-nspawn=systemd-nspawn|nspawn", "WSL=wsl|wsl2", "Jail=jail|freebsd-jail", "Zone=zone|solaris-zone|smartos-zone",
			"Apple Virtualization=apple|apple virtualization|virtualmac|vz-macos|utm|tart", "Firecracker=firecracker", "Cloud Hypervisor=cloud-hypervisor|cloud hypervisor", "ACRN=acrn", "OpenBSD VMM=vmm|openbsd vmm",
			"NVMM=nvmm", "gVisor=gvisor|runsc", "Kata=kata|kata-containers", "UML=uml", "z/VM=zvm|z/vm", "PowerVM=powervm|pseries|ibm powervm",
		}
		m := make(map[string]string, 110)
		for _, spec := range specs {
			label, list, _ := strings.Cut(spec, "=")
			for k := range strings.SplitSeq(list, "|") {
				m[k] = label
			}
		}
		return m
	}()
	dmiKVMKeywords  = []string{"kvm", "ovirt", "rhev", "proxmox", "openstack", "nutanix", "google compute engine", "alibaba cloud", "tencent cloud", "huawei cloud", "volcengine", "ucloud", "oraclecloud", "digitalocean", "vultr", "linode", "hetzner", "ovh", "scaleway", "upcloud", "contabo"}
	pciVirtVendors  = []virtRule{{"VMware", []string{"15ad"}}, {"VirtualBox", []string{"80ee"}}, {"Parallels", []string{"1ab8"}}, {"Xen", []string{"5853"}}, {"KVM", []string{"1af4", "1b36", "1d0f"}}}
	cgroupVirtRules = []virtRule{{"Incus", []string{"incus.payload", "/incus/"}}, {"LXC", []string{"lxc.payload", "/lxc/"}}, {"LXD", []string{"/lxd/"}}, {"Kubernetes", []string{"/kubepods"}}, {"Podman", []string{"/libpod-"}}, {"Docker", []string{"/docker/", "/docker-"}}, {"containerd", []string{"/containerd/"}}}
	dtVirtRules     = []virtRule{{"KVM", []string{"kvm"}}, {"Xen", []string{"xen"}}, {"VMware", []string{"vmware"}}, {"Hyper-V", []string{"microsoft,hyperv", "hyperv"}}, {"Apple Virtualization", []string{"apple"}}}
	clockVirtRules  = []virtRule{{"KVM", []string{"kvm-clock"}}, {"Hyper-V", []string{"hyperv_clocksource"}}, {"Xen", []string{"xen"}}}
	dmiPrefixRules  = []virtRule{{"Firecracker", []string{"firecracker"}}, {"Cloud Hypervisor", []string{"cloud-hypervisor", "cloud hypervisor"}}}
	dmiVendorRules  = []virtRule{{"Kata", []string{"kata"}}, {"VMware", []string{"vmware"}}, {"VirtualBox", []string{"virtualbox", "innotek"}}, {"Parallels", []string{"parallels"}}, {"bhyve", []string{"bhyve"}}}
)

func matchVirtRules(text string, rules []virtRule) string {
	for _, r := range rules {
		if anyContains(text, r.keys...) {
			return r.label
		}
	}
	return ""
}
func IsPhysicalHostMarker(raw string) bool {
	s := trimLower(raw)
	return hasKey(physicalHostMarkers, s) || s == "bare metal"
}
func NormalizeVirtualizationLabel(raw string) string {
	return pick(strings.TrimSpace(raw) != "" && !IsPhysicalHostMarker(raw), virtLabelMap[trimLower(raw)], "")
}
func detectVirtualization(hostRoot string, hostInfo *host.InfoStat) string {
	switch runtime.GOOS {
	case "linux":
		return detectVirtualizationLinux(hostRoot, hostInfo)
	case "darwin":
		if out, err := runCommandWithTimeout(context.Background(), virtCmdTimeout, "sysctl", "-n", "kern.hv_vmm_present"); err != nil || strings.TrimSpace(string(out)) != "1" {
			return ""
		}
		ioreg, _ := runCommandWithTimeout(context.Background(), virtCmdTimeout, "ioreg", "-rd1", "-c", "IOPlatformExpertDevice")
		return cmp.Or(matchVirtRules(strings.ToLower(string(ioreg)), []virtRule{{"VMware", []string{"vmware"}}, {"Parallels", []string{"parallels"}}, {"VirtualBox", []string{"virtualbox"}}, {"QEMU", []string{"qemu"}}}), "Apple Virtualization")
	case "windows":
		if v := classifyWindowsVirtualization(readWindowsVirtualizationProbe()); v != "" {
			return v
		}
	case "freebsd":
		if out, err := runCommandWithTimeout(context.Background(), virtCmdTimeout, "sysctl", "-n", "security.jail.jailed"); err == nil && strings.TrimSpace(string(out)) == "1" {
			return "Jail"
		}
		out, err := runCommandWithTimeout(context.Background(), virtCmdTimeout, "sysctl", "-n", "kern.vm_guest")
		return pick(err == nil, NormalizeVirtualizationLabel(string(out)), "")
	}
	if hostInfo != nil && strings.EqualFold(strings.TrimSpace(hostInfo.VirtualizationRole), "guest") {
		return NormalizeVirtualizationLabel(hostInfo.VirtualizationSystem)
	}
	return ""
}
func detectVirtualizationLinux(hostRoot string, hostInfo *host.InfoStat) string {
	root, hasHostRoot := cmp.Or(strings.TrimSpace(hostRoot), "/"), strings.TrimSpace(hostRoot) != ""
	if v := detectLinuxContainer(root); v != "" {
		return v
	}
	if strings.Contains(strings.ToLower(readSmallTextFile(filepath.Join(root, "proc", "xen", "capabilities"), 4096)), "control_d") {
		return ""
	}
	if strings.EqualFold(readTrimmed(filepath.Join(root, "sys", "hypervisor", "type"), 256), "xen") {
		return "Xen"
	}
	clockDir := filepath.Join(root, "sys", "devices", "system", "clocksource", "clocksource0")
	clocksource := strings.ToLower(readSmallTextFile(filepath.Join(clockDir, "current_clocksource"), 512) + " " + readSmallTextFile(filepath.Join(clockDir, "available_clocksource"), 1024))
	readDMI := func(f string) string {
		return cmp.Or(readTrimmed(filepath.Join(root, "sys", "class", "dmi", "id", f), 512), readTrimmed(filepath.Join(root, "sys", "devices", "virtual", "dmi", "id", f), 512))
	}
	dt := strings.ToLower(readSmallTextFile(filepath.Join(root, "proc", "device-tree", "hypervisor", "compatible"), 4096))
	snap := dmiSnapshot{readDMI("product_name"), readDMI("product_family"), readDMI("sys_vendor"), readDMI("board_vendor"), readDMI("board_name"), readDMI("bios_vendor"), readDMI("bios_version"), readDMI("chassis_vendor"), readDMI("chassis_asset_tag"), clocksource}
	if v := classifyDMIInfo(snap); v != "" {
		return pick(v == "QEMU" && strings.Contains(dt, "kvm"), "KVM", v)
	}
	if len(readDirNames(filepath.Join(root, "sys", "bus", "vmbus", "devices"))) > 0 {
		return "Hyper-V"
	}
	if v := cmp.Or(matchVirtRules(dt, dtVirtRules), matchVirtRules(clocksource, clockVirtRules)); v != "" {
		return v
	}
	var vendors []string
	for _, n := range readDirNames(filepath.Join(root, "sys", "bus", "pci", "devices")) {
		if v := readTrimmed(filepath.Join(root, "sys", "bus", "pci", "devices", n, "vendor"), 64); v != "" {
			vendors = append(vendors, v)
		}
	}
	if v := classifyPCIVendors(vendors, false); v != "" {
		return v
	}
	if cpuinfo := strings.ToLower(readSmallTextFile(filepath.Join(root, "proc", "cpuinfo"), 16384)); cpuinfo != "" {
		switch {
		case anyContains(cpuinfo, "powervm", "ibm pseries"):
			return "PowerVM"
		case strings.Contains(cpuinfo, "ibm/s390") && strings.Contains(strings.ToLower(readSmallTextFile(filepath.Join(root, "proc", "sysinfo"), 8192)), "z/vm"):
			return "z/VM"
		case strings.Contains(cpuinfo, "user mode linux"):
			return "UML"
		}
	}
	if !hasHostRoot {
		if bin := findExecutable("systemd-detect-virt"); bin != "" {
			out, _ := runCommandWithTimeout(context.Background(), virtCmdTimeout, bin)
			if trimmed := strings.TrimSpace(string(out)); IsPhysicalHostMarker(trimmed) {
				return ""
			} else if label := NormalizeVirtualizationLabel(trimmed); label != "" {
				return label
			}
		}
		if hostInfo != nil && strings.EqualFold(strings.TrimSpace(hostInfo.VirtualizationRole), "guest") {
			return NormalizeVirtualizationLabel(hostInfo.VirtualizationSystem)
		}
	}
	return ""
}
func detectLinuxContainer(root string) string {
	for entry := range strings.SplitSeq(string(readSmallBytes(filepath.Join(root, "proc", "1", "environ"), 16384)), "\x00") {
		if val, ok := strings.CutPrefix(entry, "container="); ok {
			if label := NormalizeVirtualizationLabel(val); label != "" {
				return label
			}
		}
	}
	kernelStr := strings.ToLower(readSmallTextFile(filepath.Join(root, "proc", "sys", "kernel", "osrelease"), 512) + " " + readSmallTextFile(filepath.Join(root, "proc", "version"), 1024))
	switch {
	case pathExists(filepath.Join(root, "proc", "vz")) && !pathExists(filepath.Join(root, "proc", "bc")):
		return "OpenVZ"
	case strings.Contains(kernelStr, "gvisor"):
		return "gVisor"
	case anyContains(kernelStr, "microsoft", "wsl"):
		return "WSL"
	}
	return cmp.Or(
		NormalizeVirtualizationLabel(readSmallTextFile(filepath.Join(root, "run", "systemd", "container"), 256)),
		pick(pathExists(filepath.Join(root, ".dockerenv")), "Docker", ""),
		pick(pathExists(filepath.Join(root, "run", ".containerenv")), "Podman", ""),
		matchVirtRules(strings.ToLower(readSmallTextFile(filepath.Join(root, "proc", "1", "cgroup"), 16384)), cgroupVirtRules),
	)
}
func classifyDMIInfo(snap dmiSnapshot) string {
	if strings.TrimSpace(snap.ChassisAssetTag) == azureHyperVChassisAssetTag {
		return "Hyper-V"
	}
	prod, family, board, bios, clock := trimLower(snap.ProductName), trimLower(snap.ProductFamily), trimLower(snap.BoardName), trimLower(snap.BIOSVendor+" "+snap.BIOSVersion), trimLower(snap.Clocksource)
	combined := trimLower(strings.Join([]string{snap.ProductName, snap.ProductFamily, snap.SysVendor, snap.BoardVendor, snap.BoardName, snap.BIOSVendor, snap.BIOSVersion, snap.ChassisVendor, snap.ChassisAssetTag}, " "))
	if combined == "" {
		return ""
	}
	if v := cmp.Or(matchVirtRules(combined, dmiPrefixRules), pick(containsWord(combined, "acrn"), "ACRN", ""), matchVirtRules(combined, dmiVendorRules)); v != "" {
		return v
	}
	switch {
	case strings.Contains(combined, "openbsd") && containsWord(combined, "vmm"):
		return "OpenBSD VMM"
	case strings.Contains(combined, "hvm domu") || containsWord(combined, "xen"):
		return "Xen"
	case anyContains(bios, "hyper-v", "vrtual") || (strings.Contains(combined, "microsoft") && (strings.Contains(prod, "virtual machine") || strings.Contains(family, "virtual machine") || strings.Contains(board, "virtual machine"))):
		return "Hyper-V"
	case strings.Contains(combined, "apple") && (anyContains(prod, "virtual", "virtualmac") || strings.Contains(combined, "utm")):
		return "Apple Virtualization"
	case anyContains(combined, dmiKVMKeywords...):
		return "KVM"
	case strings.Contains(combined, "amazon ec2"):
		return pick(strings.Contains(bios, "xen") || strings.Contains(clock, "xen"), "Xen", "KVM")
	case anyContains(combined, "qemu", "bochs") || strings.Contains(prod, "standard pc ("):
		return pick(strings.Contains(clock, "kvm"), "KVM", "QEMU")
	}
	return ""
}
func classifyPCIVendors(items []string, deviceIDFormat bool) string {
	hasKVM := false
	for _, raw := range items {
		s := trimLower(raw)
		if !deviceIDFormat {
			s = strings.TrimPrefix(s, "0x")
		}
		for _, rule := range pciVirtVendors {
			if slices.ContainsFunc(rule.keys, func(id string) bool { return pick(deviceIDFormat, strings.Contains(s, "ven_"+id), s == id) }) {
				if rule.label != "KVM" {
					return rule.label
				}
				hasKVM = true
			}
		}
	}
	return pick(hasKVM, "KVM", "")
}
func containsWord(text, word string) bool {
	return text != "" && word != "" && slices.Contains(strings.FieldsFunc(text, func(r rune) bool { return (r < 'a' || r > 'z') && (r < '0' || r > '9') }), word)
}
func classifyWindowsVirtualization(probe windowsVirtProbe) string {
	if probe.HyperVGuestKVP || probe.HyperVGenCounter {
		return "Hyper-V"
	}
	d := probe.DMI
	if virt := classifyDMIInfo(d); virt != "" {
		return pick(virt == "QEMU" && anyContains(strings.ToLower(d.SysVendor+" "+d.ProductName+" "+d.BIOSVendor+" "+d.BIOSVersion), "red hat", "seabios", "edk ii"), "KVM", virt)
	}
	return pick(strings.Contains(strings.ToLower(d.SysVendor+" "+d.ProductName+" "+d.BoardVendor+" "+d.BoardName+" "+d.BIOSVendor+" "+d.BIOSVersion), "red hat"), "KVM", classifyPCIVendors(probe.PCIDeviceIDs, true))
}
func readSmallBytes(path string, maxBytes int64) []byte {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	data, _ := io.ReadAll(io.LimitReader(f, maxBytes))
	return data
}
func readSmallTextFile(path string, maxBytes int64) string {
	return string(readSmallBytes(path, maxBytes))
}
func pathExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
