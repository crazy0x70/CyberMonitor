//go:build windows

package metrics

import (
	"strings"

	"golang.org/x/sys/windows/registry"
)

const winRegReadAccess = registry.QUERY_VALUE | registry.WOW64_64KEY
const winRegEnumAccess = registry.ENUMERATE_SUB_KEYS | registry.WOW64_64KEY

func readWinRegStringOrMulti(k registry.Key, name string) string {
	if val, _, err := k.GetStringValue(name); err == nil {
		if trimmed := strings.TrimSpace(val); trimmed != "" {
			return trimmed
		}
	}
	if vals, _, err := k.GetStringsValue(name); err == nil && len(vals) > 0 {
		parts := make([]string, 0, len(vals))
		for _, v := range vals {
			if trimmed := strings.TrimSpace(v); trimmed != "" {
				parts = append(parts, trimmed)
			}
		}
		return strings.Join(parts, " ")
	}
	return ""
}

func readWindowsVirtualizationProbe() windowsVirtProbe {
	var probe windowsVirtProbe

	// 1. Hyper-V Guest KVP parameters (injected only into Hyper-V child VMs, never physical hosts).
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters`, winRegReadAccess); err == nil {
		for _, keyName := range []string{
			"VirtualMachineName",
			"VirtualMachineId",
			"HostName",
			"PhysicalHostName",
			"PhysicalHostNameFullyQualified",
		} {
			if readWinRegStringOrMulti(k, keyName) != "" {
				probe.HyperVGuestKVP = true
				break
			}
		}
		_ = k.Close()
	}

	// 2. Hyper-V Guest-only ACPI Generation Counter device.
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Enum\ACPI\Hyper_V_Gen_Counter_V1`, winRegEnumAccess); err == nil {
		if names, err := k.ReadSubKeyNames(1); err == nil && len(names) > 0 {
			probe.HyperVGenCounter = true
		}
		_ = k.Close()
	}

	// 3. SMBIOS / BIOS registry values.
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `HARDWARE\DESCRIPTION\System\BIOS`, winRegReadAccess); err == nil {
		probe.DMI.SysVendor = readWinRegStringOrMulti(k, "SystemManufacturer")
		probe.DMI.ProductName = readWinRegStringOrMulti(k, "SystemProductName")
		probe.DMI.ProductFamily = readWinRegStringOrMulti(k, "SystemFamily")
		probe.DMI.BoardVendor = readWinRegStringOrMulti(k, "BaseBoardManufacturer")
		probe.DMI.BoardName = readWinRegStringOrMulti(k, "BaseBoardProduct")
		probe.DMI.BIOSVendor = readWinRegStringOrMulti(k, "BIOSVendor")
		probe.DMI.BIOSVersion = readWinRegStringOrMulti(k, "BIOSVersion")
		_ = k.Close()
	}

	// Supplement from SystemInformation if BIOS key omitted manufacturer/product.
	if probe.DMI.SysVendor == "" || probe.DMI.ProductName == "" {
		if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\SystemInformation`, winRegReadAccess); err == nil {
			if probe.DMI.SysVendor == "" {
				probe.DMI.SysVendor = readWinRegStringOrMulti(k, "SystemManufacturer")
			}
			if probe.DMI.ProductName == "" {
				probe.DMI.ProductName = readWinRegStringOrMulti(k, "SystemProductName")
			}
			_ = k.Close()
		}
	}

	// 4. Enumerate PCI device keys to detect hypervisor silicon when SMBIOS is customized.
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Enum\PCI`, winRegEnumAccess); err == nil {
		if names, err := k.ReadSubKeyNames(-1); err == nil && len(names) > 0 {
			probe.PCIDeviceIDs = names
		}
		_ = k.Close()
	}

	return probe
}
