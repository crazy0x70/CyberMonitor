//go:build windows

package metrics

import (
	"cmp"
	"slices"
	"strings"

	"golang.org/x/sys/windows/registry"
)

const (
	winRegReadAccess = registry.QUERY_VALUE | registry.WOW64_64KEY
	winRegEnumAccess = registry.ENUMERATE_SUB_KEYS | registry.WOW64_64KEY
)

func readWinRegStringOrMulti(k registry.Key, name string) string {
	if val, _, err := k.GetStringValue(name); err == nil && strings.TrimSpace(val) != "" {
		return strings.TrimSpace(val)
	}
	vals, _, _ := k.GetStringsValue(name)
	var parts []string
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			parts = append(parts, t)
		}
	}
	return strings.Join(parts, " ")
}
func withWinRegKey(path string, access uint32, fn func(registry.Key)) {
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, access); err == nil {
		defer k.Close()
		fn(k)
	}
}
func readWindowsVirtualizationProbe() (probe windowsVirtProbe) {
	withWinRegKey(`SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters`, winRegReadAccess, func(k registry.Key) {
		probe.HyperVGuestKVP = slices.ContainsFunc([]string{"VirtualMachineName", "VirtualMachineId", "HostName", "PhysicalHostName", "PhysicalHostNameFullyQualified"}, func(n string) bool { return readWinRegStringOrMulti(k, n) != "" })
	})
	withWinRegKey(`SYSTEM\CurrentControlSet\Enum\ACPI\Hyper_V_Gen_Counter_V1`, winRegEnumAccess, func(k registry.Key) {
		names, err := k.ReadSubKeyNames(1)
		probe.HyperVGenCounter = err == nil && len(names) > 0
	})
	withWinRegKey(`HARDWARE\DESCRIPTION\System\BIOS`, winRegReadAccess, func(k registry.Key) {
		probe.DMI = dmiSnapshot{
			ProductName: readWinRegStringOrMulti(k, "SystemProductName"), ProductFamily: readWinRegStringOrMulti(k, "SystemFamily"), SysVendor: readWinRegStringOrMulti(k, "SystemManufacturer"),
			BoardVendor: readWinRegStringOrMulti(k, "BaseBoardManufacturer"), BoardName: readWinRegStringOrMulti(k, "BaseBoardProduct"), BIOSVendor: readWinRegStringOrMulti(k, "BIOSVendor"), BIOSVersion: readWinRegStringOrMulti(k, "BIOSVersion"),
		}
	})
	if probe.DMI.SysVendor == "" || probe.DMI.ProductName == "" {
		withWinRegKey(`SYSTEM\CurrentControlSet\Control\SystemInformation`, winRegReadAccess, func(k registry.Key) {
			probe.DMI.SysVendor, probe.DMI.ProductName = cmp.Or(probe.DMI.SysVendor, readWinRegStringOrMulti(k, "SystemManufacturer")), cmp.Or(probe.DMI.ProductName, readWinRegStringOrMulti(k, "SystemProductName"))
		})
	}
	withWinRegKey(`SYSTEM\CurrentControlSet\Enum\PCI`, winRegEnumAccess, func(k registry.Key) {
		probe.PCIDeviceIDs, _ = k.ReadSubKeyNames(-1)
	})
	return probe
}
