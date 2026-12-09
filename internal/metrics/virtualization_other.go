//go:build !windows

package metrics

func readWindowsVirtualizationProbe() windowsVirtProbe {
	return windowsVirtProbe{}
}
