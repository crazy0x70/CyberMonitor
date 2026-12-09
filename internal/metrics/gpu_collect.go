package metrics

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
)

const (
	windowsGPUDynamicThrottleInterval = 15 * time.Second
	windowsPowerShellUTF8Prefix       = "$ErrorActionPreference = 'SilentlyContinue'; try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch {}; $OutputEncoding = [System.Text.Encoding]::UTF8; "
	windowsGPUStaticPS                = `$ErrorActionPreference = 'SilentlyContinue'; $sys = Get-CimInstance Win32_ComputerSystem | Select-Object -First 1; $sharedTotal = 0; if ($sys -and $sys.TotalPhysicalMemory) { $sharedTotal = [uint64]([math]::Floor([double]$sys.TotalPhysicalMemory / 2)) }; $dxReg = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\DirectX' -Name 'Version' -ErrorAction SilentlyContinue).Version;
function Convert-Mem($r) { if ($null -eq $r) { return [uint64]0 }; if ($r -is [byte[]]) { if ($r.Length -ge 8) { return [uint64][BitConverter]::ToUInt64($r, 0) } elseif ($r.Length -ge 4) { return [uint64][BitConverter]::ToUInt32($r, 0) }; return [uint64]0 }; if ($r -is [uint64]) { return $r }; if ($r -is [int]) { return [uint64][BitConverter]::ToUInt32([BitConverter]::GetBytes([int]$r), 0) }; if ($r -is [int64]) { return [uint64][BitConverter]::ToUInt64([BitConverter]::GetBytes([int64]$r), 0) }; return [uint64]$r };
$regMap = @{}; Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}' -ErrorAction SilentlyContinue | ForEach-Object { try { $p = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue; if ($p -and $p.DriverDesc) { $mem = Convert-Mem $p.'HardwareInformation.qwMemorySize'; if ($mem -eq 0) { $mem = Convert-Mem $p.'HardwareInformation.MemorySize' }; $k = ([string]$p.DriverDesc).Trim().ToLowerInvariant(); if (-not $regMap.ContainsKey($k) -or $mem -gt $regMap[$k].mem) { $regMap[$k] = @{ mem = $mem; ver = [string]$p.DriverVersion; date = [string]$p.DriverDate } } } } catch {} };
$adapters = @(); Get-CimInstance Win32_VideoController | ForEach-Object { $name = [string]$_.Name; $k = $name.Trim().ToLowerInvariant(); $mem = 0; if ($_.AdapterRAM) { $mem = [uint64]$_.AdapterRAM }; $ver = [string]$_.DriverVersion; $dateStr = ''; if ($_.DriverDate) { try { $dateStr = ([datetime]$_.DriverDate).ToString('yyyy-MM-dd') } catch {} }; if ($regMap.ContainsKey($k)) { if ($regMap[$k].mem -gt $mem) { $mem = $regMap[$k].mem }; if (-not $ver -and $regMap[$k].ver) { $ver = $regMap[$k].ver } }; $adapters += [PSCustomObject]@{ name = $name; vendor = [string]$_.AdapterCompatibility; pnp_device_id = [string]$_.PNPDeviceID; driver_version = $ver; driver_date = $dateStr; memory_bytes = $mem } };
[PSCustomObject]@{ shared_memory_total = $sharedTotal; directx_reg_version = [string]$dxReg; adapters = $adapters } | ConvertTo-Json -Depth 4 -Compress`
	windowsGPUDynamicPS = `$ErrorActionPreference = 'SilentlyContinue'; [PSCustomObject]@{ engines = @(Get-CimInstance Win32_PerfFormattedData_GPUPerformanceCounters_GPUEngine | ForEach-Object { [PSCustomObject]@{ name = [string]$_.Name; utilization = [double]$_.UtilizationPercentage } }); memory = @(Get-CimInstance Win32_PerfFormattedData_GPUPerformanceCounters_GPUAdapterMemory | ForEach-Object { [PSCustomObject]@{ name = [string]$_.Name; dedicated_usage = [uint64]$_.DedicatedUsage; shared_usage = [uint64]$_.SharedUsage } }) } | ConvertTo-Json -Depth 4 -Compress`
)

var (
	winPhysIdxRe      = regexp.MustCompile(`(?i)phys_(\d+)`)
	winEngTypeRe      = regexp.MustCompile(`(?i)engtype_([a-z0-9_]+)`)
	ignoredGPUVendors = []string{"virtual", "microsoft basic display", "microsoft basic render", "microsoft hyper-v", "microsoft remote display", "remote desktop", "indirect display", "iddsample", "iddcx", "mttvdd", "luminoncore", "gameviewer", "uu远程", "spacedesk", "sunshine", "moonlight", "deskin", "rustdesk", "anydesk", "teamviewer", "splashtop", "raylink", "parsec", "oray", "sunlogin", "todesk", "citrix", "duet display", "amyuni", "usb mobile monitor", "usb display", "displaylink", "mirror driver", "dummy", "vmware", "red hat", "qxl", "virtio", "aspeed", "matrox", "bochs", "cirrus"}
	hwPCIGPUVendors   = []string{"VEN_10DE", "VEN_1002", "VEN_8086", "VEN_1ED5", "VEN_19E5", "VEN_1D94", "VEN_168C", "VEN_5143", "VEN_6766"}
	gpuVendorRules    = []virtRule{{"NVIDIA", []string{"nvidia", "geforce", "quadro", "tesla"}}, {"AMD", []string{"amd", "ati", "radeon"}}, {"Intel", []string{"intel", "arc ", "iris", "uhd graphics"}}, {"Moore Threads", []string{"moore threads", "mthreads"}}, {"Apple", []string{"apple"}}}
)

type (
	windowsGPUStaticAdapter struct {
		Index                                                       int
		ID, Name, Vendor, DriverVersion, DriverDate, DirectXVersion string
		MemoryTotal, SharedMemoryTotal                              uint64
	}
	windowsGPUDynamicAgg struct {
		Engine3D, EngineCopy, EngineEncode, EngineDecode, EngineOther *float64
		DedicatedUse, SharedUse                                       uint64
	}
)

func finalizeGPUMemory(g *GPUInfo) {
	if g.MemoryTotal > 0 {
		g.MemoryUsed = min(g.MemoryUsed, g.MemoryTotal)
		g.MemoryFree, g.MemoryUsedPercent = g.MemoryTotal-g.MemoryUsed, clampPercent(percentOf(g.MemoryUsed, g.MemoryTotal))
	}
}
func encodePowerShellCommand(script string) string {
	u16 := utf16.Encode([]rune(script))
	raw := make([]byte, len(u16)*2)
	for i, code := range u16 {
		raw[i*2], raw[i*2+1] = byte(code), byte(code>>8)
	}
	return base64.StdEncoding.EncodeToString(raw)
}
func isHardwareWindowsGPUPnPID(pnpDeviceID, vendor string) bool {
	switch pnp := strings.ToUpper(strings.TrimSpace(pnpDeviceID)); {
	case pnp == "":
		return true
	case anyPrefix(pnp, `ROOT\`, `SWD\`, `UMB\`, `USB\`, `DISPLAY\`, `HID\`, `BTHENUM\`):
		return false
	case strings.HasPrefix(pnp, `PCI\`):
		return anyContains(pnp, hwPCIGPUVendors...)
	case strings.HasPrefix(pnp, `VMBUS\`):
		return slices.Contains([]string{"NVIDIA", "AMD", "Intel", "Moore Threads"}, vendor)
	case strings.HasPrefix(pnp, `ACPI\`):
		return anyContains(pnp, "QCOM", "ADRENO") || anyContains(strings.ToUpper(vendor), "QUALCOMM", "ADRENO", "SNAPDRAGON", "APPLE")
	}
	return false
}
func inferWindowsDirectXVersion(driverVersion, dxRegVersion string) string {
	if first, _, _ := strings.Cut(strings.TrimSpace(driverVersion), "."); first != "" {
		if major, err := strconv.Atoi(first); err == nil && major >= 10 {
			return pick(major >= 20, "12", "11")
		}
	}
	return pick(strings.HasPrefix(strings.TrimSpace(dxRegVersion), "4.09"), "12", "")
}
func parseWindowsGPUStaticJSON(raw string) ([]windowsGPUStaticAdapter, error) {
	trimmed := strings.TrimSpace(strings.TrimPrefix(raw, "\uFEFF"))
	if trimmed == "" {
		return nil, nil
	}
	var env struct {
		SharedMemoryTotal uint64          `json:"shared_memory_total"`
		DirectXRegVersion string          `json:"directx_reg_version"`
		Adapters          json.RawMessage `json:"adapters"`
	}
	if err := json.Unmarshal([]byte(trimmed), &env); err != nil {
		return nil, err
	}
	type rawAdapter struct {
		Name, Vendor  string
		PNPDeviceID   string `json:"pnp_device_id"`
		DriverVersion string `json:"driver_version"`
		DriverDate    string `json:"driver_date"`
		MemoryBytes   uint64 `json:"memory_bytes"`
	}
	rawAdapters, err := unmarshalWindowsPayloadSlice[rawAdapter](env.Adapters)
	if err != nil {
		return nil, err
	}
	adapters := make([]windowsGPUStaticAdapter, 0, len(rawAdapters))
	for _, ra := range rawAdapters {
		name := cleanGPUText(ra.Name, 160)
		vendor := cmp.Or(matchVirtRules(trimLower(ra.Vendor+" "+name), gpuVendorRules), cleanGPUText(ra.Vendor, 64))
		if combined := trimLower(name + " " + vendor); name == "" || combined == "" || anyContains(combined, ignoredGPUVendors...) || !isHardwareWindowsGPUPnPID(ra.PNPDeviceID, vendor) {
			continue
		}
		driverVer := cleanGPUText(ra.DriverVersion, 64)
		adapters = append(adapters, windowsGPUStaticAdapter{len(adapters), cleanGPUText(ra.PNPDeviceID, 128), name, vendor, driverVer, cleanGPUText(ra.DriverDate, 32), inferWindowsDirectXVersion(driverVer, env.DirectXRegVersion), ra.MemoryBytes, env.SharedMemoryTotal})
	}
	return adapters, nil
}
func parseWindowsGPUDynamicJSON(raw string) (map[int]*windowsGPUDynamicAgg, error) {
	trimmed := strings.TrimSpace(strings.TrimPrefix(raw, "\uFEFF"))
	if trimmed == "" {
		return nil, nil
	}
	var env struct{ Engines, Memory json.RawMessage }
	if err := json.Unmarshal([]byte(trimmed), &env); err != nil {
		return nil, err
	}
	engines, e1 := unmarshalWindowsPayloadSlice[struct {
		Name        string
		Utilization float64
	}](env.Engines)
	memory, e2 := unmarshalWindowsPayloadSlice[struct {
		Name           string
		DedicatedUsage uint64 `json:"dedicated_usage"`
		SharedUsage    uint64 `json:"shared_usage"`
	}](env.Memory)
	if err := cmp.Or(e1, e2); err != nil {
		return nil, err
	}
	result := make(map[int]*windowsGPUDynamicAgg)
	getAgg := func(name string) *windowsGPUDynamicAgg {
		phys := 0
		if m := winPhysIdxRe.FindStringSubmatch(name); len(m) >= 2 {
			if idx, err := strconv.Atoi(m[1]); err == nil && idx >= 0 {
				phys = idx
			}
		}
		if result[phys] == nil {
			result[phys] = &windowsGPUDynamicAgg{}
		}
		return result[phys]
	}
	for _, e := range engines {
		if e.Utilization < 0 || math.IsNaN(e.Utilization) || math.IsInf(e.Utilization, 0) {
			continue
		}
		agg, engType := getAgg(e.Name), ""
		if m := winEngTypeRe.FindStringSubmatch(e.Name); len(m) >= 2 {
			engType = strings.ToLower(m[1])
		}
		dst := &agg.EngineOther
		switch {
		case engType == "3d" || strings.HasPrefix(engType, "3d_"):
			dst = &agg.Engine3D
		case strings.HasPrefix(engType, "copy"):
			dst = &agg.EngineCopy
		case anyPrefix(engType, "videoencode", "encode"):
			dst = &agg.EngineEncode
		case anyPrefix(engType, "videodecode", "decode"):
			dst = &agg.EngineDecode
		}
		v := e.Utilization
		if *dst != nil {
			v += **dst
		}
		*dst = new(clampPercent(v))
	}
	for _, m := range memory {
		agg := getAgg(m.Name)
		agg.DedicatedUse, agg.SharedUse = max(agg.DedicatedUse, m.DedicatedUsage), max(agg.SharedUse, m.SharedUsage)
	}
	return result, nil
}
func mergeWindowsAndNVIDIAGPUs(staticAdapters []windowsGPUStaticAdapter, dynamic map[int]*windowsGPUDynamicAgg, nvidiaGPUs []GPUInfo, includeStatic bool) []GPUInfo {
	if len(staticAdapters) == 0 {
		return nvidiaGPUs
	}
	usedNV := make([]bool, len(nvidiaGPUs))
	findNV := func(a windowsGPUStaticAdapter) *GPUInfo {
		target := trimLower(a.Name)
		for pass := range 2 {
			for i := range nvidiaGPUs {
				if nv := trimLower(nvidiaGPUs[i].Name); !usedNV[i] && ((pass == 0 && nv != "" && target != "" && (nv == target || strings.Contains(target, nv) || strings.Contains(nv, target))) || (pass == 1 && a.Vendor == "NVIDIA")) {
					usedNV[i] = true
					return &nvidiaGPUs[i]
				}
			}
		}
		return nil
	}
	out := make([]GPUInfo, 0, len(staticAdapters))
	for i, a := range staticAdapters {
		gpu := GPUInfo{Index: i, ID: a.ID, MemoryTotal: a.MemoryTotal, SharedMemoryTotal: a.SharedMemoryTotal}
		if includeStatic {
			gpu.Name, gpu.Vendor, gpu.DriverVersion, gpu.DriverDate, gpu.DirectXVersion = a.Name, a.Vendor, a.DriverVersion, a.DriverDate, a.DirectXVersion
		}
		if agg := dynamic[i]; agg != nil {
			gpu.Engine3DPercent, gpu.EngineCopyPercent, gpu.EngineVideoEncodePercent, gpu.EngineVideoDecodePercent = sanitizeOptionalPercentPtr(agg.Engine3D), sanitizeOptionalPercentPtr(agg.EngineCopy), sanitizeOptionalPercentPtr(agg.EngineEncode), sanitizeOptionalPercentPtr(agg.EngineDecode)
			maxU := 0.0
			for _, p := range [5]*float64{agg.Engine3D, agg.EngineCopy, agg.EngineEncode, agg.EngineDecode, agg.EngineOther} {
				if p != nil {
					maxU = max(maxU, *p)
				}
			}
			gpu.UtilizationPercent, gpu.MemoryUsed, gpu.SharedMemoryUsed = clampPercent(maxU), agg.DedicatedUse, agg.SharedUse
		}
		if nv := findNV(a); nv != nil {
			gpu.ID, gpu.MemoryTotal, gpu.MemoryUsed = cmp.Or(nv.ID, gpu.ID), cmp.Or(nv.MemoryTotal, gpu.MemoryTotal), cmp.Or(gpu.MemoryUsed, nv.MemoryUsed)
			gpu.TemperatureC, gpu.PowerW, gpu.UtilizationPercent = cmp.Or(nv.TemperatureC, gpu.TemperatureC), cmp.Or(nv.PowerW, gpu.PowerW), cmp.Or(gpu.UtilizationPercent, nv.UtilizationPercent)
			gpu.EngineVideoEncodePercent, gpu.EngineVideoDecodePercent = cmp.Or(gpu.EngineVideoEncodePercent, sanitizeOptionalPercentPtr(nv.EngineVideoEncodePercent)), cmp.Or(gpu.EngineVideoDecodePercent, sanitizeOptionalPercentPtr(nv.EngineVideoDecodePercent))
			if includeStatic {
				gpu.DriverVersion = cmp.Or(gpu.DriverVersion, nv.DriverVersion)
			}
		}
		finalizeGPUMemory(&gpu)
		out = append(out, gpu)
	}
	return out
}
func runPowerShellJSON(ctx context.Context, timeout time.Duration, script string) ([]byte, error) {
	ps := cmp.Or(findExecutable("powershell.exe"), findExecutable("pwsh"), "powershell.exe")
	return runCommandWithTimeout(ctx, timeout, ps, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encodePowerShellCommand(windowsPowerShellUTF8Prefix+script))
}
func (c *Collector) collectWindowsGPUs(now time.Time, nvidiaPath string, includeStatic bool) ([]GPUInfo, error) {
	if !c.winGPUChecked || includeStatic || now.Sub(c.winGPUAdaptersAt) >= defaultStaticInfoRefreshInterval {
		raw, err := runPowerShellJSON(context.Background(), 3*time.Second, windowsGPUStaticPS)
		if adapters, pErr := parseWindowsGPUStaticJSON(string(raw)); err == nil && pErr == nil {
			c.winGPUAdapters, c.winGPUAdaptersAt, c.winGPUChecked = adapters, now, true
		} else if !c.winGPUChecked || len(c.winGPUAdapters) == 0 {
			c.winGPUAdaptersAt, c.winGPUChecked = now.Add(-defaultStaticInfoRefreshInterval+60*time.Second), true
		}
	}
	if len(c.winGPUAdapters) == 0 && nvidiaPath == "" {
		return nil, nil
	}
	var nvGPUs []GPUInfo
	if nvidiaPath != "" {
		nvGPUs, _ = runNVIDIAGPUSample(nvidiaPath, true)
	}
	if len(c.winGPUAdapters) > 0 && (c.winGPUDynamicAt.IsZero() || now.Sub(c.winGPUDynamicAt) >= windowsGPUDynamicThrottleInterval) {
		if rawDyn, err := runPowerShellJSON(context.Background(), 2500*time.Millisecond, windowsGPUDynamicPS); err == nil {
			if parsed, err := parseWindowsGPUDynamicJSON(string(rawDyn)); err == nil {
				c.winGPUDynamic, c.winGPUDynamicAt = parsed, now
			}
		}
	}
	return mergeWindowsAndNVIDIAGPUs(c.winGPUAdapters, c.winGPUDynamic, nvGPUs, includeStatic), nil
}
func collectLinuxSysfsGPUs(hostRoot string, includeStatic bool) ([]GPUInfo, error) {
	return collectLinuxSysfsGPUsWithOptions(hostRoot, includeStatic, true)
}
func collectLinuxSysfsGPUsWithOptions(hostRoot string, includeStatic, includeNVIDIA bool) ([]GPUInfo, error) {
	drmDir := hostSysPath(hostRoot, "class", "drm")
	var cards []string
	for _, name := range readDirNames(drmDir) {
		if suffix, ok := strings.CutPrefix(name, "card"); ok && !strings.Contains(name, "-") && suffix != "" && leadingDigits(suffix) == len(suffix) {
			cards = append(cards, name)
		}
	}
	slices.Sort(cards)
	vendors := map[string]string{"0x1002": "AMD", "0x8086": "Intel", "0x10de": "NVIDIA"}
	gpus := make([]GPUInfo, 0, len(cards))
	for _, card := range cards {
		devDir := filepath.Join(drmDir, card, "device")
		vendor := vendors[trimLower(readSmallTextFile(filepath.Join(devDir, "vendor"), 64))]
		if vendor == "" || (vendor == "NVIDIA" && !includeNVIDIA) {
			continue
		}
		vramTotal, hasVRAM := readSysfsUint64(filepath.Join(devDir, "mem_info_vram_total"))
		vramUsed, _ := readSysfsUint64(filepath.Join(devDir, "mem_info_vram_used"))
		gttTotal, _ := readSysfsUint64(filepath.Join(devDir, "mem_info_gtt_total"))
		gttUsed, _ := readSysfsUint64(filepath.Join(devDir, "mem_info_gtt_used"))
		busyPct, hasBusy := readSysfsFloat64(filepath.Join(devDir, "gpu_busy_percent"))
		tempC, powerW, hasHwmon := readLinuxGPUHwmon(devDir)
		hasGT, driverMod := pathExists(filepath.Join(drmDir, card, "gt_act_freq_mhz")) || pathExists(filepath.Join(drmDir, card, "gt", "gt0")), readSysfsUeventKey(filepath.Join(devDir, "uevent"), "DRIVER=")
		if (vendor == "NVIDIA" && !hasHwmon && driverMod != "nvidia" && driverMod != "nouveau") || (vendor != "NVIDIA" && !hasVRAM && !hasBusy && !hasHwmon && !hasGT) {
			continue
		}
		gpu := GPUInfo{Index: len(gpus), ID: card, UtilizationPercent: clampPercent(busyPct), MemoryTotal: vramTotal, MemoryUsed: vramUsed, SharedMemoryTotal: gttTotal, SharedMemoryUsed: gttUsed, TemperatureC: finiteNonNegative(tempC), PowerW: finiteNonNegative(powerW)}
		finalizeGPUMemory(&gpu)
		if includeStatic {
			devHex, root := readTrimmed(filepath.Join(devDir, "device"), 64), cmp.Or(strings.TrimSpace(hostRoot), "/")
			gpu.Vendor, gpu.Name = vendor, cmp.Or(cleanGPUText(readSmallTextFile(filepath.Join(devDir, "product_name"), 256), 160), pick(devHex != "", fmt.Sprintf("%s GPU (%s)", vendor, devHex), vendor+" GPU"))
			if driverMod != "" {
				gpu.DriverVersion = cleanGPUText(readSmallTextFile(filepath.Join(root, "sys", "module", driverMod, "version"), 128), 64)
			}
			if gpu.DriverVersion == "" {
				rel := cleanGPUText(readSmallTextFile(filepath.Join(root, "proc", "sys", "kernel", "osrelease"), 128), 64)
				gpu.DriverVersion = cmp.Or(pick(rel != "" && driverMod != "", fmt.Sprintf("%s (%s)", driverMod, rel), rel), cleanGPUText(vendor, 64))
			}
		}
		gpus = append(gpus, gpu)
	}
	return gpus, nil
}
func readLinuxGPUHwmon(devDir string) (tempC, powerW float64, found bool) {
	hwDir := filepath.Join(devDir, "hwmon")
	for _, name := range readDirNames(hwDir) {
		dir := filepath.Join(hwDir, name)
		if v, ok := readSysfsFloat64(filepath.Join(dir, "temp1_input")); ok && v > 0 {
			tempC, found = v/1000.0, true
		}
		if v, ok := readSysfsFloat64(filepath.Join(dir, "power1_average")); ok && v > 0 {
			powerW, found = v/1_000_000.0, true
		} else if v, ok := readSysfsFloat64(filepath.Join(dir, "power1_input")); ok && v > 0 {
			powerW, found = v/1_000_000.0, true
		}
		if found {
			break
		}
	}
	return tempC, powerW, found
}
func readSysfsUint64(path string) (uint64, bool) {
	v, err := strconv.ParseUint(readTrimmed(path, 128), 10, 64)
	return v, err == nil
}
func readSysfsFloat64(path string) (float64, bool) {
	v, err := strconv.ParseFloat(readTrimmed(path, 128), 64)
	return v, err == nil
}
