package metrics

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"cyber_monitor/internal/cmdutil"
)

const (
	windowsGPUDynamicThrottleInterval = 15 * time.Second
	windowsPowerShellUTF8Prefix       = "$ErrorActionPreference = 'SilentlyContinue'; try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch {}; $OutputEncoding = [System.Text.Encoding]::UTF8; "
)

func resolveWindowsPowerShell() string {
	if path, err := exec.LookPath("powershell.exe"); err == nil && strings.TrimSpace(path) != "" {
		return path
	}
	if path, err := exec.LookPath("pwsh"); err == nil && strings.TrimSpace(path) != "" {
		return path
	}
	return "powershell.exe"
}

// encodePowerShellCommand 将脚本文本编码为 PowerShell -EncodedCommand 所需的 UTF-16LE Base64，
// 彻底规避 Windows CreateProcess / powershell.exe -Command 对双引号、换行与代码页的转义破坏。
func encodePowerShellCommand(script string) string {
	u16 := utf16.Encode([]rune(script))
	raw := make([]byte, len(u16)*2)
	for i, code := range u16 {
		raw[i*2] = byte(code)
		raw[i*2+1] = byte(code >> 8)
	}
	return base64.StdEncoding.EncodeToString(raw)
}

type windowsGPUStaticAdapter struct {
	Index             int
	ID                string
	Name              string
	Vendor            string
	DriverVersion     string
	DriverDate        string
	DirectXVersion    string
	MemoryTotal       uint64
	SharedMemoryTotal uint64
}

type windowsGPUStaticPayload struct {
	SharedMemoryTotal uint64                       `json:"shared_memory_total"`
	DirectXRegVersion string                       `json:"directx_reg_version"`
	Adapters          []windowsGPUStaticRawAdapter `json:"adapters"`
}

type windowsGPUStaticRawAdapter struct {
	Name          string `json:"name"`
	Vendor        string `json:"vendor"`
	PNPDeviceID   string `json:"pnp_device_id"`
	DriverVersion string `json:"driver_version"`
	DriverDate    string `json:"driver_date"`
	MemoryBytes   uint64 `json:"memory_bytes"`
}

type windowsGPUDynamicPayload struct {
	Engines []windowsGPUEngineSample `json:"engines"`
	Memory  []windowsGPUMemorySample `json:"memory"`
}

type windowsGPUEngineSample struct {
	Name        string  `json:"name"`
	Utilization float64 `json:"utilization"`
}

type windowsGPUMemorySample struct {
	Name           string `json:"name"`
	DedicatedUsage uint64 `json:"dedicated_usage"`
	SharedUsage    uint64 `json:"shared_usage"`
}

type windowsGPUDynamicAgg struct {
	Engine3D     *float64
	EngineCopy   *float64
	EngineEncode *float64
	EngineDecode *float64
	EngineOther  *float64
	DedicatedUse uint64
	SharedUse    uint64
}

const windowsGPUStaticPS = `
$ErrorActionPreference = 'SilentlyContinue'
$sys = Get-CimInstance Win32_ComputerSystem | Select-Object -First 1
$sharedTotal = 0
if ($sys -and $sys.TotalPhysicalMemory) {
  $sharedTotal = [uint64]([math]::Floor([double]$sys.TotalPhysicalMemory / 2))
}
$dxReg = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\DirectX' -Name 'Version' -ErrorAction SilentlyContinue).Version
$regMap = @{}
Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}' -ErrorAction SilentlyContinue | ForEach-Object {
  try {
    $p = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
    if ($p -and $p.DriverDesc) {
      $mem = [uint64]0
      if ($null -ne $p.'HardwareInformation.qwMemorySize') {
        $rawMem = $p.'HardwareInformation.qwMemorySize'
        if ($rawMem -is [byte[]]) {
          if ($rawMem.Length -ge 8) {
            $mem = [uint64][BitConverter]::ToUInt64($rawMem, 0)
          } elseif ($rawMem.Length -ge 4) {
            $mem = [uint64][BitConverter]::ToUInt32($rawMem, 0)
          }
        } elseif ($rawMem -is [uint64]) {
          $mem = $rawMem
        } elseif ($rawMem -is [int]) {
          $mem = [uint64][BitConverter]::ToUInt32([BitConverter]::GetBytes([int]$rawMem), 0)
        } elseif ($rawMem -is [int64]) {
          $mem = [uint64][BitConverter]::ToUInt64([BitConverter]::GetBytes([int64]$rawMem), 0)
        } else {
          $mem = [uint64]$rawMem
        }
      }
      if ($mem -eq 0 -and $null -ne $p.'HardwareInformation.MemorySize') {
        $rawMem = $p.'HardwareInformation.MemorySize'
        if ($rawMem -is [byte[]]) {
          if ($rawMem.Length -ge 8) {
            $mem = [uint64][BitConverter]::ToUInt64($rawMem, 0)
          } elseif ($rawMem.Length -ge 4) {
            $mem = [uint64][BitConverter]::ToUInt32($rawMem, 0)
          }
        } elseif ($rawMem -is [uint64]) {
          $mem = $rawMem
        } elseif ($rawMem -is [int]) {
          $mem = [uint64][BitConverter]::ToUInt32([BitConverter]::GetBytes([int]$rawMem), 0)
        } elseif ($rawMem -is [int64]) {
          $mem = [uint64][BitConverter]::ToUInt64([BitConverter]::GetBytes([int64]$rawMem), 0)
        } else {
          $mem = [uint64]$rawMem
        }
      }
      $key = ([string]$p.DriverDesc).Trim().ToLowerInvariant()
      if (-not $regMap.ContainsKey($key) -or $mem -gt $regMap[$key].mem) {
        $regMap[$key] = @{ mem = $mem; ver = [string]$p.DriverVersion; date = [string]$p.DriverDate }
      }
    }
  } catch {}
}
$adapters = @()
Get-CimInstance Win32_VideoController | ForEach-Object {
  $name = [string]$_.Name
  $key = $name.Trim().ToLowerInvariant()
  $mem = 0
  if ($_.AdapterRAM) { $mem = [uint64]$_.AdapterRAM }
  $ver = [string]$_.DriverVersion
  $dateStr = ''
  if ($_.DriverDate) {
    try { $dateStr = ([datetime]$_.DriverDate).ToString('yyyy-MM-dd') } catch {}
  }
  if ($regMap.ContainsKey($key)) {
    if ($regMap[$key].mem -gt $mem) { $mem = $regMap[$key].mem }
    if (-not $ver -and $regMap[$key].ver) { $ver = $regMap[$key].ver }
  }
  $adapters += [PSCustomObject]@{
    name = $name
    vendor = [string]$_.AdapterCompatibility
    pnp_device_id = [string]$_.PNPDeviceID
    driver_version = $ver
    driver_date = $dateStr
    memory_bytes = $mem
  }
}
[PSCustomObject]@{
  shared_memory_total = $sharedTotal
  directx_reg_version = [string]$dxReg
  adapters = $adapters
} | ConvertTo-Json -Depth 4 -Compress
`

const windowsGPUDynamicPS = `
$ErrorActionPreference = 'SilentlyContinue'
$engines = @(Get-CimInstance Win32_PerfFormattedData_GPUPerformanceCounters_GPUEngine | ForEach-Object {
  [PSCustomObject]@{
    name = [string]$_.Name
    utilization = [double]$_.UtilizationPercentage
  }
})
$memory = @(Get-CimInstance Win32_PerfFormattedData_GPUPerformanceCounters_GPUAdapterMemory | ForEach-Object {
  [PSCustomObject]@{
    name = [string]$_.Name
    dedicated_usage = [uint64]$_.DedicatedUsage
    shared_usage = [uint64]$_.SharedUsage
  }
})
[PSCustomObject]@{
  engines = $engines
  memory = $memory
} | ConvertTo-Json -Depth 4 -Compress
`

var winPhysIdxRe = regexp.MustCompile(`(?i)phys_(\d+)`)
var winEngTypeRe = regexp.MustCompile(`(?i)engtype_([a-z0-9_]+)`)

func isIgnoredVirtualGPUName(name, vendor string) bool {
	combined := strings.ToLower(strings.TrimSpace(name + " " + vendor))
	if combined == "" {
		return true
	}
	if strings.Contains(combined, "virtual") {
		return true
	}
	ignored := []string{
		"microsoft basic display",
		"microsoft basic render",
		"microsoft hyper-v",
		"microsoft remote display",
		"remote desktop",
		"indirect display",
		"iddsample",
		"iddcx",
		"mttvdd",
		"luminoncore",
		"gameviewer",
		"uu远程",
		"spacedesk",
		"sunshine",
		"moonlight",
		"deskin",
		"rustdesk",
		"anydesk",
		"teamviewer",
		"splashtop",
		"raylink",
		"parsec",
		"oray",
		"sunlogin",
		"todesk",
		"citrix",
		"duet display",
		"amyuni",
		"usb mobile monitor",
		"usb display",
		"displaylink",
		"mirror driver",
		"dummy",
		"vmware",
		"red hat",
		"qxl",
		"virtio",
		"aspeed",
		"matrox",
		"bochs",
		"cirrus",
	}
	for _, token := range ignored {
		if strings.Contains(combined, token) {
			return true
		}
	}
	return false
}

func isHardwareWindowsGPUPnPID(pnpDeviceID, normalizedVendor string) bool {
	pnp := strings.ToUpper(strings.TrimSpace(pnpDeviceID))
	if pnp == "" {
		// Defer to name/vendor filtering when PnP ID is absent (e.g. minimal fixtures).
		return true
	}
	for _, softwarePrefix := range []string{`ROOT\`, `SWD\`, `UMB\`, `USB\`, `DISPLAY\`, `HID\`, `BTHENUM\`} {
		if strings.HasPrefix(pnp, softwarePrefix) {
			return false
		}
	}
	if strings.HasPrefix(pnp, `PCI\`) {
		for _, ven := range []string{
			"VEN_10DE", // NVIDIA
			"VEN_1002", // AMD / ATI
			"VEN_8086", // Intel
			"VEN_1ED5", // Moore Threads
			"VEN_19E5", // Huawei
			"VEN_1D94", // Hygon
			"VEN_168C", // Qualcomm
			"VEN_5143", // Qualcomm
			"VEN_6766", // Glenfly / Zhaoxin
		} {
			if strings.Contains(pnp, ven) {
				return true
			}
		}
		return false
	}
	if strings.HasPrefix(pnp, `VMBUS\`) {
		// Allow Hyper-V GPU-PV pass-through only for real GPU silicon vendors.
		switch normalizedVendor {
		case "NVIDIA", "AMD", "Intel", "Moore Threads":
			return true
		default:
			return false
		}
	}
	if strings.HasPrefix(pnp, `ACPI\`) {
		upperVendor := strings.ToUpper(normalizedVendor)
		return strings.Contains(pnp, "QCOM") ||
			strings.Contains(pnp, "ADRENO") ||
			strings.Contains(upperVendor, "QUALCOMM") ||
			strings.Contains(upperVendor, "ADRENO") ||
			strings.Contains(upperVendor, "SNAPDRAGON") ||
			strings.Contains(upperVendor, "APPLE")
	}
	return false
}

func normalizeGPUVendor(raw, name string) string {
	combined := strings.ToLower(strings.TrimSpace(raw + " " + name))
	switch {
	case strings.Contains(combined, "nvidia") || strings.Contains(combined, "geforce") || strings.Contains(combined, "quadro") || strings.Contains(combined, "tesla"):
		return "NVIDIA"
	case strings.Contains(combined, "amd") || strings.Contains(combined, "ati") || strings.Contains(combined, "radeon"):
		return "AMD"
	case strings.Contains(combined, "intel") || strings.Contains(combined, "arc ") || strings.Contains(combined, "iris") || strings.Contains(combined, "uhd graphics"):
		return "Intel"
	case strings.Contains(combined, "moore threads") || strings.Contains(combined, "mthreads"):
		return "Moore Threads"
	case strings.Contains(combined, "apple"):
		return "Apple"
	default:
		return cleanGPUText(raw, 64)
	}
}

func inferWindowsDirectXVersion(driverVersion, dxRegVersion string) string {
	ver := strings.TrimSpace(driverVersion)
	if ver != "" {
		parts := strings.Split(ver, ".")
		if major, err := strconv.Atoi(parts[0]); err == nil {
			// WDDM 2.0+ (driver major >= 20) on Windows 10/11 corresponds to DirectX 12.
			if major >= 20 {
				return "12"
			}
			if major >= 10 {
				return "11"
			}
		}
	}
	if strings.HasPrefix(strings.TrimSpace(dxRegVersion), "4.09") {
		return "12"
	}
	return ""
}

func parseWindowsGPUStaticJSON(raw string) ([]windowsGPUStaticAdapter, error) {
	trimmed := strings.TrimSpace(strings.TrimPrefix(raw, "\uFEFF"))
	if trimmed == "" {
		return nil, nil
	}
	var payload windowsGPUStaticPayload
	if err := json.Unmarshal([]byte(trimmed), &payload); err != nil {
		// Handle single-object adapters when PowerShell emits an object instead of array.
		var alt struct {
			SharedMemoryTotal uint64                     `json:"shared_memory_total"`
			DirectXRegVersion string                     `json:"directx_reg_version"`
			Adapters          windowsGPUStaticRawAdapter `json:"adapters"`
		}
		if err2 := json.Unmarshal([]byte(trimmed), &alt); err2 != nil {
			return nil, err
		}
		payload.SharedMemoryTotal = alt.SharedMemoryTotal
		payload.DirectXRegVersion = alt.DirectXRegVersion
		if strings.TrimSpace(alt.Adapters.Name) != "" {
			payload.Adapters = []windowsGPUStaticRawAdapter{alt.Adapters}
		}
	}
	adapters := make([]windowsGPUStaticAdapter, 0, len(payload.Adapters))
	for _, rawAdapter := range payload.Adapters {
		name := cleanGPUText(rawAdapter.Name, 160)
		vendor := normalizeGPUVendor(rawAdapter.Vendor, name)
		if name == "" || isIgnoredVirtualGPUName(name, vendor) || !isHardwareWindowsGPUPnPID(rawAdapter.PNPDeviceID, vendor) {
			continue
		}
		driverVer := cleanGPUText(rawAdapter.DriverVersion, 64)
		adapters = append(adapters, windowsGPUStaticAdapter{
			Index:             len(adapters),
			ID:                cleanGPUText(rawAdapter.PNPDeviceID, 128),
			Name:              name,
			Vendor:            vendor,
			DriverVersion:     driverVer,
			DriverDate:        cleanGPUText(rawAdapter.DriverDate, 32),
			DirectXVersion:    inferWindowsDirectXVersion(driverVer, payload.DirectXRegVersion),
			MemoryTotal:       rawAdapter.MemoryBytes,
			SharedMemoryTotal: payload.SharedMemoryTotal,
		})
	}
	return adapters, nil
}

func parseWindowsGPUDynamicJSON(raw string) (map[int]*windowsGPUDynamicAgg, error) {
	trimmed := strings.TrimSpace(strings.TrimPrefix(raw, "\uFEFF"))
	if trimmed == "" {
		return nil, nil
	}
	var envelope struct {
		Engines json.RawMessage `json:"engines"`
		Memory  json.RawMessage `json:"memory"`
	}
	if err := json.Unmarshal([]byte(trimmed), &envelope); err != nil {
		return nil, err
	}
	engines, err := unmarshalWindowsPayloadSlice[windowsGPUEngineSample](envelope.Engines)
	if err != nil {
		return nil, err
	}
	memory, err := unmarshalWindowsPayloadSlice[windowsGPUMemorySample](envelope.Memory)
	if err != nil {
		return nil, err
	}
	payload := windowsGPUDynamicPayload{
		Engines: engines,
		Memory:  memory,
	}
	result := make(map[int]*windowsGPUDynamicAgg)
	getAgg := func(phys int) *windowsGPUDynamicAgg {
		agg, ok := result[phys]
		if !ok {
			agg = &windowsGPUDynamicAgg{}
			result[phys] = agg
		}
		return agg
	}
	addEngine := func(dst **float64, val float64) {
		if val < 0 || math.IsNaN(val) || math.IsInf(val, 0) {
			return
		}
		if *dst == nil {
			v := clampPercent(val)
			*dst = &v
			return
		}
		v := clampPercent(**dst + val)
		*dst = &v
	}

	for _, e := range payload.Engines {
		phys := extractWindowsPhysIndex(e.Name)
		agg := getAgg(phys)
		engMatch := winEngTypeRe.FindStringSubmatch(e.Name)
		if len(engMatch) < 2 {
			addEngine(&agg.EngineOther, e.Utilization)
			continue
		}
		engType := strings.ToLower(engMatch[1])
		switch {
		case engType == "3d" || strings.HasPrefix(engType, "3d_"):
			addEngine(&agg.Engine3D, e.Utilization)
		case engType == "copy" || strings.HasPrefix(engType, "copy"):
			addEngine(&agg.EngineCopy, e.Utilization)
		case strings.HasPrefix(engType, "videoencode") || strings.HasPrefix(engType, "encode"):
			addEngine(&agg.EngineEncode, e.Utilization)
		case strings.HasPrefix(engType, "videodecode") || strings.HasPrefix(engType, "decode"):
			addEngine(&agg.EngineDecode, e.Utilization)
		default:
			addEngine(&agg.EngineOther, e.Utilization)
		}
	}

	for _, m := range payload.Memory {
		phys := extractWindowsPhysIndex(m.Name)
		agg := getAgg(phys)
		if m.DedicatedUsage > agg.DedicatedUse {
			agg.DedicatedUse = m.DedicatedUsage
		}
		if m.SharedUsage > agg.SharedUse {
			agg.SharedUse = m.SharedUsage
		}
	}
	return result, nil
}

func extractWindowsPhysIndex(name string) int {
	if match := winPhysIdxRe.FindStringSubmatch(name); len(match) >= 2 {
		if idx, err := strconv.Atoi(match[1]); err == nil && idx >= 0 {
			return idx
		}
	}
	return 0
}

func mergeWindowsAndNVIDIAGPUs(
	staticAdapters []windowsGPUStaticAdapter,
	dynamic map[int]*windowsGPUDynamicAgg,
	nvidiaGPUs []GPUInfo,
	includeStatic bool,
) []GPUInfo {
	if len(staticAdapters) == 0 {
		return nvidiaGPUs
	}

	usedNV := make([]bool, len(nvidiaGPUs))
	findNVIDIA := func(adapter windowsGPUStaticAdapter) *GPUInfo {
		targetName := strings.ToLower(strings.TrimSpace(adapter.Name))
		for i := range nvidiaGPUs {
			if usedNV[i] {
				continue
			}
			nvName := strings.ToLower(strings.TrimSpace(nvidiaGPUs[i].Name))
			if nvName != "" && targetName != "" && (nvName == targetName || strings.Contains(targetName, nvName) || strings.Contains(nvName, targetName)) {
				usedNV[i] = true
				return &nvidiaGPUs[i]
			}
		}
		if adapter.Vendor == "NVIDIA" {
			for i := range nvidiaGPUs {
				if !usedNV[i] {
					usedNV[i] = true
					return &nvidiaGPUs[i]
				}
			}
		}
		return nil
	}

	out := make([]GPUInfo, 0, len(staticAdapters))
	for i, adapter := range staticAdapters {
		gpu := GPUInfo{
			Index:             i,
			ID:                adapter.ID,
			MemoryTotal:       adapter.MemoryTotal,
			SharedMemoryTotal: adapter.SharedMemoryTotal,
		}
		if includeStatic {
			gpu.Name = adapter.Name
			gpu.Vendor = adapter.Vendor
			gpu.DriverVersion = adapter.DriverVersion
			gpu.DriverDate = adapter.DriverDate
			gpu.DirectXVersion = adapter.DirectXVersion
		}

		if agg, ok := dynamic[i]; ok && agg != nil {
			gpu.Engine3DPercent = sanitizeOptionalPercentPtr(agg.Engine3D)
			gpu.EngineCopyPercent = sanitizeOptionalPercentPtr(agg.EngineCopy)
			gpu.EngineVideoEncodePercent = sanitizeOptionalPercentPtr(agg.EngineEncode)
			gpu.EngineVideoDecodePercent = sanitizeOptionalPercentPtr(agg.EngineDecode)
			maxUtil := 0.0
			for _, ptr := range []*float64{agg.Engine3D, agg.EngineCopy, agg.EngineEncode, agg.EngineDecode, agg.EngineOther} {
				if ptr != nil && *ptr > maxUtil {
					maxUtil = *ptr
				}
			}
			gpu.UtilizationPercent = clampPercent(maxUtil)
			gpu.MemoryUsed = agg.DedicatedUse
			gpu.SharedMemoryUsed = agg.SharedUse
		}

		if nv := findNVIDIA(adapter); nv != nil {
			if nv.ID != "" {
				gpu.ID = nv.ID
			}
			if nv.MemoryTotal > 0 {
				gpu.MemoryTotal = nv.MemoryTotal
			}
			if gpu.MemoryUsed == 0 && nv.MemoryUsed > 0 {
				gpu.MemoryUsed = nv.MemoryUsed
			}
			if nv.TemperatureC > 0 {
				gpu.TemperatureC = nv.TemperatureC
			}
			if nv.PowerW > 0 {
				gpu.PowerW = nv.PowerW
			}
			if gpu.UtilizationPercent == 0 && nv.UtilizationPercent > 0 {
				gpu.UtilizationPercent = nv.UtilizationPercent
			}
			if gpu.EngineVideoEncodePercent == nil && nv.EngineVideoEncodePercent != nil {
				gpu.EngineVideoEncodePercent = sanitizeOptionalPercentPtr(nv.EngineVideoEncodePercent)
			}
			if gpu.EngineVideoDecodePercent == nil && nv.EngineVideoDecodePercent != nil {
				gpu.EngineVideoDecodePercent = sanitizeOptionalPercentPtr(nv.EngineVideoDecodePercent)
			}
			if includeStatic && gpu.DriverVersion == "" && nv.DriverVersion != "" {
				gpu.DriverVersion = nv.DriverVersion
			}
		}

		if gpu.MemoryTotal > 0 {
			if gpu.MemoryUsed > gpu.MemoryTotal {
				gpu.MemoryUsed = gpu.MemoryTotal
			}
			gpu.MemoryFree = gpu.MemoryTotal - gpu.MemoryUsed
			gpu.MemoryUsedPercent = clampPercent(float64(gpu.MemoryUsed) * 100 / float64(gpu.MemoryTotal))
		}
		out = append(out, gpu)
	}
	return out
}

func runPowerShellJSON(timeout time.Duration, script string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	encoded := encodePowerShellCommand(windowsPowerShellUTF8Prefix + script)
	cmd := exec.CommandContext(ctx, resolveWindowsPowerShell(), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encoded)
	cmdutil.HideWindow(cmd)
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}
	return string(out), nil
}

func (c *Collector) collectWindowsGPUs(now time.Time, nvidiaPath string, includeStatic bool) ([]GPUInfo, error) {
	needStatic := !c.winGPUChecked || includeStatic || now.Sub(c.winGPUAdaptersAt) >= defaultStaticInfoRefreshInterval
	if needStatic {
		raw, err := runPowerShellJSON(3*time.Second, windowsGPUStaticPS)
		if err == nil {
			if adapters, parseErr := parseWindowsGPUStaticJSON(raw); parseErr == nil {
				c.winGPUAdapters = adapters
				c.winGPUAdaptersAt = now
				c.winGPUChecked = true
			} else if !c.winGPUChecked || len(c.winGPUAdapters) == 0 {
				c.winGPUAdaptersAt = now.Add(-defaultStaticInfoRefreshInterval + 60*time.Second)
				c.winGPUChecked = true
			}
		} else if !c.winGPUChecked || len(c.winGPUAdapters) == 0 {
			c.winGPUAdaptersAt = now.Add(-defaultStaticInfoRefreshInterval + 60*time.Second)
			c.winGPUChecked = true
		}
	}

	if len(c.winGPUAdapters) == 0 && nvidiaPath == "" {
		return nil, nil
	}

	var nvidiaGPUs []GPUInfo
	if nvidiaPath != "" {
		if nv, err := runNVIDIAGPUSample(nvidiaPath, true); err == nil {
			nvidiaGPUs = nv
		}
	}

	var dynamic map[int]*windowsGPUDynamicAgg
	if len(c.winGPUAdapters) > 0 {
		needDynamic := c.winGPUDynamicAt.IsZero() || now.Sub(c.winGPUDynamicAt) >= windowsGPUDynamicThrottleInterval
		if needDynamic {
			if rawDyn, err := runPowerShellJSON(2500*time.Millisecond, windowsGPUDynamicPS); err == nil {
				if parsed, parseErr := parseWindowsGPUDynamicJSON(rawDyn); parseErr == nil {
					c.winGPUDynamic = parsed
					c.winGPUDynamicAt = now
				}
			}
		}
		dynamic = c.winGPUDynamic
	}

	return mergeWindowsAndNVIDIAGPUs(c.winGPUAdapters, dynamic, nvidiaGPUs, includeStatic), nil
}

// collectLinuxSysfsGPUs inspects <hostRoot>/sys/class/drm/card* for hardware AMD/Intel/NVIDIA GPUs
// when nvidia-smi is unavailable, skipping virtual/BMC VGA adapters (QEMU/VirtIO/ASPEED/Matrox).
func collectLinuxSysfsGPUs(hostRoot string, includeStatic bool) ([]GPUInfo, error) {
	return collectLinuxSysfsGPUsWithOptions(hostRoot, includeStatic, true)
}

func collectLinuxSysfsGPUsWithOptions(hostRoot string, includeStatic bool, includeNVIDIA bool) ([]GPUInfo, error) {
	root := strings.TrimSpace(hostRoot)
	if root == "" {
		root = "/"
	}
	drmDir := filepath.Join(root, "sys", "class", "drm")
	entries, err := os.ReadDir(drmDir)
	if err != nil {
		return nil, nil
	}
	cardNames := make([]string, 0, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, "card") || strings.Contains(name, "-") {
			continue
		}
		if _, err := strconv.Atoi(strings.TrimPrefix(name, "card")); err != nil {
			continue
		}
		cardNames = append(cardNames, name)
	}
	sort.Strings(cardNames)

	gpus := make([]GPUInfo, 0, len(cardNames))
	for _, cardName := range cardNames {
		devDir := filepath.Join(drmDir, cardName, "device")
		vendorHex := strings.ToLower(strings.TrimSpace(readSmallTextFile(filepath.Join(devDir, "vendor"), 64)))
		var vendor string
		switch vendorHex {
		case "0x1002":
			vendor = "AMD"
		case "0x8086":
			vendor = "Intel"
		case "0x10de":
			if !includeNVIDIA {
				continue
			}
			vendor = "NVIDIA"
		default:
			// Ignore ASPEED (0x1a03), Matrox (0x102b), QEMU/Bochs (0x1234), VirtIO (0x1af4), QXL (0x1b36), VMware (0x15ad), Hyper-V (0x1414), etc.
			continue
		}

		vramTotal, hasVRAMTotal := readSysfsUint64(filepath.Join(devDir, "mem_info_vram_total"))
		vramUsed, _ := readSysfsUint64(filepath.Join(devDir, "mem_info_vram_used"))
		gttTotal, _ := readSysfsUint64(filepath.Join(devDir, "mem_info_gtt_total"))
		gttUsed, _ := readSysfsUint64(filepath.Join(devDir, "mem_info_gtt_used"))
		busyPct, hasBusy := readSysfsFloat64(filepath.Join(devDir, "gpu_busy_percent"))
		tempC, powerW, hasHwmon := readLinuxGPUHwmon(devDir)
		hasGT := pathExists(filepath.Join(drmDir, cardName, "gt_act_freq_mhz")) || pathExists(filepath.Join(drmDir, cardName, "gt", "gt0"))
		driverMod := strings.ToLower(readLinuxGPUDriverModule(devDir))
		hasNVDriver := driverMod == "nvidia" || driverMod == "nouveau"

		if vendor == "NVIDIA" {
			if !hasHwmon && !hasNVDriver {
				continue
			}
		} else {
			// Require at least one real GPU telemetry source so headless server integrated graphics without sensors are not falsely shown.
			if !hasVRAMTotal && !hasBusy && !hasHwmon && !hasGT {
				continue
			}
		}

		gpu := GPUInfo{
			Index:              len(gpus),
			ID:                 cardName,
			UtilizationPercent: clampPercent(busyPct),
			MemoryTotal:        vramTotal,
			MemoryUsed:         vramUsed,
			SharedMemoryTotal:  gttTotal,
			SharedMemoryUsed:   gttUsed,
			TemperatureC:       finiteNonNegative(tempC),
			PowerW:             finiteNonNegative(powerW),
		}
		if gpu.MemoryTotal > 0 {
			if gpu.MemoryUsed > gpu.MemoryTotal {
				gpu.MemoryUsed = gpu.MemoryTotal
			}
			gpu.MemoryFree = gpu.MemoryTotal - gpu.MemoryUsed
			gpu.MemoryUsedPercent = clampPercent(float64(gpu.MemoryUsed) * 100 / float64(gpu.MemoryTotal))
		}
		if includeStatic {
			gpu.Vendor = vendor
			gpu.Name = readLinuxGPUName(devDir, vendor)
			gpu.DriverVersion = readLinuxGPUDriverVersion(root, devDir, vendor)
		}
		gpus = append(gpus, gpu)
	}
	return gpus, nil
}

func readLinuxGPUHwmon(devDir string) (tempC float64, powerW float64, found bool) {
	hwmonDir := filepath.Join(devDir, "hwmon")
	entries, err := os.ReadDir(hwmonDir)
	if err != nil {
		return 0, 0, false
	}
	for _, entry := range entries {
		dir := filepath.Join(hwmonDir, entry.Name())
		if milliC, ok := readSysfsFloat64(filepath.Join(dir, "temp1_input")); ok && milliC > 0 {
			tempC = milliC / 1000.0
			found = true
		}
		if microW, ok := readSysfsFloat64(filepath.Join(dir, "power1_average")); ok && microW > 0 {
			powerW = microW / 1_000_000.0
			found = true
		} else if microW, ok := readSysfsFloat64(filepath.Join(dir, "power1_input")); ok && microW > 0 {
			powerW = microW / 1_000_000.0
			found = true
		}
		if found {
			break
		}
	}
	return tempC, powerW, found
}

func readLinuxGPUName(devDir, vendor string) string {
	if prod := cleanGPUText(readSmallTextFile(filepath.Join(devDir, "product_name"), 256), 160); prod != "" {
		return prod
	}
	devHex := strings.TrimSpace(readSmallTextFile(filepath.Join(devDir, "device"), 64))
	if devHex != "" {
		return fmt.Sprintf("%s GPU (%s)", vendor, devHex)
	}
	return vendor + " GPU"
}

func readLinuxGPUDriverModule(devDir string) string {
	if uevent := readSmallTextFile(filepath.Join(devDir, "uevent"), 2048); uevent != "" {
		for _, line := range strings.Split(uevent, "\n") {
			if strings.HasPrefix(line, "DRIVER=") {
				return strings.TrimSpace(strings.TrimPrefix(line, "DRIVER="))
			}
		}
	}
	return ""
}

func readLinuxGPUDriverVersion(root, devDir, vendor string) string {
	driverMod := readLinuxGPUDriverModule(devDir)
	if driverMod != "" {
		if ver := cleanGPUText(readSmallTextFile(filepath.Join(root, "sys", "module", driverMod, "version"), 128), 64); ver != "" {
			return ver
		}
	}
	if rel := cleanGPUText(readSmallTextFile(filepath.Join(root, "proc", "sys", "kernel", "osrelease"), 128), 64); rel != "" {
		if driverMod != "" {
			return fmt.Sprintf("%s (%s)", driverMod, rel)
		}
		return rel
	}
	return cleanGPUText(vendor, 64)
}

func readSysfsUint64(path string) (uint64, bool) {
	raw := strings.TrimSpace(readSmallTextFile(path, 128))
	if raw == "" {
		return 0, false
	}
	v, err := strconv.ParseUint(raw, 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func readSysfsFloat64(path string) (float64, bool) {
	raw := strings.TrimSpace(readSmallTextFile(path, 128))
	if raw == "" {
		return 0, false
	}
	v, err := strconv.ParseFloat(raw, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}
