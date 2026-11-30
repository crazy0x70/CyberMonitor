package metrics

import (
	"errors"
	"math"
	"sync"
	"testing"
	"time"
)

func TestParseNVIDIAGPUStats12And10Columns(t *testing.T) {
	raw12 := "0, GPU-abc, NVIDIA GeForce RTX 2060 SUPER, 576.80, 3, 4, [Not Supported], 8192, 716, 7476, 52, 48.5\n" +
		"1, GPU-def, NVIDIA GeForce RTX 4090, [N/A], 62, 12, 5, 24576, 18000, 6576, 68, 290.2\n"
	gpus, err := parseNVIDIAGPUStats(raw12, true)
	if err != nil {
		t.Fatalf("parseNVIDIAGPUStats 12-col failed: %v", err)
	}
	if len(gpus) != 2 {
		t.Fatalf("expected 2 GPUs, got %d", len(gpus))
	}
	if gpus[0].Name != "NVIDIA GeForce RTX 2060 SUPER" || gpus[0].TemperatureC != 52 || gpus[0].PowerW != 48.5 {
		t.Fatalf("unexpected GPU 0: %+v", gpus[0])
	}
	if gpus[0].EngineVideoEncodePercent == nil || *gpus[0].EngineVideoEncodePercent != 4 {
		t.Fatalf("expected GPU 0 encode=4, got %v", gpus[0].EngineVideoEncodePercent)
	}
	if gpus[0].EngineVideoDecodePercent != nil {
		t.Fatalf("expected GPU 0 decode nil for [Not Supported], got %v", *gpus[0].EngineVideoDecodePercent)
	}
	if gpus[1].DriverVersion != "" {
		t.Fatalf("expected [N/A] driver version cleaned to empty, got %q", gpus[1].DriverVersion)
	}
	if gpus[1].EngineVideoDecodePercent == nil || *gpus[1].EngineVideoDecodePercent != 5 {
		t.Fatalf("expected GPU 1 decode=5, got %v", gpus[1].EngineVideoDecodePercent)
	}

	raw10 := "0, GPU-legacy, Tesla T4, 535.129.03, 40, 15360, 4096, 11264, 55, 38.0\n"
	legacy, err := parseNVIDIAGPUStats(raw10, true)
	if err != nil || len(legacy) != 1 || legacy[0].TemperatureC != 55 || legacy[0].Name != "Tesla T4" {
		t.Fatalf("parseNVIDIAGPUStats 10-col failed: err=%v gpus=%+v", err, legacy)
	}
}

func TestWindowsGPUParseAndMerge(t *testing.T) {
	staticJSON := `{
		"shared_memory_total": 68719476736,
		"directx_reg_version": "4.09.00.0904",
		"adapters": [
			{
				"name": "Microsoft Basic Display Adapter",
				"vendor": "Microsoft",
				"pnp_device_id": "ROOT\\BASICDISPLAY\\0000",
				"driver_version": "10.0.22621.1",
				"driver_date": "2006-06-21",
				"memory_bytes": 0
			},
			{
				"name": "NVIDIA GeForce RTX 2060 SUPER",
				"vendor": "NVIDIA",
				"pnp_device_id": "PCI\\VEN_10DE&DEV_1F06",
				"driver_version": "32.0.15.7680",
				"driver_date": "2025-06-12",
				"memory_bytes": 8589934592
			}
		]
	}`
	adapters, err := parseWindowsGPUStaticJSON(staticJSON)
	if err != nil {
		t.Fatalf("parseWindowsGPUStaticJSON failed: %v", err)
	}
	if len(adapters) != 1 {
		t.Fatalf("expected 1 physical adapter (Basic Display filtered), got %d: %+v", len(adapters), adapters)
	}
	if adapters[0].DriverVersion != "32.0.15.7680" || adapters[0].DriverDate != "2025-06-12" || adapters[0].DirectXVersion != "12" {
		t.Fatalf("unexpected static adapter: %+v", adapters[0])
	}

	dynamicJSON := `{
		"engines": [
			{"name": "pid_1234_luid_0x0_0x1_phys_0_eng_0_engtype_3D", "utilization": 1},
			{"name": "pid_1234_luid_0x0_0x1_phys_0_eng_1_engtype_Copy", "utilization": 0},
			{"name": "pid_1234_luid_0x0_0x1_phys_0_eng_2_engtype_VideoEncode", "utilization": 3},
			{"name": "pid_1234_luid_0x0_0x1_phys_0_eng_3_engtype_VideoDecode", "utilization": 0}
		],
		"memory": [
			{"name": "luid_0x0_0x1_phys_0", "dedicated_usage": 751619276, "shared_usage": 83886080}
		]
	}`
	dyn, err := parseWindowsGPUDynamicJSON(dynamicJSON)
	if err != nil {
		t.Fatalf("parseWindowsGPUDynamicJSON failed: %v", err)
	}
	nv := []GPUInfo{{
		Index:        0,
		ID:           "GPU-rtx2060s",
		Name:         "NVIDIA GeForce RTX 2060 SUPER",
		TemperatureC: 52,
		PowerW:       46.5,
		MemoryTotal:  8 * 1024 * 1024 * 1024,
	}}
	merged := mergeWindowsAndNVIDIAGPUs(adapters, dyn, nv, true)
	if len(merged) != 1 {
		t.Fatalf("expected 1 merged GPU, got %d", len(merged))
	}
	g := merged[0]
	if g.UtilizationPercent != 3 || g.TemperatureC != 52 || g.PowerW != 46.5 {
		t.Fatalf("unexpected utilization/temp/power: %+v", g)
	}
	if g.Engine3DPercent == nil || *g.Engine3DPercent != 1 || g.EngineVideoEncodePercent == nil || *g.EngineVideoEncodePercent != 3 {
		t.Fatalf("unexpected engine breakdown: 3D=%v Encode=%v", g.Engine3DPercent, g.EngineVideoEncodePercent)
	}
	if g.SharedMemoryTotal != 68719476736 || g.SharedMemoryUsed != 83886080 {
		t.Fatalf("unexpected shared memory: total=%d used=%d", g.SharedMemoryTotal, g.SharedMemoryUsed)
	}
	if g.DriverVersion != "32.0.15.7680" || g.DriverDate != "2025-06-12" || g.DirectXVersion != "12" {
		t.Fatalf("unexpected Windows driver metadata: %+v", g)
	}
}

func TestWindowsGPUFiltersVirtualDisplayAdapters(t *testing.T) {
	staticJSON := `{
		"shared_memory_total": 34359738368,
		"directx_reg_version": "4.09.00.0904",
		"adapters": [
			{
				"name": "GameViewer Virtual Display Adapter",
				"vendor": "NetEase",
				"pnp_device_id": "ROOT\\DISPLAY\\0000",
				"driver_version": "1.0.0.1",
				"memory_bytes": 0
			},
			{
				"name": "GameViewer Virtual Display Adapter",
				"vendor": "",
				"pnp_device_id": "",
				"driver_version": "1.0.0.1",
				"memory_bytes": 0
			},
			{
				"name": "IddSampleDriver Device HDR",
				"vendor": "Indirect Display",
				"pnp_device_id": "SWD\\DRIVERENUM\\IDD_0",
				"memory_bytes": 0
			},
			{
				"name": "Spacedesk Graphics Adapter",
				"vendor": "datronicsoft",
				"pnp_device_id": "ROOT\\DISPLAY\\0002",
				"memory_bytes": 0
			},
			{
				"name": "VMware SVGA 3D",
				"vendor": "VMware, Inc.",
				"pnp_device_id": "PCI\\VEN_15AD&DEV_0405&SUBSYS_040515AD&REV_00",
				"memory_bytes": 134217728
			},
			{
				"name": "Custom Unknown Software Monitor",
				"vendor": "UnknownCorp",
				"pnp_device_id": "ROOT\\DISPLAY\\0009",
				"memory_bytes": 0
			},
			{
				"name": "NVIDIA GeForce RTX 2060 SUPER",
				"vendor": "NVIDIA",
				"pnp_device_id": "PCI\\VEN_10DE&DEV_1F06&SUBSYS_00000000&REV_A1",
				"driver_version": "32.0.15.7680",
				"driver_date": "2025-06-12",
				"memory_bytes": 8589934592
			}
		]
	}`

	adapters, err := parseWindowsGPUStaticJSON(staticJSON)
	if err != nil {
		t.Fatalf("parseWindowsGPUStaticJSON failed: %v", err)
	}
	if len(adapters) != 1 {
		t.Fatalf("expected only 1 real hardware GPU after filtering virtual displays, got %d: %+v", len(adapters), adapters)
	}
	if adapters[0].Index != 0 || adapters[0].Name != "NVIDIA GeForce RTX 2060 SUPER" {
		t.Fatalf("expected RTX 2060 SUPER at index 0, got %+v", adapters[0])
	}
}

func TestCollectLinuxSysfsGPUs(t *testing.T) {
	root := t.TempDir()
	// Card 0: ASPEED BMC VGA (must be ignored)
	writeFakeFile(t, root, "sys/class/drm/card0/device/vendor", "0x1a03\n")
	writeFakeFile(t, root, "sys/class/drm/card0/device/device", "0x2000\n")

	// Card 1: AMD Radeon discrete GPU
	writeFakeFile(t, root, "sys/class/drm/card1/device/vendor", "0x1002\n")
	writeFakeFile(t, root, "sys/class/drm/card1/device/device", "0x744c\n")
	writeFakeFile(t, root, "sys/class/drm/card1/device/product_name", "AMD Radeon RX 7900 XTX\n")
	writeFakeFile(t, root, "sys/class/drm/card1/device/gpu_busy_percent", "42\n")
	writeFakeFile(t, root, "sys/class/drm/card1/device/mem_info_vram_total", "25769803776\n")
	writeFakeFile(t, root, "sys/class/drm/card1/device/mem_info_vram_used", "6442450944\n")
	writeFakeFile(t, root, "sys/class/drm/card1/device/mem_info_gtt_total", "34359738368\n")
	writeFakeFile(t, root, "sys/class/drm/card1/device/mem_info_gtt_used", "1073741824\n")
	writeFakeFile(t, root, "sys/class/drm/card1/device/hwmon/hwmon2/temp1_input", "54000\n")
	writeFakeFile(t, root, "sys/class/drm/card1/device/hwmon/hwmon2/power1_average", "120500000\n")
	writeFakeFile(t, root, "sys/class/drm/card1/device/uevent", "DRIVER=amdgpu\n")
	writeFakeFile(t, root, "proc/sys/kernel/osrelease", "6.8.0-generic\n")

	gpus, err := collectLinuxSysfsGPUs(root, true)
	if err != nil {
		t.Fatalf("collectLinuxSysfsGPUs failed: %v", err)
	}
	if len(gpus) != 1 {
		t.Fatalf("expected 1 real GPU (ASPEED ignored), got %d: %+v", len(gpus), gpus)
	}
	g := gpus[0]
	if g.Vendor != "AMD" || g.Name != "AMD Radeon RX 7900 XTX" || g.UtilizationPercent != 42 {
		t.Fatalf("unexpected AMD GPU: %+v", g)
	}
	if math.Abs(g.TemperatureC-54.0) > 0.01 || math.Abs(g.PowerW-120.5) > 0.01 {
		t.Fatalf("unexpected temp/power: temp=%v power=%v", g.TemperatureC, g.PowerW)
	}
	if g.SharedMemoryTotal != 34359738368 || g.SharedMemoryUsed != 1073741824 {
		t.Fatalf("unexpected GTT shared memory: total=%d used=%d", g.SharedMemoryTotal, g.SharedMemoryUsed)
	}
}

func TestLinuxHybridGPUAndNVIDIASysfsFallback(t *testing.T) {
	root := t.TempDir()
	// Card 0: AMD discrete GPU
	writeFakeFile(t, root, "sys/class/drm/card0/device/vendor", "0x1002\n")
	writeFakeFile(t, root, "sys/class/drm/card0/device/product_name", "AMD Radeon RX 6800\n")
	writeFakeFile(t, root, "sys/class/drm/card0/device/gpu_busy_percent", "20\n")
	writeFakeFile(t, root, "sys/class/drm/card0/device/mem_info_vram_total", "17179869184\n")
	// Card 1: NVIDIA GPU visible via sysfs (DRIVER=nvidia + hwmon)
	writeFakeFile(t, root, "sys/class/drm/card1/device/vendor", "0x10de\n")
	writeFakeFile(t, root, "sys/class/drm/card1/device/device", "0x2684\n")
	writeFakeFile(t, root, "sys/class/drm/card1/device/uevent", "DRIVER=nvidia\n")
	writeFakeFile(t, root, "sys/class/drm/card1/device/hwmon/hwmon3/temp1_input", "47000\n")

	// Hybrid host with nvidia-smi succeeding: NVIDIA from nvidia-smi + AMD from sysfs (no duplicate NVIDIA).
	hybrid, err := collectLinuxGPUs(root, "/usr/bin/nvidia-smi", true, func(_ string, _ bool) ([]GPUInfo, error) {
		return []GPUInfo{{Index: 0, ID: "GPU-nv0", Name: "NVIDIA RTX 4090", Vendor: "NVIDIA"}}, nil
	})
	if err != nil {
		t.Fatalf("collectLinuxGPUs hybrid failed: %v", err)
	}
	if len(hybrid) != 2 || hybrid[0].Vendor != "NVIDIA" || hybrid[1].Vendor != "AMD" || hybrid[1].Index != 1 {
		t.Fatalf("unexpected hybrid GPUs: %+v", hybrid)
	}

	// Fallback to sysfs when nvidia-smi errors: both AMD and 0x10de NVIDIA appear.
	fallback, err := collectLinuxGPUs(root, "/usr/bin/nvidia-smi", true, func(_ string, _ bool) ([]GPUInfo, error) {
		return nil, errors.New("nvidia-smi failed")
	})
	if err != nil {
		t.Fatalf("collectLinuxGPUs fallback failed: %v", err)
	}
	if len(fallback) != 2 || fallback[0].Vendor != "AMD" || fallback[1].Vendor != "NVIDIA" || math.Abs(fallback[1].TemperatureC-47.0) > 0.01 {
		t.Fatalf("unexpected sysfs fallback GPUs: %+v", fallback)
	}
}

func TestResolvePartitionTotalCachedUsesHostRoot(t *testing.T) {
	root := t.TempDir()
	// 2048 sectors * 512 = 1048576 bytes
	writeFakeFile(t, root, "sys/class/block/vda1/size", "2048\n")
	cache := make(map[string]uint64)
	got := resolvePartitionTotalCached("/dev/vda1", root, 500000, cache)
	if got != 2048*512 {
		t.Fatalf("expected hostRoot block size %d, got %d", 2048*512, got)
	}
}

func TestParseWindowsGPUDynamicJSONSingleObject(t *testing.T) {
	raw := `{
		"engines": {"name": "pid_1_luid_0x0_0x1_phys_0_eng_0_engtype_3D", "utilization": 27.5},
		"memory": {"name": "luid_0x0_0x1_phys_0", "dedicated_usage": 1073741824, "shared_usage": 268435456}
	}`
	dyn, err := parseWindowsGPUDynamicJSON(raw)
	if err != nil {
		t.Fatalf("parseWindowsGPUDynamicJSON single-object failed: %v", err)
	}
	agg := dyn[0]
	if agg == nil || agg.Engine3D == nil || math.Abs(*agg.Engine3D-27.5) > 0.01 {
		t.Fatalf("unexpected single-object engine aggregate: %+v", agg)
	}
	if agg.DedicatedUse != 1073741824 || agg.SharedUse != 268435456 {
		t.Fatalf("unexpected single-object memory aggregate: %+v", agg)
	}
}

func TestCollectGPUStatsAsyncRefreshAndForceStaticRefreshRaceFree(t *testing.T) {
	c := NewCollector("node-gpu", "node-gpu", "", nil)
	t0 := time.Now()

	// Initial sample runs synchronously and populates cache.
	gpus, ok := c.collectGPUStatsAt(t0, true, func(_ string, includeStatic bool) ([]GPUInfo, error) {
		return []GPUInfo{{Index: 0, Name: "RTX 4090", UtilizationPercent: 10}}, nil
	})
	if !ok || len(gpus) != 1 || gpus[0].UtilizationPercent != 10 {
		t.Fatalf("unexpected initial GPU sample: ok=%v gpus=%+v", ok, gpus)
	}

	// Subsequent expired refresh must return cached sample immediately while sampling in background.
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	start := time.Now()
	gpus2, ok2 := c.collectGPUStatsAt(t0.Add(gpuSampleRefreshInterval+time.Second), false, func(_ string, _ bool) ([]GPUInfo, error) {
		started <- struct{}{}
		<-release
		return []GPUInfo{{Index: 0, Name: "RTX 4090", UtilizationPercent: 85}}, nil
	})
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Fatalf("expected subsequent GPU refresh to be async and non-blocking, took %v", elapsed)
	}
	if !ok2 || len(gpus2) != 1 || gpus2[0].UtilizationPercent != 10 {
		t.Fatalf("expected cached sample returned immediately, got ok=%v gpus=%+v", ok2, gpus2)
	}

	<-started
	// Concurrent ForceStaticRefresh while background GPU refresh is running must be race-free.
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		c.ForceStaticRefresh()
	}()
	close(release)
	wg.Wait()

	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		c.gpuMu.Lock()
		refreshing := c.gpuRefreshing
		c.gpuMu.Unlock()
		if !refreshing {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	c.gpuMu.Lock()
	gotUtil := 0.0
	if len(c.gpuSample) > 0 {
		gotUtil = c.gpuSample[0].UtilizationPercent
	}
	c.gpuMu.Unlock()
	if gotUtil != 85 {
		t.Fatalf("expected async refresh to update cached utilization to 85, got %.1f", gotUtil)
	}
}

func TestCollectGPUStatsPreservesStaticAcrossDynamicAndForceStaticRefresh(t *testing.T) {
	c := NewCollector("node-gpu-static", "node-gpu-static", "", nil)
	t0 := time.Now()

	// 1. Initial static sample populates both ID-keyed and index-only GPUs.
	gpus, ok := c.collectGPUStatsAt(t0, true, func(_ string, includeStatic bool) ([]GPUInfo, error) {
		if !includeStatic {
			t.Fatalf("expected initial sample includeStatic=true")
		}
		return []GPUInfo{
			{
				Index:              0,
				ID:                 "GPU-rtx4090",
				Name:               "NVIDIA GeForce RTX 4090",
				Vendor:             "NVIDIA",
				DriverVersion:      "576.80",
				DriverDate:         "2025-06-12",
				DirectXVersion:     "12",
				SharedMemoryTotal:  68719476736,
				UtilizationPercent: 15,
			},
			{
				Index:              1,
				Name:               "Apple M3 Max",
				Vendor:             "Apple",
				DriverVersion:      "15.0",
				UtilizationPercent: 5,
			},
		}, nil
	})
	if !ok || len(gpus) != 2 {
		t.Fatalf("unexpected initial GPU sample: ok=%v gpus=%+v", ok, gpus)
	}

	// 2. Dynamic async refresh (includeStatic=false) omits static fields; prior static metadata must be preserved.
	dynDone := make(chan struct{})
	_, _ = c.collectGPUStatsAt(t0.Add(gpuSampleRefreshInterval+time.Second), false, func(_ string, includeStatic bool) ([]GPUInfo, error) {
		defer close(dynDone)
		if includeStatic {
			t.Fatalf("expected dynamic refresh includeStatic=false")
		}
		return []GPUInfo{
			{Index: 0, ID: "GPU-rtx4090", UtilizationPercent: 72},
			{Index: 1, UtilizationPercent: 40},
		}, nil
	})
	<-dynDone
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		c.gpuMu.Lock()
		refreshing := c.gpuRefreshing
		c.gpuMu.Unlock()
		if !refreshing {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	c.gpuMu.Lock()
	cached := cloneGPUInfos(c.gpuSample)
	c.gpuMu.Unlock()
	if len(cached) != 2 {
		t.Fatalf("expected 2 cached GPUs after dynamic refresh, got %+v", cached)
	}
	if cached[0].Name != "NVIDIA GeForce RTX 4090" ||
		cached[0].Vendor != "NVIDIA" ||
		cached[0].DriverVersion != "576.80" ||
		cached[0].DriverDate != "2025-06-12" ||
		cached[0].DirectXVersion != "12" ||
		cached[0].SharedMemoryTotal != 68719476736 ||
		cached[0].UtilizationPercent != 72 {
		t.Fatalf("static metadata lost on ID-matched GPU after dynamic refresh: %+v", cached[0])
	}
	if cached[1].Name != "Apple M3 Max" ||
		cached[1].Vendor != "Apple" ||
		cached[1].DriverVersion != "15.0" ||
		cached[1].UtilizationPercent != 40 {
		t.Fatalf("static metadata lost on Index-matched GPU after dynamic refresh: %+v", cached[1])
	}

	// 3. ForceStaticRefresh while an async dynamic refresh is in flight must trigger an immediate follow-up static sample.
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	var mu sync.Mutex
	var staticCalls int
	_, _ = c.collectGPUStatsAt(time.Now().Add(gpuSampleRefreshInterval+time.Second), false, func(_ string, includeStatic bool) ([]GPUInfo, error) {
		if !includeStatic {
			started <- struct{}{}
			<-release
			return []GPUInfo{{Index: 0, ID: "GPU-rtx4090", UtilizationPercent: 80}}, nil
		}
		mu.Lock()
		staticCalls++
		mu.Unlock()
		return []GPUInfo{{
			Index:              0,
			ID:                 "GPU-rtx4090",
			Name:               "NVIDIA GeForce RTX 4090",
			Vendor:             "NVIDIA",
			DriverVersion:      "577.00",
			DriverDate:         "2025-07-01",
			DirectXVersion:     "12",
			SharedMemoryTotal:  68719476736,
			UtilizationPercent: 82,
		}}, nil
	})
	<-started
	c.ForceStaticRefresh()
	close(release)

	deadline = time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		c.gpuMu.Lock()
		refreshing := c.gpuRefreshing
		c.gpuMu.Unlock()
		if !refreshing {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	mu.Lock()
	gotStaticCalls := staticCalls
	mu.Unlock()
	if gotStaticCalls != 1 {
		t.Fatalf("expected 1 immediate follow-up static refresh, got %d", gotStaticCalls)
	}
	c.gpuMu.Lock()
	gotSampleStatic := c.gpuSampleStatic
	gotDriver := ""
	if len(c.gpuSample) > 0 {
		gotDriver = c.gpuSample[0].DriverVersion
	}
	c.gpuMu.Unlock()
	if !gotSampleStatic || gotDriver != "577.00" {
		t.Fatalf("expected follow-up static sample to update DriverVersion=577.00 and gpuSampleStatic=true, got static=%v driver=%q", gotSampleStatic, gotDriver)
	}

	// 4. Error in executeGPUSample must clear gpuSampleStatic to false.
	c.gpuMu.Lock()
	c.gpuRefreshing = true
	c.gpuMu.Unlock()
	_, okErr := c.executeGPUSample(time.Now(), true, func(_ string, _ bool) ([]GPUInfo, error) {
		return nil, errors.New("gpu probe failed")
	})
	c.gpuMu.Lock()
	errSampleStatic := c.gpuSampleStatic
	c.gpuMu.Unlock()
	if okErr || errSampleStatic {
		t.Fatalf("expected err sample to set ok=false and gpuSampleStatic=false, got ok=%v static=%v", okErr, errSampleStatic)
	}
}
