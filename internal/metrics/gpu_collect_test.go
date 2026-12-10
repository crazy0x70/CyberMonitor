package metrics

import (
	"errors"
	"math"
	"sync"
	"testing"
	"time"
)

func TestGPUCollectorParsersAndWindowsMergeContract(t *testing.T) {
	t.Run("NVIDIA SMI 12-col, 10-col, and malformed safety", func(t *testing.T) {
		raw12 := "0, GPU-abc, NVIDIA GeForce RTX 2060 SUPER, 576.80, 3, 4, [Not Supported], 8192, 716, 7476, 52, 48.5\n" +
			"1, GPU-def, NVIDIA GeForce RTX 4090, [N/A], 62, 12, 5, 24576, 18000, 6576, 68, 290.2\n"
		gpus, err := parseNVIDIAGPUStats(raw12, true)
		if err != nil || len(gpus) != 2 || gpus[0].Name != "NVIDIA GeForce RTX 2060 SUPER" || gpus[0].TemperatureC != 52 || gpus[0].PowerW != 48.5 ||
			gpus[0].EngineVideoEncodePercent == nil || *gpus[0].EngineVideoEncodePercent != 4 || gpus[0].EngineVideoDecodePercent != nil ||
			gpus[1].DriverVersion != "" || gpus[1].EngineVideoDecodePercent == nil || *gpus[1].EngineVideoDecodePercent != 5 {
			t.Fatalf("unexpected 12-col NVIDIA parse: err=%v gpus=%+v", err, gpus)
		}
		raw10 := "0, GPU-legacy, Tesla T4, 535.129.03, 40, 15360, 4096, 11264, 55, 38.0\n"
		if legacy, err := parseNVIDIAGPUStats(raw10, true); err != nil || len(legacy) != 1 || legacy[0].TemperatureC != 55 || legacy[0].Name != "Tesla T4" {
			t.Fatalf("unexpected 10-col NVIDIA parse: err=%v gpus=%+v", err, legacy)
		}
		if bad, err := parseNVIDIAGPUStats("malformed,row\n\n", true); err == nil && len(bad) != 0 {
			t.Fatalf("expected malformed NVIDIA CSV rejected or empty, got %+v", bad)
		}
	})

	t.Run("Windows static virtual-adapter filtering, single-object dynamic JSON, and NVIDIA merge", func(t *testing.T) {
		staticJSON := `{
			"shared_memory_total": 68719476736,
			"directx_reg_version": "4.09.00.0904",
			"adapters": [
				{"name": "Microsoft Basic Display Adapter", "vendor": "Microsoft", "pnp_device_id": "ROOT\\BASICDISPLAY\\0000", "driver_version": "10.0.22621.1", "memory_bytes": 0},
				{"name": "GameViewer Virtual Display Adapter", "vendor": "NetEase", "pnp_device_id": "ROOT\\DISPLAY\\0000", "memory_bytes": 0},
				{"name": "GameViewer Virtual Display Adapter", "vendor": "", "pnp_device_id": "", "memory_bytes": 0},
				{"name": "IddSampleDriver Device HDR", "vendor": "Indirect Display", "pnp_device_id": "SWD\\DRIVERENUM\\IDD_0", "memory_bytes": 0},
				{"name": "Spacedesk Graphics Adapter", "vendor": "datronicsoft", "pnp_device_id": "ROOT\\DISPLAY\\0002", "memory_bytes": 0},
				{"name": "VMware SVGA 3D", "vendor": "VMware, Inc.", "pnp_device_id": "PCI\\VEN_15AD&DEV_0405&SUBSYS_040515AD&REV_00", "memory_bytes": 134217728},
				{"name": "Custom Unknown Software Monitor", "vendor": "UnknownCorp", "pnp_device_id": "ROOT\\DISPLAY\\0009", "memory_bytes": 0},
				{"name": "NVIDIA GeForce RTX 2060 SUPER", "vendor": "NVIDIA", "pnp_device_id": "PCI\\VEN_10DE&DEV_1F06&SUBSYS_00000000&REV_A1", "driver_version": "32.0.15.7680", "driver_date": "2025-06-12", "memory_bytes": 8589934592}
			]
		}`
		adapters, err := parseWindowsGPUStaticJSON(staticJSON)
		if err != nil || len(adapters) != 1 || adapters[0].Index != 0 || adapters[0].DriverVersion != "32.0.15.7680" || adapters[0].DriverDate != "2025-06-12" || adapters[0].DirectXVersion != "12" {
			t.Fatalf("unexpected Windows static adapters: err=%v adapters=%+v", err, adapters)
		}
		dynJSON := `{
			"engines": [
				{"name": "pid_1234_luid_0x0_0x1_phys_0_eng_0_engtype_3D", "utilization": 1},
				{"name": "pid_1234_luid_0x0_0x1_phys_0_eng_1_engtype_Copy", "utilization": 0},
				{"name": "pid_1234_luid_0x0_0x1_phys_0_eng_2_engtype_VideoEncode", "utilization": 3},
				{"name": "pid_1234_luid_0x0_0x1_phys_0_eng_3_engtype_VideoDecode", "utilization": 0}
			],
			"memory": [{"name": "luid_0x0_0x1_phys_0", "dedicated_usage": 751619276, "shared_usage": 83886080}]
		}`
		dyn, err := parseWindowsGPUDynamicJSON(dynJSON)
		if err != nil {
			t.Fatalf("parseWindowsGPUDynamicJSON failed: %v", err)
		}
		nv := []GPUInfo{{Index: 0, ID: "GPU-rtx2060s", Name: "NVIDIA GeForce RTX 2060 SUPER", TemperatureC: 52, PowerW: 46.5, MemoryTotal: 8 << 30}}
		merged := mergeWindowsAndNVIDIAGPUs(adapters, dyn, nv, true)
		if len(merged) != 1 {
			t.Fatalf("expected 1 merged GPU, got %d", len(merged))
		}
		g := merged[0]
		if g.UtilizationPercent != 3 || g.TemperatureC != 52 || g.PowerW != 46.5 ||
			g.Engine3DPercent == nil || *g.Engine3DPercent != 1 || g.EngineVideoEncodePercent == nil || *g.EngineVideoEncodePercent != 3 ||
			g.SharedMemoryTotal != 68719476736 || g.SharedMemoryUsed != 83886080 ||
			g.DriverVersion != "32.0.15.7680" || g.DriverDate != "2025-06-12" || g.DirectXVersion != "12" {
			t.Fatalf("unexpected merged Windows+NVIDIA GPU: %+v", g)
		}

		singleRaw := `{"engines":{"name":"pid_1_luid_0x0_0x1_phys_0_eng_0_engtype_3D","utilization":27.5},"memory":{"name":"luid_0x0_0x1_phys_0","dedicated_usage":1073741824,"shared_usage":268435456}}`
		single, err := parseWindowsGPUDynamicJSON(singleRaw)
		if err != nil || single[0] == nil || single[0].Engine3D == nil || math.Abs(*single[0].Engine3D-27.5) > 0.01 || single[0].DedicatedUse != 1073741824 || single[0].SharedUse != 268435456 {
			t.Fatalf("unexpected single-object Windows dynamic GPU parse: err=%v dyn=%+v", err, single)
		}
		if _, err := parseWindowsGPUStaticJSON("{broken"); err == nil {
			t.Fatalf("expected malformed Windows GPU static JSON to error")
		}
	})
}

func TestCollectLinuxGPUsSysfsHybridAndFallback(t *testing.T) {
	root := t.TempDir()
	// Card 0: ASPEED BMC VGA (must be ignored)
	writeFakeFile(t, root, "sys/class/drm/card0/device/vendor", "0x1a03\n")
	writeFakeFile(t, root, "sys/class/drm/card0/device/device", "0x2000\n")
	// Card 1: AMD Radeon discrete GPU with full VRAM/GTT/hwmon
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
	// Card 2: NVIDIA GPU visible via sysfs (DRIVER=nvidia + hwmon)
	writeFakeFile(t, root, "sys/class/drm/card2/device/vendor", "0x10de\n")
	writeFakeFile(t, root, "sys/class/drm/card2/device/device", "0x2684\n")
	writeFakeFile(t, root, "sys/class/drm/card2/device/uevent", "DRIVER=nvidia\n")
	writeFakeFile(t, root, "sys/class/drm/card2/device/hwmon/hwmon3/temp1_input", "47000\n")

	// 1. Hybrid host with nvidia-smi succeeding: NVIDIA from nvidia-smi + AMD from sysfs (ASPEED ignored, no duplicate NVIDIA).
	hybrid, err := collectLinuxGPUs(root, "/usr/bin/nvidia-smi", true, func(_ string, _ bool) ([]GPUInfo, error) {
		return []GPUInfo{{Index: 0, ID: "GPU-nv0", Name: "NVIDIA RTX 4090", Vendor: "NVIDIA"}}, nil
	})
	if err != nil || len(hybrid) != 2 || hybrid[0].Vendor != "NVIDIA" || hybrid[1].Vendor != "AMD" || hybrid[1].Index != 1 ||
		hybrid[1].Name != "AMD Radeon RX 7900 XTX" || hybrid[1].UtilizationPercent != 42 ||
		math.Abs(hybrid[1].TemperatureC-54.0) > 0.01 || math.Abs(hybrid[1].PowerW-120.5) > 0.01 ||
		hybrid[1].SharedMemoryTotal != 34359738368 || hybrid[1].SharedMemoryUsed != 1073741824 {
		t.Fatalf("unexpected hybrid Linux GPUs: err=%v gpus=%+v", err, hybrid)
	}

	// 2. Fallback to sysfs when nvidia-smi errors: both AMD and 0x10de NVIDIA appear.
	fallback, err := collectLinuxGPUs(root, "/usr/bin/nvidia-smi", true, func(_ string, _ bool) ([]GPUInfo, error) {
		return nil, errors.New("nvidia-smi failed")
	})
	if err != nil || len(fallback) != 2 || fallback[0].Vendor != "AMD" || fallback[1].Vendor != "NVIDIA" || math.Abs(fallback[1].TemperatureC-47.0) > 0.01 {
		t.Fatalf("unexpected sysfs fallback GPUs: err=%v gpus=%+v", err, fallback)
	}
}

func TestCollectGPUStatsAsyncRefreshStaticPreservationAndErrorSafety(t *testing.T) {
	waitIdle := func(c *Collector) {
		deadline := time.Now().Add(time.Second)
		for time.Now().Before(deadline) {
			c.gpuMu.Lock()
			busy := c.gpuRefreshing
			c.gpuMu.Unlock()
			if !busy {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatal("timed out waiting for async GPU refresh")
	}

	c := NewCollector("node-gpu", "node-gpu", "", nil)
	t0 := time.Now()

	// 1. Initial static sample populates both ID-keyed and index-only GPUs synchronously.
	gpus, ok := c.collectGPUStatsAt(t0, true, func(_ string, includeStatic bool) ([]GPUInfo, error) {
		if !includeStatic {
			t.Fatal("expected initial sample includeStatic=true")
		}
		return []GPUInfo{
			{Index: 0, ID: "GPU-rtx4090", Name: "NVIDIA GeForce RTX 4090", Vendor: "NVIDIA", DriverVersion: "576.80", DriverDate: "2025-06-12", DirectXVersion: "12", SharedMemoryTotal: 68719476736, UtilizationPercent: 15},
			{Index: 1, Name: "Apple M3 Max", Vendor: "Apple", DriverVersion: "15.0", UtilizationPercent: 5},
		}, nil
	})
	if !ok || len(gpus) != 2 {
		t.Fatalf("unexpected initial GPU sample: ok=%v gpus=%+v", ok, gpus)
	}

	// 2. Dynamic async refresh is non-blocking, returns cached sample immediately, and preserves static metadata for both ID & index GPUs.
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	start := time.Now()
	cachedImmediate, ok2 := c.collectGPUStatsAt(t0.Add(gpuSampleRefreshInterval+time.Second), false, func(_ string, includeStatic bool) ([]GPUInfo, error) {
		if includeStatic {
			t.Fatal("expected dynamic refresh includeStatic=false")
		}
		started <- struct{}{}
		<-release
		return []GPUInfo{
			{Index: 0, ID: "GPU-rtx4090", UtilizationPercent: 72},
			{Index: 1, UtilizationPercent: 40},
		}, nil
	})
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond || !ok2 || len(cachedImmediate) != 2 || cachedImmediate[0].UtilizationPercent != 15 {
		t.Fatalf("expected non-blocking cached return, took=%v ok=%v gpus=%+v", elapsed, ok2, cachedImmediate)
	}
	<-started
	close(release)
	waitIdle(c)

	afterDyn, okDyn := c.collectGPUStatsAt(time.Now(), false, func(_ string, _ bool) ([]GPUInfo, error) {
		t.Fatal("unexpected probe while fresh cache valid")
		return nil, nil
	})
	if !okDyn || len(afterDyn) != 2 ||
		afterDyn[0].Name != "NVIDIA GeForce RTX 4090" || afterDyn[0].DriverVersion != "576.80" || afterDyn[0].DriverDate != "2025-06-12" ||
		afterDyn[0].DirectXVersion != "12" || afterDyn[0].SharedMemoryTotal != 68719476736 || afterDyn[0].UtilizationPercent != 72 ||
		afterDyn[1].Name != "Apple M3 Max" || afterDyn[1].Vendor != "Apple" || afterDyn[1].DriverVersion != "15.0" || afterDyn[1].UtilizationPercent != 40 {
		t.Fatalf("static metadata lost across dynamic refresh: %+v", afterDyn)
	}

	// 3. Concurrent ForceStaticRefresh while dynamic refresh is in flight is race-free and triggers immediate follow-up static sample.
	started2 := make(chan struct{}, 1)
	release2 := make(chan struct{})
	var mu sync.Mutex
	var staticCalls int
	_, _ = c.collectGPUStatsAt(time.Now().Add(gpuSampleRefreshInterval+time.Second), false, func(_ string, includeStatic bool) ([]GPUInfo, error) {
		if !includeStatic {
			started2 <- struct{}{}
			<-release2
			return []GPUInfo{{Index: 0, ID: "GPU-rtx4090", UtilizationPercent: 80}}, nil
		}
		mu.Lock()
		staticCalls++
		mu.Unlock()
		return []GPUInfo{{Index: 0, ID: "GPU-rtx4090", Name: "NVIDIA GeForce RTX 4090", Vendor: "NVIDIA", DriverVersion: "577.00", UtilizationPercent: 82}}, nil
	})
	<-started2
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); c.ForceStaticRefresh() }()
	wg.Wait()
	close(release2)
	waitIdle(c)

	mu.Lock()
	gotStaticCalls := staticCalls
	mu.Unlock()
	afterStatic, _ := c.collectGPUStatsAt(time.Now(), false, func(_ string, _ bool) ([]GPUInfo, error) { return nil, nil })
	if gotStaticCalls != 1 || len(afterStatic) != 1 || afterStatic[0].DriverVersion != "577.00" || afterStatic[0].UtilizationPercent != 82 {
		t.Fatalf("expected immediate follow-up static refresh updating driver to 577.00, staticCalls=%d gpus=%+v", gotStaticCalls, afterStatic)
	}

	// 4. Probe error clears gpuSampleStatic and returns ok=false.
	c.gpuMu.Lock()
	c.gpuRefreshing = true
	c.gpuMu.Unlock()
	_, okErr := c.executeGPUSample(time.Now(), true, func(_ string, _ bool) ([]GPUInfo, error) { return nil, errors.New("gpu probe failed") })
	c.gpuMu.Lock()
	errStatic := c.gpuSampleStatic
	c.gpuMu.Unlock()
	if okErr || errStatic {
		t.Fatalf("expected error sample ok=false and gpuSampleStatic=false, got ok=%v static=%v", okErr, errStatic)
	}
}
