package agentrpc

import (
	"encoding/binary"
	"math"
	"math/rand/v2"
	"reflect"
	"strings"
	"testing"

	"cyber_monitor/internal/metrics"
)

func propAllMessageTargets() []any {
	return []any{
		&RegisterRequest{},
		&RegisterResponse{},
		&ConfigRequest{},
		&ConfigResponse{},
		&ReportStatsRequest{},
		&ReportStatsResponse{},
		&ReportUpdateRequest{},
		&ReportUpdateResponse{},
	}
}

func propRandString(rng *rand.Rand, maxLen int) string {
	n := rng.IntN(maxLen + 1)
	if n == 0 {
		return ""
	}
	const alphabet = "abcXYZ0123456789-_.:/ \t\n中文🚀"
	runes := []rune(alphabet)
	var b strings.Builder
	b.Grow(n)
	for range n {
		b.WriteRune(runes[rng.IntN(len(runes))])
	}
	return b.String()
}

func propRandFloat(rng *rand.Rand) float64 {
	switch rng.IntN(8) {
	case 0:
		return 0
	case 1:
		return -0.5
	case 2:
		return 100.0
	case 3:
		return rng.Float64() * 1e6
	case 4:
		return math.SmallestNonzeroFloat64
	case 5:
		return 1e300
	default:
		return (rng.Float64() - 0.25) * 200
	}
}

func propRandInt32(rng *rand.Rand) int {
	switch rng.IntN(6) {
	case 0:
		return 0
	case 1:
		return math.MaxInt32
	case 2:
		return math.MinInt32
	case 3:
		return -1
	default:
		return int(int32(rng.Uint32()))
	}
}

func propRandOptU64(rng *rand.Rand) *uint64 {
	if rng.IntN(2) == 0 {
		return nil
	}
	v := rng.Uint64()
	if v == 0 {
		v = 1 // encoding/gob drops pointers to zero values inside structs
	}
	return &v
}

func propRandOptF64(rng *rand.Rand) *float64 {
	if rng.IntN(2) == 0 {
		return nil
	}
	v := propRandFloat(rng)
	if v == 0 {
		v = 0.25 // encoding/gob drops pointers to zero values inside structs
	}
	return &v
}

func propRandReportStatsReq(rng *rand.Rand) *ReportStatsRequest {
	nDisk := rng.IntN(5)
	disks := make([]metrics.DiskPartition, nDisk)
	for i := range disks {
		disks[i] = metrics.DiskPartition{
			Device:      propRandString(rng, 24),
			Mountpoint:  propRandString(rng, 24),
			Fstype:      propRandString(rng, 12),
			Total:       rng.Uint64(),
			Used:        rng.Uint64(),
			Free:        rng.Uint64(),
			UsedPercent: propRandFloat(rng),
		}
	}
	nDD := rng.IntN(4)
	dds := make([]metrics.DiskDevice, nDD)
	for i := range dds {
		dds[i] = metrics.DiskDevice{
			Name:             propRandString(rng, 20),
			Model:            propRandString(rng, 40),
			Type:             propRandString(rng, 12),
			System:           rng.IntN(2) == 1,
			Total:            rng.Uint64(),
			Used:             rng.Uint64(),
			Free:             rng.Uint64(),
			UsedPercent:      propRandFloat(rng),
			PowerOnHours:     propRandOptU64(rng),
			ReadBytes:        propRandOptU64(rng),
			WriteBytes:       propRandOptU64(rng),
			ReadBytesPerSec:  propRandFloat(rng),
			WriteBytesPerSec: propRandFloat(rng),
		}
	}
	nGPU := rng.IntN(4)
	gpus := make([]metrics.GPUInfo, nGPU)
	for i := range gpus {
		gpus[i] = metrics.GPUInfo{
			Index:                    propRandInt32(rng),
			ID:                       propRandString(rng, 16),
			Name:                     propRandString(rng, 32),
			Vendor:                   propRandString(rng, 16),
			DriverVersion:            propRandString(rng, 16),
			DriverDate:               propRandString(rng, 16),
			DirectXVersion:           propRandString(rng, 12),
			UtilizationPercent:       propRandFloat(rng),
			Engine3DPercent:          propRandOptF64(rng),
			EngineCopyPercent:        propRandOptF64(rng),
			EngineVideoEncodePercent: propRandOptF64(rng),
			EngineVideoDecodePercent: propRandOptF64(rng),
			MemoryTotal:              rng.Uint64(),
			MemoryUsed:               rng.Uint64(),
			MemoryFree:               rng.Uint64(),
			MemoryUsedPercent:        propRandFloat(rng),
			SharedMemoryTotal:        rng.Uint64(),
			SharedMemoryUsed:         rng.Uint64(),
			TemperatureC:             propRandFloat(rng),
			PowerW:                   propRandFloat(rng),
		}
	}
	nNT := rng.IntN(5)
	nts := make([]metrics.NetworkTestResult, nNT)
	for i := range nts {
		nts[i] = metrics.NetworkTestResult{
			Name:       propRandString(rng, 24),
			Type:       propRandString(rng, 8),
			Host:       propRandString(rng, 32),
			Port:       propRandInt32(rng),
			LatencyMs:  propRandOptF64(rng),
			PacketLoss: propRandFloat(rng),
			Status:     propRandString(rng, 10),
			Error:      propRandString(rng, 40),
			CheckedAt:  int64(rng.Uint64()),
		}
	}
	longField := propRandString(rng, 24)
	if rng.IntN(4) == 0 {
		// Exercise >255 byte length-prefixed string encoding path.
		longField = strings.Repeat("a", 260+rng.IntN(80))
	}
	return &ReportStatsRequest{
		AgentToken: longField,
		Stats: metrics.NodeStats{
			NodeID:               propRandString(rng, 24),
			NodeName:             propRandString(rng, 24),
			NodeAlias:            propRandString(rng, 24),
			NodeGroup:            propRandString(rng, 24),
			Hostname:             propRandString(rng, 32),
			PublicIPv4:           propRandString(rng, 16),
			PublicIPv6:           propRandString(rng, 40),
			OS:                   propRandString(rng, 24),
			Arch:                 propRandString(rng, 12),
			Virtualization:       propRandString(rng, 16),
			StaticInfo:           rng.IntN(2) == 1,
			StaticUpdatedAt:      int64(rng.Uint64()),
			DeployMode:           propRandString(rng, 12),
			DockerManagedUpdate:  rng.IntN(2) == 1,
			AgentVersion:         propRandString(rng, 16),
			AgentUpdateDisabled:  rng.IntN(2) == 1,
			AgentUpdateInsecure:  rng.IntN(2) == 1,
			AgentRemoteUpdate:    rng.IntN(2) == 1,
			UptimeSec:            rng.Uint64(),
			Timestamp:            int64(rng.Uint64()),
			NetSpeedMbps:         propRandFloat(rng),
			CPU:                  metrics.CPUInfo{UsagePercent: propRandFloat(rng), Load1: propRandFloat(rng), Load5: propRandFloat(rng), Load15: propRandFloat(rng), Model: propRandString(rng, 40), Cores: propRandInt32(rng)},
			Memory:               metrics.MemInfo{Total: rng.Uint64(), Used: rng.Uint64(), Free: rng.Uint64(), UsedPercent: propRandFloat(rng)},
			Disk:                 disks,
			DiskType:             propRandString(rng, 12),
			DiskIO:               metrics.DiskIO{ReadBytes: rng.Uint64(), WriteBytes: rng.Uint64(), ReadBytesPerSec: propRandFloat(rng), WriteBytesPerSec: propRandFloat(rng)},
			DiskDetails:          dds,
			DiskDetailsCollected: rng.IntN(2) == 1,
			DiskDetailsUpdatedAt: int64(rng.Uint64()),
			Network:              metrics.NetworkIO{BytesSent: rng.Uint64(), BytesRecv: rng.Uint64(), TxBytesPerSec: propRandFloat(rng), RxBytesPerSec: propRandFloat(rng)},
			GPU:                  gpus,
			GPUCollected:         rng.IntN(2) == 1,
			ProcessCount:         propRandInt32(rng),
			TCPConns:             propRandInt32(rng),
			UDPConns:             propRandInt32(rng),
			NetworkTestsChanged:  rng.IntN(2) == 1,
			NetworkTests:         nts,
		},
	}
}

func propDiffReflect(path string, a, b reflect.Value) string {
	if !a.IsValid() || !b.IsValid() {
		if a.IsValid() == b.IsValid() {
			return ""
		}
		return path + ": validity mismatch"
	}
	if a.Type() != b.Type() {
		return path + ": type mismatch"
	}
	switch a.Kind() {
	case reflect.Pointer:
		if a.IsNil() || b.IsNil() {
			if a.IsNil() == b.IsNil() {
				return ""
			}
			return path + ": nil mismatch"
		}
		return propDiffReflect(path+"*", a.Elem(), b.Elem())
	case reflect.Slice:
		if a.Len() != b.Len() {
			return path + ": len mismatch"
		}
		for i := range a.Len() {
			if d := propDiffReflect(path+"[]", a.Index(i), b.Index(i)); d != "" {
				return d
			}
		}
		return ""
	case reflect.Struct:
		rt := a.Type()
		for i := range a.NumField() {
			if d := propDiffReflect(path+"."+rt.Field(i).Name, a.Field(i), b.Field(i)); d != "" {
				return d
			}
		}
		return ""
	case reflect.Float64:
		fa, fb := a.Float(), b.Float()
		if math.IsNaN(fa) && math.IsNaN(fb) {
			return ""
		}
		if fa == fb {
			return ""
		}
		return path + ": float mismatch"
	default:
		if reflect.DeepEqual(a.Interface(), b.Interface()) {
			return ""
		}
		return path + ": value mismatch"
	}
}

func propEqualValues(a, b any) bool {
	return propDiffReflect("root", reflect.ValueOf(a), reflect.ValueOf(b)) == ""
}

func FuzzBinCodecUnmarshal(f *testing.F) {
	var bc BinCodec
	rng := rand.New(rand.NewPCG(42, 99))
	validSamples := []any{
		&RegisterRequest{NodeID: "node-1", BootstrapToken: "boot-tok"},
		&RegisterResponse{NodeID: "node-1", AgentToken: "agent-tok"},
		&ConfigRequest{NodeID: "node-1", AgentToken: "tok", Capabilities: []string{AgentCapabilityDedicatedToken, AgentCapabilityRemoteUpdate}},
		&ConfigResponse{
			Alias: "Edge", Group: "Prod:SG", AgentToken: "tok",
			TestIntervalSec: 30, DiskCheckIntervalSec: 86400,
			Tests:  []metrics.NetworkTestConfig{{Name: "CF", Type: "icmp", Host: "1.1.1.1", Port: 0, IntervalSec: 15, PublicOnly: true}},
			Update: &UpdateInstruction{ID: "u1", Version: "1.2.3", DownloadURL: "https://example.com/a", ChecksumURL: "https://example.com/s", RequestedAt: 1700000000},
		},
		propRandReportStatsReq(rng),
		&ReportStatsResponse{Status: "ok", RefreshConfig: true},
		&ReportUpdateRequest{NodeID: "n", AgentToken: "t", UpdateID: "u", State: "done", Version: "1.0", Message: "ok"},
		&ReportUpdateResponse{Status: "ok"},
	}
	for _, sample := range validSamples {
		if wire, err := bc.Marshal(sample); err == nil {
			f.Add(wire)
			if len(wire) > 3 {
				f.Add(wire[:len(wire)/2])
				f.Add(append(append([]byte(nil), wire...), 0x00))
			}
		}
	}
	// Crafted adversarial payloads targeting slice-count overflow & invalid bools.
	hugeCount := make([]byte, 220)
	hugeCount[0], hugeCount[1] = binVersion, tagReportStatsReq
	binary.LittleEndian.PutUint32(hugeCount[2+185:], 0xffffffff)
	f.Add(hugeCount)
	badBool := []byte{binVersion, tagReportStatsResp, 2, 'o', 'k', 0x02}
	f.Add(badBool)
	f.Add([]byte{})
	f.Add([]byte{binVersion})

	f.Fuzz(func(t *testing.T, data []byte) {
		for _, dst := range propAllMessageTargets() {
			if err := bc.Unmarshal(data, dst); err == nil {
				// Canonical stability: any successfully decoded message must re-marshal and round-trip cleanly.
				reEncoded, mErr := bc.Marshal(dst)
				if mErr != nil {
					t.Fatalf("Marshal(%T) failed after Unmarshal succeeded: %v", dst, mErr)
				}
				dst2 := reflect.New(reflect.TypeOf(dst).Elem()).Interface()
				if err2 := bc.Unmarshal(reEncoded, dst2); err2 != nil {
					t.Fatalf("re-Unmarshal(%T) failed: %v", dst, err2)
				}
				if !propEqualValues(dst, dst2) {
					t.Fatalf("re-decode mismatch for %T", dst)
				}
			}
		}
		// Nil typed pointer and unsupported target must fail cleanly without panic.
		var nilReq *ReportStatsRequest
		if err := bc.Unmarshal(data, nilReq); err == nil {
			t.Fatalf("expected error for nil *ReportStatsRequest")
		}
		var unsupported struct{ X int }
		if err := bc.Unmarshal(data, &unsupported); err == nil {
			t.Fatalf("expected error for unsupported target type")
		}
	})
}

func TestPropBinGobEquivalence(t *testing.T) {
	var bc BinCodec
	var gc GobCodec
	rng := rand.New(rand.NewPCG(0x20261210, 0x37b00001))

	checkRoundTrip := func(t *testing.T, src any) {
		t.Helper()
		binWire, err := bc.Marshal(src)
		if err != nil {
			t.Fatalf("BinCodec.Marshal(%T): %v", src, err)
		}
		gobWire, err := gc.Marshal(src)
		if err != nil {
			t.Fatalf("GobCodec.Marshal(%T): %v", src, err)
		}
		if len(binWire) < 2 || binWire[0] != binVersion {
			t.Fatalf("BinCodec wire missing version prefix 0x%x", binVersion)
		}

		// BinCodec wire must be rejected by GobCodec (version byte 0x80 guard).
		gobFromBin := reflect.New(reflect.TypeOf(src).Elem()).Interface()
		if err := gc.Unmarshal(binWire, gobFromBin); err == nil {
			t.Fatalf("GobCodec unexpectedly accepted BinCodec wire for %T", src)
		}

		binDst := reflect.New(reflect.TypeOf(src).Elem()).Interface()
		if err := bc.Unmarshal(binWire, binDst); err != nil {
			t.Fatalf("BinCodec.Unmarshal(%T): %v", src, err)
		}
		gobDst := reflect.New(reflect.TypeOf(src).Elem()).Interface()
		if err := gc.Unmarshal(gobWire, gobDst); err != nil {
			t.Fatalf("GobCodec.Unmarshal(%T): %v", src, err)
		}
		if d := propDiffReflect("root", reflect.ValueOf(binDst), reflect.ValueOf(gobDst)); d != "" {
			t.Fatalf("BinCodec vs GobCodec divergence for %T at %s", src, d)
		}
		if d := propDiffReflect("root", reflect.ValueOf(src), reflect.ValueOf(binDst)); d != "" {
			t.Fatalf("BinCodec round-trip loss for %T at %s", src, d)
		}

		// Trailing garbage byte must always be rejected.
		if err := bc.Unmarshal(append(append([]byte(nil), binWire...), 0x42), reflect.New(reflect.TypeOf(src).Elem()).Interface()); err == nil {
			t.Fatalf("BinCodec accepted trailing garbage byte for %T", src)
		}
		// Any strict truncation must be rejected.
		if len(binWire) > 0 {
			truncLen := rng.IntN(len(binWire))
			if err := bc.Unmarshal(binWire[:truncLen], reflect.New(reflect.TypeOf(src).Elem()).Interface()); err == nil {
				t.Fatalf("BinCodec accepted truncated payload (%d/%d) for %T", truncLen, len(binWire), src)
			}
		}
	}

	for range 200 {
		checkRoundTrip(t, propRandReportStatsReq(rng))
		checkRoundTrip(t, &RegisterRequest{NodeID: propRandString(rng, 40), BootstrapToken: propRandString(rng, 64)})
		checkRoundTrip(t, &RegisterResponse{NodeID: propRandString(rng, 40), AgentToken: propRandString(rng, 64)})
		caps := make([]string, rng.IntN(8))
		for i := range caps {
			caps[i] = propRandString(rng, 24)
		}
		checkRoundTrip(t, &ConfigRequest{NodeID: propRandString(rng, 32), AgentToken: propRandString(rng, 32), Capabilities: caps})
		tests := make([]metrics.NetworkTestConfig, rng.IntN(6))
		for i := range tests {
			tests[i] = metrics.NetworkTestConfig{
				Name: propRandString(rng, 20), Type: propRandString(rng, 8), Host: propRandString(rng, 32),
				Port: propRandInt32(rng), IntervalSec: propRandInt32(rng), PublicOnly: rng.IntN(2) == 1,
			}
		}
		var upd *UpdateInstruction
		if rng.IntN(2) == 1 {
			upd = &UpdateInstruction{
				ID: propRandString(rng, 24), Version: propRandString(rng, 16),
				DownloadURL: propRandString(rng, 64), ChecksumURL: propRandString(rng, 64),
				RequestedAt: int64(rng.Uint64()),
			}
		}
		checkRoundTrip(t, &ConfigResponse{
			Alias: propRandString(rng, 24), Group: propRandString(rng, 24), AgentToken: propRandString(rng, 32),
			Tests: tests, TestIntervalSec: propRandInt32(rng), DiskCheckIntervalSec: propRandInt32(rng), Update: upd,
		})
		checkRoundTrip(t, &ReportStatsResponse{Status: propRandString(rng, 16), RefreshConfig: rng.IntN(2) == 1})
		checkRoundTrip(t, &ReportUpdateRequest{
			NodeID: propRandString(rng, 24), AgentToken: propRandString(rng, 32), UpdateID: propRandString(rng, 24),
			State: propRandString(rng, 16), Version: propRandString(rng, 16), Message: propRandString(rng, 80),
		})
		checkRoundTrip(t, &ReportUpdateResponse{Status: propRandString(rng, 16)})
	}

	// BinCodec preserves non-nil pointers to zero values losslessly (stricter than gob).
	zeroU, zeroF := uint64(0), 0.0
	zeroPtrReq := &ReportStatsRequest{
		AgentToken: "tok",
		Stats: metrics.NodeStats{
			NodeID:       "n-zero",
			DiskDetails:  []metrics.DiskDevice{{Name: "nvme0", PowerOnHours: &zeroU, ReadBytes: &zeroU, WriteBytes: &zeroU}},
			GPU:          []metrics.GPUInfo{{Index: 0, Engine3DPercent: &zeroF, EngineCopyPercent: &zeroF, EngineVideoEncodePercent: &zeroF, EngineVideoDecodePercent: &zeroF}},
			NetworkTests: []metrics.NetworkTestResult{{Name: "p", Type: "icmp", Host: "1.1.1.1", LatencyMs: &zeroF}},
		},
	}
	zeroWire, err := bc.Marshal(zeroPtrReq)
	if err != nil {
		t.Fatalf("marshal zeroPtrReq: %v", err)
	}
	var zeroOut ReportStatsRequest
	if err := bc.Unmarshal(zeroWire, &zeroOut); err != nil {
		t.Fatalf("unmarshal zeroPtrReq: %v", err)
	}
	if d := propDiffReflect("root", reflect.ValueOf(zeroPtrReq), reflect.ValueOf(&zeroOut)); d != "" {
		t.Fatalf("BinCodec failed to preserve non-nil zero pointers at %s", d)
	}

	// Oversized slice cap enforcement (I3.5): decoder rejects >cap cleanly without OOM.
	overCap := &ConfigRequest{NodeID: "n1", Capabilities: make([]string, 65)}
	wire, err := bc.Marshal(overCap)
	if err != nil {
		t.Fatalf("marshal overCap: %v", err)
	}
	if err := bc.Unmarshal(wire, &ConfigRequest{}); err == nil {
		t.Fatalf("expected Unmarshal to reject >64 Capabilities")
	}
}
