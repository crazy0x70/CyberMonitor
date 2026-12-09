package agentrpc

import (
	"bytes"
	"encoding/binary"
	"encoding/gob"
	"fmt"
	"io"
	"math"

	"cyber_monitor/internal/metrics"

	"google.golang.org/grpc/encoding"
)

const (
	GobCodecName, BinCodecName, binVersion                                                                                                            = "cmgob", "cmbin", 0x80 // 0x80 fails gob on byte 0 for legacy ForceServerCodec(GobCodec)
	tagRegisterReq, tagRegisterResp, tagConfigReq, tagConfigResp, tagReportStatsReq, tagReportStatsResp, tagReportUpdateReq, tagReportUpdateResp byte = 1, 2, 3, 4, 5, 6, 7, 8
)

var errInvalidBin, le, zeroBuf = fmt.Errorf("cmbin: invalid payload"), binary.LittleEndian, [80]byte{}

type GobCodec struct{}
type BinCodec struct{}
type binEnc struct{ b []byte }
type binDec struct {
	b   []byte
	s   string
	o   int
	err error
}

func (GobCodec) Name() string                    { return GobCodecName }
func (BinCodec) Name() string                    { return BinCodecName }
func (GobCodec) Unmarshal(b []byte, v any) error { return gob.NewDecoder(bytes.NewReader(b)).Decode(v) }
func (GobCodec) Marshal(v any) ([]byte, error) {
	var buf bytes.Buffer
	err := gob.NewEncoder(&buf).Encode(v)
	return buf.Bytes(), err
}
func (e *binEnc) strs(ss ...string) *binEnc {
	for _, s := range ss {
		if n := len(s); n < 255 {
			e.b = append(append(e.b, byte(n)), s...)
		} else {
			e.b = append(le.AppendUint32(append(e.b, 255), uint32(n)), s...)
		}
	}
	return e
}
func (e *binEnc) u32s(vs ...uint32) *binEnc {
	for _, v := range vs {
		e.b = le.AppendUint32(e.b, v)
	}
	return e
}
func (e *binEnc) u64s(vs ...uint64) *binEnc {
	for _, v := range vs {
		e.b = le.AppendUint64(e.b, v)
	}
	return e
}
func (e *binEnc) bits(bs ...bool) *binEnc {
	var out byte
	for i, v := range bs {
		if v {
			out |= 1 << i
		}
	}
	e.b = append(e.b, out)
	return e
}
func encOpt[T uint64 | float64](e *binEnc, fn func(T) uint64, ps ...*T) {
	for _, p := range ps {
		if p != nil {
			e.b = le.AppendUint64(e.b, fn(*p))
		}
	}
}
func f64b(v float64) uint64 { return math.Float64bits(v) }
func u32i(v int) uint32     { return uint32(int32(v)) }
func u64f(b []byte) float64 { return math.Float64frombits(le.Uint64(b)) }
func i32b(b []byte) int     { return int(int32(le.Uint32(b))) }
func id64(v uint64) uint64  { return v }
func encMsg[T any](m *T, tag byte, fn func(*binEnc, *T)) ([]byte, error) {
	if m == nil {
		return nil, errInvalidBin
	}
	e := binEnc{b: append(make([]byte, 0, 128), binVersion, tag)}
	fn(&e, m)
	return e.b, nil
}
func (BinCodec) Marshal(v any) ([]byte, error) {
	switch m := v.(type) {
	case *ReportStatsRequest:
		if m == nil {
			return nil, errInvalidBin
		}
		s := &m.Stats
		e := binEnc{b: append(make([]byte, 0, 384+len(m.AgentToken)+len(s.Disk)*64+len(s.DiskDetails)*112+len(s.GPU)*160+len(s.NetworkTests)*64), binVersion, tagReportStatsReq)}
		e.bits(s.StaticInfo, s.DockerManagedUpdate, s.AgentUpdateDisabled, s.AgentUpdateInsecure, s.AgentRemoteUpdate, s.DiskDetailsCollected, s.GPUCollected, s.NetworkTestsChanged).u64s(uint64(s.StaticUpdatedAt), s.UptimeSec, uint64(s.Timestamp), f64b(s.NetSpeedMbps), f64b(s.CPU.UsagePercent), f64b(s.CPU.Load1), f64b(s.CPU.Load5), f64b(s.CPU.Load15), s.Memory.Total, s.Memory.Used, s.Memory.Free, f64b(s.Memory.UsedPercent), s.DiskIO.ReadBytes, s.DiskIO.WriteBytes, f64b(s.DiskIO.ReadBytesPerSec), f64b(s.DiskIO.WriteBytesPerSec), uint64(s.DiskDetailsUpdatedAt), s.Network.BytesSent, s.Network.BytesRecv, f64b(s.Network.TxBytesPerSec), f64b(s.Network.RxBytesPerSec)).u32s(u32i(s.CPU.Cores), u32i(s.ProcessCount), u32i(s.TCPConns), u32i(s.UDPConns), uint32(len(s.Disk)), uint32(len(s.DiskDetails)), uint32(len(s.GPU)), uint32(len(s.NetworkTests))).strs(m.AgentToken, s.NodeID, s.NodeName, s.NodeAlias, s.NodeGroup, s.Hostname, s.PublicIPv4, s.PublicIPv6, s.OS, s.Arch, s.Virtualization, s.DeployMode, s.AgentVersion, s.CPU.Model, s.DiskType)
		for _, d := range s.Disk {
			e.strs(d.Device, d.Mountpoint, d.Fstype).u64s(d.Total, d.Used, d.Free, f64b(d.UsedPercent))
		}
		for _, d := range s.DiskDetails {
			encOpt(e.strs(d.Name, d.Model, d.Type).bits(d.System, d.PowerOnHours != nil, d.ReadBytes != nil, d.WriteBytes != nil).u64s(d.Total, d.Used, d.Free, f64b(d.UsedPercent), f64b(d.ReadBytesPerSec), f64b(d.WriteBytesPerSec)), id64, d.PowerOnHours, d.ReadBytes, d.WriteBytes)
		}
		for _, g := range s.GPU {
			encOpt(e.strs(g.ID, g.Name, g.Vendor, g.DriverVersion, g.DriverDate, g.DirectXVersion).bits(g.Engine3DPercent != nil, g.EngineCopyPercent != nil, g.EngineVideoEncodePercent != nil, g.EngineVideoDecodePercent != nil).u32s(u32i(g.Index)).u64s(f64b(g.UtilizationPercent), g.MemoryTotal, g.MemoryUsed, g.MemoryFree, f64b(g.MemoryUsedPercent), g.SharedMemoryTotal, g.SharedMemoryUsed, f64b(g.TemperatureC), f64b(g.PowerW)), f64b, g.Engine3DPercent, g.EngineCopyPercent, g.EngineVideoEncodePercent, g.EngineVideoDecodePercent)
		}
		for _, nt := range s.NetworkTests {
			encOpt(e.strs(nt.Name, nt.Type, nt.Host, nt.Status, nt.Error).bits(nt.LatencyMs != nil).u32s(u32i(nt.Port)).u64s(f64b(nt.PacketLoss), uint64(nt.CheckedAt)), f64b, nt.LatencyMs)
		}
		return e.b, nil
	case *RegisterRequest:
		return encMsg(m, tagRegisterReq, func(e *binEnc, m *RegisterRequest) { e.strs(m.NodeID, m.BootstrapToken) })
	case *RegisterResponse:
		return encMsg(m, tagRegisterResp, func(e *binEnc, m *RegisterResponse) { e.strs(m.NodeID, m.AgentToken) })
	case *ConfigRequest:
		return encMsg(m, tagConfigReq, func(e *binEnc, m *ConfigRequest) {
			e.strs(m.NodeID, m.AgentToken).u32s(uint32(len(m.Capabilities))).strs(m.Capabilities...)
		})
	case *ConfigResponse:
		return encMsg(m, tagConfigResp, func(e *binEnc, m *ConfigResponse) {
			e.strs(m.Alias, m.Group, m.AgentToken).u32s(u32i(m.TestIntervalSec), u32i(m.DiskCheckIntervalSec), uint32(len(m.Tests)))
			for _, t := range m.Tests {
				e.strs(t.Name, t.Type, t.Host).u32s(u32i(t.Port), u32i(t.IntervalSec)).bits(t.PublicOnly)
			}
			if e.bits(m.Update != nil); m.Update != nil {
				e.strs(m.Update.ID, m.Update.Version, m.Update.DownloadURL, m.Update.ChecksumURL).u64s(uint64(m.Update.RequestedAt))
			}
		})
	case *ReportStatsResponse:
		return encMsg(m, tagReportStatsResp, func(e *binEnc, m *ReportStatsResponse) { e.strs(m.Status).bits(m.RefreshConfig) })
	case *ReportUpdateRequest:
		return encMsg(m, tagReportUpdateReq, func(e *binEnc, m *ReportUpdateRequest) {
			e.strs(m.NodeID, m.AgentToken, m.UpdateID, m.State, m.Version, m.Message)
		})
	case *ReportUpdateResponse:
		return encMsg(m, tagReportUpdateResp, func(e *binEnc, m *ReportUpdateResponse) { e.strs(m.Status) })
	default:
		return nil, fmt.Errorf("cmbin: unsupported type %T", v)
	}
}
func newDec(b []byte) binDec {
	if len(b) <= 16384 {
		return binDec{b: b, s: string(b)}
	}
	return binDec{b: b}
}
func (d *binDec) fail(err error) {
	if d.err == nil {
		d.err = err
	}
	d.s = ""
}
func (d *binDec) block(n uint32) []byte {
	if d.err == nil && uint64(n) <= uint64(len(d.b)-d.o) {
		d.o += int(n)
		return d.b[d.o-int(n) : d.o]
	}
	d.fail(io.ErrUnexpectedEOF)
	if n <= uint32(len(zeroBuf)) {
		return zeroBuf[:n]
	}
	return nil
}
func (d *binDec) str() string {
	if d.o < len(d.s) {
		n := int(d.s[d.o])
		if end := d.o + 1 + n; n < 255 && end <= len(d.s) {
			s := d.s[d.o+1 : end]
			d.o = end
			return s
		}
	}
	return d.strSlow()
}
func (d *binDec) strSlow() string {
	n := uint32(d.block(1)[0])
	if n == 255 {
		n = le.Uint32(d.block(4))
	}
	if b := d.block(n); d.err == nil {
		return string(b)
	}
	return ""
}
func decSlice[T any](d *binDec, n, maxElem uint32, minElem int, fn func(*T)) []T {
	if d.err != nil || n == 0 {
		return nil
	} else if n > maxElem {
		d.fail(errInvalidBin)
		return nil
	} else if uint64(n) > uint64((len(d.b)-d.o)/minElem) {
		d.fail(io.ErrUnexpectedEOF)
		return nil
	}
	initCap := min(int(n), 64)
	out := make([]T, 0, initCap)
	for range n {
		var elem T
		fn(&elem)
		if d.err != nil {
			return nil
		}
		out = append(out, elem)
	}
	return out
}
func opt64[T uint64 | float64](d *binDec, fl, bit byte, fn func(uint64) T) *T {
	if fl&bit != 0 {
		return new(fn(le.Uint64(d.block(8))))
	}
	return nil
}
func (d *binDec) bl() bool {
	b := d.block(1)[0]
	if b > 1 {
		d.fail(errInvalidBin)
	}
	return b == 1
}
func (d *binDec) finish() error {
	if d.err == nil && d.o != len(d.b) {
		return errInvalidBin
	}
	return d.err
}
func decMsg[T any](m *T, tag, want byte, body []byte, fn func(*binDec, *T)) error {
	if m == nil || tag != want {
		return errInvalidBin
	}
	*m = *new(T)
	d := newDec(body)
	fn(&d, m)
	return d.finish()
}
func (BinCodec) Unmarshal(data []byte, v any) error {
	if len(data) < 2 || data[0] != binVersion {
		return errInvalidBin
	}
	tag, body, f64 := data[1], data[2:], math.Float64frombits
	switch m := v.(type) {
	case *ReportStatsRequest:
		if m == nil || tag != tagReportStatsReq {
			return errInvalidBin
		} else if len(body) < 201 {
			return io.ErrUnexpectedEOF
		}
		f, fl := body[:201], body[0]
		*m = ReportStatsRequest{}
		s := &m.Stats
		s.StaticInfo, s.DockerManagedUpdate, s.AgentUpdateDisabled, s.AgentUpdateInsecure, s.AgentRemoteUpdate, s.DiskDetailsCollected, s.GPUCollected, s.NetworkTestsChanged = fl&1 != 0, fl&2 != 0, fl&4 != 0, fl&8 != 0, fl&16 != 0, fl&32 != 0, fl&64 != 0, fl&128 != 0
		s.StaticUpdatedAt, s.UptimeSec, s.Timestamp, s.NetSpeedMbps = int64(le.Uint64(f[1:])), le.Uint64(f[9:]), int64(le.Uint64(f[17:])), u64f(f[25:])
		s.CPU.UsagePercent, s.CPU.Load1, s.CPU.Load5, s.CPU.Load15, s.CPU.Cores = u64f(f[33:]), u64f(f[41:]), u64f(f[49:]), u64f(f[57:]), i32b(f[169:])
		s.Memory.Total, s.Memory.Used, s.Memory.Free, s.Memory.UsedPercent = le.Uint64(f[65:]), le.Uint64(f[73:]), le.Uint64(f[81:]), u64f(f[89:])
		s.DiskIO.ReadBytes, s.DiskIO.WriteBytes, s.DiskIO.ReadBytesPerSec, s.DiskIO.WriteBytesPerSec, s.DiskDetailsUpdatedAt = le.Uint64(f[97:]), le.Uint64(f[105:]), u64f(f[113:]), u64f(f[121:]), int64(le.Uint64(f[129:]))
		s.Network.BytesSent, s.Network.BytesRecv, s.Network.TxBytesPerSec, s.Network.RxBytesPerSec = le.Uint64(f[137:]), le.Uint64(f[145:]), u64f(f[153:]), u64f(f[161:])
		s.ProcessCount, s.TCPConns, s.UDPConns = i32b(f[173:]), i32b(f[177:]), i32b(f[181:])
		nDisk, nDD, nGPU, nNT, d := le.Uint32(f[185:]), le.Uint32(f[189:]), le.Uint32(f[193:]), le.Uint32(f[197:]), newDec(body[201:])
		m.AgentToken, s.NodeID, s.NodeName, s.NodeAlias, s.NodeGroup = d.str(), d.str(), d.str(), d.str(), d.str()
		s.Hostname, s.PublicIPv4, s.PublicIPv6, s.OS, s.Arch = d.str(), d.str(), d.str(), d.str(), d.str()
		s.Virtualization, s.DeployMode, s.AgentVersion, s.CPU.Model, s.DiskType = d.str(), d.str(), d.str(), d.str(), d.str()
		s.Disk = decSlice(&d, nDisk, 4096, 35, func(p *metrics.DiskPartition) {
			p.Device, p.Mountpoint, p.Fstype = d.str(), d.str(), d.str()
			fb := d.block(32)
			p.Total, p.Used, p.Free, p.UsedPercent = le.Uint64(fb[0:]), le.Uint64(fb[8:]), le.Uint64(fb[16:]), u64f(fb[24:])
		})
		s.DiskDetails = decSlice(&d, nDD, 512, 52, func(p *metrics.DiskDevice) {
			p.Name, p.Model, p.Type = d.str(), d.str(), d.str()
			fb := d.block(49)
			p.System, p.Total, p.Used, p.Free, p.UsedPercent, p.ReadBytesPerSec, p.WriteBytesPerSec = fb[0]&1 != 0, le.Uint64(fb[1:]), le.Uint64(fb[9:]), le.Uint64(fb[17:]), u64f(fb[25:]), u64f(fb[33:]), u64f(fb[41:])
			p.PowerOnHours, p.ReadBytes, p.WriteBytes = opt64(&d, fb[0], 2, id64), opt64(&d, fb[0], 4, id64), opt64(&d, fb[0], 8, id64)
		})
		s.GPU = decSlice(&d, nGPU, 512, 83, func(g *metrics.GPUInfo) {
			g.ID, g.Name, g.Vendor, g.DriverVersion, g.DriverDate, g.DirectXVersion = d.str(), d.str(), d.str(), d.str(), d.str(), d.str()
			fb := d.block(77)
			g.Index, g.UtilizationPercent, g.MemoryTotal, g.MemoryUsed, g.MemoryFree, g.MemoryUsedPercent = i32b(fb[1:]), u64f(fb[5:]), le.Uint64(fb[13:]), le.Uint64(fb[21:]), le.Uint64(fb[29:]), u64f(fb[37:])
			g.SharedMemoryTotal, g.SharedMemoryUsed, g.TemperatureC, g.PowerW = le.Uint64(fb[45:]), le.Uint64(fb[53:]), u64f(fb[61:]), u64f(fb[69:])
			g.Engine3DPercent, g.EngineCopyPercent, g.EngineVideoEncodePercent, g.EngineVideoDecodePercent = opt64(&d, fb[0], 1, f64), opt64(&d, fb[0], 2, f64), opt64(&d, fb[0], 4, f64), opt64(&d, fb[0], 8, f64)
		})
		s.NetworkTests = decSlice(&d, nNT, 4096, 26, func(nt *metrics.NetworkTestResult) {
			nt.Name, nt.Type, nt.Host, nt.Status, nt.Error = d.str(), d.str(), d.str(), d.str(), d.str()
			fb := d.block(21)
			nt.Port, nt.PacketLoss, nt.CheckedAt, nt.LatencyMs = i32b(fb[1:]), u64f(fb[5:]), int64(le.Uint64(fb[13:])), opt64(&d, fb[0], 1, f64)
		})
		return d.finish()
	case *RegisterRequest:
		return decMsg(m, tag, tagRegisterReq, body, func(d *binDec, m *RegisterRequest) { m.NodeID, m.BootstrapToken = d.str(), d.str() })
	case *RegisterResponse:
		return decMsg(m, tag, tagRegisterResp, body, func(d *binDec, m *RegisterResponse) { m.NodeID, m.AgentToken = d.str(), d.str() })
	case *ConfigRequest:
		return decMsg(m, tag, tagConfigReq, body, func(d *binDec, m *ConfigRequest) {
			m.NodeID, m.AgentToken = d.str(), d.str()
			m.Capabilities = decSlice(d, le.Uint32(d.block(4)), 64, 1, func(p *string) { *p = d.str() })
		})
	case *ConfigResponse:
		return decMsg(m, tag, tagConfigResp, body, func(d *binDec, m *ConfigResponse) {
			m.Alias, m.Group, m.AgentToken = d.str(), d.str(), d.str()
			fb := d.block(12)
			m.TestIntervalSec, m.DiskCheckIntervalSec = i32b(fb[0:]), i32b(fb[4:])
			m.Tests = decSlice(d, le.Uint32(fb[8:]), 4096, 12, func(t *metrics.NetworkTestConfig) {
				t.Name, t.Type, t.Host = d.str(), d.str(), d.str()
				tb := d.block(8)
				t.Port, t.IntervalSec, t.PublicOnly = i32b(tb[0:]), i32b(tb[4:]), d.bl()
			})
			if d.bl() {
				m.Update = &UpdateInstruction{ID: d.str(), Version: d.str(), DownloadURL: d.str(), ChecksumURL: d.str(), RequestedAt: int64(le.Uint64(d.block(8)))}
			}
		})
	case *ReportStatsResponse:
		return decMsg(m, tag, tagReportStatsResp, body, func(d *binDec, m *ReportStatsResponse) { m.Status, m.RefreshConfig = d.str(), d.bl() })
	case *ReportUpdateRequest:
		return decMsg(m, tag, tagReportUpdateReq, body, func(d *binDec, m *ReportUpdateRequest) {
			m.NodeID, m.AgentToken, m.UpdateID, m.State, m.Version, m.Message = d.str(), d.str(), d.str(), d.str(), d.str(), d.str()
		})
	case *ReportUpdateResponse:
		return decMsg(m, tag, tagReportUpdateResp, body, func(d *binDec, m *ReportUpdateResponse) { m.Status = d.str() })
	default:
		return fmt.Errorf("cmbin: unsupported type %T", v)
	}
}
func init() {
	encoding.RegisterCodec(GobCodec{})
	encoding.RegisterCodec(BinCodec{})
}
