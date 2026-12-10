package history

import (
	"cmp"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"cyber_monitor/internal/metrics"
)

const (
	networkLatencyMetric         = "cm_network_test_latency_ms"
	networkLossMetric            = "cm_network_test_packet_loss"
	networkAvailabilityMetric    = "cm_network_test_availability"
	offlineDurationMetric        = "cm_node_offline_duration_seconds"
	resourceCPUMetric            = "cm_node_cpu_usage_percent"
	resourceMemoryMetric         = "cm_node_memory_used_percent"
	resourceRxMetric             = "cm_node_network_rx_bytes_per_sec"
	resourceTxMetric             = "cm_node_network_tx_bytes_per_sec"
	networkRetentionDays         = 7
	networkRetention             = networkRetentionDays * 24 * time.Hour
	networkOutOfOrderWindow      = 24 * time.Hour
	networkMaxFutureSkew         = 5 * time.Minute
	resourceBucketInterval       = 30 * time.Second
	resourceMaxBytes             = 1 << 30
	resourceAccumulatorLimit     = 4096
	resourcePendingBucketLimit   = 8
	DefaultResourceRetentionDays = 7
	maxOverviewLatencyReservoir  = 4096
	maxLatestSeriesTimeEntries   = 1 << 16
	maxPointsPerSeries           = 1000
	maxSeriesPerQuery            = 500
	maxDenseBuckets              = 4096
)

type NetworkHistoryEntry struct {
	Latency        []*float64 `json:"latency"`
	Loss           []*float64 `json:"loss"`
	Availability   []*float64 `json:"availability"`
	Times          []int64    `json:"times"`
	LastAt         int64      `json:"last_at"`
	MinIntervalSec int64      `json:"min_interval_sec,omitempty"`
	AvgIntervalSec float64    `json:"avg_interval_sec,omitempty"`
}
type networkTestIdentity struct {
	Type, Host string
	Port       int
	Name       string
}
type seriesAccumulator struct{ latency, loss, availability *metricSeries }
type bucketAggregate struct {
	sum   float64
	count int64
}
type rawPoint struct {
	ts  int64
	val float64
}
type metricSeries struct {
	bucketSeconds, base, curStart int64
	curSpan                       uint64
	cur                           *bucketAggregate
	buckets                       []bucketAggregate
	sparse                        map[int64]bucketAggregate
	raw                           []rawPoint
}

func downsampleBucketMillis(mint, maxt int64) int64 {
	if w := maxt - mint; w > 0 {
		if b := (w + maxPointsPerSeries - 1) / maxPointsPerSeries; b > 1000 {
			return ((b + 999) / 1000) * 1000
		}
	}
	return 0
}
func resourceDownsampleBucketMillis(mint, maxt int64) int64 {
	if w, step := maxt-mint, int64(resourceBucketInterval/time.Millisecond); w > maxPointsPerSeries*step {
		return (((w+maxPointsPerSeries-1)/maxPointsPerSeries + step - 1) / step) * step
	}
	return 0
}
func (b bucketAggregate) avg() (float64, bool) {
	if b.count > 0 {
		v := b.sum / float64(b.count)
		return v, v-v == 0
	}
	return 0, false
}
func newMetricSeries(b int64) *metricSeries { return &metricSeries{bucketSeconds: max(b, 0) / 1000} }
func (m *metricSeries) observe(ts int64, v float64) {
	if uint64(ts-m.curStart) < m.curSpan && v-v == 0 {
		m.cur.sum += v
		m.cur.count++
		return
	}
	m.observeSlow(ts, v)
}
func (m *metricSeries) observeSlow(ts int64, v float64) {
	if m.bucketSeconds <= 0 {
		if n := len(m.raw); n == 0 || ts > m.raw[n-1].ts {
			m.raw = append(m.raw, rawPoint{ts, v})
		} else if i, ok := slices.BinarySearchFunc(m.raw, ts, func(p rawPoint, t int64) int { return cmp.Compare(p.ts, t) }); ok {
			m.raw[i].val = v
		} else {
			m.raw = slices.Insert(m.raw, i, rawPoint{ts, v})
		}
		return
	}
	if v-v != 0 {
		return
	}
	step := m.bucketSeconds
	key, idx := ts-((ts%step+step)%step), -1
	if len(m.buckets) == 0 {
		m.base, m.buckets, idx = key, make([]bucketAggregate, 1, 64), 0
	} else if key >= m.base {
		if diff := uint64(key-m.base) / uint64(step); diff < maxDenseBuckets {
			if idx = int(diff); idx >= len(m.buckets) {
				m.buckets = slices.Grow(m.buckets, idx+1-len(m.buckets))[:idx+1]
			}
		}
	} else if shift := uint64(m.base-key) / uint64(step); shift > 0 && uint64(len(m.buckets))+shift <= maxDenseBuckets {
		m.buckets, m.base, idx = append(make([]bucketAggregate, shift, max(len(m.buckets)+int(shift), cap(m.buckets)*2)), m.buckets...), key, 0
	}
	if idx >= 0 {
		b := &m.buckets[idx]
		b.sum, b.count = b.sum+v, b.count+1
		m.cur, m.curStart, m.curSpan = b, key, uint64(step)
		if key > math.MaxInt64-step {
			m.curSpan = 0
		}
		return
	}
	if m.sparse == nil {
		m.sparse = map[int64]bucketAggregate{}
	}
	agg := m.sparse[key]
	m.sparse[key] = bucketAggregate{agg.sum + v, agg.count + 1}
}
func (m *metricSeries) valueAtFloat(ts int64) (float64, bool) {
	if m == nil {
		return 0, false
	}
	if m.bucketSeconds <= 0 {
		if i, ok := slices.BinarySearchFunc(m.raw, ts, func(p rawPoint, t int64) int { return cmp.Compare(p.ts, t) }); ok {
			return m.raw[i].val, m.raw[i].val-m.raw[i].val == 0
		}
		return 0, false
	}
	if len(m.buckets) > 0 && ts >= m.base && (ts-m.base)%m.bucketSeconds == 0 {
		if i := (ts - m.base) / m.bucketSeconds; i < int64(len(m.buckets)) {
			return m.buckets[i].avg()
		}
	}
	return m.sparse[ts].avg()
}
func (m *metricSeries) valueAt(ts int64) *float64 {
	if v, ok := m.valueAtFloat(ts); ok {
		return &v
	}
	return nil
}
func (m *metricSeries) eachTime(visit func(int64)) {
	if m == nil {
		return
	}
	for _, p := range m.raw {
		visit(p.ts)
	}
	for i, b := range m.buckets {
		if b.count > 0 {
			visit(m.base + int64(i)*m.bucketSeconds)
		}
	}
	for k, b := range m.sparse {
		if b.count > 0 {
			visit(k)
		}
	}
}
func fillSeriesColumn(s *metricSeries, times []int64, slab []float64, col []*float64) {
	if s == nil {
		return
	}
	if s.bucketSeconds <= 0 {
		for j, pos := 0, 0; j < len(times); j++ {
			for pos < len(s.raw) && s.raw[pos].ts < times[j] {
				pos++
			}
			if pos < len(s.raw) && s.raw[pos].ts == times[j] && s.raw[pos].val-s.raw[pos].val == 0 {
				slab[j], col[j] = s.raw[pos].val, &slab[j]
			}
		}
		return
	}
	for j, ts := range times {
		if v, ok := s.valueAtFloat(ts); ok {
			slab[j], col[j] = v, &slab[j]
		}
	}
}
func cloneHistorySeriesValues(series *metricSeries, times []int64) []*float64 {
	values := make([]*float64, len(times))
	if series != nil && len(times) > 0 {
		fillSeriesColumn(series, times, make([]float64, len(times)), values)
	}
	return values
}
func materializeSeries(series []*metricSeries) ([]int64, [][]*float64) {
	k, step, minBase, maxEnd := len(series), int64(0), int64(math.MaxInt64), int64(math.MinInt64)
	for _, s := range series {
		if s == nil {
			continue
		}
		if s.bucketSeconds <= 0 || len(s.sparse) > 0 || (step > 0 && s.bucketSeconds != step) {
			step = -1
			break
		}
		if step = s.bucketSeconds; len(s.buckets) > 0 {
			minBase, maxEnd = min(minBase, s.base), max(maxEnd, s.base+int64(len(s.buckets)-1)*step)
		}
	}
	var times []int64
	var off [4]int
	denseFull := false
	if step > 0 && minBase <= maxEnd {
		if slots := uint64(maxEnd-minBase)/uint64(step) + 1; slots <= maxDenseBuckets*2 {
			n := int(slots)
			for i, s := range series {
				if s != nil && len(s.buckets) > 0 {
					off[i] = int((minBase - s.base) / step)
				}
			}
			times = make([]int64, 0, n)
			for slot := range n {
				for i, s := range series {
					if bi := slot + off[i]; s != nil && uint(bi) < uint(len(s.buckets)) && s.buckets[bi].count > 0 {
						times = append(times, minBase+int64(slot)*step)
						break
					}
				}
			}
			denseFull = len(times) == n
		}
	}
	if times == nil {
		for _, s := range series {
			s.eachTime(func(ts int64) { times = append(times, ts) })
		}
		slices.Sort(times)
		times = slices.Compact(times)
	}
	if len(times) == 0 {
		return nil, nil
	}
	n := len(times)
	slab, ptrs, cols := make([]float64, k*n), make([]*float64, k*n), make([][]*float64, k)
	for i, s := range series {
		cols[i] = ptrs[i*n : (i+1)*n : (i+1)*n]
		if denseFull && s != nil && len(s.buckets) > 0 {
			base := i*n - off[i]
			vals, col := slab[base:base+len(s.buckets)], ptrs[base:base+len(s.buckets)]
			for bi, b := range s.buckets {
				if v, ok := b.avg(); ok {
					vals[bi], col[bi] = v, &vals[bi]
				}
			}
		} else {
			fillSeriesColumn(s, times, slab[i*n:(i+1)*n], cols[i])
		}
	}
	return times, cols
}
func BuildNetworkTestKey(test metrics.NetworkTestResult) string {
	_, key := normalizeNetworkSeriesKey(networkTestIdentity{test.Type, test.Host, test.Port, test.Name})
	return key
}
func ParseNetworkSeriesKey(key string) (networkTestIdentity, error) {
	p1 := strings.IndexByte(key, '|')
	if p1 < 0 {
		return networkTestIdentity{}, fmt.Errorf("invalid network history key %q", key)
	}
	rest1 := key[p1+1:]
	p2 := strings.IndexByte(rest1, '|')
	if p2 < 0 {
		return networkTestIdentity{}, fmt.Errorf("invalid network history key %q", key)
	}
	rest2 := rest1[p2+1:]
	p3 := strings.IndexByte(rest2, '|')
	if p3 < 0 {
		return networkTestIdentity{}, fmt.Errorf("invalid network history key %q", key)
	}
	port, err := strconv.Atoi(rest2[:p3])
	if err != nil {
		return networkTestIdentity{}, fmt.Errorf("invalid network history port in key %q: %w", key, err)
	}
	return networkTestIdentity{strings.TrimSpace(key[:p1]), strings.TrimSpace(rest1[:p2]), port, strings.TrimSpace(rest2[p3+1:])}, nil
}
func normalizeNetworkSeriesKey(id networkTestIdentity) (networkTestIdentity, string) {
	if id.Type = strings.ToLower(strings.TrimSpace(id.Type)); id.Type == "" {
		id.Type = "icmp"
	}
	if id.Host, id.Name = strings.ToLower(strings.TrimSpace(id.Host)), strings.ToLower(strings.TrimSpace(id.Name)); id.Host == "" && id.Name == "" {
		return id, ""
	}
	return id, fmt.Sprintf("%s|%s|%d|%s", id.Type, id.Host, id.Port, id.Name)
}
func CloneFloatPtr(value *float64) *float64 {
	if value == nil {
		return nil
	}
	return NormalizeFloat(*value)
}
func NormalizeFloat(value float64) *float64 {
	if value-value != 0 {
		return nil
	}
	return &value
}
func availabilityForTest(test metrics.NetworkTestResult) float64 {
	st := strings.ToLower(strings.TrimSpace(test.Status))
	if st != "timeout" && st != "error" && !(test.PacketLoss >= 100) && (st == "ok" || st == "online" || test.LatencyMs != nil) {
		return 1
	}
	return 0
}
func buildNetworkHistoryEntry(acc *seriesAccumulator) *NetworkHistoryEntry {
	if acc != nil {
		if times, cols := materializeSeries([]*metricSeries{acc.latency, acc.loss, acc.availability}); len(times) > 0 {
			minI, avgI := HistoryIntervalStats(times)
			return &NetworkHistoryEntry{cols[0], cols[1], cols[2], times, times[len(times)-1], minI, avgI}
		}
	}
	return nil
}
func HistoryIntervalStats(times []int64) (minVal int64, avg float64) {
	var total, count int64
	for i := 1; i < len(times); i++ {
		if d := times[i] - times[i-1]; d > 0 {
			if minVal == 0 || d < minVal {
				minVal = d
			}
			total, count = total+d, count+1
		}
	}
	if count > 0 {
		avg = float64(total) / float64(count)
	}
	return
}
