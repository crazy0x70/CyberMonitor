package server

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"log"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"cyber_monitor/internal/server/history"
)

const (
	probesOverviewConcurrency      = 4
	probesOverviewMaxSeriesPerNode = 500
)

type ProbesOverviewResponse struct {
	RangeKey string                `json:"range_key"`
	From     int64                 `json:"from"`
	To       int64                 `json:"to"`
	Targets  []ProbeTargetOverview `json:"targets"`
	Nodes    []ProbeNodeOverview   `json:"nodes"`
}
type sfProbeMetrics struct {
	Samples         int      `json:"samples"`
	AvailabilityPct float64  `json:"availability_pct"`
	AvgLatencyMs    *float64 `json:"avg_latency_ms,omitempty"`
	P95LatencyMs    *float64 `json:"p95_latency_ms,omitempty"`
	AvgLossPct      *float64 `json:"avg_loss_pct,omitempty"`
}
type ProbeTargetOverview struct {
	Name  string `json:"name,omitempty"`
	Type  string `json:"type"`
	Host  string `json:"host,omitempty"`
	Port  int    `json:"port,omitempty"`
	Nodes int    `json:"nodes"`
	sfProbeMetrics
}
type ProbeNodeOverview struct {
	NodeID  string `json:"node_id"`
	Targets int    `json:"targets"`
	sfProbeMetrics
}
type sfProbeCatalogKey struct {
	Type, Host string
	Port       int
}

func sfCanonicalProbeKey(testType, host string, port int) sfProbeCatalogKey {
	kind := strings.ToLower(strings.TrimSpace(testType))
	return sfProbeCatalogKey{kind, strings.ToLower(strings.TrimSpace(host)), scIf(kind == "icmp", 0, port)}
}
func aggregateProbeTargetOverviewStats(nodeStats map[string]map[string]*history.NetworkOverviewStats) []ProbeTargetOverview {
	targets, _ := sfAggregateProbeOverview(nodeStats, nil, false)
	return targets
}
func handleAdminProbesOverview(store *Store, sem chan struct{}) http.HandlerFunc {
	type cachedEntry struct {
		payload   []byte
		expiresAt time.Time
		gen       uint64
	}
	type flightEntry struct {
		gen     uint64
		done    chan struct{}
		cancel  context.CancelFunc
		waiters int
		payload []byte
		failed  bool
	}
	var slots [3]atomic.Pointer[cachedEntry]
	var inFlight [3]*flightEntry
	var mu sync.Mutex
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			scWriteErr(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		rawRange := ""
		if q := r.URL.RawQuery; q == "" || q == "range=1h" {
			rawRange = "1h"
		} else if q == "range=24h" || q == "range=1d" || q == "range=7d" {
			rawRange = q[6:]
		} else if v, err := url.ParseQuery(q); err == nil {
			rawRange = v.Get("range")
		}
		now := time.Now()
		rangeKey, from, to, err := parsePublicHistoryRange(rawRange, now)
		if err != nil {
			scWriteErr(w, http.StatusBadRequest, "invalid range")
			return
		}
		slot, gen := scIf(rangeKey == "1h", 0, scIf(rangeKey == "24h", 1, 2)), store.ProbesOverviewGen()
		hit := func() []byte {
			if c := slots[slot].Load(); c != nil && c.gen == gen && now.Before(c.expiresAt) {
				return c.payload
			}
			return nil
		}
		if p := hit(); p != nil {
			scWriteRawJSON(w, http.StatusOK, p)
			return
		}
		mu.Lock()
		if p := hit(); p != nil {
			mu.Unlock()
			scWriteRawJSON(w, http.StatusOK, p)
			return
		}
		flight := inFlight[slot]
		if flight != nil && flight.gen == gen {
			flight.waiters++
		} else {
			qctx, cancel := context.WithTimeout(context.Background(), publicHistoryQueryTimeout)
			flight = &flightEntry{gen: gen, done: make(chan struct{}), cancel: cancel, waiters: 1}
			inFlight[slot] = flight
			go func(f *flightEntry) {
				defer func() {
					f.cancel()
					mu.Lock()
					if inFlight[slot] == f {
						inFlight[slot] = nil
					}
					mu.Unlock()
					close(f.done)
				}()
				resp, partialFail, ok := sfComputeProbesOverview(qctx, store, sem, rangeKey, from, to)
				var buf bytes.Buffer
				if !ok || json.NewEncoder(&buf).Encode(resp) != nil {
					f.failed = true
					return
				}
				f.payload = buf.Bytes()
				if partialFail == 0 {
					mu.Lock()
					if store.ProbesOverviewGen() == gen {
						slots[slot].Store(&cachedEntry{f.payload, time.Now().Add(5 * time.Second), gen})
					}
					mu.Unlock()
				}
			}(flight)
		}
		mu.Unlock()
		select {
		case <-flight.done:
			if !flight.failed {
				scWriteRawJSON(w, http.StatusOK, flight.payload)
				return
			}
		case <-r.Context().Done():
			mu.Lock()
			if flight.waiters--; flight.waiters <= 0 {
				if inFlight[slot] == flight {
					inFlight[slot] = nil
				}
				flight.cancel()
			}
			mu.Unlock()
		}
		scWriteErr(w, http.StatusInternalServerError, "query probes overview failed")
	}
}
type sfOverviewGroupKey struct {
	Type, Host, Name string
	Port             int
}

type sfOverviewTargetAcc struct {
	sfProbeStatsAcc
	name        string
	bestNodeIdx int32
	lastNodeIdx int32
	nodeCount   int32
}

type sfScanSeriesKey struct {
	typ  string
	host string
	port int
	name string
}

type sfScanSeriesAcc struct {
	targetIdx    int32
	availSamples int
	availOK      int
	latCount     int
	lossCount    int
	latSum       float64
	lossSum      float64
	name         string
}

type sfOverviewShard struct {
	baseNodeIdx    int32
	nodeIDs        []string
	nodeOut        []ProbeNodeOverview
	nodeFloatSlab  []float64
	seriesKeyToIdx map[sfScanSeriesKey]int
	seriesAccs     []sfScanSeriesAcc
	targetIdxByKey map[sfOverviewGroupKey]int32
	targetKeys     []sfOverviewGroupKey
	targetAccs     []sfOverviewTargetAcc
	nodeAcc        sfProbeStatsAcc
	ok             bool

	curNodeIdx    int32
	curMetric     history.OverviewMetricKind
	curScalar     *sfScanSeriesAcc
	curTargetHist *sfLatencyHistogram
}

func (s *sfOverviewShard) BeginNode(localIdx int) {
	s.curNodeIdx = s.baseNodeIdx + int32(localIdx)
	clear(s.seriesKeyToIdx)
	s.seriesAccs = s.seriesAccs[:0]
	s.nodeAcc.reset()
}

func (s *sfOverviewShard) BeginSeries(meta history.NetworkSeriesMeta) bool {
	sk := sfScanSeriesKey{typ: meta.Type, host: meta.Host, port: meta.Port, name: meta.Name}
	si, exists := s.seriesKeyToIdx[sk]
	if !exists {
		if len(s.seriesAccs) >= probesOverviewMaxSeriesPerNode {
			return false
		}
		port := scIf(meta.Type == "icmp", 0, meta.Port)
		gk := sfOverviewGroupKey{meta.Type, meta.Host, scIf(meta.Host == "", meta.Name, ""), port}
		ti, tExists := s.targetIdxByKey[gk]
		if !tExists {
			ti = int32(len(s.targetAccs))
			s.targetAccs = append(s.targetAccs, sfOverviewTargetAcc{lastNodeIdx: -1, bestNodeIdx: -1})
			s.targetKeys = append(s.targetKeys, gk)
			s.targetIdxByKey[gk] = ti
		}
		si = len(s.seriesAccs)
		s.seriesAccs = append(s.seriesAccs, sfScanSeriesAcc{
			targetIdx: ti,
			name:      meta.Name,
		})
		s.seriesKeyToIdx[sk] = si
	}
	sa := &s.seriesAccs[si]
	s.curMetric = meta.Metric
	s.curScalar = sa
	s.curTargetHist = &s.targetAccs[sa.targetIdx].latencies
	return true
}

func (s *sfOverviewShard) ObserveValue(val float64) {
	sa := s.curScalar
	switch s.curMetric {
	case history.OverviewMetricAvailability:
		sa.availSamples++
		if val >= 0.5 {
			sa.availOK++
		}
	case history.OverviewMetricLatency:
		if val >= 0 {
			sa.latSum += val
			sa.latCount++
			sfAddOnePair(s.curTargetHist, &s.nodeAcc.latencies, val)
		}
	case history.OverviewMetricLoss:
		if val >= 0 {
			sa.lossSum += val
			sa.lossCount++
		}
	}
}

func (s *sfOverviewShard) EndNode(localIdx int) {
	nodeIdx32 := s.curNodeIdx
	seenTargetCount := 0
	for i := range s.seriesAccs {
		sa := &s.seriesAccs[i]
		total := scIf(sa.availSamples > 0, sa.availSamples, max(sa.lossCount, sa.latCount))
		if total == 0 {
			continue
		}
		ok := scIf(sa.availSamples > 0, sa.availOK, sa.latCount)
		acc := &s.targetAccs[sa.targetIdx]
		acc.addScalars(total, ok, sa.latCount, sa.latSum, sa.lossCount, sa.lossSum)
		s.nodeAcc.addScalars(total, ok, sa.latCount, sa.latSum, sa.lossCount, sa.lossSum)
		if acc.lastNodeIdx != nodeIdx32 {
			acc.lastNodeIdx = nodeIdx32
			acc.nodeCount++
			seenTargetCount++
		}
		if sa.name != "" && (acc.name == "" || nodeIdx32 < acc.bestNodeIdx || (nodeIdx32 == acc.bestNodeIdx && sa.name < acc.name)) {
			acc.name = sa.name
			acc.bestNodeIdx = nodeIdx32
		}
	}
	s.nodeOut[localIdx] = ProbeNodeOverview{s.nodeIDs[localIdx], seenTargetCount, s.nodeAcc.metricsInto(&s.nodeFloatSlab)}
}

func sfComputeProbesOverview(queryCtx context.Context, store *Store, sem chan struct{}, rangeKey string, from, to time.Time) (ProbesOverviewResponse, int, bool) {
	resp, nodeIDs := ProbesOverviewResponse{rangeKey, from.Unix(), to.Unix(), []ProbeTargetOverview{}, []ProbeNodeOverview{}}, store.AdminNodeIDs()
	if len(nodeIDs) == 0 {
		return resp, 0, true
	}
	slices.Sort(nodeIDs)
	store.mu.RLock()
	hm := store.historyManager
	catalog := cloneTestCatalog(store.settings.TestCatalog)
	store.mu.RUnlock()

	numNodes := len(nodeIDs)
	if hm == nil || hm.NetworkStore() == nil {
		nodes := make([]ProbeNodeOverview, numNodes)
		for i, id := range nodeIDs {
			nodes[i] = ProbeNodeOverview{NodeID: id}
		}
		resp.Nodes = nodes
		return resp, 0, true
	}

	ns := hm.NetworkStore()
	workers := min(numNodes, probesOverviewConcurrency)
	if cap(sem) > 0 && cap(sem) < workers {
		workers = cap(sem)
	}
	targetHint := max(len(catalog), 16)
	nodes := make([]ProbeNodeOverview, numNodes)
	shards := make([]sfOverviewShard, workers)
	var failedNodes atomic.Int64

	runShard := func(w, lo, hi int) {
		select {
		case sem <- struct{}{}:
		case <-queryCtx.Done():
			return
		}
		defer func() { <-sem }()

		count := hi - lo
		sh := &shards[w]
		sh.baseNodeIdx = int32(lo)
		sh.nodeIDs = nodeIDs[lo:hi]
		sh.nodeOut = nodes[lo:hi]
		sh.nodeFloatSlab = make([]float64, 0, count*3)
		sh.seriesKeyToIdx = make(map[sfScanSeriesKey]int, targetHint)
		sh.seriesAccs = make([]sfScanSeriesAcc, 0, targetHint)
		sh.targetIdxByKey = make(map[sfOverviewGroupKey]int32, targetHint)
		sh.targetKeys = make([]sfOverviewGroupKey, 0, targetHint)
		sh.targetAccs = make([]sfOverviewTargetAcc, 0, targetHint)

		if err := ns.ScanOverviewNodes(queryCtx, from, to, sh.nodeIDs, sh); err != nil {
			failedNodes.Add(int64(count))
			if queryCtx.Err() == nil {
				log.Printf("probes overview 历史查询失败: %v", err)
			}
			sh.targetIdxByKey = nil
			sh.targetAccs = nil
			sh.targetKeys = nil
			return
		}
		sh.ok = true
	}

	if workers == 1 {
		runShard(0, 0, numNodes)
	} else {
		var wg sync.WaitGroup
		wg.Add(workers)
		for w := range workers {
			lo := (w * numNodes) / workers
			hi := ((w + 1) * numNodes) / workers
			go func(w, lo, hi int) {
				defer wg.Done()
				runShard(w, lo, hi)
			}(w, lo, hi)
		}
		wg.Wait()
	}

	failCount := int(failedNodes.Load())
	if queryCtx.Err() != nil || failCount == numNodes {
		return ProbesOverviewResponse{}, failCount, false
	}

	// Merge shard target accumulators (zero-copy for the first successful shard).
	var mergedIdx map[sfOverviewGroupKey]int32
	var mergedKeys []sfOverviewGroupKey
	var mergedAccs []sfOverviewTargetAcc
	for w := range workers {
		sh := &shards[w]
		if !sh.ok {
			continue
		}
		if mergedIdx == nil {
			mergedIdx = sh.targetIdxByKey
			mergedKeys = sh.targetKeys
			mergedAccs = sh.targetAccs
			continue
		}
		for si, k := range sh.targetKeys {
			src := &sh.targetAccs[si]
			if src.samples == 0 {
				continue
			}
			di, exists := mergedIdx[k]
			if !exists {
				di = int32(len(mergedAccs))
				mergedAccs = append(mergedAccs, *src)
				mergedKeys = append(mergedKeys, k)
				mergedIdx[k] = di
				continue
			}
			dst := &mergedAccs[di]
			dst.addScalars(src.samples, src.okSamples, src.latencyCount, src.latencySum, src.lossCount, src.lossSum)
			dst.latencies.mergeFrom(&src.latencies)
			dst.nodeCount += src.nodeCount
			if src.name != "" && (dst.name == "" || src.bestNodeIdx < dst.bestNodeIdx || (src.bestNodeIdx == dst.bestNodeIdx && src.name < dst.name)) {
				dst.name = src.name
				dst.bestNodeIdx = src.bestNodeIdx
			}
		}
	}
	if failCount > 0 {
		compacted := make([]ProbeNodeOverview, 0, numNodes-failCount)
		for w := range workers {
			if shards[w].ok {
				compacted = append(compacted, shards[w].nodeOut...)
			}
		}
		nodes = compacted
	}

	var catalogNames map[sfProbeCatalogKey]string
	if len(catalog) > 0 {
		catalogNames = make(map[sfProbeCatalogKey]string, len(catalog))
		for _, item := range catalog {
			if k := sfCanonicalProbeKey(item.Type, item.Host, item.Port); k.Host != "" {
				catalogNames[k] = strings.TrimSpace(item.Name)
			}
		}
	}

	order := make([]int, 0, len(mergedAccs))
	for i := range mergedAccs {
		if mergedAccs[i].samples > 0 {
			order = append(order, i)
		}
	}
	slices.SortFunc(order, func(i, j int) int {
		a, b := mergedKeys[i], mergedKeys[j]
		return cmp.Or(cmp.Compare(a.Type, b.Type), cmp.Compare(a.Host, b.Host), cmp.Compare(a.Port, b.Port), cmp.Compare(a.Name, b.Name))
	})
	out := make([]ProbeTargetOverview, len(order))
	var targetFloatSlab []float64
	if len(order) > 0 {
		targetFloatSlab = make([]float64, 0, len(order)*3)
	}
	for i, ti := range order {
		acc := &mergedAccs[ti]
		k := mergedKeys[ti]
		out[i] = ProbeTargetOverview{scDefaultedTrim(catalogNames[sfCanonicalProbeKey(k.Type, k.Host, k.Port)], acc.name), k.Type, k.Host, k.Port, int(acc.nodeCount), acc.metricsInto(&targetFloatSlab)}
	}
	resp.Targets, resp.Nodes = out, nodes
	return resp, failCount, true
}

const (
	// Compact IEEE-754 log-linear latency histogram:
	// 23 power-of-2 octaves spanning [2^-7 ms (7.8 µs), 2^16 ms (65.5 s)) with
	// 32 linear sub-buckets per octave (736 bins, 1,472 B inline as uint16).
	// Worst-case midpoint relative error across the entire span is <= 1.56%
	// (~0.55% typical), with exact zero/single-value/constant handling and
	// lazy promotion to []uint64 if any bin ever exceeds uint16 capacity.
	latHistSubBits = 5
	latHistMinExp  = -7
	latHistMaxExp  = 15
	latHistOctaves = latHistMaxExp - latHistMinExp + 1
	latHistLogBins = latHistOctaves << latHistSubBits
	latHistShift   = 52 - latHistSubBits
	latHistBaseKey = uint64(1023+latHistMinExp) << latHistSubBits
	latHistMinVal  = 1.0 / 128.0      // 2^-7 ms (~7.8 µs)
	latHistMaxVal  = float64(1 << 16) // 2^16 ms (65,536 ms)
)

type sfLatencyHistogram struct {
	bins16    [latHistLogBins]uint16
	bins64    []uint64
	zero      uint64
	under     uint64
	over      uint64
	total     uint64
	minVal    float64
	maxVal    float64
	minPos    float64
	minBin    uint16
	maxBin    uint16
	hasBin    bool
	hasMinMax bool
}

func (h *sfLatencyHistogram) reset() {
	if h.hasBin {
		clear(h.bins16[h.minBin : h.maxBin+1])
		if h.bins64 != nil {
			clear(h.bins64[h.minBin : h.maxBin+1])
		}
	}
	h.zero, h.under, h.over, h.total = 0, 0, 0, 0
	h.minVal, h.maxVal, h.minPos = 0, 0, 0
	h.minBin, h.maxBin = 0, 0
	h.hasBin, h.hasMinMax = false, false
}

func (h *sfLatencyHistogram) promote(minBin, maxBin uint16) {
	if h.bins64 != nil {
		return
	}
	b64 := make([]uint64, latHistLogBins)
	if minBin < latHistLogBins {
		for i := int(minBin); i <= int(maxBin); i++ {
			b64[i] = uint64(h.bins16[i])
		}
		clear(h.bins16[minBin : maxBin+1])
	}
	h.bins64 = b64
}

func (h *sfLatencyHistogram) addEdge(v float64, w uint64, minVal, maxVal *float64) bool {
	if v < 0 || v-v != 0 {
		return false
	}
	if v == 0 {
		v = 0 // normalize -0.0
		h.zero += w
	} else if v < latHistMinVal {
		h.under += w
		if h.minPos == 0 || v < h.minPos {
			h.minPos = v
		}
	} else {
		h.over += w
	}
	if v < *minVal {
		*minVal = v
	}
	if v > *maxVal {
		*maxVal = v
	}
	return true
}

func (h *sfLatencyHistogram) applyBatchBounds(minBin, maxBin uint16, minVal, maxVal float64, added uint64) {
	if added == 0 {
		return
	}
	h.total += added
	if !h.hasMinMax {
		h.minVal, h.maxVal, h.hasMinMax = minVal, maxVal, true
	} else {
		if minVal < h.minVal {
			h.minVal = minVal
		}
		if maxVal > h.maxVal {
			h.maxVal = maxVal
		}
	}
	if minBin < latHistLogBins {
		if !h.hasBin {
			h.minBin, h.maxBin, h.hasBin = minBin, maxBin, true
		} else {
			if minBin < h.minBin {
				h.minBin = minBin
			}
			if maxBin > h.maxBin {
				h.maxBin = maxBin
			}
		}
	}
}

func (h *sfLatencyHistogram) addInRangeBin(idx uint64, b uint16, v float64) {
	if !h.hasBin {
		h.minBin, h.maxBin, h.hasBin = b, b, true
	} else {
		if b < h.minBin {
			h.minBin = b
		}
		if b > h.maxBin {
			h.maxBin = b
		}
	}
	if !h.hasMinMax {
		h.minVal, h.maxVal, h.hasMinMax = v, v, true
	} else {
		if v < h.minVal {
			h.minVal = v
		}
		if v > h.maxVal {
			h.maxVal = v
		}
	}
	if h.bins64 == nil {
		if cur := h.bins16[idx]; cur < math.MaxUint16 {
			h.bins16[idx] = cur + 1
		} else {
			h.promote(h.minBin, h.maxBin)
			h.bins64[idx]++
		}
	} else {
		h.bins64[idx]++
	}
	h.total++
}

func sfAddOnePair(h1, h2 *sfLatencyHistogram, v float64) {
	if idx := (math.Float64bits(v) >> latHistShift) - latHistBaseKey; idx < latHistLogBins {
		b := uint16(idx)
		h1.addInRangeBin(idx, b, v)
		h2.addInRangeBin(idx, b, v)
		return
	}
	minVal, maxVal := math.Inf(1), math.Inf(-1)
	if h1.addEdge(v, 1, &minVal, &maxVal) {
		h1.applyBatchBounds(latHistLogBins, 0, minVal, maxVal, 1)
		minVal2, maxVal2 := math.Inf(1), math.Inf(-1)
		h2.addEdge(v, 1, &minVal2, &maxVal2)
		h2.applyBatchBounds(latHistLogBins, 0, minVal2, maxVal2, 1)
	}
}

func (h *sfLatencyHistogram) addWeighted(values []float64, totalCount int) {
	n := len(values)
	if n == 0 {
		return
	}
	if totalCount < n {
		totalCount = n
	}
	minVal, maxVal := math.Inf(1), math.Inf(-1)
	minBin, maxBin := uint16(latHistLogBins), uint16(0)
	var added uint64

	if totalCount == n && h.bins64 == nil && h.total+uint64(n) <= math.MaxUint16 {
		for _, v := range values {
			if idx := (math.Float64bits(v) >> latHistShift) - latHistBaseKey; idx < latHistLogBins {
				h.bins16[idx]++
				b := uint16(idx)
				if b < minBin {
					minBin = b
				}
				if b > maxBin {
					maxBin = b
				}
				if v < minVal {
					minVal = v
				}
				if v > maxVal {
					maxVal = v
				}
				added++
			} else if h.addEdge(v, 1, &minVal, &maxVal) {
				added++
			}
		}
	} else {
		un := uint64(n)
		tc := uint64(totalCount)
		base := tc / un
		rem := tc % un
		var errAcc uint64
		for _, v := range values {
			w := base
			errAcc += rem
			if errAcc >= un {
				errAcc -= un
				w++
			}
			if idx := (math.Float64bits(v) >> latHistShift) - latHistBaseKey; idx < latHistLogBins {
				b := uint16(idx)
				if b < minBin {
					minBin = b
				}
				if b > maxBin {
					maxBin = b
				}
				if v < minVal {
					minVal = v
				}
				if v > maxVal {
					maxVal = v
				}
				if h.bins64 == nil {
					if cur := uint64(h.bins16[idx]); cur+w <= math.MaxUint16 {
						h.bins16[idx] = uint16(cur + w)
					} else {
						pMin, pMax := minBin, maxBin
						if h.hasBin {
							if h.minBin < pMin {
								pMin = h.minBin
							}
							if h.maxBin > pMax {
								pMax = h.maxBin
							}
						}
						h.promote(pMin, pMax)
						h.bins64[idx] += w
					}
				} else {
					h.bins64[idx] += w
				}
				added += w
			} else if h.addEdge(v, w, &minVal, &maxVal) {
				added += w
			}
		}
	}

	h.applyBatchBounds(minBin, maxBin, minVal, maxVal, added)
}

func sfAddWeightedPair(h1, h2 *sfLatencyHistogram, values []float64, totalCount int) {
	n := len(values)
	if n == 0 {
		return
	}
	if totalCount < n {
		totalCount = n
	}
	if totalCount == n && h1.bins64 == nil && h2.bins64 == nil &&
		h1.total+uint64(n) <= math.MaxUint16 && h2.total+uint64(n) <= math.MaxUint16 {
		minVal, maxVal := math.Inf(1), math.Inf(-1)
		minBin, maxBin := uint16(latHistLogBins), uint16(0)
		var added uint64
		b1, b2 := &h1.bins16, &h2.bins16
		for _, v := range values {
			if idx := (math.Float64bits(v) >> latHistShift) - latHistBaseKey; idx < latHistLogBins {
				b1[idx]++
				b2[idx]++
				b := uint16(idx)
				if b < minBin {
					minBin = b
				}
				if b > maxBin {
					maxBin = b
				}
				if v < minVal {
					minVal = v
				}
				if v > maxVal {
					maxVal = v
				}
				added++
			} else if h1.addEdge(v, 1, &minVal, &maxVal) {
				h2.addEdge(v, 1, &minVal, &maxVal)
				added++
			}
		}
		h1.applyBatchBounds(minBin, maxBin, minVal, maxVal, added)
		h2.applyBatchBounds(minBin, maxBin, minVal, maxVal, added)
		return
	}
	h1.addWeighted(values, totalCount)
	h2.addWeighted(values, totalCount)
}

func (h *sfLatencyHistogram) mergeFrom(src *sfLatencyHistogram) {
	if src == nil || src.total == 0 {
		return
	}
	h.zero += src.zero
	h.under += src.under
	h.over += src.over
	if src.minPos > 0 && (h.minPos == 0 || src.minPos < h.minPos) {
		h.minPos = src.minPos
	}
	if src.hasBin {
		lo, hi := int(src.minBin), int(src.maxBin)
		if src.bins64 != nil {
			if h.bins64 == nil {
				pMin, pMax := src.minBin, src.maxBin
				if h.hasBin {
					pMin, pMax = min(pMin, h.minBin), max(pMax, h.maxBin)
				}
				h.promote(pMin, pMax)
			}
			for i := lo; i <= hi; i++ {
				h.bins64[i] += src.bins64[i]
			}
		} else if h.bins64 != nil {
			for i := lo; i <= hi; i++ {
				h.bins64[i] += uint64(src.bins16[i])
			}
		} else if h.total+src.total <= math.MaxUint16 {
			for i := lo; i <= hi; i++ {
				h.bins16[i] += src.bins16[i]
			}
		} else {
			for i := lo; i <= hi; i++ {
				sv := uint64(src.bins16[i])
				if sv == 0 {
					continue
				}
				if h.bins64 == nil {
					if cur := uint64(h.bins16[i]); cur+sv <= math.MaxUint16 {
						h.bins16[i] = uint16(cur + sv)
					} else {
						pMin, pMax := src.minBin, src.maxBin
						if h.hasBin {
							pMin, pMax = min(pMin, h.minBin), max(pMax, h.maxBin)
						}
						h.promote(pMin, pMax)
						h.bins64[i] += sv
					}
				} else {
					h.bins64[i] += sv
				}
			}
		}
		if !h.hasBin {
			h.minBin, h.maxBin, h.hasBin = src.minBin, src.maxBin, true
		} else {
			if src.minBin < h.minBin {
				h.minBin = src.minBin
			}
			if src.maxBin > h.maxBin {
				h.maxBin = src.maxBin
			}
		}
	}
	h.total += src.total
	if src.hasMinMax {
		if !h.hasMinMax {
			h.minVal, h.maxVal, h.hasMinMax = src.minVal, src.maxVal, true
		} else {
			if src.minVal < h.minVal {
				h.minVal = src.minVal
			}
			if src.maxVal > h.maxVal {
				h.maxVal = src.maxVal
			}
		}
	}
}

func (h *sfLatencyHistogram) quantile(q float64) (float64, bool) {
	if h.total == 0 {
		return 0, false
	}
	if h.hasMinMax && h.minVal == h.maxVal {
		return h.minVal, true
	}
	target := uint64(math.Ceil(q*float64(h.total) - 1e-9))
	if target < 1 {
		target = 1
	} else if target > h.total {
		target = h.total
	}

	below := h.total
	if h.over > 0 {
		below -= h.over
		if below < target {
			lo := max(latHistMaxVal, h.minVal)
			if lo >= h.maxVal {
				return h.maxVal, true
			}
			return 0.5 * (lo + h.maxVal), true
		}
	}
	if h.hasBin {
		if h.bins64 != nil {
			for i := int(h.maxBin); i >= int(h.minBin); i-- {
				c := h.bins64[i]
				if c == 0 {
					continue
				}
				below -= c
				if below < target {
					return h.binEstimate(uint64(i)), true
				}
			}
		} else {
			for i := int(h.maxBin); i >= int(h.minBin); i-- {
				c := uint64(h.bins16[i])
				if c == 0 {
					continue
				}
				below -= c
				if below < target {
					return h.binEstimate(uint64(i)), true
				}
			}
		}
	}
	if h.under > 0 {
		below -= h.under
		if below < target {
			lo := h.minPos
			hi := min(h.maxVal, latHistMinVal)
			if lo >= hi {
				return lo, true
			}
			return 0.5 * (lo + hi), true
		}
	}
	return 0, true
}

func (h *sfLatencyHistogram) binEstimate(idx uint64) float64 {
	lo := math.Float64frombits((latHistBaseKey + idx) << latHistShift)
	hi := math.Float64frombits((latHistBaseKey + idx + 1) << latHistShift)
	if h.hasMinMax {
		if lo < h.minVal {
			lo = h.minVal
		}
		if hi > h.maxVal {
			hi = h.maxVal
		}
	}
	if lo >= hi {
		return lo
	}
	return 0.5 * (lo + hi)
}

type sfProbeStatsAcc struct {
	samples, okSamples, latencyCount, lossCount int
	latencySum, lossSum                         float64
	latencies                                   sfLatencyHistogram
}

func (a *sfProbeStatsAcc) reset() {
	a.samples, a.okSamples, a.latencyCount, a.lossCount = 0, 0, 0, 0
	a.latencySum, a.lossSum = 0, 0
	a.latencies.reset()
}

func sfExtractStatsScalars(st *history.NetworkOverviewStats) (total, ok, latCount int, latSum float64, lossCount int, lossSum float64) {
	if st == nil {
		return
	}
	latCount, latSum = st.LatencyCount, st.LatencySum
	if latCount == 0 && len(st.Latencies) > 0 {
		latCount = len(st.Latencies)
		for _, v := range st.Latencies {
			latSum += v
		}
	}
	total = scIf(st.AvailSamples > 0, st.AvailSamples, max(st.LossCount, latCount))
	ok = scIf(st.AvailSamples > 0, st.AvailOK, latCount)
	lossCount, lossSum = st.LossCount, st.LossSum
	return
}

func (a *sfProbeStatsAcc) addScalars(total, ok, latCount int, latSum float64, lossCount int, lossSum float64) {
	a.samples += total
	a.okSamples += ok
	a.latencySum += latSum
	a.latencyCount += latCount
	a.lossSum += lossSum
	a.lossCount += lossCount
}

func (a *sfProbeStatsAcc) add(st *history.NetworkOverviewStats) bool {
	total, ok, latCount, latSum, lossCount, lossSum := sfExtractStatsScalars(st)
	if total == 0 {
		return false
	}
	a.addScalars(total, ok, latCount, latSum, lossCount, lossSum)
	a.latencies.addWeighted(st.Latencies, latCount)
	return true
}

func (a *sfProbeStatsAcc) metricsInto(slab *[]float64) sfProbeMetrics {
	m := sfProbeMetrics{Samples: a.samples}
	if a.samples > 0 {
		m.AvailabilityPct = float64(a.okSamples) / float64(a.samples) * 100
	}
	if a.latencyCount > 0 {
		m.AvgLatencyMs = sfSlabPtr(slab, a.latencySum/float64(a.latencyCount))
	}
	if p95, ok := a.latencies.quantile(0.95); ok {
		m.P95LatencyMs = sfSlabPtr(slab, p95)
	}
	if a.lossCount > 0 {
		m.AvgLossPct = sfSlabPtr(slab, a.lossSum/float64(a.lossCount))
	}
	return m
}

func sfSlabPtr(slab *[]float64, v float64) *float64 {
	s := *slab
	idx := len(s)
	s = append(s, v)
	*slab = s
	return &s[idx]
}

func sfAggregateProbeOverview(nodeStats map[string]map[string]*history.NetworkOverviewStats, catalog []TestCatalogItem, withNodes bool) ([]ProbeTargetOverview, []ProbeNodeOverview) {
	type groupKey struct {
		Type, Host, Name string
		Port             int
	}
	type targetAcc struct {
		sfProbeStatsAcc
		name        string
		lastNodeIdx int32
		nodeCount   int32
	}
	var catalogNames map[sfProbeCatalogKey]string
	if len(catalog) > 0 {
		catalogNames = make(map[sfProbeCatalogKey]string, len(catalog))
		for _, item := range catalog {
			if k := sfCanonicalProbeKey(item.Type, item.Host, item.Port); k.Host != "" {
				catalogNames[k] = strings.TrimSpace(item.Name)
			}
		}
	}
	nodeIDs := make([]string, 0, len(nodeStats))
	for id := range nodeStats {
		nodeIDs = append(nodeIDs, id)
	}
	slices.Sort(nodeIDs)

	targetHint := len(catalog)
	for _, nodeID := range nodeIDs {
		if n := len(nodeStats[nodeID]); n > targetHint {
			targetHint = n
			break
		}
	}
	targetIdx := make(map[groupKey]int, targetHint)
	keyToTarget := make(map[string]int, targetHint)
	targetAccs := make([]targetAcc, 0, targetHint)
	targetKeys := make([]groupKey, 0, targetHint)
	nodes := make([]ProbeNodeOverview, 0, scIf(withNodes, len(nodeIDs), 0))
	var nodeFloatSlab []float64
	if withNodes && len(nodeIDs) > 0 {
		nodeFloatSlab = make([]float64, 0, len(nodeIDs)*3)
	}
	seriesKeys := make([]string, 0, targetHint)
	var nodeAcc sfProbeStatsAcc
	for nodeIdx, nodeID := range nodeIDs {
		series := nodeStats[nodeID]
		seriesKeys = seriesKeys[:0]
		for k := range series {
			seriesKeys = append(seriesKeys, k)
		}
		slices.Sort(seriesKeys)
		nodeAcc.reset()
		seenTargetCount := 0
		nodeIdx32 := int32(nodeIdx)
		for _, key := range seriesKeys {
			entry := series[key]
			if key == "" || entry == nil {
				continue
			}
			ti, cached := keyToTarget[key]
			if !cached {
				parsed, err := history.ParseNetworkSeriesKey(key)
				if err != nil {
					log.Printf("probes overview 跳过非法序列键 %q: %v", key, err)
					continue
				}
				if entry.AvailSamples == 0 && entry.LossCount == 0 && entry.LatencyCount == 0 && len(entry.Latencies) == 0 {
					continue
				}
				c := sfCanonicalProbeKey(parsed.Type, parsed.Host, parsed.Port)
				gk := groupKey{c.Type, c.Host, scIf(c.Host == "", strings.ToLower(strings.TrimSpace(parsed.Name)), ""), c.Port}
				var exists bool
				ti, exists = targetIdx[gk]
				if !exists {
					ti = len(targetAccs)
					targetAccs = append(targetAccs, targetAcc{name: parsed.Name, lastNodeIdx: -1})
					targetKeys = append(targetKeys, gk)
					targetIdx[gk] = ti
				} else if targetAccs[ti].name == "" && parsed.Name != "" {
					targetAccs[ti].name = parsed.Name
				}
				if targetAccs[ti].name != "" || parsed.Name == "" {
					keyToTarget[key] = ti
				}
			} else if entry.AvailSamples == 0 && entry.LossCount == 0 && entry.LatencyCount == 0 && len(entry.Latencies) == 0 {
				continue
			}
			total, ok, latCount, latSum, lossCount, lossSum := sfExtractStatsScalars(entry)
			if total == 0 {
				continue
			}
			acc := &targetAccs[ti]
			acc.addScalars(total, ok, latCount, latSum, lossCount, lossSum)
			if acc.lastNodeIdx != nodeIdx32 {
				acc.lastNodeIdx = nodeIdx32
				acc.nodeCount++
				if withNodes {
					seenTargetCount++
				}
			}
			if withNodes {
				nodeAcc.addScalars(total, ok, latCount, latSum, lossCount, lossSum)
				sfAddWeightedPair(&acc.latencies, &nodeAcc.latencies, entry.Latencies, latCount)
			} else {
				acc.latencies.addWeighted(entry.Latencies, latCount)
			}
		}
		if withNodes {
			nodes = append(nodes, ProbeNodeOverview{nodeID, seenTargetCount, nodeAcc.metricsInto(&nodeFloatSlab)})
		}
	}
	order := make([]int, len(targetAccs))
	for i := range order {
		order[i] = i
	}
	slices.SortFunc(order, func(i, j int) int {
		a, b := targetKeys[i], targetKeys[j]
		return cmp.Or(cmp.Compare(a.Type, b.Type), cmp.Compare(a.Host, b.Host), cmp.Compare(a.Port, b.Port), cmp.Compare(a.Name, b.Name))
	})
	out := make([]ProbeTargetOverview, len(order))
	var targetFloatSlab []float64
	if len(order) > 0 {
		targetFloatSlab = make([]float64, 0, len(order)*3)
	}
	for i, ti := range order {
		acc := &targetAccs[ti]
		k := targetKeys[ti]
		out[i] = ProbeTargetOverview{scDefaultedTrim(catalogNames[sfCanonicalProbeKey(k.Type, k.Host, k.Port)], acc.name), k.Type, k.Host, k.Port, int(acc.nodeCount), acc.metricsInto(&targetFloatSlab)}
	}
	return out, nodes
}
