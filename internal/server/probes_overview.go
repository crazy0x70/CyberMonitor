package server

// F7（evolution_log.md 第 4 轮 §5）：GET /api/v1/admin/probes/overview?range=1h|24h。
// 服务端聚合所有节点 × 探测目标的可用率、平均延迟、P95 延迟与平均丢包。
// 复用 QueryPublicNodeHistory（按节点查历史）与 summarizeAINetworkTrend（按节点×
// 目标做序列归一与摘要），并发查询用信号量限流（与 publicHistorySem 同规格）。

import (
	"context"
	"log"
	"math"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"cyber_monitor/internal/server/history"
)

// probesOverviewConcurrency 是单次 overview 请求内并发查询节点历史的上限。
const (
	probesOverviewConcurrency = 4
	probesOverviewCacheTTL    = 5 * time.Second
)

type cachedProbesOverview struct {
	response  ProbesOverviewResponse
	expiresAt time.Time
	gen       uint64
}

// ProbesOverviewResponse 是 GET /api/v1/admin/probes/overview 的响应。
type ProbesOverviewResponse struct {
	RangeKey string                `json:"range_key"`
	From     int64                 `json:"from"`
	To       int64                 `json:"to"`
	Targets  []ProbeTargetOverview `json:"targets"`
	// M-01（D-05）：按上报探测数据的 Agent 节点聚合的窗口统计；Targets 行为不变。
	Nodes []ProbeNodeOverview `json:"nodes"`
}

// ProbeTargetOverview 是单个探测目标（跨所有节点聚合）的窗口统计。
// AvailabilityPct / AvgLossPct 为 0–100 的百分数；无有效延迟样本时延迟字段省略。
type ProbeTargetOverview struct {
	Name            string   `json:"name,omitempty"`
	Type            string   `json:"type"`
	Host            string   `json:"host,omitempty"`
	Port            int      `json:"port,omitempty"`
	Nodes           int      `json:"nodes"`
	Samples         int      `json:"samples"`
	AvailabilityPct float64  `json:"availability_pct"`
	AvgLatencyMs    *float64 `json:"avg_latency_ms,omitempty"`
	P95LatencyMs    *float64 `json:"p95_latency_ms,omitempty"`
	AvgLossPct      *float64 `json:"avg_loss_pct,omitempty"`
}

// ProbeNodeOverview 是单个节点（跨其全部探测目标聚合）的窗口统计。
type ProbeNodeOverview struct {
	NodeID          string   `json:"node_id"`
	Targets         int      `json:"targets"`
	Samples         int      `json:"samples"`
	AvailabilityPct float64  `json:"availability_pct"`
	AvgLatencyMs    *float64 `json:"avg_latency_ms,omitempty"`
	P95LatencyMs    *float64 `json:"p95_latency_ms,omitempty"`
	AvgLossPct      *float64 `json:"avg_loss_pct,omitempty"`
}

type probesOverviewFlight struct {
	gen      uint64
	done     chan struct{}
	cancel   context.CancelFunc
	waiters  int
	response ProbesOverviewResponse
	failed   bool
}

func handleAdminProbesOverview(store *Store, sem chan struct{}) http.HandlerFunc {
	var cacheMu sync.Mutex
	cache := make(map[string]cachedProbesOverview, 2)
	inFlight := make(map[string]*probesOverviewFlight, 2)

	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		now := time.Now()
		rangeKey, from, to, err := parsePublicHistoryRange(r.URL.Query().Get("range"), now)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid range"})
			return
		}
		gen := store.ProbesOverviewGen()
		cacheMu.Lock()
		if cached, ok := cache[rangeKey]; ok && cached.gen == gen && now.Before(cached.expiresAt) {
			resp := cached.response
			cacheMu.Unlock()
			writeJSON(w, http.StatusOK, resp)
			return
		}
		flight, joining := inFlight[rangeKey]
		if joining && flight.gen == gen {
			flight.waiters++
			cacheMu.Unlock()
		} else {
			queryCtx, cancelQuery := context.WithTimeout(context.Background(), publicHistoryQueryTimeout)
			flight = &probesOverviewFlight{
				gen:     gen,
				done:    make(chan struct{}),
				cancel:  cancelQuery,
				waiters: 1,
			}
			inFlight[rangeKey] = flight
			cacheMu.Unlock()

			go func(flight *probesOverviewFlight, queryCtx context.Context, rangeKey string, from, to time.Time, gen uint64) {
				defer func() {
					flight.cancel()
					cacheMu.Lock()
					if inFlight[rangeKey] == flight {
						delete(inFlight, rangeKey)
					}
					cacheMu.Unlock()
					close(flight.done)
				}()

				response, partialFailures, ok := computeProbesOverview(queryCtx, store, sem, rangeKey, from, to)
				if !ok {
					flight.failed = true
					return
				}
				flight.response = response
				if partialFailures == 0 {
					cacheMu.Lock()
					if store.ProbesOverviewGen() == gen {
						cache[rangeKey] = cachedProbesOverview{
							response:  response,
							expiresAt: time.Now().Add(probesOverviewCacheTTL),
							gen:       gen,
						}
					}
					cacheMu.Unlock()
				}
			}(flight, queryCtx, rangeKey, from, to, gen)
		}

		select {
		case <-flight.done:
			if flight.failed {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "query probes overview failed"})
				return
			}
			writeJSON(w, http.StatusOK, flight.response)
		case <-r.Context().Done():
			cacheMu.Lock()
			flight.waiters--
			if flight.waiters <= 0 {
				flight.cancel()
			}
			cacheMu.Unlock()
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "query probes overview failed"})
		}
	}
}

func computeProbesOverview(
	queryCtx context.Context,
	store *Store,
	sem chan struct{},
	rangeKey string,
	from, to time.Time,
) (ProbesOverviewResponse, int, bool) {
	response := ProbesOverviewResponse{
		RangeKey: rangeKey,
		From:     from.Unix(),
		To:       to.Unix(),
		Targets:  []ProbeTargetOverview{},
		Nodes:    []ProbeNodeOverview{},
	}
	nodeIDs := store.AdminNodeIDs()
	if len(nodeIDs) == 0 {
		return response, 0, true
	}

	nodeStats := make(map[string]map[string]*history.NetworkOverviewStats, len(nodeIDs))
	failed := 0
	var mu sync.Mutex
	var nextIdx atomic.Int64
	workers := min(len(nodeIDs), probesOverviewConcurrency)
	if workers < 1 {
		workers = 1
	}

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				idx := int(nextIdx.Add(1) - 1)
				if idx >= len(nodeIDs) {
					return
				}
				nodeID := nodeIDs[idx]
				select {
				case sem <- struct{}{}:
				case <-queryCtx.Done():
					return
				}
				stats, err := store.QueryNodeProbeOverviewStats(queryCtx, nodeID, from, to)
				<-sem
				if err != nil {
					mu.Lock()
					failed++
					mu.Unlock()
					if queryCtx.Err() == nil {
						log.Printf("probes overview 节点历史查询失败 node=%s: %v", nodeID, err)
					}
					continue
				}
				mu.Lock()
				nodeStats[nodeID] = stats
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if queryCtx.Err() != nil || failed == len(nodeIDs) {
		return ProbesOverviewResponse{}, failed, false
	}

	catalog := store.settingsTestCatalog()
	response.Targets = aggregateProbeTargetOverviewStats(nodeStats)
	// M-01（D-05）：按节点聚合，3a 目录过滤只作用于 nodes；targets 行为不变。
	response.Nodes = aggregateProbeNodeOverviewStats(nodeStats, catalog)
	// B-07：序列键中的 Name 已被规范化为小写，展示名用当前 TestCatalog 的
	// 原始名称覆盖；目录中已删除的目标保持聚合名不变。
	applyProbeCatalogDisplayNames(response.Targets, catalog)
	return response, failed, true
}

// settingsTestCatalog 返回当前探测目录的深拷贝（包含 Scope）。
func (s *Store) settingsTestCatalog() []TestCatalogItem {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.settings.TestCatalog) == 0 {
		return nil
	}
	return cloneTestCatalog(s.settings.TestCatalog)
}

// probeCatalogKey 是探测目录的匹配键（B-07）：type + 小写 host + port。
type probeCatalogKey struct {
	Type string
	Host string
	Port int
}

func canonicalProbeCatalogKey(testType, host string, port int) probeCatalogKey {
	kind := strings.ToLower(strings.TrimSpace(testType))
	if kind == "icmp" {
		port = 0
	}
	return probeCatalogKey{
		Type: kind,
		Host: strings.ToLower(strings.TrimSpace(host)),
		Port: port,
	}
}

// applyProbeCatalogDisplayNames 按 (type, 小写 host, port) 用目录里的原始 Name
// 覆盖聚合展示名；目录里已删除（或不再对应）的目标保持原样。纯函数，便于测试。
func applyProbeCatalogDisplayNames(targets []ProbeTargetOverview, catalog []TestCatalogItem) {
	if len(targets) == 0 || len(catalog) == 0 {
		return
	}
	index := make(map[probeCatalogKey]string, len(catalog))
	for _, item := range catalog {
		key := canonicalProbeCatalogKey(item.Type, item.Host, item.Port)
		if key.Host == "" {
			continue
		}
		index[key] = strings.TrimSpace(item.Name)
	}
	for i := range targets {
		name, ok := index[canonicalProbeCatalogKey(targets[i].Type, targets[i].Host, targets[i].Port)]
		if ok && name != "" {
			targets[i].Name = name
		}
	}
}

// probeTargetIdentity 是探测目标的标识（history.ParseNetworkSeriesKey 返回
// history 包的未导出类型，这里拆成值保存）。
type probeTargetIdentity struct {
	Type string
	Host string
	Port int
	Name string
}

const maxMergedOverviewLatencies = 8192

type latencyReservoir struct {
	samples []float64
	seen    int
	exact   bool
	state   uint64
}

func (r *latencyReservoir) nextRand() uint64 {
	x := r.state
	if x == 0 {
		x = 0x9e3779b97f4a7c15
	}
	x ^= x << 13
	x ^= x >> 7
	x ^= x << 17
	r.state = x
	return x
}

func (r *latencyReservoir) addWeighted(values []float64, totalCount int) {
	if len(values) == 0 {
		return
	}
	if totalCount < len(values) {
		totalCount = len(values)
	}
	incomingExact := totalCount == len(values)
	if r.seen == 0 {
		if len(values) <= maxMergedOverviewLatencies {
			r.samples = append(r.samples[:0], values...)
			r.seen = totalCount
			r.exact = incomingExact
			return
		}
		r.samples = make([]float64, 0, maxMergedOverviewLatencies)
		for i, value := range values {
			if len(r.samples) < maxMergedOverviewLatencies {
				r.samples = append(r.samples, value)
				continue
			}
			idx := int(r.nextRand() % uint64(i+1))
			if idx < maxMergedOverviewLatencies {
				r.samples[idx] = value
			}
		}
		r.seen = totalCount
		r.exact = false
		return
	}
	if r.exact && incomingExact && len(r.samples)+len(values) <= maxMergedOverviewLatencies {
		r.samples = append(r.samples, values...)
		r.seen += totalCount
		return
	}
	w1 := uint64(r.seen)
	w2 := uint64(totalCount)
	totalWeight := w1 + w2
	targetSize := maxMergedOverviewLatencies
	if totalWeight < uint64(targetSize) {
		targetSize = int(totalWeight)
	}
	merged := make([]float64, targetSize)
	n1 := uint64(len(r.samples))
	n2 := uint64(len(values))
	for i := 0; i < targetSize; i++ {
		if r.nextRand()%totalWeight < w1 {
			merged[i] = r.samples[r.nextRand()%n1]
		} else {
			merged[i] = values[r.nextRand()%n2]
		}
	}
	r.samples = merged
	r.seen += totalCount
	r.exact = false
}

// probeEntrySamples 是从单条探测原始统计提取的样本统计（目标聚合与节点聚合共用）。
type probeEntrySamples struct {
	samples      int
	okSamples    int
	latencies    []float64
	latencySum   float64
	latencyCount int
	lossSum      float64
	lossCount    int
}

// collectProbeOverviewSamples 从原始未降采样统计提取样本数、可用数、延迟合计/水库样本与丢包合计。
func collectProbeOverviewSamples(stats *history.NetworkOverviewStats) (probeEntrySamples, bool) {
	if stats == nil {
		return probeEntrySamples{}, false
	}
	latencyCount := stats.LatencyCount
	latencySum := stats.LatencySum
	if latencyCount == 0 && len(stats.Latencies) > 0 {
		latencyCount = len(stats.Latencies)
		for _, v := range stats.Latencies {
			latencySum += v
		}
	}
	totalSamples := stats.AvailSamples
	okSamples := stats.AvailOK
	if totalSamples == 0 {
		totalSamples = max(stats.LossCount, latencyCount)
		okSamples = latencyCount
	}
	if totalSamples == 0 {
		return probeEntrySamples{}, false
	}
	return probeEntrySamples{
		samples:      totalSamples,
		okSamples:    okSamples,
		latencies:    stats.Latencies,
		latencySum:   latencySum,
		latencyCount: latencyCount,
		lossSum:      stats.LossSum,
		lossCount:    stats.LossCount,
	}, true
}

// aggregateProbeTargetOverviewStats 按目标聚合原始探测统计（无 24h 降采样失真）。
func aggregateProbeTargetOverviewStats(nodeStats map[string]map[string]*history.NetworkOverviewStats) []ProbeTargetOverview {
	type targetAccumulator struct {
		identity     probeTargetIdentity
		nodes        map[string]struct{}
		samples      int
		okSamples    int
		latencies    latencyReservoir
		latencySum   float64
		latencyCount int
		lossSum      float64
		lossCount    int
	}

	type targetGroupKey struct {
		Type string
		Host string
		Port int
		Name string // 仅 Host 为空时区分
	}

	nodeIDs := make([]string, 0, len(nodeStats))
	for nodeID := range nodeStats {
		nodeIDs = append(nodeIDs, nodeID)
	}
	sort.Strings(nodeIDs)

	targets := make(map[targetGroupKey]*targetAccumulator)
	for _, nodeID := range nodeIDs {
		series := nodeStats[nodeID]
		seriesKeys := make([]string, 0, len(series))
		for key := range series {
			seriesKeys = append(seriesKeys, key)
		}
		sort.Strings(seriesKeys)
		for _, key := range seriesKeys {
			entry := series[key]
			if key == "" || entry == nil {
				continue
			}
			parsed, err := history.ParseNetworkSeriesKey(key)
			if err != nil {
				log.Printf("probes overview 跳过非法序列键 %q: %v", key, err)
				continue
			}
			samples, ok := collectProbeOverviewSamples(entry)
			if !ok {
				continue
			}
			canonical := canonicalProbeCatalogKey(parsed.Type, parsed.Host, parsed.Port)
			groupKey := targetGroupKey{
				Type: canonical.Type,
				Host: canonical.Host,
				Port: canonical.Port,
			}
			if groupKey.Host == "" {
				groupKey.Name = strings.ToLower(strings.TrimSpace(parsed.Name))
			}
			acc := targets[groupKey]
			if acc == nil {
				acc = &targetAccumulator{
					identity: probeTargetIdentity{
						Type: canonical.Type,
						Host: canonical.Host,
						Port: canonical.Port,
						Name: parsed.Name,
					},
					nodes: make(map[string]struct{}),
				}
				targets[groupKey] = acc
			} else if acc.identity.Name == "" && parsed.Name != "" {
				acc.identity.Name = parsed.Name
			}
			acc.nodes[nodeID] = struct{}{}
			acc.samples += samples.samples
			acc.okSamples += samples.okSamples
			acc.latencies.addWeighted(samples.latencies, samples.latencyCount)
			acc.latencySum += samples.latencySum
			acc.latencyCount += samples.latencyCount
			acc.lossSum += samples.lossSum
			acc.lossCount += samples.lossCount
		}
	}

	keys := make([]targetGroupKey, 0, len(targets))
	for key := range targets {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].Type != keys[j].Type {
			return keys[i].Type < keys[j].Type
		}
		if keys[i].Host != keys[j].Host {
			return keys[i].Host < keys[j].Host
		}
		if keys[i].Port != keys[j].Port {
			return keys[i].Port < keys[j].Port
		}
		return keys[i].Name < keys[j].Name
	})

	overviews := make([]ProbeTargetOverview, 0, len(keys))
	for _, key := range keys {
		acc := targets[key]
		overview := ProbeTargetOverview{
			Name:    acc.identity.Name,
			Type:    acc.identity.Type,
			Host:    acc.identity.Host,
			Port:    acc.identity.Port,
			Nodes:   len(acc.nodes),
			Samples: acc.samples,
		}
		if acc.samples > 0 {
			overview.AvailabilityPct = float64(acc.okSamples) / float64(acc.samples) * 100
		}
		if acc.latencyCount > 0 {
			avgLatency := acc.latencySum / float64(acc.latencyCount)
			overview.AvgLatencyMs = &avgLatency
		}
		if len(acc.latencies.samples) > 0 {
			p95Latency := percentileFloatValues(acc.latencies.samples, 0.95)
			overview.P95LatencyMs = &p95Latency
		}
		if acc.lossCount > 0 {
			avgLoss := acc.lossSum / float64(acc.lossCount)
			overview.AvgLossPct = &avgLoss
		}
		overviews = append(overviews, overview)
	}
	return overviews
}

// aggregateProbeNodeOverviewStats 按节点聚合原始探测统计（仅计入当前目录中的目标）。
func aggregateProbeNodeOverviewStats(
	nodeStats map[string]map[string]*history.NetworkOverviewStats,
	catalog []TestCatalogItem,
) []ProbeNodeOverview {
	catalogIndex := make(map[probeCatalogKey]struct{}, len(catalog))
	for _, item := range catalog {
		key := canonicalProbeCatalogKey(item.Type, item.Host, item.Port)
		if key.Host == "" {
			continue
		}
		catalogIndex[key] = struct{}{}
	}

	nodeIDs := make([]string, 0, len(nodeStats))
	for nodeID := range nodeStats {
		nodeIDs = append(nodeIDs, nodeID)
	}
	sort.Strings(nodeIDs)

	overviews := make([]ProbeNodeOverview, 0, len(nodeIDs))
	for _, nodeID := range nodeIDs {
		series := nodeStats[nodeID]
		seriesKeys := make([]string, 0, len(series))
		for key := range series {
			seriesKeys = append(seriesKeys, key)
		}
		sort.Strings(seriesKeys)

		var (
			acc         probeEntrySamples
			reservoir   latencyReservoir
			seenTargets = make(map[probeCatalogKey]struct{})
		)
		for _, key := range seriesKeys {
			entry := series[key]
			if key == "" || entry == nil {
				continue
			}
			parsed, err := history.ParseNetworkSeriesKey(key)
			if err != nil {
				continue
			}
			canonical := canonicalProbeCatalogKey(parsed.Type, parsed.Host, parsed.Port)
			if _, ok := catalogIndex[canonical]; !ok {
				continue
			}
			samples, ok := collectProbeOverviewSamples(entry)
			if !ok {
				continue
			}
			seenTargets[canonical] = struct{}{}
			acc.samples += samples.samples
			acc.okSamples += samples.okSamples
			reservoir.addWeighted(samples.latencies, samples.latencyCount)
			acc.latencySum += samples.latencySum
			acc.latencyCount += samples.latencyCount
			acc.lossSum += samples.lossSum
			acc.lossCount += samples.lossCount
		}
		overview := ProbeNodeOverview{
			NodeID:  nodeID,
			Targets: len(seenTargets),
			Samples: acc.samples,
		}
		if acc.samples > 0 {
			overview.AvailabilityPct = float64(acc.okSamples) / float64(acc.samples) * 100
		}
		if acc.latencyCount > 0 {
			avgLatency := acc.latencySum / float64(acc.latencyCount)
			overview.AvgLatencyMs = &avgLatency
		}
		if len(reservoir.samples) > 0 {
			p95Latency := percentileFloatValues(reservoir.samples, 0.95)
			overview.P95LatencyMs = &p95Latency
		}
		if acc.lossCount > 0 {
			avgLoss := acc.lossSum / float64(acc.lossCount)
			overview.AvgLossPct = &avgLoss
		}
		overviews = append(overviews, overview)
	}
	return overviews
}

// percentileFloatValues 用最近邻秩（nearest-rank）法计算分位数：升序排序后取
// 第 ceil(p*n) 个值（1 起），与监控面板的常规口径一致。减去 1e-9 抵消浮点
// 乘积在整数边界上的向上误差（如 0.95*100 算出 95.000000000000004）。
func percentileFloatValues(values []float64, p float64) float64 {
	if len(values) == 0 {
		return 0
	}
	sorted := append([]float64(nil), values...)
	sort.Float64s(sorted)
	rank := int(math.Ceil(p*float64(len(sorted)) - 1e-9))
	if rank < 1 {
		rank = 1
	}
	if rank > len(sorted) {
		rank = len(sorted)
	}
	return sorted[rank-1]
}
