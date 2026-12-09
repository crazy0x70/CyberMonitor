package server

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"log"
	"maps"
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

const probesOverviewConcurrency = 4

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
	return sfProbeCatalogKey{kind, strings.ToLower(strings.TrimSpace(host)), sfIf(kind == "icmp", 0, port)}
}

var sfJSONContentType = []string{"application/json; charset=utf-8"}

func sfWriteRawJSON(w http.ResponseWriter, payload []byte) {
	w.Header()["Content-Type"] = sfJSONContentType
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(payload)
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
			sfWriteErr(w, http.StatusMethodNotAllowed, "method not allowed")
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
			sfWriteErr(w, http.StatusBadRequest, "invalid range")
			return
		}
		slot, gen := sfIf(rangeKey == "1h", 0, sfIf(rangeKey == "24h", 1, 2)), store.ProbesOverviewGen()
		hit := func() []byte {
			if c := slots[slot].Load(); c != nil && c.gen == gen && now.Before(c.expiresAt) {
				return c.payload
			}
			return nil
		}
		if p := hit(); p != nil {
			sfWriteRawJSON(w, p)
			return
		}
		mu.Lock()
		if p := hit(); p != nil {
			mu.Unlock()
			sfWriteRawJSON(w, p)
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
				sfWriteRawJSON(w, flight.payload)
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
		sfWriteErr(w, http.StatusInternalServerError, "query probes overview failed")
	}
}
func sfComputeProbesOverview(queryCtx context.Context, store *Store, sem chan struct{}, rangeKey string, from, to time.Time) (ProbesOverviewResponse, int, bool) {
	resp, nodeIDs := ProbesOverviewResponse{rangeKey, from.Unix(), to.Unix(), []ProbeTargetOverview{}, []ProbeNodeOverview{}}, store.AdminNodeIDs()
	if len(nodeIDs) == 0 {
		return resp, 0, true
	}
	var failed atomic.Int64
	results := sfRunPool(nodeIDs, probesOverviewConcurrency, func(_ int, nodeID string) map[string]*history.NetworkOverviewStats {
		select {
		case sem <- struct{}{}:
		case <-queryCtx.Done():
			return nil
		}
		stats, err := store.QueryNodeProbeOverviewStats(queryCtx, nodeID, from, to)
		<-sem
		if err != nil {
			failed.Add(1)
			if queryCtx.Err() == nil {
				log.Printf("probes overview 节点历史查询失败 node=%s: %v", nodeID, err)
			}
			return nil
		}
		if stats == nil {
			return map[string]*history.NetworkOverviewStats{}
		}
		return stats
	})
	if failCount := int(failed.Load()); queryCtx.Err() != nil || failCount == len(nodeIDs) {
		return ProbesOverviewResponse{}, failCount, false
	} else {
		nodeStats := make(map[string]map[string]*history.NetworkOverviewStats, len(nodeIDs))
		for i, stats := range results {
			if stats != nil {
				nodeStats[nodeIDs[i]] = stats
			}
		}
		store.mu.RLock()
		catalog := cloneTestCatalog(store.settings.TestCatalog)
		store.mu.RUnlock()
		resp.Targets, resp.Nodes = sfAggregateProbeOverview(nodeStats, catalog, true)
		return resp, failCount, true
	}
}

type sfLatencyReservoir struct {
	samples []float64
	seen    int
	exact   bool
	state   uint64
}

func (r *sfLatencyReservoir) nextRand() uint64 {
	if r.state == 0 {
		r.state = 0x9e3779b97f4a7c15
	}
	r.state ^= r.state << 13
	r.state ^= r.state >> 7
	r.state ^= r.state << 17
	return r.state
}
func (r *sfLatencyReservoir) addWeighted(values []float64, totalCount int) {
	const maxCap = 8192
	if len(values) == 0 {
		return
	}
	totalCount = max(totalCount, len(values))
	incomingExact := totalCount == len(values)
	if (r.seen == 0 || (r.exact && incomingExact)) && len(r.samples)+len(values) <= maxCap {
		r.samples, r.exact, r.seen = append(r.samples, values...), incomingExact && (r.seen == 0 || r.exact), r.seen+totalCount
		return
	}
	if r.seen == 0 {
		r.samples = make([]float64, 0, maxCap)
		for i, v := range values {
			if len(r.samples) < maxCap {
				r.samples = append(r.samples, v)
			} else if idx := int(r.nextRand() % uint64(i+1)); idx < maxCap {
				r.samples[idx] = v
			}
		}
	} else {
		w1, w2 := uint64(r.seen), uint64(totalCount)
		totalW, n1, n2 := w1+w2, uint64(len(r.samples)), uint64(len(values))
		merged := make([]float64, int(min(totalW, uint64(maxCap))))
		for i := range merged {
			if r.nextRand()%totalW < w1 {
				merged[i] = r.samples[r.nextRand()%n1]
			} else {
				merged[i] = values[r.nextRand()%n2]
			}
		}
		r.samples = merged
	}
	r.seen, r.exact = r.seen+totalCount, false
}

type sfProbeStatsAcc struct {
	samples, okSamples, latencyCount, lossCount int
	latencySum, lossSum                         float64
	latencies                                   sfLatencyReservoir
}

func (a *sfProbeStatsAcc) add(st *history.NetworkOverviewStats) bool {
	if st == nil {
		return false
	}
	latCount, latSum := st.LatencyCount, st.LatencySum
	if latCount == 0 && len(st.Latencies) > 0 {
		latCount = len(st.Latencies)
		for _, v := range st.Latencies {
			latSum += v
		}
	}
	if total, ok := sfIf(st.AvailSamples > 0, st.AvailSamples, max(st.LossCount, latCount)), sfIf(st.AvailSamples > 0, st.AvailOK, latCount); total == 0 {
		return false
	} else {
		a.samples, a.okSamples, a.latencySum, a.latencyCount, a.lossSum, a.lossCount = a.samples+total, a.okSamples+ok, a.latencySum+latSum, a.latencyCount+latCount, a.lossSum+st.LossSum, a.lossCount+st.LossCount
		a.latencies.addWeighted(st.Latencies, latCount)
		return true
	}
}
func (a *sfProbeStatsAcc) metrics() sfProbeMetrics {
	m := sfProbeMetrics{Samples: a.samples}
	if a.samples > 0 {
		m.AvailabilityPct = float64(a.okSamples) / float64(a.samples) * 100
	}
	if a.latencyCount > 0 {
		m.AvgLatencyMs = sfPtr(a.latencySum / float64(a.latencyCount))
	}
	if len(a.latencies.samples) > 0 {
		sorted := slices.Clone(a.latencies.samples)
		slices.Sort(sorted)
		m.P95LatencyMs = sfPtr(sorted[max(1, min(len(sorted), int(math.Ceil(0.95*float64(len(sorted))-1e-9))))-1])
	}
	if a.lossCount > 0 {
		m.AvgLossPct = sfPtr(a.lossSum / float64(a.lossCount))
	}
	return m
}
func sfAggregateProbeOverview(nodeStats map[string]map[string]*history.NetworkOverviewStats, catalog []TestCatalogItem, withNodes bool) ([]ProbeTargetOverview, []ProbeNodeOverview) {
	type groupKey struct {
		Type, Host, Name string
		Port             int
	}
	type targetAcc struct {
		sfProbeStatsAcc
		name  string
		nodes map[string]struct{}
	}
	catalogNames := make(map[sfProbeCatalogKey]string, len(catalog))
	for _, item := range catalog {
		if k := sfCanonicalProbeKey(item.Type, item.Host, item.Port); k.Host != "" {
			catalogNames[k] = strings.TrimSpace(item.Name)
		}
	}
	targets, nodeIDs := make(map[groupKey]*targetAcc), slices.Sorted(maps.Keys(nodeStats))
	nodes := make([]ProbeNodeOverview, 0, sfIf(withNodes, len(nodeIDs), 0))
	for _, nodeID := range nodeIDs {
		series, seenTargets := nodeStats[nodeID], make(map[sfProbeCatalogKey]struct{})
		var nodeAcc sfProbeStatsAcc
		for _, key := range slices.Sorted(maps.Keys(series)) {
			entry := series[key]
			if key == "" || entry == nil {
				continue
			}
			parsed, err := history.ParseNetworkSeriesKey(key)
			if err != nil {
				log.Printf("probes overview 跳过非法序列键 %q: %v", key, err)
				continue
			}
			c := sfCanonicalProbeKey(parsed.Type, parsed.Host, parsed.Port)
			if withNodes {
				if _, ok := catalogNames[c]; ok && nodeAcc.add(entry) {
					seenTargets[c] = struct{}{}
				}
			}
			if entry.AvailSamples == 0 && entry.LossCount == 0 && entry.LatencyCount == 0 && len(entry.Latencies) == 0 {
				continue
			}
			gk := groupKey{c.Type, c.Host, sfIf(c.Host == "", strings.ToLower(strings.TrimSpace(parsed.Name)), ""), c.Port}
			acc := targets[gk]
			if acc == nil {
				acc = &targetAcc{name: parsed.Name, nodes: make(map[string]struct{})}
				targets[gk] = acc
			} else if acc.name == "" && parsed.Name != "" {
				acc.name = parsed.Name
			}
			if acc.add(entry) {
				acc.nodes[nodeID] = struct{}{}
			}
		}
		if withNodes {
			nodes = append(nodes, ProbeNodeOverview{nodeID, len(seenTargets), nodeAcc.metrics()})
		}
	}
	keys := slices.Collect(maps.Keys(targets))
	slices.SortFunc(keys, func(a, b groupKey) int {
		return cmp.Or(cmp.Compare(a.Type, b.Type), cmp.Compare(a.Host, b.Host), cmp.Compare(a.Port, b.Port), cmp.Compare(a.Name, b.Name))
	})
	out := make([]ProbeTargetOverview, len(keys))
	for i, k := range keys {
		acc := targets[k]
		out[i] = ProbeTargetOverview{sfDefaultStr(catalogNames[sfCanonicalProbeKey(k.Type, k.Host, k.Port)], acc.name), k.Type, k.Host, k.Port, len(acc.nodes), acc.metrics()}
	}
	return out, nodes
}
