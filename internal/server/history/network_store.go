package history

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"cyber_monitor/internal/metrics"

	"github.com/prometheus/prometheus/model/labels"
	"github.com/prometheus/prometheus/storage"
	"github.com/prometheus/prometheus/tsdb/chunkenc"
)

type OverviewMetricKind uint8

const (
	OverviewMetricAvailability OverviewMetricKind = iota + 1
	OverviewMetricLatency
	OverviewMetricLoss
)

type NetworkSeriesMeta struct {
	NodeID string
	Type   string
	Host   string
	Port   int
	Name   string
	Metric OverviewMetricKind
}

type OverviewNodeVisitor interface {
	BeginNode(idx int)
	BeginSeries(meta NetworkSeriesMeta) bool
	ObserveValue(v float64)
	EndNode(idx int)
}

type MigrationSample struct {
	NodeID string
	Test   metrics.NetworkTestResult
}
type NetworkOverviewStats struct {
	AvailSamples, AvailOK   int
	Latencies               []float64
	LatencySum, LossSum     float64
	LatencyCount, LossCount int
}
type seriesTimeKey struct{ metric, nodeID, series string }
type NetworkStore struct {
	tsdbStore
	latestSeriesTime map[seriesTimeKey]int64
	latestLoaded     bool
}

func (s *NetworkStore) base() *tsdbStore {
	if s == nil {
		return nil
	}
	return &s.tsdbStore
}
func (s *NetworkStore) Close() error               { return s.base().cls() }
func (s *NetworkStore) Clear() error               { return s.base().del("", false, errNilNetworkStore) }
func (s *NetworkStore) DeleteNode(id string) error { return s.base().del(id, true, errNilNetworkStore) }
func (s *NetworkStore) HasNodeHistory(id string) (bool, error) {
	return s.base().has(id, errNilNetworkStore)
}
func OpenNetworkStore(dir string) (*NetworkStore, error) {
	s := &NetworkStore{latestSeriesTime: map[seriesTimeKey]int64{}}
	if err := s.init(dir, "network history dir required", networkRetention, networkOutOfOrderWindow, 2<<30, errNilNetworkStore, networkAllNameMatcher); err != nil {
		return nil, err
	}
	s.onReset = func(id string) {
		if id == "" {
			clear(s.latestSeriesTime)
			s.latestLoaded = true
		} else if s.latestLoaded {
			maps.DeleteFunc(s.latestSeriesTime, func(k seriesTimeKey, _ int64) bool { return k.nodeID == id })
		}
	}
	if err := s.ensureLatestSeriesTimeLoaded(time.Now()); err != nil {
		log.Printf("history 预热网络最新序列时间戳失败（将在首次写入时重试）: %v", err)
	}
	return s, nil
}
func (s *NetworkStore) AppendBatch(nodeID string, tests []metrics.NetworkTestResult, now time.Time) error {
	if s == nil || s.db == nil {
		return errNilNetworkStore
	}
	id, err := NormalizeNodeID(nodeID)
	if err != nil || id == "" {
		log.Printf("history 拒绝非法节点 ID %q", strings.TrimSpace(nodeID))
		return nil
	}
	if len(tests) == 0 {
		return nil
	}
	return s.appendNetworkTx(now, func(app storage.Appender, updates map[seriesTimeKey]int64) error {
		for _, test := range tests {
			if err := s.appendNetworkTestLocked(app, id, test, now, updates); err != nil {
				return err
			}
		}
		return nil
	})
}
func (s *NetworkStore) AppendMigrationSamples(samples []MigrationSample) error {
	now := time.Now()
	return s.appendNetworkTx(now, func(app storage.Appender, updates map[seriesTimeKey]int64) error {
		for _, ms := range samples {
			if id, err := NormalizeNodeID(ms.NodeID); err != nil || id == "" {
				log.Printf("history 拒绝非法节点 ID %q", strings.TrimSpace(ms.NodeID))
			} else if err := s.appendNetworkTestLocked(app, id, ms.Test, now, updates); err != nil {
				return err
			}
		}
		return nil
	})
}
func (s *NetworkStore) appendNetworkTx(now time.Time, fn func(storage.Appender, map[seriesTimeKey]int64) error) error {
	if s == nil {
		return errNilNetworkStore
	}
	return s.withLock(func() error {
		updates := map[seriesTimeKey]int64{}
		if err := runAppendTx(s.db.Appender(context.Background()), func(app storage.Appender) (bool, error) { return true, fn(app, updates) }); err != nil {
			return err
		}
		if len(s.latestSeriesTime)+len(updates) > maxLatestSeriesTimeEntries {
			cutoff := time.Now().Add(-2 * networkOutOfOrderWindow).UnixMilli()
			maps.DeleteFunc(s.latestSeriesTime, func(_ seriesTimeKey, ts int64) bool { return ts < cutoff })
		}
		for key, ts := range updates {
			if cur, ok := s.latestSeriesTime[key]; (!ok && len(s.latestSeriesTime) < maxLatestSeriesTimeEntries) || (ok && ts > cur) {
				s.latestSeriesTime[key] = ts
			}
		}
		return nil
	})
}
func (s *NetworkStore) appendNetworkTestLocked(app storage.Appender, nodeID string, test metrics.NetworkTestResult, now time.Time, updates map[seriesTimeKey]int64) error {
	id, seriesKey := normalizeNetworkSeriesKey(networkTestIdentity{test.Type, test.Host, test.Port, test.Name})
	if seriesKey == "" {
		return nil
	}
	if err := s.ensureLatestSeriesTimeLoaded(now); err != nil {
		return err
	}
	tsMs, portLabel, lat := resolveTimestampMillis(test.CheckedAt, now), strconv.Itoa(id.Port), math.NaN()
	if test.LatencyMs != nil {
		lat = *test.LatencyMs
	}
	for i, v := range [3]float64{lat, test.PacketLoss, availabilityForTest(test)} {
		if v-v != 0 {
			continue
		}
		key := seriesTimeKey{networkAllMetrics[i], nodeID, seriesKey}
		if latest, ok := s.latestSeriesTime[key]; ok && tsMs <= latest {
			continue
		}
		if _, err := app.Append(0, labels.FromStrings(labels.MetricName, networkAllMetrics[i], "node_id", nodeID, "type", id.Type, "host", id.Host, "port", portLabel, "name", id.Name), tsMs, v); err == nil {
			updates[key] = max(updates[key], tsMs)
		} else if !isIgnorableAppendErr(err) {
			return err
		}
	}
	return nil
}
func getOrCreateSeries[T any](m map[string]*T, lbls labels.Labels, init func() *T, dropped *int) *T {
	_, key := normalizeNetworkSeriesKey(networkIdentityFromLabels(lbls))
	if key == "" {
		return nil
	}
	if e := m[key]; e != nil {
		return e
	}
	if len(m) >= maxSeriesPerQuery {
		*dropped++
		return nil
	}
	m[key] = init()
	return m[key]
}
func (s *NetworkStore) QueryPublicRange(ctx context.Context, nodeID string, from, to time.Time) (map[string]*NetworkHistoryEntry, error) {
	return s.queryRangeWithOptions(ctx, nodeID, from, to, false, downsampleBucketMillis(from.UnixMilli(), to.UnixMilli()), true)
}
func (s *NetworkStore) QueryRangeRaw(ctx context.Context, nodeID string, from, to time.Time) (map[string]*NetworkHistoryEntry, error) {
	return s.queryRangeWithOptions(ctx, nodeID, from, to, true, 0, false)
}
func (s *NetworkStore) queryRangeWithOptions(ctx context.Context, nodeID string, from, to time.Time, includeAvail bool, bucketMillis int64, applyCutoff bool) (map[string]*NetworkHistoryEntry, error) {
	if s == nil || !s.isOpen() {
		return nil, errNilNetworkStore
	}
	cutoffSec, nameMatcher := int64(0), networkPubNameMatcher
	if applyCutoff {
		cutoffSec = to.UTC().Add(-networkRetention).Unix()
	}
	if includeAvail {
		nameMatcher = networkAllNameMatcher
	}
	mint, maxt, matchers, ok, err := s.prepareNodeRange(ctx, nodeID, from, to, cutoffSec*1000, nameMatcher)
	if err != nil || !ok {
		return map[string]*NetworkHistoryEntry{}, err
	}
	accs, dropped := map[string]*seriesAccumulator{}, 0
	initAcc := func() *seriesAccumulator {
		return &seriesAccumulator{newMetricSeries(bucketMillis), newMetricSeries(bucketMillis), newMetricSeries(bucketMillis)}
	}
	if err := s.scanMetricSeries(ctx, mint, maxt, matchers, 0, cutoffSec, func(lbls labels.Labels) *metricSeries {
		if idx := slices.Index(networkAllMetrics, strings.TrimSpace(lbls.Get(labels.MetricName))); idx >= 0 {
			if acc := getOrCreateSeries(accs, lbls, initAcc, &dropped); acc != nil {
				return [3]*metricSeries{acc.latency, acc.loss, acc.availability}[idx]
			}
		}
		return nil
	}); err != nil {
		return nil, err
	}
	if dropped > 0 && s.allowCapLog(time.Now()) {
		log.Printf("history 查询丢弃 %d 个超出基数上限（%d）的序列 node=%s", dropped, maxSeriesPerQuery, strings.TrimSpace(nodeID))
	}
	result := make(map[string]*NetworkHistoryEntry, len(accs))
	for key, acc := range accs {
		if entry := buildNetworkHistoryEntry(acc); entry != nil {
			result[key] = entry
		}
	}
	return result, nil
}
func (s *NetworkStore) QueryOverviewStats(ctx context.Context, nodeID string, from, to time.Time) (map[string]*NetworkOverviewStats, error) {
	if s == nil || !s.isOpen() {
		return nil, errNilNetworkStore
	}
	cutoffMs := to.UTC().Add(-networkRetention).UnixMilli()
	mint, maxt, matchers, ok, err := s.prepareNodeRange(ctx, nodeID, from, to, cutoffMs, networkAllNameMatcher)
	if err != nil || !ok {
		return map[string]*NetworkOverviewStats{}, err
	}
	result, rng, dropped := map[string]*NetworkOverviewStats{}, uint64(0x9e3779b97f4a7c15), 0
	if err := s.scanFloatSeries(ctx, mint, maxt, matchers, func(lbls labels.Labels) func(int64, float64) bool {
		metricName := strings.TrimSpace(lbls.Get(labels.MetricName))
		stats := getOrCreateSeries(result, lbls, func() *NetworkOverviewStats { return &NetworkOverviewStats{} }, &dropped)
		if stats == nil {
			return nil
		}
		return func(tsMs int64, v float64) bool {
			if tsMs < cutoffMs || v-v != 0 {
				return true
			}
			switch metricName {
			case networkAvailabilityMetric:
				stats.AvailSamples++
				if v >= 0.5 {
					stats.AvailOK++
				}
			case networkLatencyMetric:
				if v >= 0 {
					stats.LatencySum, stats.LatencyCount = stats.LatencySum+v, stats.LatencyCount+1
					if len(stats.Latencies) < maxOverviewLatencyReservoir {
						stats.Latencies = append(stats.Latencies, v)
					} else {
						rng ^= rng << 13
						rng ^= rng >> 7
						rng ^= rng << 17
						if idx := int(rng % uint64(stats.LatencyCount)); idx < maxOverviewLatencyReservoir {
							stats.Latencies[idx] = v
						}
					}
				}
			case networkLossMetric:
				if v >= 0 {
					stats.LossSum, stats.LossCount = stats.LossSum+v, stats.LossCount+1
				}
			}
			return true
		}
	}); err != nil {
		return nil, err
	}
	if dropped > 0 && s.allowCapLog(time.Now()) {
		log.Printf("history 概览查询丢弃 %d 个超出基数上限（%d）的序列 node=%s", dropped, maxSeriesPerQuery, strings.TrimSpace(nodeID))
	}
	return result, nil
}
func (s *NetworkStore) ScanOverviewNodes(ctx context.Context, from, to time.Time, nodeIDs []string, visitor OverviewNodeVisitor) error {
	if s == nil || !s.isOpen() {
		return errNilNetworkStore
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if visitor == nil || len(nodeIDs) == 0 || to.Before(from) {
		return nil
	}
	cutoffMs := to.UTC().Add(-networkRetention).UnixMilli()
	mint, maxt := max(from.UnixMilli(), cutoffMs), to.UnixMilli()
	if mint > maxt {
		for i := range nodeIDs {
			visitor.BeginNode(i)
			visitor.EndNode(i)
		}
		return nil
	}
	q, err := s.db.Querier(mint, maxt)
	if err != nil {
		return err
	}
	defer q.Close()
	hints := &storage.SelectHints{Start: mint, End: maxt}
	matchers := [2]*labels.Matcher{networkAllNameMatcher, nil}
	var it chunkenc.Iterator
	for i, rawNodeID := range nodeIDs {
		if err := ctx.Err(); err != nil {
			return err
		}
		visitor.BeginNode(i)
		nodeID := strings.TrimSpace(rawNodeID)
		if nodeID == "" {
			visitor.EndNode(i)
			continue
		}
		matchers[1] = nodeMatcher(nodeID)
		ss := q.Select(ctx, false, hints, matchers[:]...)
		for ss.Next() {
			if err := ctx.Err(); err != nil {
				return err
			}
			series := ss.At()
			var metricName, testType, host, name, portStr string
			series.Labels().Range(func(l labels.Label) {
				switch l.Name {
				case labels.MetricName:
					metricName = l.Value
				case "type":
					testType = l.Value
				case "host":
					host = l.Value
				case "name":
					name = l.Value
				case "port":
					portStr = l.Value
				}
			})
			var kind OverviewMetricKind
			switch strings.TrimSpace(metricName) {
			case networkAvailabilityMetric:
				kind = OverviewMetricAvailability
			case networkLatencyMetric:
				kind = OverviewMetricLatency
			case networkLossMetric:
				kind = OverviewMetricLoss
			default:
				continue
			}
			testType = strings.ToLower(strings.TrimSpace(testType))
			if testType == "" {
				testType = "icmp"
			}
			host = strings.ToLower(strings.TrimSpace(host))
			name = strings.ToLower(strings.TrimSpace(name))
			if host == "" && name == "" {
				continue
			}
			port, _ := strconv.Atoi(strings.TrimSpace(portStr))
			if !visitor.BeginSeries(NetworkSeriesMeta{
				NodeID: nodeID,
				Type:   testType,
				Host:   host,
				Port:   port,
				Name:   name,
				Metric: kind,
			}) {
				continue
			}
			it = series.Iterator(it)
			for seen, vt := 0, it.Next(); vt != chunkenc.ValNone; vt = it.Next() {
				if seen++; seen&1023 == 0 && ctx.Err() != nil {
					return ctx.Err()
				}
				if vt == chunkenc.ValFloat {
					tsMs, v := it.At()
					if tsMs >= cutoffMs && v-v == 0 {
						visitor.ObserveValue(v)
					}
				}
			}
			if err := it.Err(); err != nil {
				return err
			}
		}
		if err := ss.Err(); err != nil {
			return err
		}
		visitor.EndNode(i)
	}
	return nil
}
func (s *NetworkStore) ensureLatestSeriesTimeLoaded(now time.Time) error {
	if s.latestLoaded {
		return nil
	}
	latest := map[seriesTimeKey]int64{}
	if err := s.scanFloatSeries(context.Background(), now.Add(-networkOutOfOrderWindow).UnixMilli(), math.MaxInt64, []*labels.Matcher{networkAllNameMatcher}, func(lbls labels.Labels) func(int64, float64) bool {
		_, seriesKey := normalizeNetworkSeriesKey(networkIdentityFromLabels(lbls))
		if seriesKey == "" {
			return nil
		}
		key := seriesTimeKey{strings.TrimSpace(lbls.Get(labels.MetricName)), strings.TrimSpace(lbls.Get("node_id")), seriesKey}
		return func(tsMs int64, _ float64) bool {
			latest[key] = max(latest[key], tsMs)
			return true
		}
	}); err != nil {
		return err
	}
	s.latestSeriesTime, s.latestLoaded = latest, true
	return nil
}
func resolveTimestampMillis(checkedAt int64, now time.Time) int64 {
	if checkedAt > 0 && checkedAt <= math.MaxInt64/1000 {
		if ms := checkedAt * 1000; ms <= now.Add(networkMaxFutureSkew).UTC().UnixMilli() {
			return ms
		}
	}
	return now.UTC().UnixMilli()
}
func networkIdentityFromLabels(lbls labels.Labels) networkTestIdentity {
	port, _ := strconv.Atoi(strings.TrimSpace(lbls.Get("port")))
	return networkTestIdentity{lbls.Get("type"), lbls.Get("host"), port, lbls.Get("name")}
}

type legacyHistoryEntry struct {
	Latency []*float64 `json:"latency"`
	Loss    []*float64 `json:"loss"`
	Times   []int64    `json:"times"`
}
type legacyHistoryPayload struct {
	Version   int                                       `json:"version"`
	UpdatedAt int64                                     `json:"updated_at,omitempty"`
	Nodes     map[string]map[string]*legacyHistoryEntry `json:"nodes,omitempty"`
}
type LegacyMigrationResult struct {
	LegacyFound                        bool
	SourcePath, BackupPath, MarkerPath string
}

func MigrateLegacyJSONIfNeeded(path string, store *NetworkStore, now time.Time) (LegacyMigrationResult, error) {
	if store == nil {
		return LegacyMigrationResult{}, errNilNetworkStore
	}
	legacyPath := strings.TrimSpace(path)
	if legacyPath == "" {
		return LegacyMigrationResult{}, errors.New("legacy history path required")
	}
	if _, err := os.Stat(legacyPath + ".migrated"); err == nil || !errors.Is(err, os.ErrNotExist) {
		return LegacyMigrationResult{}, err
	}
	for _, c := range [...]string{legacyPath, legacyPath + ".bak"} {
		payload, data, exists, err := loadLegacyHistoryPayload(c, now)
		if err != nil {
			return LegacyMigrationResult{}, err
		}
		if exists {
			res := LegacyMigrationResult{true, c, legacyPath + ".bak", legacyPath + ".migrated"}
			if err := migrateLegacyNodes(store, payload.Nodes, now); err != nil {
				return res, err
			}
			if c == legacyPath {
				if err := WriteFileAtomic(res.BackupPath, data); err != nil {
					return res, fmt.Errorf("backup legacy history: %w", err)
				}
			}
			return res, nil
		}
	}
	return LegacyMigrationResult{}, nil
}
func legacyAt(values []*float64, count, idx int) *float64 {
	if off := len(values) - count; off > 0 {
		values = values[off:]
	}
	if idx < len(values) {
		return values[idx]
	}
	return nil
}
func migrateLegacyNodes(store *NetworkStore, nodes map[string]map[string]*legacyHistoryEntry, now time.Time) error {
	maxCheckedAt := now.Add(networkMaxFutureSkew).Unix()
	var flat []MigrationSample
	for nodeID, tests := range nodes {
		if id, err := NormalizeNodeID(nodeID); err != nil || id == "" {
			log.Printf("legacy 迁移跳过非法节点 ID %q", nodeID)
			continue
		}
		minT, maxT := int64(math.MaxInt64), int64(math.MinInt64)
		for _, e := range tests {
			if e != nil && len(e.Times) > 0 {
				minT, maxT = min(minT, slices.Min(e.Times)), max(maxT, slices.Max(e.Times))
			}
		}
		var existingMap map[string]*NetworkHistoryEntry
		if minT <= maxT {
			var err error
			if existingMap, err = store.QueryRangeRaw(context.Background(), nodeID, time.Unix(minT-1, 0).UTC(), time.Unix(maxT+1, 0).UTC()); err != nil {
				return err
			}
		}
		for key, entry := range tests {
			if entry == nil {
				continue
			}
			id, err := ParseNetworkSeriesKey(key)
			if err != nil {
				log.Printf("legacy 探测序列键 %q（节点 %s）解析失败，已跳过: %v", key, nodeID, err)
				continue
			}
			_, seriesKey := normalizeNetworkSeriesKey(id)
			var existingTimes []int64
			if e := existingMap[seriesKey]; e != nil {
				existingTimes = e.Times
			}
			for idx, checkedAt := range entry.Times {
				if _, dup := slices.BinarySearch(existingTimes, checkedAt); dup || checkedAt <= 0 || checkedAt > maxCheckedAt {
					continue
				}
				lat, loss, status := CloneFloatPtr(legacyAt(entry.Latency, len(entry.Times), idx)), 0.0, "offline"
				if lp := legacyAt(entry.Loss, len(entry.Times), idx); lp != nil {
					loss = *lp
				}
				if lat != nil {
					status = "online"
				}
				flat = append(flat, MigrationSample{nodeID, metrics.NetworkTestResult{Type: id.Type, Host: id.Host, Port: id.Port, Name: id.Name, CheckedAt: checkedAt, LatencyMs: lat, PacketLoss: loss, Status: status}})
			}
		}
	}
	if len(flat) == 0 {
		return nil
	}
	slices.SortFunc(flat, func(a, b MigrationSample) int { return cmp.Compare(a.Test.CheckedAt, b.Test.CheckedAt) })
	return store.AppendMigrationSamples(flat)
}
func MarkLegacyMigrationComplete(path string, now time.Time) error {
	if p := strings.TrimSpace(path); p != "" {
		return WriteFileAtomic(p+".migrated", []byte(strconv.FormatInt(now.Unix(), 10)))
	}
	return errors.New("legacy history path required")
}
func WriteFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	if _, err = tmp.Write(data); err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), path)
	}
	if err != nil {
		_ = os.Remove(tmp.Name())
		return err
	}
	if handle, err := os.Open(dir); err == nil {
		_ = handle.Sync()
		_ = handle.Close()
	}
	return nil
}
func loadLegacyHistoryPayload(path string, now time.Time) (legacyHistoryPayload, []byte, bool, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return legacyHistoryPayload{}, nil, false, nil
	}
	if err != nil {
		return legacyHistoryPayload{}, nil, false, err
	}
	var p legacyHistoryPayload
	if trailing, err := DecodeFirstJSONValue(data, &p); err == nil && (p.Nodes != nil || p.Version != 0 || p.UpdatedAt != 0) {
		if trailing {
			return legacyHistoryPayload{}, nil, false, errors.New("extra content after JSON value")
		}
		return p, data, true, nil
	}
	var raw map[string]map[string]*legacyHistoryEntry
	trailing, err := DecodeFirstJSONValue(data, &raw)
	if err == nil && trailing {
		err = errors.New("extra content after JSON value")
	}
	return legacyHistoryPayload{1, now.Unix(), raw}, data, err == nil, err
}
func DecodeFirstJSONValue(data []byte, target any) (bool, error) {
	normalized := bytes.TrimPrefix(bytes.TrimSpace(data), []byte{0xEF, 0xBB, 0xBF})
	if len(normalized) == 0 {
		return false, io.EOF
	}
	dec := json.NewDecoder(bytes.NewReader(normalized))
	if err := dec.Decode(target); err != nil {
		return false, err
	}
	return len(bytes.TrimSpace(normalized[dec.InputOffset():])) > 0, nil
}
