package history

import (
	"context"
	"errors"
	"log"
	"math"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"cyber_monitor/internal/metrics"

	"github.com/prometheus/prometheus/model/labels"
	"github.com/prometheus/prometheus/storage"
	"github.com/prometheus/prometheus/tsdb"
	"github.com/prometheus/prometheus/tsdb/chunkenc"
)

var errNilNetworkStore = errors.New("network history store is nil")

type MigrationSample struct {
	NodeID string
	Test   metrics.NetworkTestResult
}

type NetworkStore struct {
	db               *tsdb.DB
	appendMu         sync.Mutex
	closed           atomic.Bool
	latestSeriesTime map[string]int64
	latestLoaded     bool
	capLogUntil      atomic.Int64
}

func (s *NetworkStore) allowCapLog(now time.Time) bool {
	next := now.Add(time.Minute).UnixNano()
	prev := s.capLogUntil.Load()
	if prev >= now.UnixNano() {
		return false
	}
	return s.capLogUntil.CompareAndSwap(prev, next)
}

type preparedNetworkSample struct {
	identity        networkTestIdentity
	seriesKey       string
	typeLabel       string
	hostLabel       string
	portLabel       string
	nameLabel       string
	timestampMillis int64
	latency         *float64
	loss            *float64
	availability    float64
}

type preparedNetworkMetric struct {
	name  string
	value float64
}

func OpenNetworkStore(dir string) (*NetworkStore, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("network history dir required")
	}

	opts := tsdb.DefaultOptions()
	opts.RetentionDuration = int64(networkRetention / time.Millisecond)
	opts.OutOfOrderTimeWindow = int64(networkOutOfOrderWindow / time.Millisecond)
	opts.MaxBytes = networkMaxBytes

	db, err := openTSDBWithRecovery(dir, opts)
	if err != nil {
		return nil, err
	}
	return &NetworkStore{
		db:               db,
		latestSeriesTime: make(map[string]int64),
	}, nil
}

func (s *NetworkStore) Close() error {
	if s == nil {
		return nil
	}
	s.appendMu.Lock()
	if s.closed.Load() || s.db == nil {
		s.appendMu.Unlock()
		return nil
	}
	s.closed.Store(true)
	db := s.db
	s.appendMu.Unlock()
	return db.Close()
}

func (s *NetworkStore) AppendBatch(nodeID string, tests []metrics.NetworkTestResult, now time.Time) error {
	if s == nil || s.db == nil {
		return errNilNetworkStore
	}
	normalizedID, err := NormalizeNodeID(nodeID)
	if err != nil || normalizedID == "" {
		log.Printf("history 拒绝非法节点 ID %q", strings.TrimSpace(nodeID))
		return nil
	}
	nodeID = normalizedID
	if len(tests) == 0 {
		return nil
	}

	s.appendMu.Lock()
	defer s.appendMu.Unlock()
	if s.closed.Load() {
		return errNilNetworkStore
	}

	ctx := context.Background()
	appender := s.db.Appender(ctx)
	committed := false
	latestSeriesTimeUpdates := make(map[string]int64)
	defer func() {
		if !committed {
			_ = appender.Rollback()
		}
	}()

	for _, test := range tests {
		sample, ok := prepareNetworkSample(test, now)
		if !ok {
			continue
		}

		if err := s.appendPreparedMetricSamples(
			appender,
			nodeID,
			sample,
			latestSeriesTimeUpdates,
			now,
		); err != nil {
			return err
		}
	}

	if err := appender.Commit(); err != nil {
		return err
	}
	committed = true
	s.recordLatestSeriesTime(latestSeriesTimeUpdates)

	return nil
}

func (s *NetworkStore) AppendMigrationSamples(samples []MigrationSample) error {
	if s == nil || s.db == nil {
		return errNilNetworkStore
	}
	s.appendMu.Lock()
	defer s.appendMu.Unlock()
	if s.closed.Load() {
		return errNilNetworkStore
	}

	now := time.Now()
	appender := s.db.Appender(context.Background())
	committed := false
	defer func() {
		if !committed {
			_ = appender.Rollback()
		}
	}()
	latestSeriesTimeUpdates := make(map[string]int64)
	for _, ms := range samples {
		normalizedID, err := NormalizeNodeID(ms.NodeID)
		if err != nil || normalizedID == "" {
			log.Printf("history 拒绝非法节点 ID %q", strings.TrimSpace(ms.NodeID))
			continue
		}
		sample, ok := prepareNetworkSample(ms.Test, now)
		if !ok {
			continue
		}
		if err := s.appendPreparedMetricSamples(appender, normalizedID, sample, latestSeriesTimeUpdates, now); err != nil {
			return err
		}
	}
	if err := appender.Commit(); err != nil {
		return err
	}
	committed = true
	s.recordLatestSeriesTime(latestSeriesTimeUpdates)
	return nil
}

func (s *NetworkStore) QueryPublicRange(ctx context.Context, nodeID string, from, to time.Time) (map[string]*NetworkHistoryEntry, error) {
	return s.queryRange(ctx, nodeID, from, to, false)
}

func (s *NetworkStore) QueryRangeRaw(ctx context.Context, nodeID string, from, to time.Time) (map[string]*NetworkHistoryEntry, error) {
	return s.queryRangeWithOptions(ctx, nodeID, from, to, true, 0, false)
}

const maxOverviewLatencyReservoir = 4096

type overviewReservoirRNG uint64

func (r *overviewReservoirRNG) next() uint64 {
	x := uint64(*r)
	if x == 0 {
		x = 0x9e3779b97f4a7c15
	}
	x ^= x << 13
	x ^= x >> 7
	x ^= x << 17
	*r = overviewReservoirRNG(x)
	return x
}

func observeLatencyReservoir(dst *[]float64, seen int, value float64, limit int, rng *overviewReservoirRNG) {
	if limit <= 0 {
		return
	}
	if len(*dst) < limit {
		*dst = append(*dst, value)
		return
	}
	idx := int(rng.next() % uint64(seen))
	if idx < limit {
		(*dst)[idx] = value
	}
}

// NetworkOverviewStats 是单个节点单个探测目标在窗口内的原始样本统计（流式聚合，不经过
// 面向图表的降采样桶，也不物化完整时间序列 map）。
type NetworkOverviewStats struct {
	AvailSamples int
	AvailOK      int
	Latencies    []float64
	LatencySum   float64
	LatencyCount int
	LossSum      float64
	LossCount    int
}

// QueryOverviewStats 流式扫描 TSDB 原始样本并返回每个探测目标的精确窗口统计。
func (s *NetworkStore) QueryOverviewStats(ctx context.Context, nodeID string, from, to time.Time) (map[string]*NetworkOverviewStats, error) {
	if s == nil || s.db == nil || s.closed.Load() {
		return nil, errNilNetworkStore
	}
	nodeID = normalizeNodeID(nodeID)
	if nodeID == "" || to.Before(from) {
		return map[string]*NetworkOverviewStats{}, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	mint := from.UnixMilli()
	maxt := to.UnixMilli()
	cutoffMillis := to.UTC().Add(-networkRetentionDays * 24 * time.Hour).UnixMilli()
	if cutoffMillis > mint {
		mint = cutoffMillis
	}
	if mint > maxt {
		return map[string]*NetworkOverviewStats{}, nil
	}
	querier, err := s.db.Querier(mint, maxt)
	if err != nil {
		return nil, err
	}
	defer querier.Close()

	nameMatcher, err := newMetricNameMatcher(networkMetricNames(true))
	if err != nil {
		return nil, err
	}
	nodeMatcher, err := labels.NewMatcher(labels.MatchEqual, "node_id", nodeID)
	if err != nil {
		return nil, err
	}

	seriesSet := querier.Select(ctx, false, &storage.SelectHints{
		Start: mint,
		End:   maxt,
	}, nameMatcher, nodeMatcher)

	result := make(map[string]*NetworkOverviewStats)
	rng := overviewReservoirRNG(0x9e3779b97f4a7c15)
	dropped := 0
	for seriesSet.Next() {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		series := seriesSet.At()
		seriesLabels := series.Labels()
		metricName := strings.TrimSpace(seriesLabels.Get(labels.MetricName))
		_, key := normalizeNetworkSeriesKey(networkIdentityFromLabels(seriesLabels))
		if key == "" {
			continue
		}
		stats := result[key]
		if stats == nil {
			if len(result) >= maxSeriesPerQuery {
				dropped++
				continue
			}
			stats = &NetworkOverviewStats{}
			result[key] = stats
		}

		iterator := series.Iterator(nil)
		seen := 0
		for valueType := iterator.Next(); valueType != chunkenc.ValNone; valueType = iterator.Next() {
			seen++
			if seen%ctxCheckInterval == 0 {
				if err := ctx.Err(); err != nil {
					return nil, err
				}
			}
			if valueType != chunkenc.ValFloat {
				continue
			}
			tsMillis, value := iterator.At()
			if tsMillis < cutoffMillis {
				continue
			}
			if math.IsNaN(value) || math.IsInf(value, 0) {
				continue
			}
			switch metricName {
			case networkAvailabilityMetric:
				stats.AvailSamples++
				if value >= 0.5 {
					stats.AvailOK++
				}
			case networkLatencyMetric:
				if value >= 0 {
					stats.LatencySum += value
					stats.LatencyCount++
					observeLatencyReservoir(&stats.Latencies, stats.LatencyCount, value, maxOverviewLatencyReservoir, &rng)
				}
			case networkLossMetric:
				if value >= 0 {
					stats.LossSum += value
					stats.LossCount++
				}
			}
		}
		if err := iterator.Err(); err != nil {
			return nil, err
		}
	}
	if err := seriesSet.Err(); err != nil {
		return nil, err
	}
	if dropped > 0 && s.allowCapLog(time.Now()) {
		log.Printf("history 概览查询丢弃 %d 个超出基数上限（%d）的序列 node=%s", dropped, maxSeriesPerQuery, nodeID)
	}
	return result, nil
}

func (s *NetworkStore) HasNodeHistory(nodeID string) (bool, error) {
	if s == nil || s.db == nil || s.closed.Load() {
		return false, errNilNetworkStore
	}
	var err error
	nodeID, err = NormalizeNodeID(nodeID)
	if err != nil || nodeID == "" {
		return false, err
	}
	nameMatcher, err := newMetricNameMatcher(networkMetricNames(true))
	if err != nil {
		return false, err
	}
	nodeMatcher, err := labels.NewMatcher(labels.MatchEqual, "node_id", nodeID)
	if err != nil {
		return false, err
	}
	return hasMatchingSeries(s.db, nameMatcher, nodeMatcher)
}

func (s *NetworkStore) queryRange(
	ctx context.Context,
	nodeID string,
	from, to time.Time,
	includeAvailability bool,
) (map[string]*NetworkHistoryEntry, error) {
	if s == nil || s.db == nil || s.closed.Load() {
		return nil, errNilNetworkStore
	}
	nodeID = normalizeNodeID(nodeID)
	if nodeID == "" {
		return map[string]*NetworkHistoryEntry{}, nil
	}
	if to.Before(from) {
		return map[string]*NetworkHistoryEntry{}, nil
	}

	bucketMillis := downsampleBucketMillis(from.UnixMilli(), to.UnixMilli())
	return s.queryRangeWithOptions(ctx, nodeID, from, to, includeAvailability, bucketMillis, true)
}

func (s *NetworkStore) queryRangeWithOptions(
	ctx context.Context,
	nodeID string,
	from, to time.Time,
	includeAvailability bool,
	bucketMillis int64,
	applyRetentionCutoff bool,
) (map[string]*NetworkHistoryEntry, error) {
	if s == nil || s.db == nil || s.closed.Load() {
		return nil, errNilNetworkStore
	}
	nodeID = normalizeNodeID(nodeID)
	if nodeID == "" {
		return map[string]*NetworkHistoryEntry{}, nil
	}
	if to.Before(from) {
		return map[string]*NetworkHistoryEntry{}, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	mint := from.UnixMilli()
	maxt := to.UnixMilli()
	var cutoffSeconds int64
	if applyRetentionCutoff {
		cutoffSeconds = to.UTC().Add(-networkRetentionDays * 24 * time.Hour).Unix()
		if cutoffMillis := cutoffSeconds * 1000; cutoffMillis > mint {
			mint = cutoffMillis
		}
		if mint > maxt {
			return map[string]*NetworkHistoryEntry{}, nil
		}
	}

	querier, err := s.db.Querier(mint, maxt)
	if err != nil {
		return nil, err
	}
	defer querier.Close()

	accumulators := make(map[string]*seriesAccumulator)
	dropped, err := collectMetricSeriesBatch(
		ctx,
		querier,
		nodeID,
		networkMetricNames(includeAvailability),
		mint,
		maxt,
		bucketMillis,
		cutoffSeconds,
		accumulators,
	)
	if err != nil {
		return nil, err
	}
	if dropped > 0 && s.allowCapLog(time.Now()) {
		log.Printf("history 查询丢弃 %d 个超出基数上限（%d）的序列 node=%s", dropped, maxSeriesPerQuery, nodeID)
	}

	result := make(map[string]*NetworkHistoryEntry, len(accumulators))
	for key, acc := range accumulators {
		entry := buildNetworkHistoryEntryWithCutoff(acc, 0)
		if entry != nil {
			result[key] = entry
		}
	}
	return result, nil
}

func (s *NetworkStore) Clear() error {
	if s == nil || s.db == nil {
		return errNilNetworkStore
	}
	s.appendMu.Lock()
	defer s.appendMu.Unlock()
	if s.closed.Load() {
		return errNilNetworkStore
	}
	if err := s.deleteMetricSeries(networkMetricNames(true)); err != nil {
		return err
	}
	s.resetLatestSeriesTime()
	return nil
}

func (s *NetworkStore) DeleteNode(nodeID string) error {
	if s == nil || s.db == nil {
		return errNilNetworkStore
	}
	var err error
	nodeID, err = NormalizeNodeID(nodeID)
	if err != nil {
		return err
	}
	if nodeID == "" {
		return nil
	}
	s.appendMu.Lock()
	defer s.appendMu.Unlock()
	if s.closed.Load() {
		return errNilNetworkStore
	}
	matcher, err := labels.NewMatcher(labels.MatchEqual, "node_id", nodeID)
	if err != nil {
		return err
	}
	if err := s.deleteSeries(matcher); err != nil {
		return err
	}
	s.deleteLatestSeriesTimeForNode(nodeID)
	return nil
}

const networkMaxFutureSkew = 5 * time.Minute

func resolveTimestampMillis(checkedAt int64, now time.Time) int64 {
	if checkedAt <= 0 {
		return now.UTC().UnixMilli()
	}
	if checkedAt > math.MaxInt64/1000 {
		return now.UTC().UnixMilli()
	}
	millis := checkedAt * 1000
	if millis > now.Add(networkMaxFutureSkew).UTC().UnixMilli() {
		return now.UTC().UnixMilli()
	}
	return millis
}

func appendMetricSample(
	appender storage.Appender,
	nodeID string,
	sample preparedNetworkSample,
	metricName string,
	value float64,
) error {
	_, err := appender.Append(0, labels.FromStrings(
		labels.MetricName, metricName,
		"node_id", nodeID,
		"type", sample.typeLabel,
		"host", sample.hostLabel,
		"port", sample.portLabel,
		"name", sample.nameLabel,
	), sample.timestampMillis, value)
	return err
}

func (s *NetworkStore) appendPreparedMetricSamples(
	appender storage.Appender,
	nodeID string,
	sample preparedNetworkSample,
	latestSeriesTimeUpdates map[string]int64,
	now time.Time,
) error {
	for _, metric := range sample.metrics() {
		if err := s.appendPreparedMetricSample(
			appender,
			nodeID,
			sample,
			latestSeriesTimeUpdates,
			now,
			metric.name,
			metric.value,
		); err != nil {
			return err
		}
	}
	return nil
}

func (s *NetworkStore) appendPreparedMetricSample(
	appender storage.Appender,
	nodeID string,
	sample preparedNetworkSample,
	latestSeriesTimeUpdates map[string]int64,
	now time.Time,
	metricName string,
	value float64,
) error {
	appended, err := s.appendMetricSampleIfFresh(appender, nodeID, sample, metricName, value, now)
	if err != nil {
		return err
	}
	if appended {
		key := networkSeriesTimestampKey(metricName, nodeID, sample.seriesKey)
		if existing, ok := latestSeriesTimeUpdates[key]; !ok || sample.timestampMillis > existing {
			latestSeriesTimeUpdates[key] = sample.timestampMillis
		}
	}
	return nil
}

func (s *NetworkStore) appendMetricSampleIfFresh(
	appender storage.Appender,
	nodeID string,
	sample preparedNetworkSample,
	metricName string,
	value float64,
	now time.Time,
) (bool, error) {
	latestMillis, known, err := s.latestTimestampMillis(metricName, nodeID, sample.seriesKey, now)
	if err != nil {
		return false, err
	}
	if known && sample.timestampMillis <= latestMillis {
		return false, nil
	}
	if err := appendMetricSample(appender, nodeID, sample, metricName, value); err != nil {
		if errors.Is(err, storage.ErrOutOfBounds) ||
			errors.Is(err, storage.ErrTooOldSample) ||
			errors.Is(err, storage.ErrDuplicateSampleForTimestamp) ||
			errors.Is(err, storage.ErrOutOfOrderSample) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

func (s *NetworkStore) latestTimestampMillis(metricName, nodeID, seriesKey string, now time.Time) (int64, bool, error) {
	if err := s.ensureLatestSeriesTimeLoaded(now); err != nil {
		return 0, false, err
	}

	key := networkSeriesTimestampKey(metricName, nodeID, seriesKey)
	if latestMillis, ok := s.latestSeriesTime[key]; ok {
		return latestMillis, true, nil
	}
	return 0, false, nil
}

func (s *NetworkStore) ensureLatestSeriesTimeLoaded(now time.Time) error {
	if s.latestLoaded {
		return nil
	}

	latestSeriesTime, err := s.queryRecentLatestTimestampMillis(now)
	if err != nil {
		return err
	}
	s.latestSeriesTime = latestSeriesTime
	s.latestLoaded = true
	return nil
}

func (s *NetworkStore) queryRecentLatestTimestampMillis(now time.Time) (map[string]int64, error) {
	mint := now.Add(-networkOutOfOrderWindow).UnixMilli()
	querier, err := s.db.Querier(mint, math.MaxInt64)
	if err != nil {
		return nil, err
	}
	defer querier.Close()

	nameMatcher, err := newMetricNameMatcher(networkMetricNames(true))
	if err != nil {
		return nil, err
	}

	seriesSet := querier.Select(context.Background(), false, &storage.SelectHints{
		Start: mint,
		End:   math.MaxInt64,
	}, nameMatcher)

	latestSeriesTime := make(map[string]int64)
	for seriesSet.Next() {
		series := seriesSet.At()
		seriesLabels := series.Labels()
		metricName := strings.TrimSpace(seriesLabels.Get(labels.MetricName))
		key := networkSeriesTimestampKey(metricName, seriesLabels.Get("node_id"), buildNetworkSeriesKey(networkIdentityFromLabels(seriesLabels)))
		if key == "" {
			continue
		}

		iterator := series.Iterator(nil)
		var (
			latestMillis int64
			found        bool
		)
		for valueType := iterator.Next(); valueType != chunkenc.ValNone; valueType = iterator.Next() {
			if valueType != chunkenc.ValFloat {
				continue
			}
			tsMillis, _ := iterator.At()
			if !found || tsMillis > latestMillis {
				latestMillis = tsMillis
				found = true
			}
		}
		if err := iterator.Err(); err != nil {
			return nil, err
		}
		if found {
			latestSeriesTime[key] = latestMillis
		}
	}
	if err := seriesSet.Err(); err != nil {
		return nil, err
	}
	return latestSeriesTime, nil
}

const maxLatestSeriesTimeEntries = 1 << 16

func (s *NetworkStore) recordLatestSeriesTime(latestSeriesTimeUpdates map[string]int64) {
	if len(s.latestSeriesTime)+len(latestSeriesTimeUpdates) > maxLatestSeriesTimeEntries {
		cutoff := time.Now().Add(-2 * networkOutOfOrderWindow).UnixMilli()
		for key, tsMillis := range s.latestSeriesTime {
			if tsMillis < cutoff {
				delete(s.latestSeriesTime, key)
			}
		}
	}
	for key, tsMillis := range latestSeriesTimeUpdates {
		existing, exists := s.latestSeriesTime[key]
		if !exists && len(s.latestSeriesTime) >= maxLatestSeriesTimeEntries {
			continue
		}
		if !exists || tsMillis > existing {
			s.latestSeriesTime[key] = tsMillis
		}
	}
}

func (s *NetworkStore) deleteMetricSeries(metricNames []string) error {
	for _, metricName := range metricNames {
		matcher, err := labels.NewMatcher(labels.MatchEqual, labels.MetricName, metricName)
		if err != nil {
			return err
		}
		if err := s.deleteSeries(matcher); err != nil {
			return err
		}
	}
	return nil
}

func (s *NetworkStore) deleteSeries(matchers ...*labels.Matcher) error {
	return s.db.Delete(context.Background(), math.MinInt64, math.MaxInt64, matchers...)
}

func (s *NetworkStore) resetLatestSeriesTime() {
	clear(s.latestSeriesTime)
	s.latestLoaded = true
}

func (s *NetworkStore) deleteLatestSeriesTimeForNode(nodeID string) {
	if !s.latestLoaded {
		return
	}
	nodeID = normalizeNodeID(nodeID)
	for key := range s.latestSeriesTime {
		if networkSeriesTimestampNodeID(key) == nodeID {
			delete(s.latestSeriesTime, key)
		}
	}
}

func escapeNodeIDKey(nodeID string) string {
	nodeID = strings.ReplaceAll(nodeID, "%", "%25")
	return strings.ReplaceAll(nodeID, "|", "%7C")
}

func unescapeNodeIDKey(nodeID string) string {
	nodeID = strings.ReplaceAll(nodeID, "%7C", "|")
	return strings.ReplaceAll(nodeID, "%25", "%")
}

func networkSeriesTimestampKey(metricName, nodeID, seriesKey string) string {
	seriesKey = strings.TrimSpace(seriesKey)
	if seriesKey == "" {
		return ""
	}
	return metricName + "|" + escapeNodeIDKey(normalizeNodeID(nodeID)) + "|" + seriesKey
}

func networkSeriesTimestampNodeID(key string) string {
	_, remainder, found := strings.Cut(strings.TrimSpace(key), "|")
	if !found {
		return ""
	}
	nodeID, _, found := strings.Cut(remainder, "|")
	if !found {
		return ""
	}
	return unescapeNodeIDKey(normalizeNodeID(nodeID))
}

func normalizeNodeID(nodeID string) string {
	return strings.TrimSpace(nodeID)
}

func networkMetricNames(includeAvailability bool) []string {
	if includeAvailability {
		return []string{
			networkLatencyMetric,
			networkLossMetric,
			networkAvailabilityMetric,
		}
	}
	return []string{
		networkLatencyMetric,
		networkLossMetric,
	}
}

func newMetricNameMatcher(metricNames []string) (*labels.Matcher, error) {
	return labels.NewMatcher(
		labels.MatchRegexp,
		labels.MetricName,
		"^(?:"+strings.Join(metricNames, "|")+")$",
	)
}

func prepareNetworkSample(test metrics.NetworkTestResult, now time.Time) (preparedNetworkSample, bool) {
	sample := preparedNetworkSample{
		identity: normalizeNetworkIdentity(networkTestIdentity{
			Type: test.Type,
			Host: test.Host,
			Port: test.Port,
			Name: test.Name,
		}),
		timestampMillis: resolveTimestampMillis(test.CheckedAt, now),
		latency:         CloneFloatPtr(test.LatencyMs),
		loss:            NormalizeFloat(test.PacketLoss),
		availability:    availabilityForTest(test),
	}
	sample.seriesKey = buildNetworkSeriesKey(sample.identity)
	if sample.seriesKey == "" {
		return preparedNetworkSample{}, false
	}
	sample.typeLabel = sample.identity.Type
	sample.hostLabel = sample.identity.Host
	sample.portLabel = strconv.Itoa(sample.identity.Port)
	sample.nameLabel = sample.identity.Name
	return sample, true
}

func (sample preparedNetworkSample) metrics() []preparedNetworkMetric {
	metrics := make([]preparedNetworkMetric, 0, 3)
	if sample.latency != nil {
		metrics = append(metrics, preparedNetworkMetric{
			name:  networkLatencyMetric,
			value: *sample.latency,
		})
	}
	if sample.loss != nil {
		metrics = append(metrics, preparedNetworkMetric{
			name:  networkLossMetric,
			value: *sample.loss,
		})
	}
	return append(metrics, preparedNetworkMetric{
		name:  networkAvailabilityMetric,
		value: sample.availability,
	})
}

func collectMetricSeriesBatch(
	ctx context.Context,
	querier storage.Querier,
	nodeID string,
	metricNames []string,
	mint int64,
	maxt int64,
	bucketMillis int64,
	cutoffSeconds int64,
	accumulators map[string]*seriesAccumulator,
) (int, error) {
	if len(metricNames) == 0 {
		return 0, nil
	}

	nameMatcher, err := newMetricNameMatcher(metricNames)
	if err != nil {
		return 0, err
	}
	nodeMatcher, err := labels.NewMatcher(labels.MatchEqual, "node_id", nodeID)
	if err != nil {
		return 0, err
	}

	seriesSet := querier.Select(ctx, false, &storage.SelectHints{
		Start: mint,
		End:   maxt,
	}, nameMatcher, nodeMatcher)
	dropped := 0
	for seriesSet.Next() {
		if err := ctx.Err(); err != nil {
			return dropped, err
		}
		series := seriesSet.At()
		seriesLabels := series.Labels()
		metricName := strings.TrimSpace(seriesLabels.Get(labels.MetricName))
		identity := networkIdentityFromLabels(seriesLabels)
		acc := ensureSeriesAccumulator(accumulators, identity, bucketMillis)
		if acc == nil {
			dropped++
			continue
		}

		iterator := series.Iterator(nil)
		seen := 0
		for valueType := iterator.Next(); valueType != chunkenc.ValNone; valueType = iterator.Next() {
			seen++
			if seen%ctxCheckInterval == 0 {
				if err := ctx.Err(); err != nil {
					return dropped, err
				}
			}
			if valueType != chunkenc.ValFloat {
				continue
			}
			tsMillis, value := iterator.At()
			tsSeconds := tsMillis / 1000
			if cutoffSeconds > 0 && tsSeconds < cutoffSeconds {
				continue
			}
			switch metricName {
			case networkLatencyMetric:
				acc.latency.observe(tsSeconds, value)
			case networkLossMetric:
				acc.loss.observe(tsSeconds, value)
			case networkAvailabilityMetric:
				acc.availability.observe(tsSeconds, value)
			}
		}
		if err := iterator.Err(); err != nil {
			return dropped, err
		}
	}
	return dropped, seriesSet.Err()
}

func networkIdentityFromLabels(seriesLabels labels.Labels) networkTestIdentity {
	return normalizeNetworkIdentity(networkTestIdentity{
		Type: normalizeIdentityValue(seriesLabels.Get("type"), "icmp"),
		Host: strings.TrimSpace(seriesLabels.Get("host")),
		Port: parsePortLabel(seriesLabels.Get("port")),
		Name: strings.TrimSpace(seriesLabels.Get("name")),
	})
}

func parsePortLabel(raw string) int {
	value, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		return 0
	}
	return value
}

func normalizeIdentityValue(value string, fallback string) string {
	normalized := strings.ToLower(strings.TrimSpace(value))
	if normalized == "" {
		return fallback
	}
	return normalized
}

func defaultNetworkStoreDir(dataDir string) string {
	return filepath.Join(dataDir, "history", "network")
}
