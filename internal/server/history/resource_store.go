package history

import (
	"context"
	"errors"
	"log"
	"maps"
	"math"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"cyber_monitor/internal/metrics"

	"github.com/prometheus/common/model"
	"github.com/prometheus/prometheus/config"
	"github.com/prometheus/prometheus/model/labels"
	"github.com/prometheus/prometheus/storage"
)

type ResourceHistoryEntry struct {
	Times         []int64    `json:"times"`
	CPU           []*float64 `json:"cpu"`
	Memory        []*float64 `json:"memory"`
	RxBytesPerSec []*float64 `json:"rx"`
	TxBytesPerSec []*float64 `json:"tx"`
}
type ResourceSeriesStats struct {
	Count          int
	Sum, Max       float64
	MaxAt, FirstAt int64
}
type ResourceStatsEntry struct{ CPU, Memory, Rx, Tx ResourceSeriesStats }
type ResourceWindowSpec struct {
	Key  string
	From time.Time
}
type resourceBucket struct {
	start time.Time
	sum   [4]float64
	count [4]int
}
type resourceSample struct {
	values [4]float64
	valid  [4]bool
}
type resourceAccumulator struct{ cpu, memory, rx, tx *metricSeries }

type resourceRefUpdate struct {
	nodeID string
	refs   [4]storage.SeriesRef
}
type resourceFlushedNode struct {
	nodeID string
	last   *resourceBucket
}

// ResourceStore persists 30s-averaged resource metrics; lock order is retentionMu -> mu.
type ResourceStore struct {
	tsdbStore
	retentionMu       sync.Mutex
	accumulators      map[string]*resourceBucket
	pending           map[string][]*resourceBucket
	committed         map[string]int64
	seriesRefs        map[string][4]storage.SeriesRef
	pendingRefUpdates []resourceRefUpdate
	flushedNodes      []resourceFlushedNode
	clock             time.Time
	retentionDays     atomic.Int32
	diagLog           atomic.Int64
	purgeCh           chan int64
	purgeDone         chan struct{}
	purgeCancel       context.CancelFunc
}

func (s ResourceSeriesStats) Avg() float64 {
	if s.Count == 0 {
		return 0
	}
	return s.Sum / float64(s.Count)
}
func (s *ResourceSeriesStats) add(tsSec int64, v float64) {
	s.Count, s.Sum = s.Count+1, s.Sum+v
	if s.Count == 1 || v > s.Max {
		s.Max, s.MaxAt = v, tsSec
	}
	if s.Count == 1 || tsSec < s.FirstAt {
		s.FirstAt = tsSec
	}
}
func (e *ResourceStatsEntry) MaxCount() int {
	if e == nil {
		return 0
	}
	return max(e.CPU.Count, e.Memory.Count, e.Rx.Count, e.Tx.Count)
}
func (e *ResourceStatsEntry) FirstSampleAt() int64 {
	var first int64
	if e != nil {
		for _, s := range [...]ResourceSeriesStats{e.CPU, e.Memory, e.Rx, e.Tx} {
			if s.Count > 0 && (first == 0 || s.FirstAt < first) {
				first = s.FirstAt
			}
		}
	}
	return first
}
func ValidResourceRetentionDays(days int) bool {
	return slices.Contains(ResourceRetentionDayOptions, days)
}
func OpenResourceStore(dir string, retentionDays int) (*ResourceStore, error) {
	if !ValidResourceRetentionDays(retentionDays) {
		retentionDays = DefaultResourceRetentionDays
	}
	s := &ResourceStore{
		accumulators: map[string]*resourceBucket{},
		pending:      map[string][]*resourceBucket{},
		committed:    map[string]int64{},
		seriesRefs:   map[string][4]storage.SeriesRef{},
		purgeCh:      make(chan int64, 1),
		purgeDone:    make(chan struct{}),
	}
	if err := s.init(dir, "resource history dir required", time.Duration(retentionDays)*24*time.Hour, 0, resourceMaxBytes, errNilResourceStore, resourceNameMatcher); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.purgeCancel = cancel
	s.retentionDays.Store(int32(retentionDays))
	s.asyncDelete, s.deleteCtx = true, ctx
	s.onReset = func(id string) {
		if id == "" {
			s.accumulators, s.pending, s.committed = map[string]*resourceBucket{}, map[string][]*resourceBucket{}, map[string]int64{}
			clear(s.seriesRefs)
		} else {
			delete(s.accumulators, id)
			delete(s.pending, id)
			delete(s.committed, id)
			delete(s.seriesRefs, id)
		}
	}
	s.hasInMem = func(id string) bool { return s.accumulators[id] != nil || len(s.pending[id]) > 0 }
	s.historyMint = func() int64 { return s.retentionCutoffMillis(time.Now().UTC()) }
	go func() {
		defer close(s.purgeDone)
		for {
			select {
			case cutoff := <-s.purgeCh:
				if cutoff > 0 && ctx.Err() == nil {
					if err := s.db.Delete(ctx, math.MinInt64, cutoff, resourceNameMatcher); err != nil && ctx.Err() == nil {
						log.Printf("资源历史清理失败: %v", err)
					}
				}
			case <-ctx.Done():
				return
			}
		}
	}()
	return s, nil
}
func (s *ResourceStore) Close() error {
	if s == nil {
		return nil
	}
	s.retentionMu.Lock()
	s.mu.Lock()
	if s.closed.Load() || s.db == nil {
		s.mu.Unlock()
		s.retentionMu.Unlock()
		return nil
	}
	s.closed.Store(true)
	flushErr, db := s.flushCompletedLocked(time.Now().UTC()), s.db
	s.accumulators = map[string]*resourceBucket{}
	s.mu.Unlock()
	s.retentionMu.Unlock()
	s.purgeCancel()
	<-s.purgeDone
	s.deleteWG.Wait()
	return errors.Join(flushErr, db.Close())
}
func (s *ResourceStore) Observe(nodeID string, stats metrics.NodeStats, now time.Time) error {
	if s == nil || s.db == nil {
		return errNilResourceStore
	}
	id, err := NormalizeNodeID(nodeID)
	if err != nil || id == "" {
		log.Printf("history 拒绝非法节点 ID %q", strings.TrimSpace(nodeID))
		return nil
	}
	sample := resourceSampleFromStats(stats)
	if sample.valid == [4]bool{} {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed.Load() || s.db == nil {
		return errNilResourceStore
	}
	bucketStart := s.advanceClockLocked(now).Truncate(resourceBucketInterval)
	if wm, ok := s.committed[id]; ok && bucketStart.UnixMilli() <= wm {
		if allowRateLimitedLog(&s.diagLog, now) {
			log.Printf("history 资源迟到样本并入当前桶 node=%s bucket=%d watermark=%d", id, bucketStart.Unix(), wm/1000)
		}
		bucketStart = time.UnixMilli(wm).UTC().Add(resourceBucketInterval)
	}
	acc := s.accumulators[id]
	if acc == nil || bucketStart.After(acc.start) {
		if acc != nil {
			s.enqueuePendingLocked(id, acc)
		} else if len(s.accumulators) >= resourceAccumulatorLimit {
			if s.allowCapLog(now) {
				log.Printf("history 资源累积器已达上限（%d），忽略新节点 %s", resourceAccumulatorLimit, id)
			}
			return nil
		}
		acc = &resourceBucket{start: bucketStart}
		s.accumulators[id] = acc
	}
	for i, ok := range sample.valid {
		if ok {
			acc.sum[i], acc.count[i] = acc.sum[i]+sample.values[i], acc.count[i]+1
		}
	}
	_ = s.flushPendingLocked(id, s.clock)
	return nil
}
func (s *ResourceStore) base() *tsdbStore {
	if s == nil {
		return nil
	}
	return &s.tsdbStore
}
func (s *ResourceStore) Clear() error { return s.base().del("", false, errNilResourceStore) }
func (s *ResourceStore) DeleteNode(id string) error {
	return s.base().del(id, true, errNilResourceStore)
}
func (s *ResourceStore) HasNodeHistory(id string) (bool, error) {
	return s.base().has(id, errNilResourceStore)
}
func (s *ResourceStore) FlushExpired(now time.Time) error {
	if s == nil || s.db == nil {
		return errNilResourceStore
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed.Load() || s.db == nil {
		return errNilResourceStore
	}
	return s.flushCompletedLocked(now)
}
func (s *ResourceStore) SetRetentionDays(days int) error { return s.applyRetention(days, nil) }
func (s *ResourceStore) SyncRetention(latest func() int) error {
	if latest == nil && s != nil && s.db != nil {
		return errors.New("resource retention resolver is nil")
	}
	return s.applyRetention(-1, latest)
}
func (s *ResourceStore) applyRetention(days int, latest func() int) error {
	if s == nil || s.db == nil {
		return errNilResourceStore
	}
	if latest == nil && !ValidResourceRetentionDays(days) {
		return errors.New("invalid resource retention days")
	}
	s.retentionMu.Lock()
	defer s.retentionMu.Unlock()
	if s.closed.Load() {
		return errNilResourceStore
	}
	if latest != nil {
		if days = latest(); !ValidResourceRetentionDays(days) {
			days = DefaultResourceRetentionDays
		}
		if days == s.RetentionDays() {
			return nil
		}
	}
	cfg := &config.Config{StorageConfig: config.StorageConfig{TSDBConfig: &config.TSDBConfig{Retention: &config.TSDBRetentionConfig{Time: model.Duration(time.Duration(days) * 24 * time.Hour), Size: resourceMaxBytes}}}}
	if err := s.db.ApplyConfig(cfg); err != nil {
		return err
	}
	if prev := int(s.retentionDays.Swap(int32(days))); days < prev {
		cutoff := time.Now().UTC().Add(-time.Duration(days) * 24 * time.Hour).UnixMilli()
		for {
			select {
			case s.purgeCh <- cutoff:
				return nil
			case existing := <-s.purgeCh:
				cutoff = max(cutoff, existing)
			case <-s.deleteCtx.Done():
				return nil
			}
		}
	}
	return nil
}
func (s *ResourceStore) RetentionDays() int {
	if s == nil {
		return DefaultResourceRetentionDays
	}
	return int(s.retentionDays.Load())
}
func (s *ResourceStore) QueryPublicRange(ctx context.Context, nodeID string, from, to time.Time) (*ResourceHistoryEntry, error) {
	if s == nil || !s.isOpen() {
		return nil, errNilResourceStore
	}
	cutoffMs := s.retentionCutoffMillis(to.UTC())
	mint, maxt, matchers, ok, err := s.prepareNodeRange(ctx, nodeID, from, to, cutoffMs, resourceNameMatcher)
	if err != nil || !ok {
		return NewEmptyResourceHistoryEntry(), err
	}
	acc := newResourceAccumulator(resourceDownsampleBucketMillis(from.UnixMilli(), maxt))
	cols := [4]*metricSeries{acc.cpu, acc.memory, acc.rx, acc.tx}
	if err := s.scanMetricSeries(ctx, mint, maxt, matchers, cutoffMs, 0, func(lbls labels.Labels) *metricSeries {
		if idx := slices.Index(resourceMetricNames, strings.TrimSpace(lbls.Get(labels.MetricName))); idx >= 0 {
			return cols[idx]
		}
		return nil
	}); err != nil {
		return nil, err
	}
	return buildResourceHistoryEntry(acc), nil
}
func (s *ResourceStore) QueryResourceStats(ctx context.Context, nodeID string, from, to time.Time) (*ResourceStatsEntry, error) {
	res, err := s.QueryResourceStatsWindows(ctx, nodeID, to, []ResourceWindowSpec{{"w", from}})
	if err != nil || res["w"] != nil {
		return res["w"], err
	}
	return &ResourceStatsEntry{}, nil
}
func (s *ResourceStore) QueryResourceStatsWindows(ctx context.Context, nodeID string, to time.Time, windows []ResourceWindowSpec) (map[string]*ResourceStatsEntry, error) {
	result := make(map[string]*ResourceStatsEntry, len(windows))
	if s == nil || !s.isOpen() {
		return nil, errNilResourceStore
	}
	if nodeID = strings.TrimSpace(nodeID); nodeID == "" || len(windows) == 0 {
		return result, nil
	}
	fromMs, entries, earliest := make([]int64, 0, len(windows)), make([]*ResourceStatsEntry, 0, len(windows)), to
	for _, w := range windows {
		if key := strings.TrimSpace(w.Key); key != "" && !to.Before(w.From) {
			e := &ResourceStatsEntry{}
			result[key] = e
			if w.From.Before(earliest) {
				earliest = w.From
			}
			fromMs, entries = append(fromMs, w.From.UnixMilli()), append(entries, e)
		}
	}
	if len(entries) == 0 {
		return result, nil
	}
	cutoffMs := s.retentionCutoffMillis(to.UTC())
	mint, maxt, matchers, ok, err := s.prepareNodeRange(ctx, nodeID, earliest, to, cutoffMs, resourceNameMatcher)
	if err != nil || !ok {
		return result, err
	}
	return result, s.scanFloatSeries(ctx, mint, maxt, matchers, func(lbls labels.Labels) func(int64, float64) bool {
		idx := slices.Index(resourceMetricNames, strings.TrimSpace(lbls.Get(labels.MetricName)))
		if idx < 0 {
			return nil
		}
		return func(tsMs int64, v float64) bool {
			if (cutoffMs <= 0 || tsMs >= cutoffMs) && v-v == 0 {
				for i, fm := range fromMs {
					if tsMs >= fm {
						[4]*ResourceSeriesStats{&entries[i].CPU, &entries[i].Memory, &entries[i].Rx, &entries[i].Tx}[idx].add(tsMs/1000, v)
					}
				}
			}
			return true
		}
	})
}
func (s *ResourceStore) retentionCutoffMillis(to time.Time) int64 {
	if days := s.retentionDays.Load(); days > 0 {
		return to.Add(-time.Duration(days) * 24 * time.Hour).UnixMilli()
	}
	return 0
}
func resourceSampleFromStats(stats metrics.NodeStats) resourceSample {
	var sample resourceSample
	for i, v := range [4]float64{stats.CPU.UsagePercent, stats.Memory.UsedPercent, stats.Network.RxBytesPerSec, stats.Network.TxBytesPerSec} {
		if v-v == 0 && v >= 0 && !(i == 1 && stats.Memory.Total == 0 && v == 0) {
			sample.values[i], sample.valid[i] = v, true
		}
	}
	return sample
}
func (s *ResourceStore) advanceClockLocked(now time.Time) time.Time {
	ts := now.UTC()
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	if s.clock.IsZero() || ts.After(s.clock) || s.clock.Sub(ts) > 2*resourceBucketInterval {
		s.clock = ts
	}
	return s.clock
}
func (s *ResourceStore) enqueuePendingLocked(nodeID string, bucket *resourceBucket) {
	q := append(s.pending[nodeID], bucket)
	if dropped := len(q) - resourcePendingBucketLimit; dropped > 0 {
		q = append([]*resourceBucket(nil), q[dropped:]...)
		if allowRateLimitedLog(&s.diagLog, time.Now()) {
			log.Printf("history 资源待写桶积压超上限（%d），节点 %s 丢弃最旧的 %d 个桶", resourcePendingBucketLimit, nodeID, dropped)
		}
	}
	s.pending[nodeID] = q
}
func (s *ResourceStore) markCommittedLocked(nodeID string, bucket *resourceBucket) {
	if bucket == nil {
		return
	}
	start := bucket.start.UnixMilli()
	if existing, ok := s.committed[nodeID]; ok {
		s.committed[nodeID] = max(existing, start)
		return
	}
	if len(s.committed) >= resourceAccumulatorLimit {
		ids := slices.Collect(maps.Keys(s.committed))
		sort.Slice(ids, func(i, j int) bool {
			ai, aj := s.hasInMem(ids[i]), s.hasInMem(ids[j])
			return (!ai && aj) || (ai == aj && s.committed[ids[i]] < s.committed[ids[j]])
		})
		for _, id := range ids[:min(len(ids), max(len(s.committed)-resourceAccumulatorLimit+1, resourceAccumulatorLimit/8))] {
			delete(s.committed, id)
		}
	}
	if len(s.committed) < resourceAccumulatorLimit {
		s.committed[nodeID] = start
	}
}
func (s *ResourceStore) storeSeriesRefsLocked(nodeID string, refs [4]storage.SeriesRef) {
	if _, ok := s.seriesRefs[nodeID]; !ok && len(s.seriesRefs) >= resourceAccumulatorLimit {
		clear(s.seriesRefs)
	}
	s.seriesRefs[nodeID] = refs
}
func appendResourceMetric(app storage.Appender, nodeID string, metricIdx int, ref storage.SeriesRef, tsMs int64, val float64) (storage.SeriesRef, error) {
	if ref != 0 {
		newRef, err := app.Append(ref, labels.EmptyLabels(), tsMs, val)
		if err == nil {
			return newRef, nil
		}
		if !isStaleSeriesRefErr(err) {
			return 0, err
		}
	}
	return app.Append(0, labels.FromStrings(labels.MetricName, resourceMetricNames[metricIdx], "node_id", nodeID), tsMs, val)
}
func (s *ResourceStore) flushCompletedLocked(now time.Time) error {
	flushAt := s.advanceClockLocked(now)
	if len(s.pending) == 0 {
		s.flushedNodes = s.flushedNodes[:0]
		for id, bucket := range s.accumulators {
			if !bucket.start.Add(resourceBucketInterval).After(flushAt) {
				s.flushedNodes = append(s.flushedNodes, resourceFlushedNode{id, bucket})
			}
		}
		if len(s.flushedNodes) == 0 {
			return nil
		}
		if s.flushDirectBucketsLocked() {
			return nil
		}
		// Fallback on batch failure: move expired buckets into s.pending and retry per node.
		for _, fn := range s.flushedNodes {
			s.enqueuePendingLocked(fn.nodeID, fn.last)
			delete(s.accumulators, fn.nodeID)
		}
		clear(s.flushedNodes)
		s.flushedNodes = s.flushedNodes[:0]
	} else {
		for id, bucket := range s.accumulators {
			if !bucket.start.Add(resourceBucketInterval).After(flushAt) {
				s.enqueuePendingLocked(id, bucket)
				delete(s.accumulators, id)
			}
		}
		if len(s.pending) == 0 {
			return nil
		}
		if len(s.pending) == 1 {
			for id := range s.pending {
				return s.flushPendingLocked(id, flushAt)
			}
		}
		if s.flushAllPendingBatchLocked() {
			return nil
		}
	}
	var errs []error
	for id := range s.pending {
		errs = append(errs, s.flushPendingLocked(id, flushAt))
	}
	return errors.Join(errs...)
}
func (s *ResourceStore) flushDirectBucketsLocked() bool {
	s.pendingRefUpdates = s.pendingRefUpdates[:0]
	app := s.db.Appender(context.Background())
	appended := false
	for _, fn := range s.flushedNodes {
		id, bucket := fn.nodeID, fn.last
		curRefs := s.seriesRefs[id]
		refsChanged := false
		tsMs := bucket.start.UnixMilli()
		for i, name := range resourceMetricNames {
			if bucket.count[i] == 0 {
				continue
			}
			newRef, err := appendResourceMetric(app, id, i, curRefs[i], tsMs, bucket.sum[i]/float64(bucket.count[i]))
			if err == nil {
				appended = true
				if newRef != 0 && newRef != curRefs[i] {
					curRefs[i] = newRef
					refsChanged = true
				}
			} else if !isIgnorableAppendErr(err) {
				_ = app.Rollback()
				s.pendingRefUpdates = s.pendingRefUpdates[:0]
				return false
			} else if allowRateLimitedLog(&s.diagLog, time.Now()) {
				log.Printf("history 资源样本已跳过 node=%s ts=%d metric=%s: %v", id, tsMs/1000, name, err)
			}
		}
		if refsChanged {
			s.pendingRefUpdates = append(s.pendingRefUpdates, resourceRefUpdate{id, curRefs})
		}
	}
	var commitErr error
	if appended {
		commitErr = app.Commit()
	}
	if commitErr != nil || !appended {
		_ = app.Rollback()
	}
	if commitErr != nil {
		s.pendingRefUpdates = s.pendingRefUpdates[:0]
		return false
	}
	for _, u := range s.pendingRefUpdates {
		s.storeSeriesRefsLocked(u.nodeID, u.refs)
	}
	for _, fn := range s.flushedNodes {
		delete(s.accumulators, fn.nodeID)
		s.markCommittedLocked(fn.nodeID, fn.last)
	}
	clear(s.flushedNodes)
	s.flushedNodes = s.flushedNodes[:0]
	s.pendingRefUpdates = s.pendingRefUpdates[:0]
	return true
}
func (s *ResourceStore) flushAllPendingBatchLocked() bool {
	s.pendingRefUpdates = s.pendingRefUpdates[:0]
	s.flushedNodes = s.flushedNodes[:0]
	app := s.db.Appender(context.Background())
	appended := false
	for id, q := range s.pending {
		if len(q) == 0 {
			continue
		}
		curRefs := s.seriesRefs[id]
		refsChanged := false
		for _, bucket := range q {
			tsMs := bucket.start.UnixMilli()
			for i, name := range resourceMetricNames {
				if bucket.count[i] == 0 {
					continue
				}
				newRef, err := appendResourceMetric(app, id, i, curRefs[i], tsMs, bucket.sum[i]/float64(bucket.count[i]))
				if err == nil {
					appended = true
					if newRef != 0 && newRef != curRefs[i] {
						curRefs[i] = newRef
						refsChanged = true
					}
				} else if !isIgnorableAppendErr(err) {
					_ = app.Rollback()
					clear(s.flushedNodes)
					s.flushedNodes = s.flushedNodes[:0]
					s.pendingRefUpdates = s.pendingRefUpdates[:0]
					return false
				} else if allowRateLimitedLog(&s.diagLog, time.Now()) {
					log.Printf("history 资源样本已跳过 node=%s ts=%d metric=%s: %v", id, tsMs/1000, name, err)
				}
			}
		}
		if refsChanged {
			s.pendingRefUpdates = append(s.pendingRefUpdates, resourceRefUpdate{id, curRefs})
		}
		s.flushedNodes = append(s.flushedNodes, resourceFlushedNode{id, q[len(q)-1]})
	}
	var commitErr error
	if appended {
		commitErr = app.Commit()
	}
	if commitErr != nil || !appended {
		_ = app.Rollback()
	}
	if commitErr != nil {
		clear(s.flushedNodes)
		s.flushedNodes = s.flushedNodes[:0]
		s.pendingRefUpdates = s.pendingRefUpdates[:0]
		return false
	}
	for _, u := range s.pendingRefUpdates {
		s.storeSeriesRefsLocked(u.nodeID, u.refs)
	}
	for _, fn := range s.flushedNodes {
		s.markCommittedLocked(fn.nodeID, fn.last)
	}
	clear(s.pending)
	clear(s.flushedNodes)
	s.flushedNodes = s.flushedNodes[:0]
	s.pendingRefUpdates = s.pendingRefUpdates[:0]
	return true
}
func (s *ResourceStore) flushPendingLocked(nodeID string, now time.Time) error {
	for q := s.pending[nodeID]; len(q) > 0; q = q[1:] {
		bucket, tsMs := q[0], q[0].start.UnixMilli()
		curRefs := s.seriesRefs[nodeID]
		refsChanged := false
		err := runAppendTx(s.db.Appender(context.Background()), func(app storage.Appender) (bool, error) {
			appended := false
			for i, name := range resourceMetricNames {
				if bucket.count[i] == 0 {
					continue
				}
				newRef, err := appendResourceMetric(app, nodeID, i, curRefs[i], tsMs, bucket.sum[i]/float64(bucket.count[i]))
				if err == nil {
					appended = true
					if newRef != 0 && newRef != curRefs[i] {
						curRefs[i] = newRef
						refsChanged = true
					}
				} else if !isIgnorableAppendErr(err) {
					return false, err
				} else if allowRateLimitedLog(&s.diagLog, time.Now()) {
					log.Printf("history 资源样本已跳过 node=%s ts=%d metric=%s: %v", nodeID, tsMs/1000, name, err)
				}
			}
			return appended, nil
		})
		if err != nil {
			s.pending[nodeID] = q
			if allowRateLimitedLog(&s.diagLog, now) {
				log.Printf("history 资源桶写入失败，保留待重试 node=%s ts=%d: %v", nodeID, bucket.start.Unix(), err)
			}
			return err
		}
		if refsChanged {
			s.storeSeriesRefsLocked(nodeID, curRefs)
		}
		s.markCommittedLocked(nodeID, bucket)
	}
	delete(s.pending, nodeID)
	return nil
}
func newResourceAccumulator(b int64) *resourceAccumulator {
	return &resourceAccumulator{newMetricSeries(b), newMetricSeries(b), newMetricSeries(b), newMetricSeries(b)}
}
func NewEmptyResourceHistoryEntry() *ResourceHistoryEntry {
	return &ResourceHistoryEntry{[]int64{}, []*float64{}, []*float64{}, []*float64{}, []*float64{}}
}
func buildResourceHistoryEntry(acc *resourceAccumulator) *ResourceHistoryEntry {
	if acc != nil {
		if times, cols := materializeSeries([]*metricSeries{acc.cpu, acc.memory, acc.rx, acc.tx}); len(times) > 0 {
			return &ResourceHistoryEntry{times, cols[0], cols[1], cols[2], cols[3]}
		}
	}
	return NewEmptyResourceHistoryEntry()
}
