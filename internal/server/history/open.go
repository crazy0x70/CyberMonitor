package history

import (
	"context"
	"errors"
	"fmt"
	"log"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"cyber_monitor/internal/metrics"

	"github.com/prometheus/prometheus/model/labels"
	"github.com/prometheus/prometheus/storage"
	"github.com/prometheus/prometheus/tsdb"
	"github.com/prometheus/prometheus/tsdb/chunkenc"
)

var (
	ErrInvalidNodeID            = errors.New("invalid node id")
	errNilOfflineStore          = errors.New("offline history store is nil")
	errNilNetworkStore          = errors.New("network history store is nil")
	errNilResourceStore         = errors.New("resource history store is nil")
	offlineNameMatcher          = labels.MustNewMatcher(labels.MatchEqual, labels.MetricName, offlineDurationMetric)
	networkAllMetrics           = []string{networkLatencyMetric, networkLossMetric, networkAvailabilityMetric}
	networkAllNameMatcher       = mustMetricNameMatcher(networkAllMetrics)
	networkPubNameMatcher       = mustMetricNameMatcher(networkAllMetrics[:2])
	ResourceRetentionDayOptions = []int{1, 7, 30}
	resourceMetricNames         = []string{resourceCPUMetric, resourceMemoryMetric, resourceRxMetric, resourceTxMetric}
	resourceNameMatcher         = mustMetricNameMatcher(resourceMetricNames)
)

func NormalizeNodeID(nodeID string) (string, error) {
	if nodeID = strings.TrimSpace(nodeID); nodeID == "" {
		return "", nil
	}
	if nodeID == "." || nodeID == ".." || filepath.IsAbs(nodeID) || strings.ContainsAny(nodeID, `/\`) {
		return "", ErrInvalidNodeID
	}
	return nodeID, nil
}

type tsdbStore struct {
	db          *tsdb.DB
	closed      atomic.Bool
	capLogUntil atomic.Int64
	mu          sync.Mutex
	deleteWG    sync.WaitGroup
	asyncDelete bool
	deleteCtx   context.Context
	nilErr      error
	nameMatcher *labels.Matcher
	onReset     func(string)
	hasInMem    func(string) bool
	historyMint func() int64
}

func (s *tsdbStore) init(dir, requiredErr string, retention, ooo time.Duration, maxBytes int64, nilErr error, nameMatcher *labels.Matcher) error {
	if strings.TrimSpace(dir) == "" {
		return errors.New(requiredErr)
	}
	opts := tsdb.DefaultOptions()
	opts.RetentionDuration, opts.OutOfOrderTimeWindow, opts.MaxBytes = int64(retention/time.Millisecond), int64(ooo/time.Millisecond), maxBytes
	db, err := openTSDBWithRecovery(dir, opts)
	if err != nil {
		return err
	}
	s.db, s.nilErr, s.nameMatcher = db, nilErr, nameMatcher
	return nil
}
func (s *tsdbStore) isOpen() bool                   { return s != nil && s.db != nil && !s.closed.Load() }
func (s *tsdbStore) allowCapLog(now time.Time) bool { return allowRateLimitedLog(&s.capLogUntil, now) }
func nodeMatcher(id string) *labels.Matcher {
	return labels.MustNewMatcher(labels.MatchEqual, "node_id", id)
}
func mustMetricNameMatcher(names []string) *labels.Matcher {
	return labels.MustNewMatcher(labels.MatchRegexp, labels.MetricName, "^(?:"+strings.Join(names, "|")+")$")
}
func (s *tsdbStore) withLock(fn func() error) error {
	if s.db == nil {
		return s.nilErr
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed.Load() {
		return s.nilErr
	}
	return fn()
}
func (s *tsdbStore) cls() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	if s.closed.Load() || s.db == nil {
		s.mu.Unlock()
		return nil
	}
	s.closed.Store(true)
	db := s.db
	s.mu.Unlock()
	return db.Close()
}
func (s *tsdbStore) del(nodeID string, isNode bool, nilErr error) error {
	if s == nil || s.db == nil {
		return nilErr
	}
	id, matcher := "", s.nameMatcher
	if isNode {
		var err error
		if id, err = NormalizeNodeID(nodeID); err != nil || id == "" {
			return err
		}
		matcher = nodeMatcher(id)
	}
	if s.asyncDelete {
		if err := s.withLock(func() error {
			if s.onReset != nil {
				s.onReset(id)
			}
			s.deleteWG.Add(1)
			return nil
		}); err != nil {
			return err
		}
		defer s.deleteWG.Done()
		return s.db.Delete(s.deleteCtx, math.MinInt64, math.MaxInt64, matcher)
	}
	return s.withLock(func() error {
		err := s.db.Delete(context.Background(), math.MinInt64, math.MaxInt64, matcher)
		if err == nil && s.onReset != nil {
			s.onReset(id)
		}
		return err
	})
}
func (s *tsdbStore) has(nodeID string, nilErr error) (bool, error) {
	if !s.isOpen() {
		return false, nilErr
	}
	id, err := NormalizeNodeID(nodeID)
	if err != nil || id == "" {
		return false, err
	}
	if s.hasInMem != nil {
		var inMem bool
		if err := s.withLock(func() error {
			inMem = s.hasInMem(id)
			return nil
		}); err != nil || inMem {
			return inMem, err
		}
	}
	mint, found := int64(math.MinInt64), false
	if s.historyMint != nil {
		mint = s.historyMint()
	}
	err = s.scanFloatSeries(context.Background(), mint, math.MaxInt64, []*labels.Matcher{s.nameMatcher, nodeMatcher(id)}, func(labels.Labels) func(int64, float64) bool {
		return func(int64, float64) bool {
			found = true
			return false
		}
	})
	return found, err
}
func (s *tsdbStore) prepareNodeRange(ctx context.Context, nodeID string, from, to time.Time, cutoffMs int64, nameMatcher *labels.Matcher) (int64, int64, []*labels.Matcher, bool, error) {
	if nodeID = strings.TrimSpace(nodeID); nodeID == "" || to.Before(from) {
		return 0, 0, nil, false, nil
	}
	if err := ctx.Err(); err != nil {
		return 0, 0, nil, false, err
	}
	if mint, maxt := max(from.UnixMilli(), cutoffMs), to.UnixMilli(); mint <= maxt {
		return mint, maxt, []*labels.Matcher{nameMatcher, nodeMatcher(nodeID)}, true, nil
	}
	return 0, 0, nil, false, nil
}
func (s *tsdbStore) scanFloatSeries(ctx context.Context, mint, maxt int64, matchers []*labels.Matcher, onSeries func(labels.Labels) func(int64, float64) bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	q, err := s.db.Querier(mint, maxt)
	if err != nil {
		return err
	}
	defer q.Close()
	ss := q.Select(ctx, false, &storage.SelectHints{Start: mint, End: maxt}, matchers...)
	var it chunkenc.Iterator
	for ss.Next() {
		if err := ctx.Err(); err != nil {
			return err
		}
		series := ss.At()
		if onSample := onSeries(series.Labels()); onSample != nil {
			it = series.Iterator(it)
			for seen, vt := 0, it.Next(); vt != chunkenc.ValNone; vt = it.Next() {
				if seen++; seen&1023 == 0 && ctx.Err() != nil {
					return ctx.Err()
				}
				if vt == chunkenc.ValFloat && !onSample(it.At()) {
					return nil
				}
			}
			if err := it.Err(); err != nil {
				return err
			}
		}
	}
	return ss.Err()
}
func (s *tsdbStore) scanMetricSeries(ctx context.Context, mint, maxt int64, matchers []*labels.Matcher, cutoffMs, cutoffSec int64, pick func(labels.Labels) *metricSeries) error {
	return s.scanFloatSeries(ctx, mint, maxt, matchers, func(lbls labels.Labels) func(int64, float64) bool {
		target := pick(lbls)
		if target == nil {
			return nil
		}
		return func(tsMs int64, val float64) bool {
			if tsSec := tsMs / 1000; (cutoffMs <= 0 || tsMs >= cutoffMs) && (cutoffSec <= 0 || tsSec >= cutoffSec) {
				target.observe(tsSec, val)
			}
			return true
		}
	})
}
func allowRateLimitedLog(target *atomic.Int64, now time.Time) bool {
	if prev := target.Load(); prev < now.UnixNano() {
		return target.CompareAndSwap(prev, now.Add(time.Minute).UnixNano())
	}
	return false
}
func runAppendTx(app storage.Appender, fn func(storage.Appender) (bool, error)) error {
	ok, err := fn(app)
	if err == nil && ok {
		err = app.Commit()
	}
	if err != nil || !ok {
		_ = app.Rollback()
	}
	return err
}
func isIgnorableAppendErr(err error) bool {
	return errors.Is(err, storage.ErrOutOfOrderSample) || errors.Is(err, storage.ErrTooOldSample) ||
		errors.Is(err, storage.ErrDuplicateSampleForTimestamp) || errors.Is(err, storage.ErrOutOfBounds)
}
func isStaleSeriesRefErr(err error) bool {
	return errors.Is(err, storage.ErrNotFound) || errors.Is(err, tsdb.ErrInvalidSample)
}
func openTSDBWithRecovery(dir string, opts *tsdb.Options) (*tsdb.DB, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	db, err := tsdb.Open(dir, nil, nil, opts, nil)
	if err == nil || isNonRecoverableTSDBOpenError(err) {
		return db, err
	}
	quarantineDir := fmt.Sprintf("%s.corrupt-%s", dir, time.Now().UTC().Format("20060102T150405.000000000Z"))
	if renameErr := os.Rename(dir, quarantineDir); renameErr != nil {
		return nil, fmt.Errorf("tsdb open failed (%w); quarantine failed: %v", err, renameErr)
	}
	log.Printf("history TSDB %s 打开失败（%v），已将损坏目录隔离至 %s 并重建", dir, err, quarantineDir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	return tsdb.Open(dir, nil, nil, opts, nil)
}
func isNonRecoverableTSDBOpenError(err error) bool {
	if os.IsPermission(err) || errors.Is(err, os.ErrPermission) || errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) ||
		errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.ENOTDIR) || errors.Is(err, syscall.EROFS) ||
		errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EDQUOT) || errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE) || errors.Is(err, syscall.ENOMEM) {
		return true
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "lockfile") || strings.Contains(lower, "already locked") ||
		strings.Contains(lower, "resource temporarily unavailable") || strings.Contains(lower, "permission denied") ||
		strings.Contains(lower, "no space left on device") || strings.Contains(lower, "not enough space on the disk") ||
		strings.Contains(lower, "too many open files") || strings.Contains(lower, "cannot allocate memory")
}

type OfflineSession struct {
	StartedAt, RecoveredAt time.Time
	DurationSec            float64
}
type OfflineInsights struct {
	TotalCount, Last30dCount           int
	LongestDurationSec, AvgDurationSec float64
	LastOfflineRecoveredAt             time.Time
	RecentSessions                     []OfflineSession
}
type OfflineStore struct{ tsdbStore }

func (s *OfflineStore) base() *tsdbStore {
	if s == nil {
		return nil
	}
	return &s.tsdbStore
}
func (s *OfflineStore) Close() error               { return s.base().cls() }
func (s *OfflineStore) Clear() error               { return s.base().del("", false, errNilOfflineStore) }
func (s *OfflineStore) DeleteNode(id string) error { return s.base().del(id, true, errNilOfflineStore) }
func (s *OfflineStore) HasNodeHistory(id string) (bool, error) {
	return s.base().has(id, errNilOfflineStore)
}
func OpenOfflineStore(dir string) (*OfflineStore, error) {
	s := &OfflineStore{}
	if err := s.init(dir, "offline history dir required", 2*365*24*time.Hour, 6*time.Hour, 256<<20, errNilOfflineStore, offlineNameMatcher); err != nil {
		return nil, err
	}
	return s, nil
}
func (s *OfflineStore) AppendEvent(nodeID string, recoveredAt time.Time, duration time.Duration) error {
	if s == nil || s.db == nil {
		return errNilOfflineStore
	}
	if nodeID = strings.TrimSpace(nodeID); nodeID == "" || duration <= 0 {
		return nil
	}
	return s.withLock(func() error {
		return runAppendTx(s.db.Appender(context.Background()), func(app storage.Appender) (bool, error) {
			_, err := app.Append(0, labels.FromStrings(labels.MetricName, offlineDurationMetric, "node_id", nodeID), recoveredAt.UTC().UnixMilli(), duration.Seconds())
			if isIgnorableAppendErr(err) {
				log.Printf("离线时长样本被拒收（时钟回拨?），已放弃: node=%s %v", nodeID, err)
				return false, nil
			}
			return err == nil, err
		})
	})
}
func (s *OfflineStore) QueryInsights(ctx context.Context, nodeID string, now time.Time, recentLimit int) (OfflineInsights, error) {
	if s == nil || !s.isOpen() {
		return OfflineInsights{}, errNilOfflineStore
	}
	if nodeID = strings.TrimSpace(nodeID); nodeID == "" {
		return OfflineInsights{}, nil
	}
	if now.IsZero() {
		now = time.Now()
	}
	now = now.UTC()
	last30dStart, totalSecs, ring := now.Add(-30*24*time.Hour), 0.0, make([]OfflineSession, max(recentLimit, 0))
	var ins OfflineInsights
	if err := s.scanSessionsMillis(ctx, nodeID, 0, now.UnixMilli(), func(sess OfflineSession) bool {
		if len(ring) > 0 {
			ring[ins.TotalCount%len(ring)] = sess
		}
		ins.TotalCount, totalSecs, ins.LongestDurationSec = ins.TotalCount+1, totalSecs+sess.DurationSec, max(ins.LongestDurationSec, sess.DurationSec)
		if sess.RecoveredAt.After(ins.LastOfflineRecoveredAt) {
			ins.LastOfflineRecoveredAt = sess.RecoveredAt
		}
		if !sess.RecoveredAt.Before(last30dStart) {
			ins.Last30dCount++
		}
		return true
	}); err != nil {
		return OfflineInsights{}, err
	}
	if ins.TotalCount > 0 {
		ins.AvgDurationSec = totalSecs / float64(ins.TotalCount)
	}
	if n := min(ins.TotalCount, len(ring)); n > 0 {
		ins.RecentSessions = make([]OfflineSession, n)
		for i := range n {
			ins.RecentSessions[i] = ring[(ins.TotalCount-1-i)%len(ring)]
		}
	}
	return ins, nil
}
func (s *OfflineStore) HasEventForSession(nodeID string, startedAt time.Time) (bool, error) {
	if s == nil || !s.isOpen() {
		return false, errNilOfflineStore
	}
	id, err := NormalizeNodeID(nodeID)
	if err != nil || id == "" || startedAt.IsZero() {
		return false, err
	}
	target, found := startedAt.UTC(), false
	err = s.scanSessionsMillis(context.Background(), id, target.UnixMilli()-1000, math.MaxInt64, func(sess OfflineSession) bool {
		if diff := sess.StartedAt.Sub(target); sess.DurationSec > 0 && diff >= -time.Second && diff <= time.Second {
			found = true
			return false
		}
		return true
	})
	return found, err
}
func (s *OfflineStore) scanSessionsMillis(ctx context.Context, nodeID string, mint, maxt int64, visit func(OfflineSession) bool) error {
	if maxt < mint {
		return ctx.Err()
	}
	return s.scanFloatSeries(ctx, mint, maxt, []*labels.Matcher{offlineNameMatcher, nodeMatcher(nodeID)}, func(_ labels.Labels) func(int64, float64) bool {
		return func(tsMs int64, v float64) bool {
			if v-v != 0 {
				return true
			}
			rec := time.UnixMilli(tsMs).UTC()
			return visit(OfflineSession{rec.Add(-time.Duration(math.Round(v * float64(time.Second)))), rec, v})
		}
	})
}

type Manager struct {
	network  *NetworkStore
	offline  *OfflineStore
	resource *ResourceStore
}

func OpenManager(dataDir string, resourceRetentionDays int) (*Manager, error) {
	if strings.TrimSpace(dataDir) == "" {
		return nil, errors.New("history data dir required")
	}
	root, m := HistoryRootDir(dataDir), &Manager{}
	var err error
	if m.network, err = OpenNetworkStore(filepath.Join(root, "network")); err == nil {
		if m.offline, err = OpenOfflineStore(filepath.Join(root, "offline")); err == nil {
			m.resource, err = OpenResourceStore(filepath.Join(root, "resource"), resourceRetentionDays)
		}
	}
	if err != nil {
		_ = m.Close()
		return nil, err
	}
	return m, nil
}
func callIf[T any](s *T, fn func(*T) error) error {
	if s == nil {
		return nil
	}
	return fn(s)
}
func (m *Manager) Close() error {
	if m == nil {
		return nil
	}
	return errors.Join(m.network.Close(), m.offline.Close(), m.resource.Close())
}
func (m *Manager) ClearNodes() error {
	if m == nil {
		return nil
	}
	return errors.Join(callIf(m.network, (*NetworkStore).Clear), callIf(m.offline, (*OfflineStore).Clear), callIf(m.resource, (*ResourceStore).Clear))
}
func (m *Manager) DeleteNode(nodeID string) error {
	id, err := NormalizeNodeID(nodeID)
	if err != nil || id == "" || m == nil {
		return err
	}
	return errors.Join(callIf(m.network, func(s *NetworkStore) error { return s.DeleteNode(id) }), callIf(m.offline, func(s *OfflineStore) error { return s.DeleteNode(id) }), callIf(m.resource, func(s *ResourceStore) error { return s.DeleteNode(id) }))
}
func (m *Manager) HasNodeHistory(nodeID string) (bool, error) {
	id, err := NormalizeNodeID(nodeID)
	if err != nil || id == "" || m == nil {
		return false, err
	}
	for _, b := range [3]*tsdbStore{m.network.base(), m.offline.base(), m.resource.base()} {
		if b != nil {
			if ok, err := b.has(id, b.nilErr); ok || err != nil {
				return ok, err
			}
		}
	}
	return false, nil
}
func (m *Manager) NetworkStore() *NetworkStore {
	if m == nil {
		return nil
	}
	return m.network
}
func (m *Manager) ResourceStore() *ResourceStore {
	if m == nil {
		return nil
	}
	return m.resource
}
func (m *Manager) OfflineStore() *OfflineStore {
	if m == nil {
		return nil
	}
	return m.offline
}
func (m *Manager) AppendNetworkBatch(nodeID string, tests []metrics.NetworkTestResult, now time.Time) error {
	return callIf(m.NetworkStore(), func(s *NetworkStore) error { return s.AppendBatch(nodeID, tests, now) })
}
func (m *Manager) AppendNetworkBatches(batches []NetworkNodeBatch, now time.Time) error {
	return callIf(m.NetworkStore(), func(s *NetworkStore) error { return s.AppendBatches(batches, now) })
}
func (m *Manager) ObserveResource(nodeID string, stats metrics.NodeStats, now time.Time) error {
	return callIf(m.ResourceStore(), func(s *ResourceStore) error { return s.Observe(nodeID, stats, now) })
}
func (m *Manager) FlushResourceHistory(now time.Time) error {
	return callIf(m.ResourceStore(), func(s *ResourceStore) error { return s.FlushExpired(now) })
}
func (m *Manager) SetResourceRetentionDays(days int) error {
	return callIf(m.ResourceStore(), func(s *ResourceStore) error { return s.SetRetentionDays(days) })
}
func (m *Manager) AppendOfflineEvent(nodeID string, recoveredAt time.Time, duration time.Duration) error {
	return callIf(m.OfflineStore(), func(s *OfflineStore) error { return s.AppendEvent(nodeID, recoveredAt, duration) })
}
func (m *Manager) HasOfflineEventForSession(nodeID string, startedAt time.Time) (bool, error) {
	if s := m.OfflineStore(); s != nil {
		return s.HasEventForSession(nodeID, startedAt)
	}
	return false, nil
}
func HistoryRootDir(dataDir string) string { return filepath.Join(dataDir, "history") }
