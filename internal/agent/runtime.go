package agent

import (
	"context"
	"errors"
	"fmt"
	"log"
	"math"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"cyber_monitor/internal/metrics"
	"cyber_monitor/internal/updater"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type agentRunner struct {
	cfg                  Config
	transport            agentControlPlane
	collector            *metrics.Collector
	runtimeCfg           *runtimeConfig
	testCache            map[string]cachedTest
	staticAcked          bool
	probeMu              sync.Mutex
	probeRunning         bool
	probeLastConfigSig   string
	probeLastInterval    time.Duration
	probeNextDue         time.Time
	probeSnapshot        []metrics.NetworkTestResult
	probeDirty           bool
	probeSeq             uint64
	probeWG              sync.WaitGroup
	diskDetailsMu        sync.Mutex
	diskDetailsRunning   bool
	diskDetailsDirty     bool
	diskDetailsSeq       uint64
	diskDetailsSnapshot  []metrics.DiskDevice
	diskDetailsUpdatedAt int64
	diskDetailsLastAt    time.Time
	diskWG               sync.WaitGroup
	collectDiskDetails   func(context.Context) ([]metrics.DiskDevice, string)
	agentToken           string
	agentTokenDurable    bool
	nextRegisterAttempt  time.Time
	registerBackoff      time.Duration
	configSyncNeeded     bool
	nextConfigSyncRetry  time.Time
	updates              remoteUpdateTracker
	updateWG             sync.WaitGroup
	errMu                sync.Mutex
	errState             map[string]errorLogState
	// 一次性预计算（部署模式探测、docker.sock 拨号），tick 只读。
	deployMode          string
	dockerManagedUpdate bool
	updateCapable       bool
}

type errorLogState struct {
	key       string
	lastLogAt time.Time
}

type remoteUpdateTracker struct {
	mu                  sync.Mutex
	running             bool
	lastUpdateReportID  string
	lastUpdateState     string
	lastUpdateVersion   string
	lastUpdateSignature string
	lastUpdateAppliedAt time.Time
	consecutiveFailures int
	lastRunFailed       bool
}

const (
	remoteUpdateDuplicateSuppressWindow = 2 * time.Minute
	remoteUpdateFailureMaxBackoff       = time.Hour
	agentTokenRegisterMinRetryInterval  = 2 * time.Second
	agentTokenRegisterRetryInterval     = 30 * time.Second
	agentConfigRecoveryRetryCooldown    = 10 * time.Second
	repeatedErrorLogInterval            = 5 * time.Minute
)

func updateFailureBackoff(consecutiveFailures int) time.Duration {
	backoff := remoteUpdateDuplicateSuppressWindow
	for i := 1; i < consecutiveFailures && backoff < remoteUpdateFailureMaxBackoff; i++ {
		backoff *= 2
	}
	if backoff > remoteUpdateFailureMaxBackoff {
		backoff = remoteUpdateFailureMaxBackoff
	}
	return backoff
}

func (r *agentRunner) logControlPlaneError(source, errKey string, err error) {
	r.errMu.Lock()
	defer r.errMu.Unlock()
	state := r.errState[source]
	if err == nil {
		if state.key != "" {
			log.Printf("%s已恢复", source)
		}
		delete(r.errState, source)
		return
	}
	now := time.Now()
	if state.key == errKey && now.Before(state.lastLogAt.Add(repeatedErrorLogInterval)) {
		return
	}
	log.Printf("%s: %v", source, err)
	r.errState[source] = errorLogState{key: errKey, lastLogAt: now}
}

func (t *remoteUpdateTracker) beginApply(signature string, now time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.running {
		return false
	}
	if signature != "" && signature == t.lastUpdateSignature && !t.lastUpdateAppliedAt.IsZero() &&
		now.Before(t.lastUpdateAppliedAt.Add(t.effectiveSuppressWindowLocked())) {
		return false
	}
	if signature != t.lastUpdateSignature {
		t.lastUpdateState = ""
		t.lastUpdateVersion = ""
		t.lastUpdateReportID = ""
		t.consecutiveFailures = 0
		t.lastRunFailed = false
	}
	t.running = true
	return true
}

func (t *remoteUpdateTracker) effectiveSuppressWindowLocked() time.Duration {
	if t.lastRunFailed {
		return updateFailureBackoff(t.consecutiveFailures)
	}
	return remoteUpdateDuplicateSuppressWindow
}

func (t *remoteUpdateTracker) endApply(signature string, now time.Time, failed bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.lastUpdateSignature = signature
	t.lastUpdateAppliedAt = now
	t.running = false
	if failed {
		t.consecutiveFailures++
	} else {
		t.consecutiveFailures = 0
	}
	t.lastRunFailed = failed
}

func (t *remoteUpdateTracker) reset(now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.lastUpdateReportID = ""
	t.lastUpdateState = ""
	t.lastUpdateVersion = ""
	if t.lastUpdateAppliedAt.IsZero() || !now.Before(t.lastUpdateAppliedAt.Add(t.effectiveSuppressWindowLocked())) {
		t.lastUpdateSignature = ""
		t.lastUpdateAppliedAt = time.Time{}
		t.consecutiveFailures = 0
		t.lastRunFailed = false
	}
}

func (t *remoteUpdateTracker) skipDuplicateReport(updateID, state, version string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return updateID == t.lastUpdateReportID && state == t.lastUpdateState && version == t.lastUpdateVersion
}

func (t *remoteUpdateTracker) recordReport(updateID, state, version string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.lastUpdateReportID = updateID
	t.lastUpdateState = state
	t.lastUpdateVersion = version
}

var remoteUpdateNow = time.Now

func newAgentRunner(cfg Config, transport agentControlPlane, collector *metrics.Collector) *agentRunner {
	var collectDisks func(context.Context) ([]metrics.DiskDevice, string)
	if collector != nil {
		collectDisks = collector.CollectDiskDetails
	}
	return &agentRunner{
		cfg:                 cfg,
		transport:           transport,
		collector:           collector,
		collectDiskDetails:  collectDisks,
		runtimeCfg:          newRuntimeConfig(cfg),
		testCache:           make(map[string]cachedTest),
		agentToken:          strings.TrimSpace(cfg.AgentToken),
		errState:            make(map[string]errorLogState),
		deployMode:          string(updater.DetectDeployMode()),
		dockerManagedUpdate: canDockerManagedUpdate(),
		updateCapable:       remoteUpdateCapableForConfig(cfg),
	}
}

func (r *agentRunner) bootstrapToken(ctx context.Context) {
	bootstrapToken := strings.TrimSpace(r.cfg.AgentToken)

	if err := r.restorePersistedAgentToken(); err != nil {
		log.Printf("读取 Agent 凭据文件失败: %v", err)
	}

	if bootstrapToken == "" || r.agentToken != bootstrapToken {
		return
	}

	r.registerAgentToken(ctx, "节点注册")
}

func (r *agentRunner) syncRemoteConfig(ctx context.Context) {
	remote, err := callWithTokenRefresh(r, ctx, func(ctx context.Context) (RemoteConfig, error) {
		return r.transport.FetchConfig(ctx, r.cfg.NodeID, r.agentToken)
	})
	if err != nil {
		r.configSyncNeeded = true
		r.logControlPlaneError("拉取远程配置失败", err.Error(), err)
		return
	}
	r.configSyncNeeded = false
	r.nextConfigSyncRetry = time.Time{}
	r.logControlPlaneError("拉取远程配置失败", "", nil)

	r.applyRemoteConfig(ctx, remote)
}

func callWithTokenRefresh[T any](
	r *agentRunner,
	ctx context.Context,
	call func(context.Context) (T, error),
) (T, error) {
	result, err := call(ctx)
	if err == nil {
		return result, nil
	}
	if !isUnauthorizedStatusError(err) || !r.registerAgentToken(ctx, "Agent Token 失效后重新注册") {
		return result, err
	}
	r.staticAcked = false
	r.markDiskDetailsDirtyIfPresent()
	return call(ctx)
}

func (r *agentRunner) registerAgentToken(ctx context.Context, label string) bool {
	bootstrapToken := strings.TrimSpace(r.cfg.AgentToken)
	if bootstrapToken == "" {
		return false
	}
	now := time.Now()
	if !r.nextRegisterAttempt.IsZero() && now.Before(r.nextRegisterAttempt) {
		return false
	}
	issuedToken, err := r.transport.RegisterNodeToken(ctx, r.cfg.NodeID, bootstrapToken)
	if err == nil && strings.TrimSpace(issuedToken) != "" {
		r.nextRegisterAttempt = time.Time{}
		r.registerBackoff = 0
		if err := r.updateAgentToken(issuedToken); err != nil {
			log.Printf("持久化 Agent 专属凭据失败: %v", err)
		}
		return true
	}
	delay := agentTokenRegisterRetryInterval
	if err != nil && !isUnauthorizedStatusError(err) && !isRateLimitedStatusError(err) {
		if r.registerBackoff <= 0 {
			delay = agentTokenRegisterMinRetryInterval
		} else {
			delay = min(r.registerBackoff*2, agentTokenRegisterRetryInterval)
		}
		r.registerBackoff = delay
	} else {
		r.registerBackoff = agentTokenRegisterRetryInterval
	}
	r.nextRegisterAttempt = time.Now().Add(delay)
	if err != nil {
		action := strings.TrimSpace(label)
		if action == "" {
			action = "节点注册"
		}
		log.Printf("%s失败，继续尝试使用当前 Agent Token: %v", action, err)
	}
	return false
}

func (r *agentRunner) applyRemoteConfig(ctx context.Context, remote RemoteConfig) {
	r.runtimeCfg.Update(remote)
	if err := r.updateAgentToken(resolveRemoteAgentToken(r.agentToken, remote)); err != nil {
		log.Printf("持久化 Agent 专属凭据失败: %v", err)
	}
	if remote.Update == nil {
		r.updates.reset(remoteUpdateNow())
		return
	}
	if !r.agentTokenDurable {
		msg := fmt.Sprintf("Agent 专属凭据尚未可靠写入 %s，无法执行远程更新", strings.TrimSpace(r.cfg.TokenFile))
		r.logControlPlaneError("拒绝执行远程更新", "token-not-durable", errors.New(msg))
		reportCtx, cancel := context.WithTimeout(ctx, updateReportTimeout)
		if err := r.reportUpdateWithToken(reportCtx, r.agentToken, remote.Update.ID, "failed", strings.TrimSpace(remote.Update.Version), msg); err != nil {
			log.Printf("上报 Agent 远程更新失败状态失败: %v", err)
		}
		cancel()
		return
	}
	r.logControlPlaneError("拒绝执行远程更新", "", nil)
	signature := remoteUpdateInstructionSignature(remote.Update)
	if !r.updates.beginApply(signature, remoteUpdateNow()) {
		return
	}
	update := *remote.Update
	reportToken := r.agentToken
	r.updateWG.Add(1)
	go func() {
		failed := false
		defer r.updateWG.Done()
		defer func() { r.updates.endApply(signature, remoteUpdateNow(), failed) }()
		defer func() {
			if rec := recover(); rec != nil {
				failed = true
				log.Printf("执行远程更新 panic 已恢复: %v", rec)
			}
		}()
		if err := maybeApplyRemoteUpdate(ctx, func(ctx context.Context, updateID, state, version, message string) error {
			if state == "failed" {
				failed = true
			}
			return r.reportUpdateWithToken(ctx, reportToken, updateID, state, version, message)
		}, r.cfg, &update); err != nil {
			failed = true
			log.Printf("执行远程更新失败: %v", err)
		}
	}()
}

func remoteUpdateInstructionSignature(update *RemoteUpdateInstruction) string {
	if update == nil {
		return ""
	}
	return strings.Join([]string{
		strings.TrimSpace(update.ID),
		strings.TrimSpace(update.Version),
		strings.TrimSpace(update.DownloadURL),
		strings.TrimSpace(update.ChecksumURL),
		fmt.Sprint(update.RequestedAt),
	}, "\x00")
}

func (r *agentRunner) reportUpdateWithToken(
	ctx context.Context,
	token, updateID, state, version, message string,
) error {
	updateID = strings.TrimSpace(updateID)
	terminalState := isTerminalUpdateState(state)
	if terminalState && r.updates.skipDuplicateReport(updateID, state, version) {
		return nil
	}
	err := r.transport.ReportUpdate(ctx, r.cfg.NodeID, token, updateID, state, version, message)
	if err != nil {
		return err
	}
	if terminalState {
		r.updates.recordReport(updateID, state, version)
	}
	return nil
}

func (r *agentRunner) collectAndReport(ctx context.Context) {
	if !r.staticAcked {
		r.collector.ForceStaticRefresh()
	}
	sample := r.collector.Collect()
	if sample.NodeID == "" {
		sample.NodeID = sample.Hostname
	}
	if sample.NodeName == "" {
		sample.NodeName = sample.Hostname
	}
	if r.cfg.AgentVersion != "" {
		sample.AgentVersion = r.cfg.AgentVersion
	}
	sample.DeployMode = r.deployMode
	sample.DockerManagedUpdate = r.dockerManagedUpdate
	sample.AgentUpdateDisabled = r.cfg.DisableUpdate
	sample.AgentRemoteUpdate = r.updateCapable

	alias, group, tests, interval := r.runtimeCfg.Snapshot()
	if alias != "" {
		sample.NodeAlias = alias
	}
	if group != "" {
		sample.NodeGroup = group
	}
	// 异步触发网络探测，避免不可达目标的 DNS/ICMP 超时（最高 12s+）阻塞 1s 心跳导致节点误离线。
	r.triggerProbeSweepIfNeeded(ctx, tests, interval)
	probeSnapshot, probeSeq, hasProbeUpdate := r.peekPendingProbeResults()
	if hasProbeUpdate {
		sample.NetworkTestsChanged = true
		sample.NetworkTests = probeSnapshot
	}

	// 异步触发物理硬盘与 SMART 采集，按周期或首次启动运行，不阻塞 1s 心跳。
	r.triggerDiskDetailsSweepIfNeeded(ctx, r.runtimeCfg.DiskCheckInterval())
	r.syncMountedRemoteDiskDetails()
	diskSnapshot, diskUpdatedAt, diskSeq, hasDiskUpdate := r.peekPendingDiskDetails()
	if hasDiskUpdate {
		sample.DiskDetailsCollected = true
		sample.DiskDetails = diskSnapshot
		sample.DiskDetailsUpdatedAt = diskUpdatedAt
	}

	if err := r.reportStats(ctx, sample); err != nil {
		r.logControlPlaneError("上报失败", err.Error(), err)
		return
	}
	r.runtimeCfg.MarkLocalSeeded()
	if sample.StaticInfo {
		r.staticAcked = true
	}
	if hasProbeUpdate {
		r.ackPendingProbeResults(probeSeq)
	}
	if hasDiskUpdate {
		r.ackPendingDiskDetails(diskSeq)
	}
	r.logControlPlaneError("上报失败", "", nil)
}

func (r *agentRunner) triggerProbeSweepIfNeeded(ctx context.Context, tests []metrics.NetworkTestConfig, interval time.Duration) {
	configSig := networkTestConfigSignature(tests)
	now := time.Now()

	r.probeMu.Lock()
	configChanged := configSig != r.probeLastConfigSig
	intervalChanged := interval != r.probeLastInterval
	if r.probeRunning {
		r.probeMu.Unlock()
		return
	}
	if !configChanged {
		if len(tests) == 0 {
			r.probeMu.Unlock()
			return
		}
		if !intervalChanged && !r.probeNextDue.IsZero() && now.Before(r.probeNextDue) {
			r.probeMu.Unlock()
			return
		}
	}
	r.probeRunning = true
	testsCopy := append([]metrics.NetworkTestConfig(nil), tests...)
	r.probeWG.Add(1)
	r.probeMu.Unlock()

	go func() {
		defer r.probeWG.Done()
		var (
			snapshot       []metrics.NetworkTestResult
			resultsChanged bool
			nextDue        time.Time
		)
		runRecovered("网络探测", func() {
			snapshot, resultsChanged = runNetworkTestsWithCache(ctx, testsCopy, interval, r.testCache, configChanged)
			nextDue = nextProbeDueTime(testsCopy, interval, r.testCache)
		})
		r.probeMu.Lock()
		r.probeRunning = false
		r.probeLastConfigSig = configSig
		r.probeLastInterval = interval
		r.probeNextDue = nextDue
		if configChanged || resultsChanged {
			r.probeSnapshot = snapshot
			r.probeDirty = true
			r.probeSeq++
		}
		r.probeMu.Unlock()
	}()
}

func (r *agentRunner) peekPendingProbeResults() ([]metrics.NetworkTestResult, uint64, bool) {
	r.probeMu.Lock()
	defer r.probeMu.Unlock()
	if !r.probeDirty {
		return nil, 0, false
	}
	copied := make([]metrics.NetworkTestResult, len(r.probeSnapshot))
	for i, item := range r.probeSnapshot {
		if item.LatencyMs != nil {
			v := *item.LatencyMs
			item.LatencyMs = &v
		}
		copied[i] = item
	}
	return copied, r.probeSeq, true
}

func (r *agentRunner) ackPendingProbeResults(seq uint64) {
	r.probeMu.Lock()
	if r.probeSeq == seq {
		r.probeDirty = false
	}
	r.probeMu.Unlock()
}

func (r *agentRunner) triggerDiskDetailsSweepIfNeeded(ctx context.Context, interval time.Duration) {
	if r.collectDiskDetails == nil {
		return
	}
	if interval <= 0 {
		interval = time.Duration(DefaultDiskCheckIntervalSec) * time.Second
	}
	now := time.Now()

	r.diskDetailsMu.Lock()
	if r.diskDetailsRunning {
		r.diskDetailsMu.Unlock()
		return
	}
	if !r.diskDetailsLastAt.IsZero() && now.Before(r.diskDetailsLastAt.Add(interval)) {
		r.diskDetailsMu.Unlock()
		return
	}
	r.diskDetailsRunning = true
	r.diskWG.Add(1)
	r.diskDetailsMu.Unlock()

	go func() {
		defer r.diskWG.Done()
		var devices []metrics.DiskDevice
		runRecovered("硬盘详情采集", func() {
			devices, _ = r.collectDiskDetails(ctx)
		})
		finishedAt := time.Now()
		r.diskDetailsMu.Lock()
		r.diskDetailsRunning = false
		if ctx == nil || ctx.Err() == nil {
			if len(devices) == 0 {
				// 采集为空时不覆盖已有非空快照，并缩短至 60s 后重试，避免锁定 1-30 天。
				r.diskDetailsLastAt = finishedAt.Add(-interval + 60*time.Second)
			} else {
				r.diskDetailsLastAt = finishedAt
				r.diskDetailsSnapshot = cloneDiskDevices(devices)
				r.diskDetailsUpdatedAt = finishedAt.Unix()
				r.diskDetailsDirty = true
				r.diskDetailsSeq++
			}
		}
		r.diskDetailsMu.Unlock()
	}()
}

func (r *agentRunner) peekPendingDiskDetails() ([]metrics.DiskDevice, int64, uint64, bool) {
	r.diskDetailsMu.Lock()
	defer r.diskDetailsMu.Unlock()
	if !r.diskDetailsDirty {
		return nil, 0, 0, false
	}
	return cloneDiskDevices(r.diskDetailsSnapshot), r.diskDetailsUpdatedAt, r.diskDetailsSeq, true
}

func (r *agentRunner) ackPendingDiskDetails(seq uint64) {
	r.diskDetailsMu.Lock()
	if r.diskDetailsSeq == seq {
		r.diskDetailsDirty = false
	}
	r.diskDetailsMu.Unlock()
}

func (r *agentRunner) markDiskDetailsDirtyIfPresent() {
	r.diskDetailsMu.Lock()
	if len(r.diskDetailsSnapshot) > 0 {
		r.diskDetailsDirty = true
		r.diskDetailsSeq++
	}
	r.diskDetailsMu.Unlock()
}

// syncMountedRemoteDiskDetails 在不触发物理硬盘 SMART 检测的前提下，同步后续新挂载或卸载的
// 云盘/网络盘/程序挂载本地盘，避免挂载变化要等到下一次 DiskCheckInterval（1-30 天）才显示。
func (r *agentRunner) syncMountedRemoteDiskDetails() {
	if r.collector == nil {
		return
	}
	r.diskDetailsMu.Lock()
	defer r.diskDetailsMu.Unlock()
	if r.diskDetailsRunning {
		return
	}
	if !r.collector.HasCollectedDiskDetails() {
		return
	}
	mounted, ok := r.collector.MountedRemoteDiskDevices()
	if !ok {
		return
	}
	if len(r.diskDetailsSnapshot) == 0 && len(mounted) == 0 {
		return
	}
	merged, changed := reconcileDiskDetailsWithRemoteMounts(r.diskDetailsSnapshot, mounted)
	if !changed {
		return
	}
	r.diskDetailsSnapshot = cloneDiskDevices(merged)
	r.diskDetailsUpdatedAt = time.Now().Unix()
	r.diskDetailsDirty = true
	r.diskDetailsSeq++
}

func diskRemoteMountsSignature(devices []metrics.DiskDevice) string {
	if len(devices) == 0 {
		return ""
	}
	items := make([]string, 0, len(devices))
	for _, d := range devices {
		if !metrics.IsMountedRemoteDiskType(d.Type) {
			continue
		}
		usedPctBucket := int(math.Round(d.UsedPercent))
		items = append(items, fmt.Sprintf("%s|%s|%s|%d|%d", strings.ToLower(strings.TrimSpace(d.Name)), strings.TrimSpace(d.Model), strings.ToLower(strings.TrimSpace(d.Type)), d.Total, usedPctBucket))
	}
	if len(items) == 0 {
		return ""
	}
	sort.Strings(items)
	return strings.Join(items, "\n")
}

func reconcileDiskDetailsWithRemoteMounts(snapshot, mounted []metrics.DiskDevice) ([]metrics.DiskDevice, bool) {
	if len(snapshot) == 0 && len(mounted) == 0 {
		return snapshot, false
	}
	if diskRemoteMountsSignature(snapshot) == diskRemoteMountsSignature(mounted) {
		return snapshot, false
	}
	physical := make([]metrics.DiskDevice, 0, len(snapshot))
	physicalNames := make(map[string]struct{}, len(snapshot))
	for _, d := range snapshot {
		if metrics.IsMountedRemoteDiskType(d.Type) {
			continue
		}
		physical = append(physical, d)
		if key := strings.ToLower(strings.TrimSpace(d.Name)); key != "" {
			physicalNames[key] = struct{}{}
		}
	}
	merged := make([]metrics.DiskDevice, 0, len(physical)+len(mounted))
	merged = append(merged, physical...)
	for _, d := range mounted {
		if !metrics.IsMountedRemoteDiskType(d.Type) {
			continue
		}
		if key := strings.ToLower(strings.TrimSpace(d.Name)); key != "" {
			if _, dup := physicalNames[key]; dup {
				continue
			}
		}
		merged = append(merged, d)
	}
	if len(merged) == 0 {
		return nil, true
	}
	metrics.SortDiskDevices(merged)
	return merged, true
}

func cloneDiskDevices(src []metrics.DiskDevice) []metrics.DiskDevice {
	if src == nil {
		return nil
	}
	copied := make([]metrics.DiskDevice, len(src))
	for i, item := range src {
		if item.PowerOnHours != nil {
			v := *item.PowerOnHours
			item.PowerOnHours = &v
		}
		if item.ReadBytes != nil {
			v := *item.ReadBytes
			item.ReadBytes = &v
		}
		if item.WriteBytes != nil {
			v := *item.WriteBytes
			item.WriteBytes = &v
		}
		copied[i] = item
	}
	return copied
}

func (r *agentRunner) reportStats(ctx context.Context, sample metrics.NodeStats) error {
	refreshConfig, err := callWithTokenRefresh(r, ctx, func(ctx context.Context) (bool, error) {
		return r.transport.ReportStats(ctx, sample, r.agentToken)
	})
	if err != nil {
		return err
	}
	if refreshConfig {
		r.syncRemoteConfig(ctx)
	} else if r.configSyncNeeded && (r.nextConfigSyncRetry.IsZero() || !time.Now().Before(r.nextConfigSyncRetry)) {
		r.nextConfigSyncRetry = time.Now().Add(agentConfigRecoveryRetryCooldown)
		r.syncRemoteConfig(ctx)
	}
	return nil
}

func (r *agentRunner) restorePersistedAgentToken() error {
	if r.cfg.TokenFile == "" {
		return nil
	}
	persisted, err := loadPersistedAgentToken(r.cfg.TokenFile)
	switch {
	case err == nil && persisted != "":
		r.agentToken = persisted
		r.agentTokenDurable = true
		return nil
	case os.IsNotExist(err), errors.Is(err, os.ErrInvalid):
		r.agentTokenDurable = false
		return nil
	default:
		r.agentTokenDurable = false
		return err
	}
}

func (r *agentRunner) updateAgentToken(next string) error {
	trimmed := strings.TrimSpace(next)
	if trimmed == "" {
		return nil
	}
	changed := trimmed != r.agentToken
	r.agentToken = trimmed
	if strings.TrimSpace(r.cfg.TokenFile) == "" {
		r.agentTokenDurable = false
		return nil
	}
	if !changed && r.agentTokenDurable {
		return nil
	}
	if err := persistAgentToken(r.cfg.TokenFile, trimmed); err != nil {
		r.agentTokenDurable = false
		return err
	}
	r.agentTokenDurable = true
	return nil
}

func resolveRemoteAgentToken(current string, remote RemoteConfig) string {
	if issuedToken := strings.TrimSpace(remote.AgentToken); issuedToken != "" {
		return issuedToken
	}
	return current
}

func isUnauthorizedStatusError(err error) bool {
	if err == nil {
		return false
	}
	if status.Code(err) == codes.Unauthenticated {
		return true
	}
	var apiErr *agentAPIStatusError
	return errors.As(err, &apiErr) && apiErr.statusCode == http.StatusUnauthorized
}

func isRateLimitedStatusError(err error) bool {
	if err == nil {
		return false
	}
	if status.Code(err) == codes.ResourceExhausted {
		return true
	}
	var apiErr *agentAPIStatusError
	return errors.As(err, &apiErr) && apiErr.statusCode == http.StatusTooManyRequests
}
