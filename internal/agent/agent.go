package agent

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"time"

	"cyber_monitor/internal/metrics"
	"cyber_monitor/internal/updater"
)

const DefaultTestInterval = 5 * time.Second

type dockerManagedUpdater interface {
	CurrentImage() string
	LaunchSelfContainerUpdate(context.Context, string, string) error
	Close() error
}

var (
	canDockerManagedUpdate  = updater.CanDockerManagedUpdate
	canCurrentDeployUpdate  = updater.CanCurrentDeployUpdate
	canSelfUpdate           = updater.CanSelfUpdate
	applyBinaryReleaseAsset = func(ctx context.Context, currentVersion, targetVersion, downloadURL, checksumURL string) error {
		clientUpdater := updater.NewClient(updater.DefaultRepo, updater.KindAgent, currentVersion)
		return clientUpdater.ApplyReleaseAsset(ctx, targetVersion, downloadURL, checksumURL)
	}
	restartSelf             = updater.RestartSelf
	restoreExecutableBackup = updater.RestoreExecutableBackup
	newDockerManagedUpdater = func(ctx context.Context) (dockerManagedUpdater, error) {
		return updater.NewDockerManagedUpdaterContext(ctx)
	}
	dockerManagedInitTimeout   = 10 * time.Second
	dockerManagedLaunchTimeout = 10 * time.Minute
)

const updateReportTimeout = 10 * time.Second

type Config struct {
	ServerURL               string
	Interval                time.Duration
	NodeID                  string
	NodeName                string
	NodeAlias               string
	NodeGroup               string
	AgentToken              string
	AgentVersion            string
	HostRoot                string
	NetTests                []metrics.NetworkTestConfig
	TestInterval            time.Duration
	NetIfaces               []string
	DisableUpdate           bool
	AllowPrivateRemoteTests bool
	TokenFile               string
}

func Run(ctx context.Context, cfg Config) error {
	if cfg.ServerURL == "" {
		return fmt.Errorf("server url is required")
	}
	if cfg.Interval <= 0 {
		cfg.Interval = time.Second
	}

	configureHostEnv(cfg.HostRoot)

	client := &http.Client{Timeout: 10 * time.Second}
	transport := newControlPlaneTransportWithOptions(cfg, client, grpcTransportOptions{})
	defer transport.Close()
	runner := newAgentRunner(cfg, transport, metrics.NewCollector(cfg.NodeID, cfg.NodeName, cfg.HostRoot, cfg.NetIfaces))
	runRecovered("节点注册", func() { runner.bootstrapToken(ctx) })
	runRecovered("配置同步", func() { runner.syncRemoteConfig(ctx) })
	runRecovered("采集上报", func() { runner.collectAndReport(ctx) })
	ticker := time.NewTicker(cfg.Interval)
	configTicker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	defer configTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			waitForGoroutines(&runner.probeWG, 5*time.Second)
			waitForGoroutines(&runner.diskWG, 5*time.Second)
			waitForGoroutines(&runner.updateWG, agentShutdownWait)
			return ctx.Err()
		case <-ticker.C:
			runRecovered("采集上报", func() { runner.collectAndReport(ctx) })
		case <-configTicker.C:
			runRecovered("配置同步", func() { runner.syncRemoteConfig(ctx) })
		}
	}
}

const agentShutdownWait = updateReportTimeout + 5*time.Second

func runRecovered(label string, fn func()) {
	defer func() {
		if rec := recover(); rec != nil {
			log.Printf("%s panic 已恢复: %v\n%s", label, rec, debug.Stack())
		}
	}()
	fn()
}

func waitForGoroutines(wg *sync.WaitGroup, timeout time.Duration) {
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(timeout):
	}
}

type updateReporter func(context.Context, string, string, string, string) error

func maybeApplyRemoteUpdate(
	ctx context.Context,
	report updateReporter,
	cfg Config,
	update *RemoteUpdateInstruction,
) error {
	if update == nil {
		return nil
	}
	targetVersion := strings.TrimSpace(update.Version)
	if targetVersion == "" {
		return nil
	}
	currentVersion := strings.TrimSpace(cfg.AgentVersion)
	if currentVersion == "" {
		currentVersion = "unknown"
	}
	log.Printf("收到远程更新指令: 当前版本=%s，目标版本=%s", currentVersion, targetVersion)
	if updater.VersionsEqual(currentVersion, targetVersion) {
		log.Printf("跳过远程更新: Agent 已运行目标版本 %s", targetVersion)
		return reportUpdateState(report, update, "succeeded", targetVersion, "Agent 已运行目标版本")
	}
	if !updater.HasVersionUpdate(currentVersion, targetVersion) {
		log.Printf("拒绝远程更新: 目标版本不是可验证的新版本，当前版本=%s，目标版本=%s", currentVersion, targetVersion)
		return reportUpdateState(report, update, "failed", targetVersion, "拒绝非升级版本或无法验证的目标版本")
	}
	if cfg.DisableUpdate {
		log.Printf("拒绝远程更新: 当前 Agent 已禁用远程更新，目标版本=%s", targetVersion)
		return reportUpdateState(report, update, "failed", targetVersion, "当前 Agent 已禁用远程更新")
	}
	if !remoteUpdateControlPlaneSecure(cfg.ServerURL) {
		log.Printf("拒绝远程更新: Agent 控制面未使用 HTTPS，目标版本=%s", targetVersion)
		return reportUpdateState(report, update, "failed", targetVersion, "控制面未使用 HTTPS，拒绝远程更新")
	}
	if canDockerManagedUpdate() {
		return applyDockerManagedUpdate(ctx, report, cfg, update, currentVersion, targetVersion)
	}
	return applyBinarySelfUpdate(ctx, report, update, currentVersion, targetVersion)
}

func applyDockerManagedUpdate(
	ctx context.Context,
	report updateReporter,
	cfg Config,
	update *RemoteUpdateInstruction,
	currentVersion, targetVersion string,
) error {
	log.Printf("检测到 Docker 托管更新能力，正在初始化 Docker updater")
	dockerInitCtx, cancelDockerInit := context.WithTimeout(ctx, dockerManagedInitTimeout)
	dockerUpdater, err := newDockerManagedUpdater(dockerInitCtx)
	cancelDockerInit()
	if err != nil {
		err = wrapDockerManagedUpdateError("初始化 Docker updater", err)
		log.Printf("%v", err)
		return reportUpdateState(report, update, "failed", targetVersion, err.Error())
	}
	defer func() { _ = dockerUpdater.Close() }()
	targetImage, err := updater.ResolveDockerTargetImage(dockerUpdater.CurrentImage(), targetVersion)
	if err != nil {
		err = wrapDockerManagedUpdateError("解析 Docker 目标镜像", err)
		log.Printf("%v", err)
		return reportUpdateState(report, update, "failed", targetVersion, err.Error())
	}
	log.Printf("开始执行 Docker 托管更新: 当前版本=%s，目标版本=%s", currentVersion, targetVersion)
	if err := reportUpdateState(report, update, "updating", targetVersion, "正在拉取新镜像并准备重建 Agent 容器"); err != nil {
		return err
	}
	dockerLaunchCtx, cancelDockerLaunch := context.WithTimeout(context.Background(), dockerManagedLaunchTimeout)
	err = dockerUpdater.LaunchSelfContainerUpdate(dockerLaunchCtx, targetImage, cfg.NodeID)
	cancelDockerLaunch()
	if err != nil {
		err = wrapDockerManagedUpdateError("执行 Docker 更新 helper", err)
		log.Printf("%v", err)
		reportErr := reportUpdateState(report, update, "failed", targetVersion, err.Error())
		if reportErr != nil {
			return fmt.Errorf("%v；上报失败状态时又出错: %w", err, reportErr)
		}
		return err
	}
	if err := reportUpdateState(report, update, "restarting", targetVersion, "Docker 更新任务已启动，Agent 容器即将重建"); err != nil {
		log.Printf("上报 Agent Docker 重建状态失败: %v", err)
	}
	log.Printf("Docker 更新任务已启动: 目标镜像=%s", targetImage)
	return nil
}

func applyBinarySelfUpdate(
	ctx context.Context,
	report updateReporter,
	update *RemoteUpdateInstruction,
	currentVersion, targetVersion string,
) error {
	if !canSelfUpdate() {
		log.Printf("拒绝远程更新: 当前部署模式不支持 Agent 自更新，目标版本=%s", targetVersion)
		return reportUpdateState(report, update, "failed", targetVersion, resolveUnsupportedUpdateMessage())
	}
	log.Printf("开始下载并替换 Agent 二进制: 当前版本=%s，目标版本=%s，下载地址=%s", currentVersion, targetVersion, strings.TrimSpace(update.DownloadURL))
	if err := reportUpdateState(report, update, "updating", targetVersion, "正在下载并替换 Agent 二进制"); err != nil {
		return err
	}
	if err := applyBinaryReleaseAsset(ctx, currentVersion, targetVersion, update.DownloadURL, update.ChecksumURL); err != nil {
		reportErr := reportUpdateState(report, update, "failed", targetVersion, err.Error())
		if reportErr != nil {
			return fmt.Errorf("%v；上报失败状态时又出错: %w", err, reportErr)
		}
		return err
	}
	log.Printf("Agent 更新包写入完成，准备重启到版本 %s", targetVersion)
	if err := reportUpdateState(report, update, "restarting", targetVersion, "更新包已写入，Agent 正在重启"); err != nil {
		log.Printf("上报 Agent 重启状态失败: %v", err)
	}
	if err := restartSelf(); err != nil {
		if restoreErr := restoreExecutableBackup(); restoreErr != nil {
			log.Printf("Agent 重启失败后恢复二进制备份失败: %v", restoreErr)
		}
		if reportErr := reportUpdateState(report, update, "failed", targetVersion, err.Error()); reportErr != nil {
			log.Printf("上报 Agent 重启失败状态失败: %v", reportErr)
		}
		return err
	}
	return nil
}

func remoteUpdateControlPlaneSecure(serverURL string) bool {
	parsed, err := url.Parse(strings.TrimSpace(serverURL))
	if err != nil {
		return false
	}
	return strings.EqualFold(parsed.Scheme, "https") && strings.TrimSpace(parsed.Host) != ""
}

func reportUpdateState(report updateReporter, update *RemoteUpdateInstruction, state, version, message string) error {
	if report == nil {
		return nil
	}
	reportCtx, cancel := context.WithTimeout(context.Background(), updateReportTimeout)
	defer cancel()
	updateID := ""
	if update != nil {
		updateID = strings.TrimSpace(update.ID)
	}
	return report(reportCtx, updateID, state, version, message)
}

func wrapDockerManagedUpdateError(step string, err error) error {
	step = strings.TrimSpace(step)
	if err == nil {
		if step == "" {
			return fmt.Errorf("Docker 更新失败")
		}
		return fmt.Errorf("%s失败", step)
	}
	if step == "" {
		step = "Docker 更新"
	}
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		hint := "请检查容器内访问 docker.sock 与 Docker 守护进程响应"
		if strings.Contains(step, "helper") {
			hint = "请检查镜像拉取、helper 日志与 Docker 重建权限"
		}
		return fmt.Errorf("%s超时，%s: %w", step, hint, err)
	case errors.Is(err, context.Canceled):
		return fmt.Errorf("%s被取消: %w", step, err)
	default:
		return fmt.Errorf("%s失败: %w", step, err)
	}
}

func isTerminalUpdateState(state string) bool {
	return state == "succeeded" || state == "failed"
}

func resolveUnsupportedUpdateMessage() string {
	message := strings.TrimSpace(updater.DefaultUnsupportedUpdateMessage())
	if message != "" {
		return message
	}
	return "当前平台暂不支持 Agent 自更新"
}

func postAgentUpdateReport(
	ctx context.Context,
	client *http.Client,
	endpoint string,
	nodeID string,
	token string,
	updateID string,
	state string,
	version string,
	message string,
) error {
	req, err := newAgentJSONRequest(ctx, http.MethodPost, endpoint, map[string]string{
		"node_id":   nodeID,
		"update_id": updateID,
		"state":     state,
		"version":   version,
		"message":   message,
	}, token)
	if err != nil {
		return err
	}
	return performAgentRequest(client, req, "update report", nil)
}

type cachedTest struct {
	lastRun time.Time
	result  metrics.NetworkTestResult
}

func runNetworkTestsWithCache(
	ctx context.Context,
	configs []metrics.NetworkTestConfig,
	defaultInterval time.Duration,
	cache map[string]cachedTest,
	forceFullResult bool,
) ([]metrics.NetworkTestResult, bool) {
	if len(configs) == 0 {
		return handleEmptyConfigs(cache)
	}
	if defaultInterval <= 0 {
		defaultInterval = DefaultTestInterval
	}

	currentTime := time.Now()
	keys := make([]string, len(configs))
	for i, cfg := range configs {
		keys[i] = testKey(cfg)
	}
	dueConfigs, dueKeys, validKeys := findDueTests(configs, keys, cache, currentTime, defaultInterval)
	if len(dueConfigs) > maxNetTestWorkers {
		order := make([]int, len(dueConfigs))
		for i := range order {
			order[i] = i
		}
		lastRunAt := func(i int) time.Time {
			if cached, ok := cache[dueKeys[i]]; ok {
				return cached.lastRun
			}
			return time.Time{}
		}
		sort.SliceStable(order, func(a, b int) bool {
			return lastRunAt(order[a]).Before(lastRunAt(order[b]))
		})
		trimmedConfigs := make([]metrics.NetworkTestConfig, 0, maxNetTestWorkers)
		trimmedKeys := make([]string, 0, maxNetTestWorkers)
		for _, i := range order[:maxNetTestWorkers] {
			trimmedConfigs = append(trimmedConfigs, dueConfigs[i])
			trimmedKeys = append(trimmedKeys, dueKeys[i])
		}
		dueConfigs, dueKeys = trimmedConfigs, trimmedKeys
	}

	changed := false
	if len(dueConfigs) > 0 {
		updateCacheWithResults(cache, dueKeys, RunNetworkTests(ctx, dueConfigs))
		changed = true
	}

	if cleanupStaleCache(cache, validKeys) {
		changed = true
	}

	if !changed {
		if !forceFullResult {
			return nil, false
		}
		return buildOrderedResults(configs, keys, cache), false
	}
	return buildOrderedResults(configs, keys, cache), changed
}

func handleEmptyConfigs(cache map[string]cachedTest) ([]metrics.NetworkTestResult, bool) {
	if len(cache) == 0 {
		return nil, false
	}
	clear(cache)
	return []metrics.NetworkTestResult{}, true
}

func findDueTests(
	configs []metrics.NetworkTestConfig,
	keys []string,
	cache map[string]cachedTest,
	currentTime time.Time,
	defaultInterval time.Duration,
) ([]metrics.NetworkTestConfig, []string, map[string]struct{}) {
	dueConfigs := make([]metrics.NetworkTestConfig, 0, len(configs))
	dueKeys := make([]string, 0, len(configs))
	validKeys := make(map[string]struct{}, len(configs))
	queuedKeys := make(map[string]struct{}, len(configs))

	for i, cfg := range configs {
		key := keys[i]
		if key == "" {
			continue
		}
		validKeys[key] = struct{}{}

		if _, duplicated := queuedKeys[key]; duplicated {
			continue
		}

		interval := defaultInterval
		if cfg.IntervalSec > 0 {
			interval = time.Duration(cfg.IntervalSec) * time.Second
		}

		if cached, ok := cache[key]; !ok || currentTime.Sub(cached.lastRun) >= interval {
			dueConfigs = append(dueConfigs, cfg)
			dueKeys = append(dueKeys, key)
			queuedKeys[key] = struct{}{}
		}
	}
	return dueConfigs, dueKeys, validKeys
}

func updateCacheWithResults(cache map[string]cachedTest, keys []string, results []metrics.NetworkTestResult) {
	for i, result := range results {
		if i >= len(keys) {
			break
		}
		cache[keys[i]] = cachedTest{
			lastRun: time.Now(),
			result:  result,
		}
	}
}

func cleanupStaleCache(cache map[string]cachedTest, validKeys map[string]struct{}) bool {
	changed := false
	for key := range cache {
		if _, ok := validKeys[key]; !ok {
			delete(cache, key)
			changed = true
		}
	}
	return changed
}

func buildOrderedResults(configs []metrics.NetworkTestConfig, keys []string, cache map[string]cachedTest) []metrics.NetworkTestResult {
	ordered := make([]metrics.NetworkTestResult, 0, len(configs))
	seen := make(map[string]struct{}, len(configs))
	for i := range configs {
		key := keys[i]
		if key == "" {
			continue
		}
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		if cached, ok := cache[key]; ok {
			ordered = append(ordered, cached.result)
		}
	}
	return ordered
}

// nextProbeDueTime 计算下一轮最早需要执行探测的时间点，用于空闲周期零开销跳过后台扫描。
func nextProbeDueTime(configs []metrics.NetworkTestConfig, defaultInterval time.Duration, cache map[string]cachedTest) time.Time {
	if len(configs) == 0 {
		return time.Time{}
	}
	if defaultInterval <= 0 {
		defaultInterval = DefaultTestInterval
	}
	var earliest time.Time
	for _, cfg := range configs {
		key := testKey(cfg)
		if key == "" {
			continue
		}
		cached, ok := cache[key]
		if !ok {
			// 尚有未跑过的目标（如本轮超 maxNetTestWorkers 被截断），下一 tick 即可继续补跑。
			return time.Time{}
		}
		interval := defaultInterval
		if cfg.IntervalSec > 0 {
			interval = time.Duration(cfg.IntervalSec) * time.Second
		}
		dueAt := cached.lastRun.Add(interval)
		if earliest.IsZero() || dueAt.Before(earliest) {
			earliest = dueAt
		}
	}
	return earliest
}

func testKey(cfg metrics.NetworkTestConfig) string {
	host := strings.TrimSpace(cfg.Host)
	if host == "" {
		return ""
	}
	return strings.ToLower(fmt.Sprintf("%s|%s|%d|%s|public=%t|interval=%d", cfg.Type, host, cfg.Port, cfg.Name, cfg.PublicOnly, cfg.IntervalSec))
}

func networkTestConfigSignature(configs []metrics.NetworkTestConfig) string {
	if len(configs) == 0 {
		return ""
	}
	keys := make([]string, 0, len(configs))
	for _, cfg := range configs {
		keys = append(keys, testKey(cfg))
	}
	return strings.Join(keys, ",")
}

func configureHostEnv(hostRoot string) {
	root := strings.TrimSpace(hostRoot)
	if root == "" {
		return
	}
	if _, exists := os.LookupEnv("HOST_PROC"); !exists {
		setEnvIfDir("HOST_PROC", filepath.Join(root, "proc"))
	}
	if _, exists := os.LookupEnv("HOST_SYS"); !exists {
		setEnvIfDir("HOST_SYS", filepath.Join(root, "sys"))
	}
	if _, exists := os.LookupEnv("HOST_ETC"); !exists {
		setEnvIfDir("HOST_ETC", filepath.Join(root, "etc"))
	}
}

func setEnvIfDir(key, path string) {
	if isDir(path) {
		_ = os.Setenv(key, path)
	}
}

func isDir(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}
