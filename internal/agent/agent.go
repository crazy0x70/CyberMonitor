package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"cyber_monitor/internal/agentrpc"
	"cyber_monitor/internal/cmdutil"
	"cyber_monitor/internal/metrics"
	"cyber_monitor/internal/netguard"
	"cyber_monitor/internal/updater"

	"github.com/google/uuid"
	"github.com/shirou/gopsutil/v4/host"
	"google.golang.org/grpc"
	"google.golang.org/grpc/backoff"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/status"
)

const (
	DefaultTestInterval, updateReportTimeout, agentShutdownWait                                                                                                                                               = 5 * time.Second, 10 * time.Second, 15 * time.Second
	DailyDiskCheckIntervalSec, WeeklyDiskCheckIntervalSec, MonthlyDiskCheckIntervalSec, DefaultDiskCheckIntervalSec, maxAgentAPIErrorBodyBytes                                                                = 86400, 604800, 2592000, WeeklyDiskCheckIntervalSec, 4096
	remoteUpdateDuplicateSuppressWindow, remoteUpdateFailureMaxBackoff, agentTokenRegisterMinRetryInterval, agentTokenRegisterRetryInterval, agentConfigRecoveryRetryCooldown, repeatedErrorLogInterval       = 2 * time.Minute, time.Hour, 2 * time.Second, 30 * time.Second, 10 * time.Second, 5 * time.Minute
	defaultGRPCFallbackBackoff, maxGRPCFallbackBackoff, defaultGRPCDialTimeout, defaultGRPCCallTimeout                                                                                                        = 30 * time.Second, 10 * time.Minute, 4 * time.Second, 4 * time.Second
	grpcCodecProbing, grpcCodecBin, grpcCodecGob                                                                                                                                                        uint8 = 0, 1, 2
	runtimeAgentTokenEnv, maxNodeIDBytes                                                                                                                                                                      = "CM_AGENT_RUNTIME_TOKEN", 128
	defaultTCPPort, pingSampleCount, maxNetTestWorkers, maxProbeCandidates, icmpTimeout, tcpTimeout, publicProbeLookupTimeout                                                                                 = 80, 3, 16, 4, 8 * time.Second, 3 * time.Second, 2 * time.Second
)

type dockerManagedUpdater interface {
	CurrentImage() string
	LaunchSelfContainerUpdate(context.Context, string, string) error
	Close() error
}
type updateReporter func(context.Context, string, string, string, string) error
type Config struct {
	ServerURL, NodeID, NodeName, NodeAlias, NodeGroup, AgentToken, AgentVersion, HostRoot, TokenFile string
	Interval, TestInterval                                                                           time.Duration
	NetTests                                                                                         []metrics.NetworkTestConfig
	NetIfaces                                                                                        []string
	DisableUpdate, AllowPrivateRemoteTests, TokenFileExplicit                                        bool
}
type RemoteConfig struct {
	Alias                string                      `json:"alias"`
	Group                string                      `json:"group"`
	AgentToken           string                      `json:"agent_token,omitempty"`
	Tests                []metrics.NetworkTestConfig `json:"tests"`
	TestIntervalSec      int                         `json:"test_interval_sec"`
	DiskCheckIntervalSec int                         `json:"disk_check_interval_sec,omitempty"`
	Update               *RemoteUpdateInstruction    `json:"update,omitempty"`
}
type RemoteUpdateInstruction struct {
	ID          string `json:"id"`
	Version     string `json:"version"`
	DownloadURL string `json:"download_url"`
	ChecksumURL string `json:"checksum_url,omitempty"`
	RequestedAt int64  `json:"requested_at,omitempty"`
}
type runtimeConfig struct {
	mu                                                           sync.RWMutex
	alias, group                                                 string
	remoteAliasSet, remoteGroupSet, localSeeded, allowPrivateRem bool
	tests, localTests                                            []metrics.NetworkTestConfig
	interval, diskCheckInterval                                  time.Duration
}
type errLog struct {
	key string
	at  time.Time
}
type agentRunner struct {
	cfg                                                                                                                                                                         Config
	transport                                                                                                                                                                   agentControlPlane
	collector                                                                                                                                                                   *metrics.Collector
	runtimeCfg                                                                                                                                                                  *runtimeConfig
	testCache                                                                                                                                                                   map[string]cachedTest
	staticAcked, probeRunning, probeDirty, diskDetailsRunning, diskDetailsDirty, agentTokenDurable, configSyncNeeded, dockerManagedUpdate, updateCapable, updRunning, updFailed bool
	probeMu, diskDetailsMu, errMu, updMu                                                                                                                                        sync.Mutex
	probeWG, diskWG, updateWG                                                                                                                                                   sync.WaitGroup
	probeLastConfigSig, agentToken, deployMode, updReportID, updState, updVer, updSig                                                                                           string
	probeLastInterval, registerBackoff                                                                                                                                          time.Duration
	probeNextDue, diskDetailsLastAt, nextRegisterAttempt, nextConfigSyncRetry, updAppliedAt                                                                                     time.Time
	probeSnapshot                                                                                                                                                               []metrics.NetworkTestResult
	diskDetailsSnapshot                                                                                                                                                         []metrics.DiskDevice
	probeSeq, diskDetailsSeq                                                                                                                                                    uint64
	diskDetailsUpdatedAt                                                                                                                                                        int64
	updFails                                                                                                                                                                    int
	collectDiskDetails                                                                                                                                                          func(context.Context) ([]metrics.DiskDevice, string)
	errState                                                                                                                                                                    map[string]errLog
}

var (
	canDockerManagedUpdate, canSelfUpdate, remoteUpdateNow, newRandomNodeUUID, readNativeHostID = updater.CanDockerManagedUpdate, updater.CanAgentSelfUpdate, time.Now, uuid.NewRandom, host.HostID
	canCurrentDeployUpdate                                                                      = func() bool { return canSelfUpdate() || canDockerManagedUpdate() }
	cleanupDockerBackup, restartSelf, restoreExecutableBackup                                   = updater.CleanupDockerExecutableBackup, updater.RestartSelf, updater.RestoreExecutableBackup
	dockerManagedInitTimeout, dockerManagedLaunchTimeout, tcpRoundTimeout, icmpRoundTimeout     = 10 * time.Second, 10 * time.Minute, 6 * time.Second, 10 * time.Second
	placeholderFPValues                                                                         = []string{"", "none", "n/a", "na", "null", "unknown", "invalid", "uninitialized", "not specified", "not settable", "not present", "not available", "default string", "to be filled by o.e.m.", "to be filled by oem", "system serial number", "system product name", "chassis serial number", "base board serial number", "board serial number", "empty"}
	dnsLabelRegex                                                                               = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
	pingLossRegex                                                                               = regexp.MustCompile(`(?i)(\d+(?:\.\d+)?)%\s*(?:packet\s+)?loss`)
	pingCountRegexes                                                                            = []*regexp.Regexp{regexp.MustCompile(`(\d+)\s+packets transmitted,\s+(\d+)\s+(?:packets\s+)?received`), regexp.MustCompile(`(?is)(?:sent|已发送)\s*=\s*(\d+).*(?:received|已接收)\s*=\s*(\d+)`)}
	pingWindowsAverageRegex                                                                     = regexp.MustCompile(`(?i)(?:Average|平均)\s*=\s*(\d+(?:\.\d+)?)\s*ms`)
	pingWindowsReplyTimeRegex                                                                   = regexp.MustCompile(`(?i)([=<])\s*(\d+(?:\.\d+)?)\s*ms`)
	pingUnixAverageRegex                                                                        = regexp.MustCompile(`=\s*(\d+(?:\.\d+)?)/(\d+(?:\.\d+)?)/(\d+(?:\.\d+)?)`)
	pingReplyTimeRegex                                                                          = regexp.MustCompile(`(?i)\btime[=<]\s*(\d+(?:\.\d+)?)\s*ms\b`)
	pingBinsOnce                                                                                = sync.OnceValues(func() (string, string) {
		p, _ := exec.LookPath("ping")
		p6, _ := exec.LookPath("ping6")
		return p, orDef(p6, pick(statOK("/sbin/ping6", false), "/sbin/ping6", ""))
	})
	lookupProbeHostIPs probeLookupFunc = func(ctx context.Context, host string) ([]net.IP, error) {
		return net.DefaultResolver.LookupIP(ctx, "ip", host)
	}
	applyBinaryReleaseAsset = func(ctx context.Context, cur, target, dlURL, sumURL string) error {
		return updater.NewClient(updater.DefaultRepo, updater.KindAgent, cur).ApplyReleaseAsset(ctx, target, dlURL, sumURL)
	}
	newDockerManagedUpdater = func(ctx context.Context) (dockerManagedUpdater, error) {
		return updater.NewDockerManagedUpdaterContext(ctx)
	}
	testTCP = func(ctx context.Context, host string, port int) (*float64, string, string) {
		start := time.Now()
		if conn, err := (&net.Dialer{Timeout: tcpTimeout}).DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port))); err != nil {
			var netErr net.Error
			return nil, pick(errors.As(err, &netErr) && netErr.Timeout(), "timeout", "error"), err.Error()
		} else {
			_ = conn.Close()
			return new(float64(time.Since(start).Nanoseconds()) / 1e6), "ok", ""
		}
	}
	pingHost = func(ctx context.Context, host string) (*float64, float64, string, string) {
		pingPath, ping6Path := pingBinsOnce()
		if err := validateProbeHost(host); err != nil {
			return nil, 100, "error", err.Error()
		} else if pingPath == "" {
			return nil, 100, "error", "ping 命令不可用"
		}
		ctx, cancel := context.WithTimeout(ctx, icmpTimeout)
		defer cancel()
		output, err := newPingCommandForOS(ctx, runtime.GOOS, pingPath, ping6Path, host).CombinedOutput()
		lat, loss, st, parseErr := parsePingOutput(string(output))
		if err != nil {
			parseErr, loss, st = orDef(parseErr, err.Error()), pick(loss == 0 || lat == nil, 100.0, loss), pick(st == "ok", "error", st)
		}
		if errors.Is(ctx.Err(), context.DeadlineExceeded) && st != "ok" {
			st, loss, parseErr = "timeout", 100, pick(len(output) == 0 || parseErr == "", ctx.Err().Error(), parseErr)
		}
		return pick(loss >= 100 || st != "ok", (*float64)(nil), lat), loss, st, parseErr
	}
)

func pick[T any](cond bool, a, b T) T {
	if cond {
		return a
	}
	return b
}
func orDef[T comparable](v, def T) T    { return pick(v != *new(T), v, def) }
func posOr[T ~int | ~int64](v, def T) T { return pick(v > 0, v, def) }
func clonePtr[T any](p *T) *T {
	if p == nil {
		return nil
	}
	return new(*p)
}
func withLock(mu sync.Locker, fn func()) {
	mu.Lock()
	defer mu.Unlock()
	fn()
}
func newRuntimeConfig(cfg Config) *runtimeConfig {
	local := slices.Clone(cfg.NetTests)
	return &runtimeConfig{alias: cfg.NodeAlias, group: cfg.NodeGroup, tests: slices.Clone(local), localTests: local, interval: posOr(cfg.TestInterval, DefaultTestInterval), allowPrivateRem: cfg.AllowPrivateRemoteTests, diskCheckInterval: time.Duration(DefaultDiskCheckIntervalSec) * time.Second}
}
func (r *runtimeConfig) MarkLocalSeeded() { withLock(&r.mu, func() { r.localSeeded = true }) }
func (r *runtimeConfig) Update(remote RemoteConfig) {
	r.mu.Lock()
	defer r.mu.Unlock()
	syncVal := func(dst *string, set *bool, v string) {
		if v != "" {
			*dst, *set = v, true
		} else if *set || r.localSeeded {
			*dst = ""
		}
	}
	syncVal(&r.alias, &r.remoteAliasSet, remote.Alias)
	syncVal(&r.group, &r.remoteGroupSet, remote.Group)
	r.interval = pick(remote.TestIntervalSec > 0, time.Duration(remote.TestIntervalSec)*time.Second, r.interval)
	r.diskCheckInterval = time.Duration(pick(slices.Contains([]int{DailyDiskCheckIntervalSec, WeeklyDiskCheckIntervalSec, MonthlyDiskCheckIntervalSec}, remote.DiskCheckIntervalSec), remote.DiskCheckIntervalSec, DefaultDiskCheckIntervalSec)) * time.Second
	r.tests = slices.Clone(pick(len(remote.Tests) > 0, remote.Tests, r.localTests))
	if len(remote.Tests) > 0 && !r.allowPrivateRem {
		for i := range r.tests {
			r.tests[i].PublicOnly = true
		}
	}
}
func (r *runtimeConfig) Snapshot() (string, string, []metrics.NetworkTestConfig, time.Duration) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.alias, r.group, slices.Clone(r.tests), r.interval
}
func (r *runtimeConfig) DiskCheckInterval() time.Duration {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return posOr(r.diskCheckInterval, time.Duration(DefaultDiskCheckIntervalSec)*time.Second)
}
func Run(ctx context.Context, cfg Config) error {
	if cfg.ServerURL == "" {
		return errors.New("server url is required")
	}
	if root := strings.TrimSpace(cfg.HostRoot); root != "" {
		for _, kv := range [3][2]string{{"HOST_PROC", "proc"}, {"HOST_SYS", "sys"}, {"HOST_ETC", "etc"}} {
			if _, ok := os.LookupEnv(kv[0]); !ok && statOK(filepath.Join(root, kv[1]), true) {
				_ = os.Setenv(kv[0], filepath.Join(root, kv[1]))
			}
		}
	}
	runCtx, stopRun := context.WithCancel(ctx)
	defer stopRun()
	updater.SetStopHook(stopRun)
	defer updater.SetStopHook(nil)
	transport := newControlPlaneTransportWithOptions(cfg, &http.Client{Timeout: 10 * time.Second}, grpcTransportOptions{})
	defer transport.Close()
	runner := newAgentRunner(cfg, transport, metrics.NewCollector(cfg.NodeID, cfg.NodeName, cfg.HostRoot, cfg.NetIfaces))
	syncCfg := func() { runRecovered("配置同步", func() { runner.syncRemoteConfig(runCtx) }) }
	collect := func() { runRecovered("采集上报", func() { runner.collectAndReport(runCtx) }) }
	runRecovered("清理容器更新备份", cleanupDockerBackup)
	runRecovered("节点注册", func() { runner.bootstrapToken(runCtx) })
	syncCfg()
	collect()
	ticker, cfgTicker := time.NewTicker(posOr(cfg.Interval, time.Second)), time.NewTicker(30*time.Second)
	defer ticker.Stop()
	defer cfgTicker.Stop()
	for {
		select {
		case <-runCtx.Done():
			waitWG(&runner.probeWG, 5*time.Second)
			waitWG(&runner.diskWG, 5*time.Second)
			waitWG(&runner.updateWG, agentShutdownWait)
			if ctx.Err() == nil {
				return nil
			}
			return ctx.Err()
		case <-ticker.C:
			collect()
		case <-cfgTicker.C:
			syncCfg()
		}
	}
}
func statOK(p string, wantDir bool) bool {
	info, err := os.Stat(p)
	return err == nil && (!wantDir || info.IsDir())
}
func waitWG(wg *sync.WaitGroup, d time.Duration) {
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(d):
	}
}
func runRecovered(label string, fn func()) {
	defer func() {
		if rec := recover(); rec != nil {
			log.Printf("%s panic 已恢复: %v\n%s", label, rec, debug.Stack())
		}
	}()
	fn()
}
func newAgentRunner(cfg Config, transport agentControlPlane, collector *metrics.Collector) *agentRunner {
	tok := orDef(strings.TrimSpace(os.Getenv(runtimeAgentTokenEnv)), strings.TrimSpace(cfg.AgentToken))
	r := &agentRunner{cfg: cfg, transport: transport, collector: collector, runtimeCfg: newRuntimeConfig(cfg), testCache: make(map[string]cachedTest), agentToken: tok, agentTokenDurable: strings.TrimSpace(cfg.TokenFile) == "" && tok != "", deployMode: string(updater.DetectDeployMode()), dockerManagedUpdate: canDockerManagedUpdate(), updateCapable: remoteUpdateCapableForConfig(cfg), errState: make(map[string]errLog)}
	if collector != nil {
		r.collectDiskDetails = collector.CollectDiskDetails
	}
	return r
}
func (r *agentRunner) logControlPlaneError(source, errKey string, err error) {
	r.errMu.Lock()
	defer r.errMu.Unlock()
	if st := r.errState[source]; err == nil {
		if st.key != "" {
			log.Printf("%s已恢复", source)
		}
		delete(r.errState, source)
	} else if now := time.Now(); st.key != errKey || !now.Before(st.at.Add(repeatedErrorLogInterval)) {
		log.Printf("%s: %v", source, err)
		r.errState[source] = errLog{errKey, now}
	}
}
func (r *agentRunner) suppressWindowLocked() time.Duration {
	return pick(!r.updFailed, remoteUpdateDuplicateSuppressWindow, min(remoteUpdateDuplicateSuppressWindow<<min(max(r.updFails-1, 0), 5), remoteUpdateFailureMaxBackoff))
}
func (r *agentRunner) bootstrapToken(ctx context.Context) {
	if err := r.restorePersistedAgentToken(); err != nil {
		log.Printf("读取 Agent 凭据文件失败: %v", err)
	}
	if strings.TrimSpace(os.Getenv(runtimeAgentTokenEnv)) != "" {
		return
	}
	if b := strings.TrimSpace(r.cfg.AgentToken); b != "" && r.agentToken == b {
		r.registerAgentToken(ctx, "节点注册")
	}
}
func (r *agentRunner) syncRemoteConfig(ctx context.Context) {
	if remote, err := callWithTokenRefresh(r, ctx, func(c context.Context) (RemoteConfig, error) {
		return r.transport.FetchConfig(c, r.cfg.NodeID, r.agentToken)
	}); err != nil {
		r.configSyncNeeded = true
		r.logControlPlaneError("拉取远程配置失败", err.Error(), err)
	} else {
		r.configSyncNeeded, r.nextConfigSyncRetry = false, time.Time{}
		r.logControlPlaneError("拉取远程配置失败", "", nil)
		r.applyRemoteConfig(ctx, remote)
	}
}
func callWithTokenRefresh[T any](r *agentRunner, ctx context.Context, call func(context.Context) (T, error)) (T, error) {
	res, err := call(ctx)
	if err == nil || !hasStatusErr(err, codes.Unauthenticated, http.StatusUnauthorized) || !r.registerAgentToken(ctx, "Agent Token 失效后重新注册") {
		return res, err
	}
	r.staticAcked = false
	r.markDiskDetailsDirtyIfPresent()
	return call(ctx)
}
func (r *agentRunner) registerAgentToken(ctx context.Context, label string) bool {
	bootstrap := strings.TrimSpace(r.cfg.AgentToken)
	if bootstrap == "" || (!r.nextRegisterAttempt.IsZero() && time.Now().Before(r.nextRegisterAttempt)) {
		return false
	} else if issued, err := r.transport.RegisterNodeToken(ctx, r.cfg.NodeID, bootstrap); err == nil && strings.TrimSpace(issued) != "" {
		r.nextRegisterAttempt, r.registerBackoff = time.Time{}, 0
		if pErr := r.updateAgentToken(issued); pErr != nil {
			log.Printf("持久化 Agent 专属凭据失败: %v", pErr)
		}
		return true
	} else {
		delay := pick(err != nil && !hasStatusErr(err, codes.Unauthenticated, http.StatusUnauthorized) && !hasStatusErr(err, codes.ResourceExhausted, http.StatusTooManyRequests), pick(r.registerBackoff <= 0, agentTokenRegisterMinRetryInterval, min(r.registerBackoff*2, agentTokenRegisterRetryInterval)), agentTokenRegisterRetryInterval)
		r.registerBackoff, r.nextRegisterAttempt = delay, time.Now().Add(delay)
		if err != nil && !(strings.TrimSpace(r.cfg.TokenFile) == "" && strings.TrimSpace(label) == "节点注册" && hasStatusErr(err, codes.Unauthenticated, http.StatusUnauthorized)) {
			log.Printf("%s失败，继续尝试使用当前 Agent Token: %v", orDef(strings.TrimSpace(label), "节点注册"), err)
		}
		return false
	}
}
func (r *agentRunner) applyRemoteConfig(ctx context.Context, remote RemoteConfig) {
	r.runtimeCfg.Update(remote)
	if err := r.updateAgentToken(orDef(strings.TrimSpace(remote.AgentToken), r.agentToken)); err != nil {
		log.Printf("持久化 Agent 专属凭据失败: %v", err)
	}
	now := remoteUpdateNow()
	if remote.Update == nil {
		withLock(&r.updMu, func() {
			r.updReportID, r.updState, r.updVer = "", "", ""
			if r.updAppliedAt.IsZero() || !now.Before(r.updAppliedAt.Add(r.suppressWindowLocked())) {
				r.updSig, r.updAppliedAt, r.updFails, r.updFailed = "", time.Time{}, 0, false
			}
		})
		return
	} else if !r.agentTokenDurable {
		msg := fmt.Sprintf("Agent 专属凭据尚未可靠写入 %s，无法执行远程更新", strings.TrimSpace(r.cfg.TokenFile))
		r.logControlPlaneError("拒绝执行远程更新", "token-not-durable", errors.New(msg))
		reportCtx, cancel := context.WithTimeout(ctx, updateReportTimeout)
		defer cancel()
		_ = r.reportUpdateWithToken(reportCtx, r.agentToken, remote.Update.ID, "failed", strings.TrimSpace(remote.Update.Version), msg)
		return
	}
	r.logControlPlaneError("拒绝执行远程更新", "", nil)
	u := *remote.Update
	sig := fmt.Sprintf("%s\x00%s\x00%s\x00%s\x00%d", strings.TrimSpace(u.ID), strings.TrimSpace(u.Version), strings.TrimSpace(u.DownloadURL), strings.TrimSpace(u.ChecksumURL), u.RequestedAt)
	r.updMu.Lock()
	if r.updRunning || (sig != "" && sig == r.updSig && !r.updAppliedAt.IsZero() && now.Before(r.updAppliedAt.Add(r.suppressWindowLocked()))) {
		r.updMu.Unlock()
		return
	}
	if sig != r.updSig {
		r.updState, r.updVer, r.updReportID, r.updFails, r.updFailed = "", "", "", 0, false
	}
	r.updRunning = true
	r.updMu.Unlock()
	reportToken := r.agentToken
	r.updateWG.Go(func() {
		failed := false
		prevRT, hadRT := os.LookupEnv(runtimeAgentTokenEnv)
		if reportToken != "" {
			_ = os.Setenv(runtimeAgentTokenEnv, reportToken)
		}
		defer func() {
			if rec := recover(); rec != nil {
				failed = true
				log.Printf("执行远程更新 panic 已恢复: %v", rec)
			}
			if failed {
				if hadRT {
					_ = os.Setenv(runtimeAgentTokenEnv, prevRT)
				} else {
					_ = os.Unsetenv(runtimeAgentTokenEnv)
				}
			}
			withLock(&r.updMu, func() {
				r.updSig, r.updAppliedAt, r.updRunning, r.updFailed, r.updFails = sig, remoteUpdateNow(), false, failed, pick(failed, r.updFails+1, 0)
			})
		}()
		if err := maybeApplyRemoteUpdate(ctx, func(c context.Context, id, state, ver, msg string) error {
			failed = failed || state == "failed"
			return r.reportUpdateWithToken(c, reportToken, id, state, ver, msg)
		}, r.cfg, &u); err != nil {
			failed = true
			log.Printf("执行远程更新失败: %v", err)
		}
	})
}
func (r *agentRunner) reportUpdateWithToken(ctx context.Context, token, updateID, state, ver, msg string) error {
	id, terminal, dup := strings.TrimSpace(updateID), isTerminalUpdateState(state), false
	if terminal {
		withLock(&r.updMu, func() { dup = id == r.updReportID && state == r.updState && ver == r.updVer })
	}
	if dup {
		return nil
	} else if err := r.transport.ReportUpdate(ctx, r.cfg.NodeID, token, id, state, ver, msg); err != nil {
		return err
	} else if terminal {
		withLock(&r.updMu, func() { r.updReportID, r.updState, r.updVer = id, state, ver })
	}
	return nil
}
func (r *agentRunner) collectAndReport(ctx context.Context) {
	if !r.staticAcked {
		r.collector.ForceStaticRefresh()
	}
	sample := r.collector.Collect()
	sample.NodeID, sample.NodeName, sample.AgentVersion = orDef(sample.NodeID, sample.Hostname), orDef(sample.NodeName, sample.Hostname), orDef(r.cfg.AgentVersion, sample.AgentVersion)
	sample.DeployMode, sample.DockerManagedUpdate, sample.AgentUpdateDisabled, sample.AgentRemoteUpdate = r.deployMode, r.dockerManagedUpdate, r.cfg.DisableUpdate, r.updateCapable
	alias, group, tests, interval := r.runtimeCfg.Snapshot()
	sample.NodeAlias, sample.NodeGroup = orDef(alias, sample.NodeAlias), orDef(group, sample.NodeGroup)
	r.triggerProbeSweepIfNeeded(ctx, tests, interval)
	r.probeMu.Lock()
	probeSeq, hasProbe := r.probeSeq, r.probeDirty
	if hasProbe {
		sample.NetworkTestsChanged, sample.NetworkTests = true, slices.Clone(r.probeSnapshot)
		for i := range sample.NetworkTests {
			sample.NetworkTests[i].LatencyMs = clonePtr(sample.NetworkTests[i].LatencyMs)
		}
	}
	r.probeMu.Unlock()
	r.triggerDiskDetailsSweepIfNeeded(ctx, r.runtimeCfg.DiskCheckInterval())
	r.syncMountedRemoteDiskDetails()
	diskSnap, diskAt, diskSeq, hasDisk := r.peekPendingDiskDetails()
	if hasDisk {
		sample.DiskDetailsCollected, sample.DiskDetails, sample.DiskDetailsUpdatedAt = true, diskSnap, diskAt
	}
	refreshConfig, err := callWithTokenRefresh(r, ctx, func(c context.Context) (bool, error) { return r.transport.ReportStats(c, sample, r.agentToken) })
	if err != nil {
		r.logControlPlaneError("上报失败", err.Error(), err)
		return
	}
	if refreshConfig {
		r.syncRemoteConfig(ctx)
	} else if r.configSyncNeeded && (r.nextConfigSyncRetry.IsZero() || !time.Now().Before(r.nextConfigSyncRetry)) {
		r.nextConfigSyncRetry = time.Now().Add(agentConfigRecoveryRetryCooldown)
		r.syncRemoteConfig(ctx)
	}
	r.runtimeCfg.MarkLocalSeeded()
	r.staticAcked = r.staticAcked || sample.StaticInfo
	if hasProbe {
		withLock(&r.probeMu, func() { r.probeDirty = r.probeDirty && r.probeSeq != probeSeq })
	}
	if hasDisk {
		withLock(&r.diskDetailsMu, func() { r.diskDetailsDirty = r.diskDetailsDirty && r.diskDetailsSeq != diskSeq })
	}
	r.logControlPlaneError("上报失败", "", nil)
}
func (r *agentRunner) triggerProbeSweepIfNeeded(ctx context.Context, tests []metrics.NetworkTestConfig, interval time.Duration) {
	sig, now := networkTestConfigSignature(tests), time.Now()
	r.probeMu.Lock()
	cfgChanged := sig != r.probeLastConfigSig
	if r.probeRunning || (!cfgChanged && (len(tests) == 0 || (interval == r.probeLastInterval && !r.probeNextDue.IsZero() && now.Before(r.probeNextDue)))) {
		r.probeMu.Unlock()
		return
	}
	r.probeRunning = true
	tc := slices.Clone(tests)
	r.probeWG.Go(func() {
		snap, changed, nextDue := []metrics.NetworkTestResult(nil), false, time.Time{}
		runRecovered("网络探测", func() { snap, changed, nextDue = runNetworkTestsWithCache(ctx, tc, interval, r.testCache, cfgChanged) })
		withLock(&r.probeMu, func() {
			r.probeRunning, r.probeLastConfigSig, r.probeLastInterval, r.probeNextDue = false, sig, interval, nextDue
			if cfgChanged || changed {
				r.probeSnapshot, r.probeDirty, r.probeSeq = snap, true, r.probeSeq+1
			}
		})
	})
	r.probeMu.Unlock()
}
func (r *agentRunner) triggerDiskDetailsSweepIfNeeded(ctx context.Context, interval time.Duration) {
	if r.collectDiskDetails == nil {
		return
	}
	interval = posOr(interval, time.Duration(DefaultDiskCheckIntervalSec)*time.Second)
	r.diskDetailsMu.Lock()
	if r.diskDetailsRunning || (!r.diskDetailsLastAt.IsZero() && time.Now().Before(r.diskDetailsLastAt.Add(interval))) {
		r.diskDetailsMu.Unlock()
		return
	}
	r.diskDetailsRunning = true
	r.diskWG.Go(func() {
		var devices []metrics.DiskDevice
		runRecovered("硬盘详情采集", func() { devices, _ = r.collectDiskDetails(ctx) })
		withLock(&r.diskDetailsMu, func() {
			r.diskDetailsRunning = false
			if ctx == nil || ctx.Err() == nil {
				if now := time.Now(); len(devices) == 0 {
					r.diskDetailsLastAt = now.Add(-interval + 60*time.Second)
				} else {
					r.diskDetailsLastAt, r.diskDetailsSnapshot, r.diskDetailsUpdatedAt, r.diskDetailsDirty, r.diskDetailsSeq = now, cloneDiskDevices(devices), now.Unix(), true, r.diskDetailsSeq+1
				}
			}
		})
	})
	r.diskDetailsMu.Unlock()
}
func (r *agentRunner) peekPendingDiskDetails() ([]metrics.DiskDevice, int64, uint64, bool) {
	r.diskDetailsMu.Lock()
	defer r.diskDetailsMu.Unlock()
	if !r.diskDetailsDirty {
		return nil, 0, 0, false
	}
	return cloneDiskDevices(r.diskDetailsSnapshot), r.diskDetailsUpdatedAt, r.diskDetailsSeq, true
}
func (r *agentRunner) markDiskDetailsDirtyIfPresent() {
	r.diskDetailsMu.Lock()
	if len(r.diskDetailsSnapshot) > 0 {
		r.diskDetailsDirty, r.diskDetailsSeq = true, r.diskDetailsSeq+1
	}
	r.diskDetailsMu.Unlock()
}
func (r *agentRunner) syncMountedRemoteDiskDetails() {
	if r.collector == nil {
		return
	}
	r.diskDetailsMu.Lock()
	defer r.diskDetailsMu.Unlock()
	if !r.diskDetailsRunning && r.collector.HasCollectedDiskDetails() {
		if mounted, ok := r.collector.MountedRemoteDiskDevices(); ok {
			if merged, changed := reconcileDiskDetailsWithRemoteMounts(r.diskDetailsSnapshot, mounted); changed {
				r.diskDetailsSnapshot, r.diskDetailsUpdatedAt, r.diskDetailsDirty, r.diskDetailsSeq = cloneDiskDevices(merged), time.Now().Unix(), true, r.diskDetailsSeq+1
			}
		}
	}
}
func reconcileDiskDetailsWithRemoteMounts(snapshot, mounted []metrics.DiskDevice) ([]metrics.DiskDevice, bool) {
	norm := func(s string) string { return strings.ToLower(strings.TrimSpace(s)) }
	sig := func(devs []metrics.DiskDevice) string {
		var items []string
		for _, d := range devs {
			if metrics.IsMountedRemoteDiskType(d.Type) {
				items = append(items, fmt.Sprintf("%s|%s|%s|%d|%d", norm(d.Name), strings.TrimSpace(d.Model), norm(d.Type), d.Total, int(math.Round(d.UsedPercent))))
			}
		}
		slices.Sort(items)
		return strings.Join(items, "\n")
	}
	if (len(snapshot) == 0 && len(mounted) == 0) || sig(snapshot) == sig(mounted) {
		return snapshot, false
	}
	merged, phys := make([]metrics.DiskDevice, 0, len(snapshot)+len(mounted)), make(map[string]bool, len(snapshot))
	for _, d := range snapshot {
		if !metrics.IsMountedRemoteDiskType(d.Type) {
			merged, phys[norm(d.Name)] = append(merged, d), true
		}
	}
	for _, d := range mounted {
		if k := norm(d.Name); metrics.IsMountedRemoteDiskType(d.Type) && (k == "" || !phys[k]) {
			merged = append(merged, d)
		}
	}
	if len(merged) == 0 {
		return nil, true
	}
	metrics.SortDiskDevices(merged)
	return merged, true
}
func cloneDiskDevices(src []metrics.DiskDevice) []metrics.DiskDevice {
	copied := slices.Clone(src)
	for i := range copied {
		copied[i].PowerOnHours, copied[i].ReadBytes, copied[i].WriteBytes = clonePtr(copied[i].PowerOnHours), clonePtr(copied[i].ReadBytes), clonePtr(copied[i].WriteBytes)
	}
	return copied
}
func hasStatusErr(err error, grpcCode codes.Code, httpCode int) bool {
	var apiErr *agentAPIStatusError
	return err != nil && (status.Code(err) == grpcCode || (errors.As(err, &apiErr) && apiErr.statusCode == httpCode))
}
func unsupportedUpdateMsg() string {
	return orDef(strings.TrimSpace(updater.DefaultAgentUnsupportedUpdateMessage()), "当前平台暂不支持 Agent 自更新")
}
func maybeApplyRemoteUpdate(ctx context.Context, report updateReporter, cfg Config, update *RemoteUpdateInstruction) error {
	if update == nil || strings.TrimSpace(update.Version) == "" {
		return nil
	}
	target, current := strings.TrimSpace(update.Version), orDef(strings.TrimSpace(cfg.AgentVersion), "unknown")
	log.Printf("收到远程更新指令: 当前版本=%s，目标版本=%s", current, target)
	switch {
	case updater.VersionsEqual(current, target):
		return reportUpdateState(report, update, "succeeded", target, "Agent 已运行目标版本")
	case !updater.HasVersionUpdate(current, target):
		return reportUpdateState(report, update, "failed", target, "拒绝非升级版本或无法验证的目标版本")
	case cfg.DisableUpdate:
		return reportUpdateState(report, update, "failed", target, "当前 Agent 已禁用远程更新")
	case canSelfUpdate() && ((strings.TrimSpace(update.DownloadURL) != "" && strings.TrimSpace(update.ChecksumURL) != "") || !canDockerManagedUpdate()):
		return applyBinarySelfUpdate(ctx, report, update, current, target)
	case canDockerManagedUpdate():
		return applyDockerManagedUpdate(ctx, report, cfg, update, current, target)
	default:
		return reportUpdateState(report, update, "failed", target, unsupportedUpdateMsg())
	}
}
func runUpdateStep(report updateReporter, update *RemoteUpdateInstruction, target, updatingMsg, restartingMsg string, step func() error) error {
	if err := reportUpdateState(report, update, "updating", target, updatingMsg); err != nil {
		return err
	} else if err := step(); err != nil {
		if rErr := reportUpdateState(report, update, "failed", target, err.Error()); rErr != nil {
			return fmt.Errorf("%v；上报失败状态时又出错: %w", err, rErr)
		}
		return err
	} else if err := reportUpdateState(report, update, "restarting", target, restartingMsg); err != nil {
		log.Printf("上报 Agent 重启状态失败: %v", err)
	}
	return nil
}
func applyDockerManagedUpdate(ctx context.Context, report updateReporter, cfg Config, update *RemoteUpdateInstruction, current, target string) error {
	wrapDocker := func(step string, err error) error {
		wrapped := fmt.Errorf("%s%s: %w", step, pick(errors.Is(err, context.DeadlineExceeded), "超时，"+pick(strings.Contains(step, "helper"), "请检查镜像拉取、helper 日志与 Docker 重建权限", "请检查容器内访问 docker.sock 与 Docker 守护进程响应"), pick(errors.Is(err, context.Canceled), "被取消", "失败")), err)
		log.Printf("%v", wrapped)
		return wrapped
	}
	initCtx, cancelInit := context.WithTimeout(ctx, dockerManagedInitTimeout)
	du, err := newDockerManagedUpdater(initCtx)
	cancelInit()
	if err != nil {
		return reportUpdateState(report, update, "failed", target, wrapDocker("初始化 Docker updater", err).Error())
	}
	defer func() { _ = du.Close() }()
	if targetImage, err := updater.ResolveDockerTargetImage(du.CurrentImage(), target); err != nil {
		return reportUpdateState(report, update, "failed", target, wrapDocker("解析 Docker 目标镜像", err).Error())
	} else {
		log.Printf("开始执行 Docker 托管更新: 当前版本=%s，目标版本=%s", current, target)
		return runUpdateStep(report, update, target, "正在拉取新镜像并准备重建 Agent 容器", "Docker 更新任务已启动，Agent 容器即将重建", func() error {
			launchCtx, cancel := context.WithTimeout(context.Background(), dockerManagedLaunchTimeout)
			defer cancel()
			if err := du.LaunchSelfContainerUpdate(launchCtx, targetImage, cfg.NodeID); err != nil {
				return wrapDocker("执行 Docker 更新 helper", err)
			}
			return nil
		})
	}
}
func applyBinarySelfUpdate(ctx context.Context, report updateReporter, update *RemoteUpdateInstruction, current, target string) error {
	if !canSelfUpdate() {
		return reportUpdateState(report, update, "failed", target, unsupportedUpdateMsg())
	} else if err := runUpdateStep(report, update, target, "正在下载并替换 Agent 二进制", "更新包已写入，Agent 正在重启", func() error {
		return applyBinaryReleaseAsset(ctx, current, target, update.DownloadURL, update.ChecksumURL)
	}); err != nil {
		return err
	} else if err := restartSelf(); err != nil {
		if rErr := restoreExecutableBackup(); rErr != nil {
			log.Printf("Agent 重启失败后恢复二进制备份失败: %v", rErr)
		}
		_ = reportUpdateState(report, update, "failed", target, err.Error())
		return err
	}
	return nil
}
func reportUpdateState(report updateReporter, update *RemoteUpdateInstruction, state, version, message string) error {
	if report == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), updateReportTimeout)
	defer cancel()
	if update != nil {
		return report(ctx, strings.TrimSpace(update.ID), state, version, message)
	}
	return report(ctx, "", state, version, message)
}
func isTerminalUpdateState(state string) bool { return state == "succeeded" || state == "failed" }

type grpcTransportOptions struct{ fallbackBackoff, dialTimeout, callTimeout time.Duration }
type agentAPIStatusError struct {
	statusCode         int
	operation, message string
}
type agentControlPlane interface {
	RegisterNodeToken(context.Context, string, string) (string, error)
	FetchConfig(context.Context, string, string) (RemoteConfig, error)
	ReportStats(context.Context, metrics.NodeStats, string) (bool, error)
	ReportUpdate(context.Context, string, string, string, string, string, string) error
	Close() error
}
type controlPlaneTransport struct {
	httpClient                *http.Client
	baseURL, target, lastMode string
	capabilities              []string
	opts                      grpcTransportOptions
	secure                    bool
	mu                        sync.Mutex
	conn                      *grpc.ClientConn
	client                    agentrpc.AgentServiceClient
	dialErr                   error
	codecState                uint8
	grpcBackoffUntil          time.Time
	grpcBackoffDuration       time.Duration
	grpcEpoch                 uint64
}

func (e *agentAPIStatusError) Error() string {
	if e == nil {
		return ""
	}
	st, op, msg := fmt.Sprintf("status %d", e.statusCode), strings.TrimSpace(e.operation), strings.TrimSpace(e.message)
	prefix := pick(op != "", op+" "+st, st)
	return pick(msg == "" || msg == st, prefix, prefix+": "+msg)
}
func remoteUpdateCapableForConfig(cfg Config) bool {
	return !cfg.DisableUpdate && canCurrentDeployUpdate()
}
func agentCapabilitiesForConfig(cfg Config) []string {
	return pick(remoteUpdateCapableForConfig(cfg), []string{agentrpc.AgentCapabilityDedicatedToken, agentrpc.AgentCapabilityRemoteUpdate}, []string{agentrpc.AgentCapabilityDedicatedToken})
}
func doAgentHTTP(ctx context.Context, client *http.Client, method, endpoint, nodeID, token string, caps []string, payload any, op string, out any) error {
	if client == nil {
		return errors.New("http client required")
	}
	if nodeID != "" {
		endpoint += pick(strings.Contains(endpoint, "?"), "&", "?") + "node_id=" + url.QueryEscape(nodeID)
	}
	var body io.Reader
	if payload != nil {
		if raw, err := json.Marshal(payload); err != nil {
			return err
		} else {
			body = bytes.NewReader(raw)
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, body)
	if err != nil {
		return err
	}
	for _, h := range [3][2]string{{"Content-Type", pick(payload != nil, "application/json", "")}, {"X-AGENT-TOKEN", token}, {agentrpc.AgentCapabilitiesHeader, strings.Join(caps, ",")}} {
		if h[1] != "" {
			req.Header.Set(h[0], h[1])
		}
	}
	rc := *client
	rc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := rc.Do(req)
	if err != nil {
		return err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxAgentAPIErrorBodyBytes))
		_ = resp.Body.Close()
	}()
	if resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxAgentAPIErrorBodyBytes))
		var p struct{ Error string }
		_ = json.Unmarshal(raw, &p)
		return &agentAPIStatusError{resp.StatusCode, strings.TrimSpace(op), orDef(strings.TrimSpace(p.Error), orDef(strings.TrimSpace(string(raw)), fmt.Sprintf("status %d", resp.StatusCode)))}
	} else if out != nil {
		dec := json.NewDecoder(resp.Body)
		if err := dec.Decode(out); err != nil {
			return err
		} else if err := dec.Decode(&struct{}{}); err != io.EOF {
			return orDef(err, errors.New(op+" response has trailing data"))
		}
	}
	return nil
}
func newControlPlaneTransportWithOptions(cfg Config, client *http.Client, opts grpcTransportOptions) agentControlPlane {
	opts = grpcTransportOptions{posOr(opts.fallbackBackoff, defaultGRPCFallbackBackoff), posOr(opts.dialTimeout, defaultGRPCDialTimeout), posOr(opts.callTimeout, defaultGRPCCallTimeout)}
	baseURL := strings.TrimRight(strings.TrimSpace(cfg.ServerURL), "/")
	target, secure, err := parseGRPCTarget(baseURL)
	return &controlPlaneTransport{httpClient: client, baseURL: baseURL, target: pick(err == nil, target, ""), secure: err == nil && secure, capabilities: agentCapabilitiesForConfig(cfg), opts: opts}
}
func parseGRPCTarget(serverURL string) (string, bool, error) {
	if t := strings.TrimSpace(serverURL); t == "" || !strings.Contains(t, "://") {
		return t, false, nil
	} else if parsed, err := url.Parse(t); err != nil || (parsed.Path != "" && parsed.Path != "/") {
		return "", false, err
	} else if target := strings.TrimSpace(parsed.Host); target == "" {
		return "", false, errors.New("grpc target missing host")
	} else {
		if parsed.Port() == "" {
			if p := pick(strings.EqualFold(parsed.Scheme, "https"), "443", pick(strings.EqualFold(parsed.Scheme, "http"), "80", "")); p != "" {
				target = net.JoinHostPort(parsed.Hostname(), p)
			}
		}
		return target, strings.EqualFold(parsed.Scheme, "https"), nil
	}
}
func (t *controlPlaneTransport) RegisterNodeToken(ctx context.Context, nodeID, bootstrapToken string) (string, error) {
	if nodeID, bootstrapToken = strings.TrimSpace(nodeID), strings.TrimSpace(bootstrapToken); nodeID == "" || bootstrapToken == "" {
		return "", errors.New(pick(nodeID == "", "node id required", "bootstrap token required"))
	}
	return callControlPlane(t, ctx, func(c context.Context, cli agentrpc.AgentServiceClient, opt grpc.CallOption) (string, error) {
		if resp, err := cli.Register(c, &agentrpc.RegisterRequest{NodeID: nodeID, BootstrapToken: bootstrapToken}, opt); err != nil || resp == nil {
			return "", err
		} else {
			return strings.TrimSpace(resp.AgentToken), nil
		}
	}, func(c context.Context) (string, error) {
		var p RemoteConfig
		if err := doAgentHTTP(c, t.httpClient, http.MethodPost, t.baseURL+"/api/v1/agent/register", nodeID, bootstrapToken, nil, nil, "register", &p); err != nil {
			return "", err
		}
		tok := strings.TrimSpace(p.AgentToken)
		return tok, pick(tok == "", errors.New("register response missing agent token"), error(nil))
	})
}
func (t *controlPlaneTransport) FetchConfig(ctx context.Context, nodeID, token string) (RemoteConfig, error) {
	return callControlPlane(t, ctx, func(c context.Context, cli agentrpc.AgentServiceClient, opt grpc.CallOption) (RemoteConfig, error) {
		if resp, err := cli.GetConfig(c, &agentrpc.ConfigRequest{NodeID: nodeID, AgentToken: token, Capabilities: slices.Clone(t.capabilities)}, opt); err != nil {
			return RemoteConfig{}, err
		} else {
			return RemoteConfig{Alias: resp.Alias, Group: resp.Group, AgentToken: resp.AgentToken, Tests: resp.Tests, TestIntervalSec: resp.TestIntervalSec, DiskCheckIntervalSec: resp.DiskCheckIntervalSec, Update: (*RemoteUpdateInstruction)(resp.Update)}, nil
		}
	}, func(c context.Context) (RemoteConfig, error) {
		var cfg RemoteConfig
		if nodeID == "" {
			return cfg, errors.New("node id required")
		}
		return cfg, doAgentHTTP(c, t.httpClient, http.MethodGet, t.baseURL+"/api/v1/agent/config", nodeID, token, t.capabilities, nil, "config", &cfg)
	})
}
func (t *controlPlaneTransport) ReportStats(ctx context.Context, stats metrics.NodeStats, token string) (bool, error) {
	return callControlPlane(t, ctx, func(c context.Context, cli agentrpc.AgentServiceClient, opt grpc.CallOption) (bool, error) {
		resp, err := cli.ReportStats(c, &agentrpc.ReportStatsRequest{AgentToken: token, Stats: stats}, opt)
		return err == nil && resp != nil && resp.RefreshConfig, err
	}, func(c context.Context) (bool, error) {
		var res struct {
			RefreshConfig bool `json:"refresh_config"`
		}
		return res.RefreshConfig, doAgentHTTP(c, t.httpClient, http.MethodPost, t.baseURL+"/api/v1/ingest", "", token, nil, stats, "ingest", &res)
	})
}
func (t *controlPlaneTransport) ReportUpdate(ctx context.Context, nodeID, token, updateID, state, version, message string) error {
	_, err := callControlPlane(t, ctx, func(c context.Context, cli agentrpc.AgentServiceClient, opt grpc.CallOption) (struct{}, error) {
		_, err := cli.ReportUpdate(c, &agentrpc.ReportUpdateRequest{NodeID: nodeID, AgentToken: token, UpdateID: updateID, State: state, Version: version, Message: message}, opt)
		return struct{}{}, err
	}, func(c context.Context) (struct{}, error) {
		return struct{}{}, doAgentHTTP(c, t.httpClient, http.MethodPost, t.baseURL+"/api/v1/agent/update/report", "", token, nil, map[string]string{"node_id": nodeID, "update_id": updateID, "state": state, "version": version, "message": message}, "update report", nil)
	})
	return err
}
func (t *controlPlaneTransport) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.closeGRPCLocked()
}
func (t *controlPlaneTransport) closeGRPCLocked() error {
	var err error
	if t.conn != nil {
		err, t.conn, t.client = t.conn.Close(), nil, nil
	}
	t.dialErr, t.codecState = nil, grpcCodecProbing
	return err
}
func (t *controlPlaneTransport) prepareGRPC(ctx context.Context) (agentrpc.AgentServiceClient, context.Context, context.CancelFunc, uint8, uint64, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.target == "" || !time.Now().After(t.grpcBackoffUntil) {
		return nil, nil, nil, 0, 0, nil
	}
	epoch := t.grpcEpoch
	if t.client == nil {
		if t.dialErr != nil {
			return nil, nil, nil, 0, epoch, status.Errorf(codes.Unavailable, "grpc dial failed: %v", t.dialErr)
		}
		dialCtx, cancel := context.WithTimeout(ctx, t.opts.dialTimeout)
		defer cancel()
		creds := pick[credentials.TransportCredentials](t.secure, credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS12}), insecure.NewCredentials())
		if conn, err := grpc.DialContext(dialCtx, t.target, grpc.WithKeepaliveParams(keepalive.ClientParameters{Time: 20 * time.Second, Timeout: 10 * time.Second, PermitWithoutStream: true}), grpc.WithConnectParams(grpc.ConnectParams{Backoff: backoff.Config{BaseDelay: time.Second, Multiplier: 1.6, Jitter: 0.2, MaxDelay: 10 * time.Second}, MinConnectTimeout: t.opts.dialTimeout}), grpc.WithTransportCredentials(creds)); err != nil {
			t.dialErr = err
			return nil, nil, nil, 0, epoch, status.Errorf(codes.Unavailable, "grpc dial failed: %v", err)
		} else {
			t.conn, t.client = conn, agentrpc.NewAgentServiceClient(conn)
		}
	}
	if st := t.conn.GetState(); st == connectivity.Shutdown {
		_ = t.closeGRPCLocked()
		return nil, nil, nil, 0, epoch, status.Error(codes.Unavailable, "grpc transport shutdown")
	} else if st == connectivity.Idle {
		t.conn.Connect()
	}
	callCtx, cancel := context.WithTimeout(ctx, t.opts.callTimeout)
	return t.client, callCtx, cancel, t.codecState, epoch, nil
}
func callControlPlane[T any](t *controlPlaneTransport, ctx context.Context, grpcFn func(context.Context, agentrpc.AgentServiceClient, grpc.CallOption) (T, error), httpFn func(context.Context) (T, error)) (T, error) {
	callHTTP := func() (T, error) {
		res, err := httpFn(ctx)
		if err == nil {
			withLock(&t.mu, func() { t.lastMode = "http" })
		}
		return res, err
	}
	cli, callCtx, cancel, cs, epoch, err := t.prepareGRPC(ctx)
	if cli == nil && err == nil {
		return callHTTP()
	}
	var res T
	if err == nil {
		if res, err = grpcFn(callCtx, cli, grpc.CallContentSubtype(pick(cs == grpcCodecGob, agentrpc.GobCodecName, agentrpc.BinCodecName))); err == nil && cs == grpcCodecProbing {
			withLock(&t.mu, func() { t.codecState = pick(t.codecState == grpcCodecProbing, grpcCodecBin, t.codecState) })
		} else if err != nil && cs == grpcCodecProbing && (ctx == nil || ctx.Err() == nil) && slices.Contains([]codes.Code{codes.Unimplemented, codes.Internal}, status.Code(err)) {
			withLock(&t.mu, func() { t.codecState = grpcCodecGob })
			res, err = grpcFn(callCtx, cli, grpc.CallContentSubtype(agentrpc.GobCodecName))
		}
		cancel()
	}
	if err == nil {
		withLock(&t.mu, func() {
			if t.lastMode == "http" {
				log.Printf("gRPC 控制链路已恢复")
			}
			t.grpcBackoffDuration, t.grpcBackoffUntil, t.lastMode = 0, time.Time{}, "grpc"
		})
		return res, nil
	} else if (ctx != nil && ctx.Err() != nil) || !shouldFallbackToHTTP(err) {
		return *new(T), err
	}
	t.mu.Lock()
	if t.grpcEpoch == epoch {
		next, state := min(pick(t.grpcBackoffDuration > 0, t.grpcBackoffDuration*2, t.opts.fallbackBackoff), maxGRPCFallbackBackoff), "not_initialized"
		if t.conn != nil {
			state = t.conn.GetState().String()
		}
		t.grpcBackoffDuration, t.grpcBackoffUntil, t.grpcEpoch, t.lastMode = next, time.Now().Add(next), t.grpcEpoch+1, "http"
		_ = t.closeGRPCLocked()
		log.Printf("gRPC 控制链路不可用，已回退 HTTP 并退避 %s: target=%s state=%s err=%v", next, t.target, state, err)
	}
	t.mu.Unlock()
	return callHTTP()
}
func shouldFallbackToHTTP(err error) bool {
	if err == nil {
		return false
	} else if st, ok := status.FromError(err); ok {
		return slices.Contains([]codes.Code{codes.Unavailable, codes.Unimplemented, codes.DeadlineExceeded}, st.Code()) || (st.Code() == codes.Internal && slices.ContainsFunc([]string{"transport", "content-type", "http status"}, func(s string) bool { return strings.Contains(strings.ToLower(st.Message()), s) }))
	}
	msg := strings.ToLower(err.Error())
	return slices.ContainsFunc([]string{"unexpected eof", "malformed http response", "http status code", "content-type", "connection refused", "no connection established", "error reading server preface"}, func(s string) bool { return strings.Contains(msg, s) })
}

type NodeIDOptions struct {
	Explicit, ExplicitFile, HostRoot string
	IsDocker                         bool
}
type TokenFileOptions struct {
	Explicit string
	IsDocker bool
}

func ResolveAgentTokenFilePath(explicit string) (string, error) {
	return ResolveAgentTokenFilePathWithOptions(TokenFileOptions{Explicit: explicit, IsDocker: updater.DetectDeployMode() == updater.DeployModeDocker})
}
func ResolveAgentTokenFilePathWithOptions(opts TokenFileOptions) (string, error) {
	return strings.TrimSpace(opts.Explicit), nil
}
func validateNodeID(raw string) (string, error) {
	if id := strings.TrimSpace(raw); id == "" || len(id) > maxNodeIDBytes || id == "." || id == ".." || filepath.IsAbs(id) || strings.ContainsAny(id, `/\`) || strings.ContainsFunc(id, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return "", fmt.Errorf("节点 ID %q 无效: %w", id, os.ErrInvalid)
	} else {
		return id, nil
	}
}
func isValidFingerprintValue(v string) bool {
	lo := strings.ToLower(strings.TrimSpace(v))
	return !slices.Contains(placeholderFPValues, lo) && strings.Trim(lo, "0f- ") != ""
}
func deriveDeterministicNodeID(fp string) string {
	return uuid.NewSHA1(uuid.NameSpaceURL, []byte("cybermonitor-node:"+strings.TrimSpace(fp))).String()
}
func ResolveOrCreateNodeIDWithOptions(opts NodeIDOptions) (string, error) {
	opts.Explicit, opts.ExplicitFile, opts.HostRoot = strings.TrimSpace(opts.Explicit), strings.TrimSpace(opts.ExplicitFile), strings.TrimSpace(opts.HostRoot)
	if opts.Explicit != "" {
		id, err := validateNodeID(opts.Explicit)
		if err != nil {
			return "", err
		}
		if opts.ExplicitFile != "" {
			if cur, rErr := readTrimmedFile(opts.ExplicitFile); rErr != nil || cur != id {
				if wErr := writeTrimmedFile(opts.ExplicitFile, id); wErr != nil {
					log.Printf("警告: 无法将显式节点 ID 写入 %s: %v", opts.ExplicitFile, wErr)
				}
			}
		}
		return id, nil
	}
	if opts.ExplicitFile != "" {
		if raw, err := readTrimmedFile(opts.ExplicitFile); err == nil {
			tightenSecretFileMode(opts.ExplicitFile)
			return validateNodeID(raw)
		} else if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
	}
	if opts.HostRoot != "" {
		if v, err := resolveStableDockerNodeID(opts.HostRoot); err == nil {
			if opts.ExplicitFile != "" {
				if err := writeTrimmedFile(opts.ExplicitFile, v); err != nil {
					return "", err
				}
			}
			return v, nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
	}
	if !opts.IsDocker && opts.ExplicitFile == "" {
		if fp, err := readNativeHostFingerprint(); err == nil {
			return deriveDeterministicNodeID(fp), nil
		}
	}
	id, err := newRandomNodeUUID()
	if err != nil {
		return "", fmt.Errorf("generate node uuid: %w", err)
	}
	nodeID := strings.TrimSpace(id.String())
	if nodeID == "" {
		return "", errors.New("generated node id is empty")
	}
	if opts.ExplicitFile != "" {
		if err := writeTrimmedFile(opts.ExplicitFile, nodeID); err != nil {
			return "", err
		}
	}
	return nodeID, nil
}
func readNativeHostFingerprint() (string, error) {
	if runtime.GOOS != "windows" {
		if fp, err := readStableHostFingerprint("/"); err == nil {
			return fp, nil
		}
	}
	if hid, err := readNativeHostID(); err == nil && isValidFingerprintValue(hid) {
		return "host-id=" + strings.TrimSpace(hid), nil
	}
	if hn, err := os.Hostname(); err == nil {
		if t := strings.TrimSpace(hn); t != "" && !slices.Contains([]string{"localhost", "localhost.localdomain", "localhost4", "localhost6"}, strings.ToLower(t)) {
			return "hostname=" + t, nil
		}
	}
	return "", os.ErrNotExist
}
func resolveStableDockerNodeID(hostRoot string) (string, error) {
	if fp, err := readStableHostFingerprint(hostRoot); err != nil {
		return "", err
	} else {
		return deriveDeterministicNodeID(fp), nil
	}
}
func readStableHostFingerprint(hostRoot string) (string, error) {
	root := filepath.Clean(strings.TrimSpace(hostRoot))
	if root == "" || root == "." {
		return "", os.ErrNotExist
	}
	readSrc := func(rel string) string {
		p, err := resolveHostRootPath(root, filepath.FromSlash(rel))
		var v string
		if err == nil {
			v, err = readTrimmedFile(p)
		}
		if err == nil {
			if isValidFingerprintValue(v) {
				return v
			}
		} else if !errors.Is(err, os.ErrNotExist) && !errors.Is(err, os.ErrInvalid) {
			log.Printf("机器指纹源 %s 不可读，跳过: %v", filepath.Join(root, rel), err)
		}
		return ""
	}
	for _, s := range [3][2]string{{"machine-id=", "etc/machine-id"}, {"machine-id=", "var/lib/dbus/machine-id"}, {"product-uuid=", "sys/class/dmi/id/product_uuid"}} {
		if v := readSrc(s[1]); v != "" {
			return s[0] + v, nil
		}
	}
	if s1, s2 := readSrc("sys/class/dmi/id/product_serial"), readSrc("sys/class/dmi/id/board_serial"); s1 != "" && s2 != "" {
		return "product-serial=" + s1 + "\nboard-serial=" + s2, nil
	} else if s1 != "" || s2 != "" {
		return pick(s1 != "", "product-serial="+s1, "board-serial="+s2), nil
	} else if v := readSrc("etc/hostname"); v != "" && !slices.Contains([]string{"localhost", "localhost.localdomain", "localhost4", "localhost6"}, strings.ToLower(strings.TrimSpace(v))) {
		return "hostname=" + v, nil
	}
	return "", os.ErrNotExist
}
func resolveHostRootPath(root, relPath string) (string, error) {
	cur := filepath.Join(root, filepath.Clean(relPath))
	for range 8 {
		cur = filepath.Clean(cur)
		if rel, err := filepath.Rel(root, cur); err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return "", os.ErrPermission
		} else if info, err := os.Lstat(cur); err != nil || info.Mode()&os.ModeSymlink == 0 {
			return pick(err == nil, cur, ""), err
		} else if target, err := os.Readlink(cur); err != nil {
			return "", err
		} else {
			cur = pick(filepath.IsAbs(target), filepath.Join(root, strings.TrimPrefix(filepath.Clean(target), string(filepath.Separator))), filepath.Join(filepath.Dir(cur), target))
		}
	}
	return "", os.ErrInvalid
}
func loadPersistedAgentToken(filePath string) (string, error) {
	v, err := readTrimmedFile(filePath)
	if err == nil {
		tightenSecretFileMode(filePath)
	}
	return v, err
}
func tightenSecretFileMode(filePath string) {
	if p := strings.TrimSpace(filePath); runtime.GOOS != "windows" && p != "" {
		if info, err := os.Lstat(p); err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o077 != 0 {
			_ = os.Chmod(p, 0o600)
		}
	}
}
func persistAgentToken(filePath, token string) error {
	if trimmed := strings.TrimSpace(token); trimmed != "" {
		return writeTrimmedFile(filePath, trimmed)
	}
	return errors.New("agent token is empty")
}
func readTrimmedFile(filePath string) (string, error) {
	if p := strings.TrimSpace(filePath); p == "" {
		return "", os.ErrNotExist
	} else if data, err := os.ReadFile(p); err != nil {
		return "", err
	} else if t := strings.TrimSpace(strings.TrimPrefix(string(data), "\ufeff")); t != "" {
		return t, nil
	} else {
		return "", fmt.Errorf("文件 %s 内容为空: %w", p, os.ErrInvalid)
	}
}
func writeTrimmedFile(filePath, value string) (err error) {
	p, v := strings.TrimSpace(filePath), strings.TrimSpace(value)
	if p == "" || v == "" {
		return fmt.Errorf("file %s required", pick(p == "", "path", "value"))
	}
	dir := filepath.Dir(p)
	if !statOK(dir, false) {
		if err = os.MkdirAll(dir, 0o700); err == nil && runtime.GOOS != "windows" {
			err = os.Chmod(dir, 0o700)
		}
		if err != nil {
			return err
		}
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(p)+".*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer func() {
		_ = tmp.Close()
		if err != nil {
			_ = os.Remove(tmpPath)
		}
	}()
	if err = tmp.Chmod(0o600); err == nil {
		_, err = tmp.WriteString(v + "\n")
	}
	for _, fn := range [3]func() error{tmp.Sync, tmp.Close, func() error { return os.Rename(tmpPath, p) }} {
		if err == nil {
			err = fn()
		}
	}
	if err == nil {
		if h, oErr := os.Open(dir); oErr == nil {
			_ = h.Sync()
			_ = h.Close()
		}
	}
	return err
}
func (r *agentRunner) restorePersistedAgentToken() error {
	if strings.TrimSpace(r.cfg.TokenFile) == "" {
		r.agentTokenDurable = strings.TrimSpace(r.agentToken) != ""
		return nil
	} else if persisted, err := loadPersistedAgentToken(r.cfg.TokenFile); err == nil && persisted != "" {
		r.agentToken, r.agentTokenDurable = persisted, true
		return nil
	} else {
		r.agentTokenDurable = false
		return pick(os.IsNotExist(err) || errors.Is(err, os.ErrInvalid), nil, err)
	}
}
func (r *agentRunner) updateAgentToken(next string) error {
	if t, tf := strings.TrimSpace(next), strings.TrimSpace(r.cfg.TokenFile); t == "" {
		return nil
	} else if tf == "" {
		r.agentToken, r.agentTokenDurable = t, true
		return nil
	} else if t == r.agentToken && r.agentTokenDurable {
		return nil
	} else {
		err := persistAgentToken(tf, t)
		r.agentToken, r.agentTokenDurable = t, err == nil
		return err
	}
}

type probeLookupFunc func(context.Context, string) ([]net.IP, error)
type cachedTest struct {
	lastRun time.Time
	result  metrics.NetworkTestResult
}

func testKey(c metrics.NetworkTestConfig) string {
	if h := strings.TrimSpace(c.Host); h != "" {
		return strings.ToLower(fmt.Sprintf("%s|%s|%d|%s|public=%t|interval=%d", c.Type, h, c.Port, c.Name, c.PublicOnly, c.IntervalSec))
	}
	return ""
}
func networkTestConfigSignature(configs []metrics.NetworkTestConfig) string {
	keys := make([]string, len(configs))
	for i, c := range configs {
		keys[i] = testKey(c)
	}
	return strings.Join(keys, ",")
}
func runNetworkTestsWithCache(ctx context.Context, configs []metrics.NetworkTestConfig, defIv time.Duration, cache map[string]cachedTest, forceFull bool) (ordered []metrics.NetworkTestResult, changed bool, nextDue time.Time) {
	if len(configs) == 0 {
		changed = len(cache) > 0
		clear(cache)
		return pick(changed, []metrics.NetworkTestResult{}, nil), changed, nextDue
	}
	defIv, now := posOr(defIv, DefaultTestInterval), time.Now()
	iv := func(sec int) time.Duration { return posOr(time.Duration(sec)*time.Second, defIv) }
	due, valid := make([]metrics.NetworkTestConfig, 0, len(configs)), make(map[string]bool, len(configs))
	for _, c := range configs {
		if k := testKey(c); k != "" && !valid[k] {
			valid[k] = true
			if entry, ok := cache[k]; !ok || now.Sub(entry.lastRun) >= iv(c.IntervalSec) {
				due = append(due, c)
			}
		}
	}
	if len(due) > maxNetTestWorkers {
		slices.SortStableFunc(due, func(a, b metrics.NetworkTestConfig) int {
			return cache[testKey(a)].lastRun.Compare(cache[testKey(b)].lastRun)
		})
		due = due[:maxNetTestWorkers]
	}
	changed = len(due) > 0
	for i, res := range RunNetworkTests(ctx, due) {
		cache[testKey(due[i])] = cachedTest{time.Now(), res}
	}
	for k := range cache {
		if !valid[k] {
			delete(cache, k)
			changed = true
		}
	}
	if changed || forceFull {
		ordered = make([]metrics.NetworkTestResult, 0, len(valid))
	}
	missing := false
	for _, c := range configs {
		if k := testKey(c); valid[k] {
			valid[k] = false
			if entry, ok := cache[k]; !ok {
				missing, nextDue = true, time.Time{}
			} else {
				if d := entry.lastRun.Add(iv(c.IntervalSec)); !missing && (nextDue.IsZero() || d.Before(nextDue)) {
					nextDue = d
				}
				if changed || forceFull {
					ordered = append(ordered, entry.result)
				}
			}
		}
	}
	return
}
func ParseNetTests(raw string) []metrics.NetworkTestConfig {
	results := []metrics.NetworkTestConfig{}
	for _, item := range strings.Split(raw, ",") {
		if target := strings.TrimSpace(item); target != "" {
			var name, kind string
			if n, rest, ok := strings.Cut(target, "@"); ok {
				name, target = strings.TrimSpace(n), strings.TrimSpace(rest)
			}
			if i := strings.IndexAny(target, " \t"); name == "" && i > 0 {
				name, target = strings.TrimSpace(target[:i]), strings.TrimSpace(target[i+1:])
			}
			if p, rest, ok := strings.Cut(strings.TrimSpace(target), ":"); ok {
				if lp := strings.ToLower(strings.TrimSpace(p)); lp == "icmp" || lp == "tcp" {
					kind, target = lp, strings.TrimSpace(rest)
				}
			}
			if host, port := splitHostPort(target); host == "" || validateProbeHost(host) != nil {
				log.Printf("忽略无法解析的网络测试目标 %q", item)
			} else {
				kind = orDef(kind, pick(port > 0, "tcp", "icmp"))
				results = append(results, metrics.NetworkTestConfig{Name: orDef(name, host), Type: kind, Host: host, Port: pick(kind == "icmp", 0, orDef(port, defaultTCPPort))})
			}
		}
	}
	return results
}
func RunNetworkTests(ctx context.Context, configs []metrics.NetworkTestConfig) []metrics.NetworkTestResult {
	if len(configs) == 0 {
		return nil
	}
	results, sem := make([]metrics.NetworkTestResult, len(configs)), make(chan struct{}, min(len(configs), maxNetTestWorkers))
	var wg sync.WaitGroup
	for i, cfg := range configs {
		if ctx != nil && ctx.Err() != nil {
			results[i] = metrics.NetworkTestResult{Name: cfg.Name, Type: cfg.Type, Host: cfg.Host, Port: cfg.Port, PacketLoss: 100, Status: pick(errors.Is(ctx.Err(), context.DeadlineExceeded), "timeout", "error"), Error: ctx.Err().Error(), CheckedAt: time.Now().Unix()}
			continue
		}
		sem <- struct{}{}
		wg.Go(func() {
			defer func() {
				if rec := recover(); rec != nil {
					log.Printf("网络测试 %s panic 已恢复: %v", cfg.Name, rec)
					results[i] = metrics.NetworkTestResult{Name: cfg.Name, Type: cfg.Type, Host: cfg.Host, Port: cfg.Port, PacketLoss: 100, Status: "error", Error: fmt.Sprintf("panic: %v", rec), CheckedAt: time.Now().Unix()}
				}
				<-sem
			}()
			results[i] = runSingleNetworkTest(ctx, cfg, time.Now, testTCP, pingHost)
		})
	}
	wg.Wait()
	return results
}
func runSingleNetworkTest(ctx context.Context, cfg metrics.NetworkTestConfig, now func() time.Time, tcpProbe func(context.Context, string, int) (*float64, string, string), icmpProbe func(context.Context, string) (*float64, float64, string, string)) (res metrics.NetworkTestResult) {
	defer func() { res.CheckedAt = now().Unix() }()
	kind := orDef(strings.ToLower(strings.TrimSpace(cfg.Type)), pick(cfg.Port > 0, "tcp", "icmp"))
	port := pick(kind == "icmp", 0, orDef(cfg.Port, defaultTCPPort))
	res = metrics.NetworkTestResult{Name: cfg.Name, Type: kind, Host: cfg.Host, Port: port, Status: "error", PacketLoss: 100}
	if kind != "tcp" && kind != "icmp" {
		res.Error = fmt.Sprintf("不支持的网络测试类型: %s", kind)
	} else if kind == "tcp" && (port < 1 || port > 65535) {
		res.Error = fmt.Sprintf("TCP 端口无效: %d", port)
	} else {
		hosts, err := []string{strings.TrimSpace(cfg.Host)}, error(nil)
		if cfg.PublicOnly {
			hosts, err = resolvePublicProbeHostWithResolver(ctx, cfg.Host, lookupProbeHostIPs)
		} else {
			err = validateProbeHost(hosts[0])
		}
		if err != nil {
			res.Error = err.Error()
		} else if kind == "tcp" {
			res.LatencyMs, res.Status, res.Error = probeTCPCandidates(ctx, hosts, port, tcpProbe)
			res.PacketLoss = pick(res.Status == "ok", 0.0, 100.0)
		} else {
			res.LatencyMs, res.PacketLoss, res.Status, res.Error = probeICMPCandidates(ctx, hosts, icmpProbe)
		}
	}
	return
}
func probeCandidates(ctx context.Context, hosts []string, roundBudget, singleBudget time.Duration, aggregateErrs bool, fn func(context.Context, string) (*float64, float64, string, string)) (lat *float64, loss float64, st, errText string) {
	ctx, cancel := context.WithTimeout(ctx, roundBudget)
	defer cancel()
	var failures []string
	for i, host := range hosts {
		budget := singleBudget
		if dl, ok := ctx.Deadline(); ok {
			budget = min(budget, time.Until(dl))
		}
		if err := ctx.Err(); err != nil || budget <= 0 {
			if i == 0 {
				err = orDef(err, context.DeadlineExceeded)
				return nil, 100, pick(errors.Is(err, context.DeadlineExceeded), "timeout", "error"), err.Error()
			}
			break
		}
		pCtx, pCancel := context.WithTimeout(ctx, budget)
		lat, loss, st, errText = fn(pCtx, host)
		pCancel()
		if st == "ok" {
			return lat, loss, st, ""
		} else if aggregateErrs {
			failures = append(failures, host+": "+errText)
		}
	}
	if aggregateErrs && len(failures) > 1 {
		shown := failures[:min(len(failures), 3)]
		errText = strings.Join(shown, "; ") + pick(len(failures) > len(shown), fmt.Sprintf("（另有 %d 个地址失败）", len(failures)-len(shown)), "")
	}
	return
}
func probeICMPCandidates(ctx context.Context, hosts []string, probe func(context.Context, string) (*float64, float64, string, string)) (*float64, float64, string, string) {
	return probeCandidates(ctx, hosts, icmpRoundTimeout, icmpTimeout, false, probe)
}
func probeTCPCandidates(ctx context.Context, hosts []string, port int, probe func(context.Context, string, int) (*float64, string, string)) (*float64, string, string) {
	lat, _, st, errText := probeCandidates(ctx, hosts, tcpRoundTimeout, tcpTimeout, true, func(c context.Context, h string) (*float64, float64, string, string) {
		l, s, e := probe(c, h, port)
		return l, 0, s, e
	})
	return lat, st, errText
}
func validateProbeHost(host string) error {
	if host = strings.TrimSpace(host); host == "" || len(host) > 253 {
		return errors.New(pick(host == "", "host 不能为空", "host 超长（>253 字节）"))
	} else if net.ParseIP(host) == nil && slices.ContainsFunc(strings.Split(host, "."), func(l string) bool { return !dnsLabelRegex.MatchString(l) }) {
		return errors.New("host 格式无效")
	}
	return nil
}
func resolvePublicProbeHostWithResolver(ctx context.Context, host string, lookup probeLookupFunc) ([]string, error) {
	checkIP := func(ip net.IP) (string, error) {
		if !netguard.IsAllowedPublicIP(ip) {
			return "", errors.New("远程网络测试不允许使用本地或内网地址")
		}
		addr, _ := netguard.AddrFromIP(ip)
		return addr.String(), nil
	}
	name := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if ip := net.ParseIP(name); ip != nil {
		lit, err := checkIP(ip)
		return pick(err == nil, []string{lit}, nil), err
	} else if err := validateProbeHost(name); err != nil {
		return nil, err
	} else if name == "localhost" || strings.HasSuffix(name, ".localhost") || !strings.Contains(name, ".") {
		return nil, errors.New("远程网络测试不允许使用本地或内网主机名")
	}
	lCtx, cancel := context.WithTimeout(pick(ctx != nil, ctx, context.Background()), publicProbeLookupTimeout)
	defer cancel()
	ips, err := pick(lookup != nil, lookup, lookupProbeHostIPs)(lCtx, name)
	if err != nil || len(ips) == 0 {
		return nil, fmt.Errorf("解析远程网络测试主机失败: %w", orDef(err, errors.New("empty address set")))
	}
	resolved := make([]string, 0, min(len(ips), maxProbeCandidates))
	for _, ip := range ips {
		if lit, err := checkIP(ip); err != nil {
			return nil, err
		} else if len(resolved) < maxProbeCandidates && !slices.Contains(resolved, lit) {
			resolved = append(resolved, lit)
		}
	}
	return resolved, nil
}
func newPingCommandForOS(ctx context.Context, goos, pingPath, ping6Path, host string) *exec.Cmd {
	count, isIPv6, bin := strconv.Itoa(pingSampleCount), strings.Contains(host, ":"), pingPath
	args := []string{"-c", count, "-W", "2", host}
	switch {
	case goos == "windows":
		args = []string{"-n", count, "-w", "2000", host}
	case goos == "darwin" && isIPv6:
		bin, args = orDef(strings.TrimSpace(ping6Path), "/sbin/ping6"), []string{"-c", count, host}
	case goos == "freebsd" && isIPv6:
		args = []string{"-6", "-c", count, host}
	case goos == "darwin" || goos == "freebsd":
		args[3] = "2000"
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	cmdutil.HideWindow(cmd)
	return cmd
}
func parsePingOutput(o string) (*float64, float64, string, string) {
	return parsePingOutputForOS(runtime.GOOS, o)
}
func parsePingOutputForOS(goos, output string) (lat *float64, loss float64, st, errText string) {
	parseF := func(m []string, i int) *float64 {
		if len(m) > i {
			if v, err := strconv.ParseFloat(m[i], 64); err == nil {
				return &v
			}
		}
		return nil
	}
	lossPtr := parseF(pingLossRegex.FindStringSubmatch(output), 1)
	if lossPtr == nil || *lossPtr == 0 {
		for _, re := range pingCountRegexes {
			if m := re.FindStringSubmatch(output); len(m) > 2 {
				sent, e1 := strconv.Atoi(m[1])
				recv, e2 := strconv.Atoi(m[2])
				lossPtr = new(pick(e1 == nil && e2 == nil && sent > 0, float64(max(sent-recv, 0))/float64(sent)*100, 0))
				break
			}
		}
	}
	if goos == "windows" {
		winSum, winCnt := 0.0, 0
		for _, line := range strings.Split(output, "\n") {
			if m := pingWindowsReplyTimeRegex.FindAllStringSubmatch(line, -1); len(m) == 1 {
				if v, err := strconv.ParseFloat(m[0][2], 64); err == nil {
					winSum, winCnt = winSum+pick(m[0][1] == "<" && v <= 1, 0.5, v), winCnt+1
				}
			}
		}
		if lossPtr == nil && winCnt > 0 && winCnt <= pingSampleCount {
			lossPtr = new(float64(pingSampleCount-winCnt) * 100 / float64(pingSampleCount))
		}
		if lat = parseF(pingWindowsAverageRegex.FindStringSubmatch(output), 1); lat == nil && winCnt > 0 {
			lat = new(winSum / float64(winCnt))
		}
	} else if lat = parseF(pingUnixAverageRegex.FindStringSubmatch(output), 2); lat == nil {
		if all := pingReplyTimeRegex.FindAllStringSubmatch(output, -1); len(all) > 0 {
			lat = parseF(all[len(all)-1], 1)
		}
	}
	if lossPtr != nil {
		loss = *lossPtr
	} else if lo := strings.ToLower(output); lat == nil && (strings.Contains(output, "100%") || strings.Contains(lo, "timeout") || strings.Contains(lo, "timed out")) {
		loss = 100
	}
	return pick(loss >= 100, (*float64)(nil), lat), max(min(loss, 100), 0), pick(loss >= 100, "timeout", pick(lat == nil, "error", "ok")), ""
}
func splitHostPort(value string) (string, int) {
	t := strings.TrimSpace(value)
	if strings.HasPrefix(t, "[") && strings.Contains(t, "]") {
		if h, p, err := net.SplitHostPort(t); err == nil {
			port, _ := strconv.Atoi(p)
			return h, port
		}
		return strings.Trim(t, "[]"), 0
	} else if i := strings.LastIndex(t, ":"); i >= 0 && strings.Count(t, ":") == 1 {
		if p, err := strconv.Atoi(t[i+1:]); i == len(t)-1 || err == nil {
			return t[:i], p
		}
	}
	return t, 0
}
