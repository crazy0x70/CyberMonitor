package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"cyber_monitor/internal/metrics"
	"cyber_monitor/internal/updater"
)

const systemUpdateRefreshWindow = 60 * time.Second

const systemUpdateCheckTimeout = 15 * time.Second

var errSystemUpdateInProgress = errors.New("system update already in progress")

type SystemUpdateView struct {
	CurrentVersion string `json:"current_version"`
	LatestVersion  string `json:"latest_version,omitempty"`
	Available      bool   `json:"available"`
	Updating       bool   `json:"updating"`
	Supported      bool   `json:"supported"`
	Mode           string `json:"mode"`
	Message        string `json:"message,omitempty"`
	HTMLURL        string `json:"html_url,omitempty"`
	PublishedAt    string `json:"published_at,omitempty"`
	LastCheckedAt  int64  `json:"last_checked_at,omitempty"`
	LastStartedAt  int64  `json:"last_started_at,omitempty"`
	LastFinishedAt int64  `json:"last_finished_at,omitempty"`
}

type AgentUpdateView struct {
	CurrentVersion string `json:"current_version"`
	LatestVersion  string `json:"latest_version,omitempty"`
	Available      bool   `json:"available"`
	Supported      bool   `json:"supported"`
	Mode           string `json:"mode"`
	Message        string `json:"message,omitempty"`
	HTMLURL        string `json:"html_url,omitempty"`
	PublishedAt    string `json:"published_at,omitempty"`
}

type agentReleaseChecker func(context.Context, metrics.NodeStats) (updater.ReleaseInfo, error)

type systemUpdateManager struct {
	mu             sync.Mutex
	client         *updater.Client
	lastInfo       updater.ReleaseInfo
	lastCheckError string
	lastAttemptAt  time.Time
	lastCheckedAt  time.Time
	lastStartedAt  time.Time
	lastFinishedAt time.Time
	starting       bool
	updating       bool
	refreshing     bool
	refreshDone    chan struct{}
	refreshResult  *systemUpdateRefreshResult
	message        string
}

type systemUpdateStartReservation struct {
	manager *systemUpdateManager
	active  bool
}

func newSystemUpdateManager(currentVersion string) *systemUpdateManager {
	return &systemUpdateManager{
		client: updater.NewClient(updater.DefaultRepo, updater.KindServer, currentVersion),
	}
}

func (m *systemUpdateManager) View(ctx context.Context, force bool) SystemUpdateView {
	if m.needsRefresh(force, time.Now()) {
		_, _ = m.refresh(ctx, force)
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	return m.snapshotLocked()
}

// systemUpdateForceRefresh 识别管理端「检查」按钮的强制刷新请求（F3）：
// 前端 fetchSystemUpdateInfo(true) 携带 ?force=1，此时跳过 systemUpdateRefreshWindow
// 缓存窗口立即发起一次 release 检查；并发请求由 refresh 既有的 refreshing 状态合并，
// 同一时刻最多只有一个出站检查，其余请求等待该结果。
func systemUpdateForceRefresh(r *http.Request) bool {
	return r != nil && r.URL.Query().Get("force") == "1"
}

func (m *systemUpdateManager) CheckLatest(ctx context.Context) (updater.ReleaseInfo, error) {
	return m.refresh(ctx, true)
}

func (m *systemUpdateManager) ReserveStart() (*systemUpdateStartReservation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.updating || m.starting {
		return nil, errSystemUpdateInProgress
	}
	m.starting = true
	return &systemUpdateStartReservation{manager: m, active: true}, nil
}

func (r *systemUpdateStartReservation) Cancel() {
	if r == nil || r.manager == nil {
		return
	}
	r.manager.mu.Lock()
	if r.active {
		r.manager.starting = false
		r.active = false
	}
	r.manager.mu.Unlock()
}

func (r *systemUpdateStartReservation) Start(info updater.ReleaseInfo, dockerManaged bool, apply func() error) error {
	if r == nil || r.manager == nil {
		return errSystemUpdateInProgress
	}
	m := r.manager
	m.mu.Lock()
	if !r.active || m.updating || !m.starting {
		r.active = false
		m.mu.Unlock()
		return errSystemUpdateInProgress
	}
	r.active = false
	m.starting = false
	m.startLocked(info, dockerManaged)
	m.mu.Unlock()
	m.runApply(dockerManaged, apply)
	return nil
}

func (m *systemUpdateManager) startLocked(info updater.ReleaseInfo, dockerManaged bool) {
	m.updating = true
	m.lastInfo = info
	m.lastStartedAt = time.Now()
	if dockerManaged {
		m.message = "正在拉取新镜像并准备重建服务端容器"
	} else {
		m.message = "正在下载并替换服务端二进制"
	}
}

func (m *systemUpdateManager) runApply(dockerManaged bool, apply func() error) {
	go func() {
		err := func() (applyErr error) {
			defer func() {
				if rec := recover(); rec != nil {
					applyErr = fmt.Errorf("更新执行 panic 已恢复: %v", rec)
				}
			}()
			return apply()
		}()
		m.mu.Lock()
		defer m.mu.Unlock()
		if err != nil {
			m.lastFinishedAt = time.Now()
			m.updating = false
			m.message = err.Error()
			return
		}
		if dockerManaged {
			m.lastFinishedAt = time.Now()
			m.updating = false
			m.message = "Docker 更新 helper 已启动，服务端容器重建由 Docker 接管"
			return
		}
		m.lastFinishedAt = time.Now()
		m.updating = false
		m.message = "更新包已写入，服务正在重启"
	}()
}

func (m *systemUpdateManager) snapshotLocked() SystemUpdateView {
	currentVersion := "dev"
	if current := strings.TrimSpace(m.client.CurrentVersion); current != "" {
		currentVersion = current
	}
	message := strings.TrimSpace(m.message)
	if message == "" && !m.updating {
		message = strings.TrimSpace(m.lastCheckError)
	}
	return SystemUpdateView{
		CurrentVersion: currentVersion,
		LatestVersion:  strings.TrimSpace(m.lastInfo.LatestVersion),
		Available:      m.lastInfo.HasUpdate,
		Updating:       m.updating,
		Supported:      updater.CanCurrentDeployUpdate(),
		Mode:           updater.DetectUpdateMode(),
		Message:        systemUpdateMessage(message),
		HTMLURL:        strings.TrimSpace(m.lastInfo.HTMLURL),
		PublishedAt:    strings.TrimSpace(m.lastInfo.PublishedAt),
		LastCheckedAt:  unixOrZero(m.lastCheckedAt),
		LastStartedAt:  unixOrZero(m.lastStartedAt),
		LastFinishedAt: unixOrZero(m.lastFinishedAt),
	}
}

func (m *systemUpdateManager) needsRefresh(force bool, now time.Time) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return force || m.lastAttemptAt.IsZero() || now.Sub(m.lastAttemptAt) > systemUpdateRefreshWindow
}

type systemUpdateRefreshResult struct {
	info updater.ReleaseInfo
	err  error
}

func (m *systemUpdateManager) refresh(ctx context.Context, force bool) (updater.ReleaseInfo, error) {
	m.mu.Lock()
	if m.refreshing {
		result := m.refreshResult
		done := m.refreshDone
		m.mu.Unlock()
		select {
		case <-done:
			if result.err != nil {
				return updater.ReleaseInfo{}, result.err
			}
			return result.info, nil
		case <-ctx.Done():
			return updater.ReleaseInfo{}, ctx.Err()
		}
	}
	now := time.Now()
	if !force && !m.lastAttemptAt.IsZero() && now.Sub(m.lastAttemptAt) <= systemUpdateRefreshWindow {
		info := m.lastInfo
		errMessage := strings.TrimSpace(m.lastCheckError)
		m.mu.Unlock()
		if errMessage != "" {
			return updater.ReleaseInfo{}, errors.New(errMessage)
		}
		return info, nil
	}
	done := make(chan struct{})
	result := &systemUpdateRefreshResult{}
	m.refreshing = true
	m.refreshDone = done
	m.refreshResult = result
	m.mu.Unlock()

	checkCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), systemUpdateCheckTimeout)
	defer cancel()
	info, err := func() (checked updater.ReleaseInfo, checkErr error) {
		defer func() {
			if rec := recover(); rec != nil {
				checkErr = fmt.Errorf("检查更新 panic 已恢复: %v", rec)
			}
		}()
		return m.client.CheckLatest(checkCtx)
	}()
	checkedAt := time.Now()
	m.mu.Lock()
	defer func() {
		result.info = info
		result.err = err
		m.refreshing = false
		if m.refreshDone == done {
			m.refreshDone = nil
			m.refreshResult = nil
		}
		close(done)
		m.mu.Unlock()
	}()
	m.lastAttemptAt = checkedAt
	if err != nil {
		m.lastCheckError = err.Error()
		if !m.updating {
			m.message = ""
		}
		return updater.ReleaseInfo{}, err
	}
	m.lastInfo = info
	m.lastCheckError = ""
	m.lastCheckedAt = checkedAt
	if !m.updating {
		m.message = ""
	}
	return info, nil
}

func unixOrZero(value time.Time) int64 {
	if value.IsZero() {
		return 0
	}
	return value.Unix()
}

func systemUpdateMessage(message string) string {
	if message != "" {
		return message
	}
	return updater.DefaultUnsupportedUpdateMessage()
}

// releaseUpdateAssetError 用调用方提供的 client 校验下载/校验地址；client 的目标平台
// 决定期望的 asset 名（Agent 路径按节点平台，服务端自更新按服务端平台）。
func releaseUpdateAssetError(client *updater.Client, dockerManaged bool, missingAssetMessage string, info updater.ReleaseInfo) string {
	if strings.TrimSpace(info.LatestVersion) == "" {
		return "Release 缺少目标版本"
	}
	if dockerManaged {
		return ""
	}
	if strings.TrimSpace(info.DownloadURL) == "" {
		return missingAssetMessage
	}
	if strings.TrimSpace(info.ChecksumURL) == "" {
		return "Release 缺少 SHA256SUMS 校验文件"
	}
	if err := client.ValidateReleaseAssetURLs(info.LatestVersion, info.DownloadURL, info.ChecksumURL); err != nil {
		return err.Error()
	}
	return ""
}

func agentUpdateReleaseAssetError(stats metrics.NodeStats, info updater.ReleaseInfo) string {
	// 按节点上报的 OS/Arch 挑包：平台不一致的节点（如 amd64 服务端 + arm64 Agent）
	// 必须拿到自己平台的包，否则 Agent 侧按自身 AssetName 校验 URL 末段必然失败。
	goos, goarch := resolveAgentPlatform(stats)
	client := updater.NewClient(updater.DefaultRepo, updater.KindAgent, "")
	client.GOOS = goos
	client.GOARCH = goarch
	return releaseUpdateAssetError(client, resolveAgentUpdateMode(stats) == "docker-managed", "未找到当前节点平台对应的 Agent 安装包", info)
}

func systemUpdateReleaseAssetError(info updater.ReleaseInfo, dockerManaged bool) string {
	// 服务端自更新继续用服务端自身平台（GOOS/GOARCH 留空 = runtime）。
	return releaseUpdateAssetError(updater.NewClient(updater.DefaultRepo, updater.KindServer, ""), dockerManaged, "未找到当前平台对应的服务端安装包", info)
}

func buildAgentUpdateView(stats metrics.NodeStats, info updater.ReleaseInfo, message string) AgentUpdateView {
	return AgentUpdateView{
		CurrentVersion: strings.TrimSpace(stats.AgentVersion),
		LatestVersion:  strings.TrimSpace(info.LatestVersion),
		Available:      info.HasUpdate,
		Supported:      resolveAgentUpdateSupported(stats),
		Mode:           resolveAgentUpdateMode(stats),
		Message:        strings.TrimSpace(message),
		HTMLURL:        strings.TrimSpace(info.HTMLURL),
		PublishedAt:    strings.TrimSpace(info.PublishedAt),
	}
}
