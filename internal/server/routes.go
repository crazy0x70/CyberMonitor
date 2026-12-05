package server

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io/fs"
	"log"
	"mime"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"
	"sync"
	"time"

	"cyber_monitor/internal/metrics"
	"cyber_monitor/internal/updater"

	"github.com/gorilla/websocket"
)

// publicHistoryQueryTimeout 是公开历史查询的最大处理器预算；newHTTPServer 的
// WriteTimeout 必须≥它（见 server_test.go 的回归断言）。
const publicHistoryQueryTimeout = 30 * time.Second

type routeDeps struct {
	cfg                 Config
	store               *Store
	hub                 *Hub
	agentAPI            *agentAPI
	systemUpdater       *systemUpdateManager
	systemStatusMonitor *systemStatusMonitor
	splitMode           bool
	trustedProxyHeaders bool
	webRoot             fs.FS
}

// 页面 HTML 来自 go:embed，内容固定：包级缓存原始文本，按请求只做前缀/标题/boot 注入。
var (
	publicIndexHTML = sync.OnceValues(func() (string, error) {
		data, err := webFS.ReadFile("web/public/index.html")
		return string(data), err
	})
	adminIndexHTML = sync.OnceValues(func() (string, error) {
		data, err := webFS.ReadFile("web/dist/admin/index.html")
		return string(data), err
	})
)

func newRouteMuxes(deps routeDeps) (publicMux *http.ServeMux, adminMux *http.ServeMux, err error) {
	cfg := deps.cfg
	store := deps.store
	hub := deps.hub
	agentAPI := deps.agentAPI
	systemUpdater := deps.systemUpdater
	systemStatusMonitor := deps.systemStatusMonitor
	splitMode := deps.splitMode
	trustedProxyHeaders := deps.trustedProxyHeaders
	webRoot := deps.webRoot

	// F7：CPU 百分比采样器。Run 会传入实例并启动采样循环；未传入（测试裸建
	// mux）时退化为恒 0 的本地实例，请求路径依旧只读缓存、不阻塞。
	if systemStatusMonitor == nil {
		systemStatusMonitor = newSystemStatusMonitor()
	}

	// 公开 WS 连接的进程级额度（全局 + 按真实客户端 IP）。管理端连接不占额度，
	// 公开流量饱和时管理后台仍能建连。
	publicWSQuota := newPublicWSQuota(publicWSPerIPLimit, publicWSGlobalLimit)

	// 推断的 Agent 对接地址只用于展示与生成安装命令；不写回 agent_endpoint、
	// 不导出（推断值一旦被回传保存会因不是合法 URL 或与部署不符而报错）。
	fillAgentEndpointSuggestion := func(r *http.Request, view *SettingsView) {
		if view == nil || strings.TrimSpace(view.AgentEndpoint) != "" {
			return
		}
		view.AgentEndpointSuggestion = suggestAgentEndpoint(r, splitMode, cfg.PublicAddr, trustedProxyHeaders)
	}

	publicMux = http.NewServeMux()
	adminMux = publicMux
	if splitMode {
		adminMux = http.NewServeMux()
	}

	adminMux.HandleFunc("/api/v1/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		if !isSameOrigin(r, trustedProxyHeaders) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "cross-origin login request rejected"})
			return
		}
		mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || !strings.EqualFold(mediaType, "application/json") {
			writeJSON(w, http.StatusUnsupportedMediaType, map[string]string{"error": "content-type must be application/json"})
			return
		}
		var req struct {
			Username       string `json:"username"`
			Password       string `json:"password"`
			TurnstileToken string `json:"turnstile_token"`
		}
		if err := decodeJSON(w, r, &req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
			return
		}
		req.Username = strings.TrimSpace(req.Username)
		// 在构造 loginAttempts 键之前先做长度校验：用户名直接进键，无上限时被拒的
		// 登录可写出超长键并无限堆积。超长直接 400，且不写入 loginAttempts。
		if len(req.Username) > maxLoginUsernameLen {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid username"})
			return
		}
		now := time.Now()
		creds := store.Credentials()
		if !normalizeAdminAuthSettings(creds.AdminAuth).PasswordLoginEnabled {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "password login disabled"})
			return
		}
		// 失败计数只按真实客户端 IP 分桶：用户名由攻击者控制，参与键会让轮换用户名
		// 获得全新额度并反复触发 dummy bcrypt；真实 IP 经可信代理头解析（见
		// clientIPFromRequest），避免反代下共享桶被用来锁死管理员。
		clientIP := clientIPFromRequest(r, trustedProxyHeaders)
		attemptKey := loginAttemptKey(clientIP)
		if allowed, retryAfter := store.allowLoginAttempt(attemptKey, now); !allowed {
			writeLoginRateLimit(w, retryAfter)
			return
		}
		// Turnstile 先于全局 bcrypt 突发限流校验，且校验失败计入单 IP 失败次数，
		// 避免单个 IP 发送空 token 消耗全局登录预算。
		if turnstileConfigured(creds.TurnstileSiteKey, creds.TurnstileSecretKey) {
			if err := verifyTurnstileToken(r.Context(), creds.TurnstileSecretKey, req.TurnstileToken, clientIP); err != nil {
				if locked, retryAfter := store.recordLoginFailure(attemptKey, now); locked {
					writeLoginRateLimit(w, retryAfter)
					return
				}
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": err.Error()})
				return
			}
		}
		// 短窗口进程级 bcrypt 突发保护：限制高并发暴力尝试对 CPU 的瞬时消耗，
		// 同时避免长窗口导致单攻击者锁死全部管理员。
		if allowed, retryAfter := store.allowLoginGlobalAttempt(now); !allowed {
			writeLoginRateLimit(w, retryAfter)
			return
		}
		if req.Username != creds.AdminUser || !store.VerifyAdminPassword(req.Password) {
			if req.Username != creds.AdminUser {
				verifyAdminPasswordDummy(req.Password)
			}
			if locked, retryAfter := store.recordLoginFailure(attemptKey, now); locked {
				writeLoginRateLimit(w, retryAfter)
				return
			}
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid credentials"})
			return
		}
		store.clearLoginAttempts(attemptKey)
		exp, err := issueAdminSession(w, r, cfg.JWTSecret, store, trustedProxyHeaders)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "token error"})
			return
		}
		log.Printf("管理员登录: %s (%s)", req.Username, clientIP)
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"expires_at": exp,
		})
	})

	adminMux.HandleFunc("/api/v1/login/oauth/start", handleAdminOAuthStart(store, cfg.JWTSecret, trustedProxyHeaders))
	adminMux.HandleFunc("/api/v1/login/oauth/callback", handleAdminOAuthCallback(store, cfg.JWTSecret, trustedProxyHeaders))

	adminMux.HandleFunc("/api/v1/logout", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		if extractToken(r) != "" && isSameOrigin(r, trustedProxyHeaders) {
			if err := validateAdminJWT(store, cfg.JWTSecret, r); err == nil {
				if err := store.RotateAdminTokenSalt(); err != nil {
					writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "session revoke failed"})
					return
				}
				hub.CloseAdminClients()
			}
		}
		clearAdminSessionCookie(w, r, trustedProxyHeaders)
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})

	adminMux.HandleFunc("/api/v1/login/config", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		view := store.SettingsView()
		settings := store.Credentials()
		enabled := turnstileConfigured(settings.TurnstileSiteKey, settings.TurnstileSecretKey)
		payload := map[string]interface{}{
			"turnstile_enabled": enabled,
		}
		for key, value := range buildAdminLoginConfig(store) {
			payload[key] = value
		}
		if enabled {
			payload["turnstile_site_key"] = strings.TrimSpace(view.TurnstileSiteKey)
		}
		writeJSON(w, http.StatusOK, payload)
	})

	healthHandler := withPublicCORS(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	publicMux.HandleFunc("/api/v1/health", healthHandler)
	if splitMode {
		adminMux.HandleFunc("/api/v1/health", healthHandler)
	}

	publicSnapshotHandler := withPublicCORS(func(w http.ResponseWriter, r *http.Request) {
		if !isPublicReadMethod(r) {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		snapshot := storeSnapshot(store)
		writeJSON(w, http.StatusOK, snapshot)
	})
	publicMux.HandleFunc("/api/v1/public/snapshot", publicSnapshotHandler)
	if splitMode {
		adminMux.HandleFunc("/api/v1/public/snapshot", publicSnapshotHandler)
	}

	publicHistorySem := make(chan struct{}, 4)
	publicMux.HandleFunc("/api/v1/public/nodes/", withPublicCORS(func(w http.ResponseWriter, r *http.Request) {
		if !isPublicReadMethod(r) {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		w.Header().Set("Cache-Control", "no-store")

		path := strings.TrimPrefix(r.URL.Path, "/api/v1/public/nodes/")
		parts := strings.Split(strings.Trim(path, "/"), "/")
		if len(parts) != 2 || parts[1] != "history" {
			http.NotFound(w, r)
			return
		}
		nodeID, err := url.PathUnescape(parts[0])
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid node id"})
			return
		}
		nodeID = strings.TrimSpace(nodeID)
		if nodeID == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "node id required"})
			return
		}

		rawRange := r.URL.Query().Get("range")
		rangeKey, from, to, err := parsePublicHistoryRange(rawRange, time.Now())
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if !store.HasNode(nodeID) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "node not found"})
			return
		}

		// 总预算含排队时间：先起 30s 截止再等 semaphore，避免「排队 + 查询」
		// 叠加超过 WriteTimeout(35s) 后写回被截断。
		queryCtx, cancelQuery := context.WithTimeout(r.Context(), publicHistoryQueryTimeout)
		select {
		case publicHistorySem <- struct{}{}:
		case <-queryCtx.Done():
			cancelQuery()
			if r.Context().Err() == nil {
				writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "history query busy, please retry"})
			}
			return
		}
		tests, err := store.QueryPublicNodeHistory(queryCtx, nodeID, from, to)
		cancelQuery()
		<-publicHistorySem
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "query public node history failed"})
			return
		}

		writeJSON(w, http.StatusOK, PublicNodeHistoryResponse{
			NodeID:   nodeID,
			RangeKey: rangeKey,
			From:     from.Unix(),
			To:       to.Unix(),
			Tests:    tests,
		})
	}))

	publicMux.HandleFunc("/api/v1/ingest", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}

		var payload metrics.NodeStats
		if err := decodeJSON(w, r, &payload); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
			return
		}
		refreshConfig, err := agentAPI.ingest(payload, r.Header.Get("X-AGENT-TOKEN"))
		if err != nil {
			writeJSON(w, err.statusCode, map[string]string{"error": err.message})
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"status":         "ok",
			"refresh_config": refreshConfig,
		})
	})

	agentUpdateAdminHandler := adminAgentUpdateHandler(store, hub, defaultAgentReleaseChecker)
	adminMux.HandleFunc("/api/v1/admin/nodes", requireAdminJWT(store, cfg.JWTSecret, trustedProxyHeaders, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			snapshot := adminStoreSnapshot(store)
			writeJSON(w, http.StatusOK, snapshot)
		case http.MethodDelete:
			handleAdminClearNodesRequest(w, r, store, hub)
		default:
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		}
	}))

	adminMux.HandleFunc("/api/v1/admin/nodes/", requireAdminJWT(store, cfg.JWTSecret, trustedProxyHeaders, func(w http.ResponseWriter, r *http.Request) {
		path := strings.TrimPrefix(r.URL.Path, "/api/v1/admin/nodes/")
		if strings.HasSuffix(path, "/agent/update") {
			agentUpdateAdminHandler(w, r)
			return
		}
		nodeID, ok := adminNodeIDFromPath(w, path)
		if !ok {
			return
		}
		switch r.Method {
		case http.MethodPut, http.MethodPatch:
			handleAdminUpdateNodeProfileRequest(w, r, store, hub, nodeID)
		case http.MethodDelete:
			handleAdminDeleteNodeRequest(w, r, store, hub, nodeID)
		default:
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		}
	}))

	adminMux.HandleFunc("/api/v1/admin/session", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		authenticated := validateAdminJWT(store, cfg.JWTSecret, r) == nil
		writeJSON(w, http.StatusOK, map[string]bool{"authenticated": authenticated})
	})

	adminMux.HandleFunc("/api/v1/admin/logs", requireAdminJWT(store, cfg.JWTSecret, trustedProxyHeaders, handleAdminLogsRequest))

	adminMux.HandleFunc("/api/v1/admin/settings", requireAdminJWT(store, cfg.JWTSecret, trustedProxyHeaders, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			view := store.SettingsView()
			fillAgentEndpointSuggestion(r, &view)
			writeJSON(w, http.StatusOK, view)
		case http.MethodPatch, http.MethodPut:
			var update SettingsUpdate
			if err := decodeJSON(w, r, &update); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
				return
			}
			view, err := store.UpdateSettings(update)
			if err != nil {
				if errors.Is(err, errPersistFailed) {
					writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "保存已生效但落盘失败，请检查服务端磁盘"})
					return
				}
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			fillAgentEndpointSuggestion(r, &view)
			if err := refreshAdminSessionCookie(w, r, cfg.JWTSecret, store, trustedProxyHeaders); err != nil {
				log.Printf("更新设置后刷新会话 cookie 失败: %v", err)
			}
			broadcastStoreSnapshot(hub, store)
			writeJSON(w, http.StatusOK, view)
		default:
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		}
	}))

	adminMux.HandleFunc("/api/v1/admin/system/update", requireAdminJWT(store, cfg.JWTSecret, trustedProxyHeaders, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			viewCtx, cancelView := releaseCheckContext(r)
			writeJSON(w, http.StatusOK, systemUpdater.View(viewCtx, systemUpdateForceRefresh(r)))
			cancelView()
		case http.MethodPost:
			if !updater.CanCurrentDeployUpdate() {
				message := updater.DefaultUnsupportedUpdateMessage()
				if strings.TrimSpace(message) == "" {
					message = "当前平台暂不支持服务端自更新"
				}
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": message})
				return
			}
			reservation, err := systemUpdater.ReserveStart()
			if err != nil {
				if errors.Is(err, errSystemUpdateInProgress) {
					writeJSON(w, http.StatusConflict, map[string]string{"error": "当前已有服务端更新任务正在执行"})
					return
				}
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			started := false
			defer func() {
				if !started {
					reservation.Cancel()
				}
			}()
			checkCtx, cancelCheck := releaseCheckContext(r)
			releaseInfo, err := systemUpdater.CheckLatest(checkCtx)
			cancelCheck()
			if err != nil {
				writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
				return
			}
			if handleReleaseUpdateGate(w, releaseInfo) {
				return
			}
			dockerManaged := updater.CanDockerManagedUpdate()
			if message := systemUpdateReleaseAssetError(releaseInfo, dockerManaged); message != "" {
				writeJSON(w, http.StatusBadGateway, map[string]string{"error": message})
				return
			}
			err = reservation.Start(releaseInfo, dockerManaged, func() error {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
				defer cancel()
				if dockerManaged {
					dockerUpdater, err := updater.NewDockerManagedUpdaterContext(ctx)
					if err != nil {
						return err
					}
					defer dockerUpdater.Close()
					targetImage, err := updater.ResolveDockerTargetImage(dockerUpdater.CurrentImage(), releaseInfo.LatestVersion)
					if err != nil {
						return fmt.Errorf("解析 Docker 目标镜像失败: %w", err)
					}
					return dockerUpdater.LaunchSelfContainerUpdate(ctx, targetImage, "")
				}
				if err := systemUpdater.client.ApplyReleaseAsset(ctx, releaseInfo.LatestVersion, releaseInfo.DownloadURL, releaseInfo.ChecksumURL); err != nil {
					return err
				}
				time.Sleep(700 * time.Millisecond)
				if store.requestRestart() {
					return nil
				}
				return restartServerSelfWithRollback()
			})
			if err != nil {
				if errors.Is(err, errSystemUpdateInProgress) {
					writeJSON(w, http.StatusConflict, map[string]string{"error": "当前已有服务端更新任务正在执行"})
					return
				}
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			started = true
			writeJSON(w, http.StatusAccepted, map[string]string{
				"status":         "started",
				"target_version": releaseInfo.LatestVersion,
			})
		default:
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		}
	}))

	// F7：后台首页「主控状态」数据源。CPU 百分比读采样缓存，请求不阻塞。
	adminMux.HandleFunc("/api/v1/admin/system/status", requireAdminJWT(store, cfg.JWTSecret, trustedProxyHeaders, handleAdminSystemStatus(store, hub, systemStatusMonitor)))

	// F7：后台首页「网络连通性」数据源。注册在 admin mux 上，分离部署（后台
	// 单独监听端口）时同样可用；信号量与 publicHistorySem 同规格限并发。
	probesOverviewSem := make(chan struct{}, probesOverviewConcurrency)
	adminMux.HandleFunc("/api/v1/admin/probes/overview", requireAdminJWT(store, cfg.JWTSecret, trustedProxyHeaders, handleAdminProbesOverview(store, probesOverviewSem)))

	adminMux.HandleFunc("/api/v1/admin/config/export", requireAdminJWT(store, cfg.JWTSecret, trustedProxyHeaders, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		payload := store.ExportConfig()
		data, err := json.MarshalIndent(payload, "", "  ")
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "export failed"})
			return
		}
		filename := fmt.Sprintf("cybermonitor-config-%s.json", time.Now().Format("20060102-150405"))
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(data)
	}))

	adminMux.HandleFunc("/api/v1/admin/config/import", requireAdminJWT(store, cfg.JWTSecret, trustedProxyHeaders, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		var payload ConfigTransferData
		if err := decodeJSON(w, r, &payload); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
			return
		}
		view, err := store.ImportConfig(payload)
		if err != nil {
			if errors.Is(err, errPersistFailed) {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "保存已生效但落盘失败，请检查服务端磁盘"})
				return
			}
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		fillAgentEndpointSuggestion(r, &view)
		if err := refreshAdminSessionCookie(w, r, cfg.JWTSecret, store, trustedProxyHeaders); err != nil {
			log.Printf("导入配置后刷新会话 cookie 失败: %v", err)
		}
		broadcastStoreSnapshot(hub, store)
		writeJSON(w, http.StatusOK, map[string]any{
			"settings": view,
		})
	}))

	adminMux.HandleFunc("/api/v1/admin/alerts/test", requireAdminJWT(store, cfg.JWTSecret, trustedProxyHeaders, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		var req struct {
			Webhook         string         `json:"webhook"`
			TelegramToken   string         `json:"telegram_token"`
			TelegramUserIDs []int64        `json:"telegram_user_ids"`
			TelegramUserID  int64          `json:"telegram_user_id"`
			Channel         *NotifyChannel `json:"channel"`
		}
		if err := decodeJSON(w, r, &req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
			return
		}
		// F5 新请求体 {channel}：接受未保存草稿；secret 为空时用同 ID 已存值补齐，
		// 返回 {ok, error, latency_ms} 并写入该渠道的 LastTest。
		if req.Channel != nil {
			draft := cloneNotifyChannel(*req.Channel)
			if stored := store.NotifyChannelByID(draft.ID); stored != nil {
				// secret 为空时用同 ID 已存值补齐，草稿可以只改非敏感字段。
				draft = mergeNotifyChannelSecrets([]NotifyChannel{draft}, []NotifyChannel{*stored})[0]
			}
			ctx, cancel := context.WithTimeout(r.Context(), notifySendTimeout)
			defer cancel()
			started := time.Now()
			err := sendChannelTestMessage(ctx, draft, store.SiteTitle())
			latencyMs := time.Since(started).Milliseconds()
			result := ChannelTestResult{
				At:        time.Now().Unix(),
				Ok:        err == nil,
				LatencyMs: latencyMs,
			}
			if err != nil {
				result.Error = err.Error()
			}
			store.RecordChannelTest(draft.ID, result)
			payload := map[string]any{
				"ok":         result.Ok,
				"latency_ms": latencyMs,
			}
			if result.Error != "" {
				payload["error"] = result.Error
			}
			writeJSON(w, http.StatusOK, payload)
			return
		}
		// 旧请求体：行为保持不变（请求字段、响应结构与状态码均兼容）。
		webhook := strings.TrimSpace(req.Webhook)
		telegramToken := strings.TrimSpace(req.TelegramToken)
		telegramUserIDs := normalizeTelegramUserIDs(req.TelegramUserIDs)
		if len(telegramUserIDs) == 0 && req.TelegramUserID > 0 {
			telegramUserIDs = []int64{req.TelegramUserID}
		}
		if webhook == "" {
			webhook = store.AlertWebhook()
		}
		if telegramToken == "" || len(telegramUserIDs) == 0 {
			cfgToken, cfgUserIDs := store.TelegramSettings()
			if telegramToken == "" {
				telegramToken = cfgToken
			}
			if len(telegramUserIDs) == 0 {
				telegramUserIDs = cfgUserIDs
			}
		}
		if webhook == "" && (telegramToken == "" || len(telegramUserIDs) == 0) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "请先配置飞书或 Telegram 告警"})
			return
		}
		siteTitle := store.SiteTitle()
		var errs []string
		if webhook != "" {
			if err := sendFeishuTest(webhook, siteTitle); err != nil {
				errs = append(errs, err.Error())
			}
		}
		if telegramToken != "" && len(telegramUserIDs) > 0 {
			errs = append(errs, sendTelegramTest(telegramToken, telegramUserIDs, siteTitle)...)
		}
		if len(errs) > 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": strings.Join(errs, "; ")})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	}))

	adminMux.HandleFunc("/api/v1/admin/alerts/rules/preview", requireAdminJWT(store, cfg.JWTSecret, trustedProxyHeaders, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		var rule AlertRule
		if err := decodeJSON(w, r, &rule); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
			return
		}
		results, err := store.PreviewAlertRule(rule, time.Now())
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"results": results})
	}))

	adminMux.HandleFunc("/api/v1/admin/ai/test", requireAdminJWT(store, cfg.JWTSecret, trustedProxyHeaders, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		var req struct {
			Provider string            `json:"provider"`
			Config   *AIProviderConfig `json:"config"`
		}
		if err := decodeJSON(w, r, &req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
			return
		}
		if strings.TrimSpace(req.Provider) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "provider required"})
			return
		}
		settings, err := store.AISettings()
		if err != nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": err.Error()})
			return
		}
		selection, err := resolveAIProviderSelection(settings, req.Provider, req.Config)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 18*time.Second)
		defer cancel()
		if err := testAIProvider(ctx, selection.Provider, selection.Config); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	}))

	adminMux.HandleFunc("/api/v1/admin/ai/models", requireAdminJWT(store, cfg.JWTSecret, trustedProxyHeaders, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		var req struct {
			Provider string            `json:"provider"`
			Config   *AIProviderConfig `json:"config"`
		}
		if err := decodeJSON(w, r, &req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
			return
		}
		if strings.TrimSpace(req.Provider) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "provider required"})
			return
		}
		settings, err := store.AISettings()
		if err != nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": err.Error()})
			return
		}
		selection, err := resolveAIProviderSelectionForModels(settings, req.Provider, req.Config)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 18*time.Second)
		defer cancel()
		models, err := listAIModels(ctx, selection.Provider, selection.Config)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"models": models})
	}))

	publicMux.HandleFunc("/api/v1/agent/config", agentConfigHTTPHandler(agentAPI))

	publicMux.HandleFunc("/api/v1/agent/register", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		nodeID, agentToken, apiErr := agentAPI.registerNormalized(r.URL.Query().Get("node_id"), r.Header.Get("X-AGENT-TOKEN"))
		if apiErr != nil {
			writeJSON(w, apiErr.statusCode, map[string]string{"error": apiErr.message})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{
			"node_id":     nodeID,
			"agent_token": agentToken,
		})
	})

	publicMux.HandleFunc("/api/v1/agent/update/report", agentUpdateReportHTTPHandler(agentAPI))

	type wsAuthMode int
	const (
		wsAuthPublic wsAuthMode = iota
		wsAuthRequired
		wsAuthMixed
	)

	wsHandler := func(mode wsAuthMode) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			audience := "public"
			adminTokenSalt := ""
			var adminExpiresAt time.Time
			explicitToken := extractExplicitToken(r)
			switch mode {
			case wsAuthRequired:
				if extractToken(r) == "" {
					writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
					return
				}
				if explicitToken == "" && !isSameOrigin(r, trustedProxyHeaders) {
					writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
					return
				}
				claims, err := validateAdminJWTClaims(store, cfg.JWTSecret, r)
				if err != nil {
					writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
					return
				}
				audience = "admin"
				adminTokenSalt = store.Credentials().TokenSalt
				if claims != nil && claims.ExpiresAt != nil {
					adminExpiresAt = claims.ExpiresAt.Time
				}
			case wsAuthPublic:
			case wsAuthMixed:
				if extractToken(r) == "" {
					break
				}
				if explicitToken == "" && !isSameOrigin(r, trustedProxyHeaders) {
					break
				}
				claims, err := validateAdminJWTClaims(store, cfg.JWTSecret, r)
				if err != nil {
					if explicitToken != "" {
						writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
						return
					}
					break
				}
				audience = "admin"
				adminTokenSalt = store.Credentials().TokenSalt
				if claims != nil && claims.ExpiresAt != nil {
					adminExpiresAt = claims.ExpiresAt.Time
				}
			}
			// 公开（未认证）连接同时受全局与按真实客户端 IP 上限约束：超限在 Upgrade
			// 之前直接 503，不支付全量快照序列化与两条 goroutine 的成本。管理端连接不
			// 占额度，公开流量饱和时仍可建连。
			isPublic := audience == "public"
			releaseQuota := func() {}
			if isPublic {
				release, ok := publicWSQuota.acquire(clientIPFromRequest(r, trustedProxyHeaders))
				if !ok {
					writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "too many connections"})
					return
				}
				releaseQuota = release
			}
			upgrader := websocket.Upgrader{
				EnableCompression: true,
				CheckOrigin: func(request *http.Request) bool {
					if audience == "admin" && extractExplicitToken(request) == "" {
						return isSameOrigin(request, trustedProxyHeaders)
					}
					return true
				},
			}
			conn, err := upgrader.Upgrade(w, r, nil)
			if err != nil {
				releaseQuota()
				return
			}
			configureWSConn(conn)
			var (
				variant  string
				snapshot Snapshot
			)
			if audience == "admin" {
				variant = adminVariant
				snapshot = adminStoreSnapshot(store)
			} else {
				variant = publicVariantBalanced
				snapshot = storeSnapshot(store)
			}
			payload, err := json.Marshal(snapshot)
			if err != nil {
				log.Printf("序列化初始节点快照失败: %v", err)
				releaseQuota()
				_ = conn.Close()
				return
			}
			client, err := hub.AddWithOnClose(conn, variant, adminTokenSalt, adminExpiresAt, payload, releaseQuota)
			if err != nil {
				log.Printf("WebSocket 初始入队失败: %v", err)
				releaseQuota()
				_ = conn.Close()
				return
			}

			go writeLoop(client, hub)
			go readLoop(client, hub)
		}
	}

	if splitMode {
		publicMux.HandleFunc("/ws", wsHandler(wsAuthPublic))
		adminMux.HandleFunc("/ws", wsHandler(wsAuthRequired))
	} else {
		publicMux.HandleFunc("/ws", wsHandler(wsAuthMixed))
	}

	assetsRoot, err := fs.Sub(webRoot, "public/assets")
	if err != nil {
		return publicMux, adminMux, err
	}
	assetsHandler := http.StripPrefix("/assets/", withEmbeddedAssetCache(assetsRoot, publicAssetCacheControl, http.FileServer(http.FS(assetsRoot))))

	adminDistRoot, err := fs.Sub(webRoot, "dist/admin")
	if err != nil {
		return publicMux, adminMux, err
	}
	adminDistFileServer := withEmbeddedAssetCache(adminDistRoot, adminAssetCacheControl, http.FileServer(http.FS(adminDistRoot)))
	publicMux.Handle("/assets/", assetsHandler)
	if splitMode {
		adminMux.Handle("/assets/", assetsHandler)
	}

	if !splitMode {
		publicMux.HandleFunc("/dashboard", func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/dashboard" {
				http.NotFound(w, r)
				return
			}
			http.Redirect(w, r, forwardedPrefixedPath(r, "/", trustedProxyHeaders), http.StatusFound)
		})
	}

	writePublicIndexHTML := func(w http.ResponseWriter, r *http.Request) {
		htmlText, err := publicIndexHTML()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "index not found"})
			return
		}
		if prefix := forwardedPrefix(r, trustedProxyHeaders); prefix != "" {
			baseTag := `<base href="` + html.EscapeString(prefix+"/") + `" />`
			if strings.Contains(htmlText, "<head>") {
				htmlText = strings.Replace(htmlText, "<head>", "<head>"+baseTag, 1)
			} else {
				htmlText = baseTag + htmlText
			}
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(htmlText))
	}

	writeAdminAppHTML := func(w http.ResponseWriter, r *http.Request) {
		htmlText, err := adminIndexHTML()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "admin app not found"})
			return
		}
		htmlText = strings.Replace(htmlText, "<title>CyberMonitor 管理后台</title>", "<title>"+html.EscapeString(adminDocumentTitle(store.SiteTitle()))+"</title>", 1)
		bootPayload, err := buildAdminBootPayload(store, r, trustedProxyHeaders)
		if err == nil {
			bootMeta := `<meta name="cm-admin-boot" content="` + bootPayload + `" />`
			if strings.Contains(htmlText, "</head>") {
				htmlText = strings.Replace(htmlText, "</head>", bootMeta+"</head>", 1)
			} else {
				htmlText = bootMeta + htmlText
			}
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(htmlText))
	}

	serveAdminDistAt := func(w http.ResponseWriter, r *http.Request, prefix string) {
		trimmedPath := strings.TrimPrefix(r.URL.Path, prefix)
		if trimmedPath == r.URL.Path {
			http.NotFound(w, r)
			return
		}
		next := r.Clone(r.Context())
		next.URL.Path = "/" + strings.TrimPrefix(trimmedPath, "/")
		if r.URL.RawPath != "" {
			trimmedRawPath := strings.TrimPrefix(r.URL.RawPath, prefix)
			next.URL.RawPath = "/" + strings.TrimPrefix(trimmedRawPath, "/")
		}
		adminDistFileServer.ServeHTTP(w, next)
	}

	handleAdminRequest := func(w http.ResponseWriter, r *http.Request) bool {
		adminPath := store.AdminPath()
		adminPrefix := adminPath + "/"

		switch r.URL.Path {
		case adminPath:
			http.Redirect(w, r, forwardedPrefixedPath(r, adminPrefix, trustedProxyHeaders), http.StatusFound)
			return true
		case adminPrefix:
			writeAdminAppHTML(w, r)
			return true
		}

		if strings.HasPrefix(r.URL.Path, adminPrefix) {
			serveAdminDistAt(w, r, adminPrefix)
			return true
		}

		return false
	}

	if splitMode {
		adminMux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			if handleAdminRequest(w, r) {
				return
			}
			http.NotFound(w, r)
		})

		publicMux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/", "/dashboard":
				writePublicIndexHTML(w, r)
				return
			default:
				http.NotFound(w, r)
			}
		})
	} else {
		publicMux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			if handleAdminRequest(w, r) {
				return
			}
			if r.URL.Path != "/" {
				http.NotFound(w, r)
				return
			}
			writePublicIndexHTML(w, r)
		})
	}

	return publicMux, adminMux, nil
}

type embeddedAssetCacheMeta struct {
	etag         string
	cacheControl string
}

var hashedAdminAssetPattern = regexp.MustCompile(`^assets/.+-[A-Za-z0-9_-]{8,}\.[a-z0-9]+$`)

func publicAssetCacheControl(relPath string) string {
	switch strings.ToLower(path.Ext(relPath)) {
	case ".woff2", ".woff":
		return "public, max-age=604800"
	default:
		return "no-cache"
	}
}

func adminAssetCacheControl(relPath string) string {
	if hashedAdminAssetPattern.MatchString(relPath) {
		return "private, max-age=31536000, immutable"
	}
	return "no-cache"
}

func indexEmbeddedAssets(root fs.FS, cacheControlFor func(string) string) map[string]embeddedAssetCacheMeta {
	assets := make(map[string]embeddedAssetCacheMeta)
	if root == nil {
		return assets
	}
	_ = fs.WalkDir(root, ".", func(relPath string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		cleaned := strings.TrimPrefix(path.Clean("/"+relPath), "/")
		if cleaned == "" || strings.EqualFold(path.Ext(cleaned), ".html") {
			return nil
		}
		data, err := fs.ReadFile(root, relPath)
		if err != nil {
			return nil
		}
		sum := sha256.Sum256(data)
		assets[cleaned] = embeddedAssetCacheMeta{
			etag:         fmt.Sprintf(`W/"%x"`, sum[:8]),
			cacheControl: cacheControlFor(cleaned),
		}
		return nil
	})
	return assets
}

func withEmbeddedAssetCache(root fs.FS, cacheControlFor func(string) string, next http.Handler) http.Handler {
	assets := indexEmbeddedAssets(root, cacheControlFor)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		relPath := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
		meta, ok := assets[relPath]
		if !ok {
			w.Header().Set("Cache-Control", "no-store")
			if relPath != "" && root != nil {
				if _, err := fs.Stat(root, relPath); errors.Is(err, fs.ErrNotExist) {
					http.NotFound(w, r)
					return
				}
			}
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Cache-Control", meta.cacheControl)
		w.Header().Set("ETag", meta.etag)
		if (r.Method == http.MethodGet || r.Method == http.MethodHead) &&
			r.Header.Get("Range") == "" &&
			ifNoneMatchMatches(r.Header.Get("If-None-Match"), meta.etag) {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func ifNoneMatchMatches(header, etag string) bool {
	header = strings.TrimSpace(header)
	if header == "" || etag == "" {
		return false
	}
	if header == "*" {
		return true
	}
	target := strings.TrimPrefix(strings.TrimSpace(etag), "W/")
	for _, part := range strings.Split(header, ",") {
		candidate := strings.TrimSpace(part)
		if candidate == "" {
			continue
		}
		if candidate == "*" {
			return true
		}
		if strings.TrimPrefix(candidate, "W/") == target {
			return true
		}
	}
	return false
}
