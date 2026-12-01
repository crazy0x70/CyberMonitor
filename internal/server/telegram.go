package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	telegramSendConcurrency = 4
	telegramPollIdleDelay   = 2 * time.Second
	telegramAIWindow        = time.Minute
	telegramAILimit         = 3
)

var telegramConfigWatchInterval = 250 * time.Millisecond

var defaultTelegramBotClient = sync.OnceValue(func() *http.Client {
	return telegramBotHTTPClient(12*time.Second, false)
})

const telegramBackoffCap = time.Minute

func telegramBackoffDelay(err error) time.Duration {
	var apiErr *telegramAPIError
	if err != nil && errors.As(err, &apiErr) {
		switch {
		case apiErr.statusCode == 429:
			if apiErr.retryAfter > 0 {
				return min(apiErr.retryAfter, telegramBackoffCap)
			}
			return 8 * time.Second
		case apiErr.permanent():
			return 30 * time.Second
		}
	}
	return telegramPollIdleDelay
}

func telegramRequestErrorMessage(err error) string {
	if err == nil {
		return ""
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		if urlErr.Err != nil {
			return urlErr.Err.Error()
		}
		if urlErr.Op != "" {
			return urlErr.Op
		}
	}
	return err.Error()
}

type telegramUpdateResponse struct {
	Ok          bool             `json:"ok"`
	Result      []telegramUpdate `json:"result"`
	Description string           `json:"description,omitempty"`
}

type telegramSendResponse struct {
	Ok          bool   `json:"ok"`
	Description string `json:"description,omitempty"`
}

type telegramUpdate struct {
	UpdateID int64            `json:"update_id"`
	Message  *telegramMessage `json:"message"`
}

type telegramMessage struct {
	MessageID int64         `json:"message_id"`
	Text      string        `json:"text"`
	From      *telegramUser `json:"from"`
	Chat      *telegramChat `json:"chat"`
}

type telegramUser struct {
	ID       int64  `json:"id"`
	IsBot    bool   `json:"is_bot,omitempty"`
	Username string `json:"username,omitempty"`
}

type telegramChat struct {
	ID   int64  `json:"id"`
	Type string `json:"type,omitempty"`
}

func telegramBotHTTPClient(timeout time.Duration, allowPrivate bool) *http.Client {
	dialContext := restrictedCallbackDialContext(defaultCallbackResolver, defaultCallbackDialer)
	if allowPrivate {
		dialContext = defaultCallbackDialer
	}
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			DialContext:           dialContext,
			TLSHandshakeTimeout:   5 * time.Second,
			ExpectContinueTimeout: time.Second,
			IdleConnTimeout:       60 * time.Second,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func normalizeTelegramBotAPIEndpoint(raw string) string {
	endpoint := strings.TrimRight(strings.TrimSpace(raw), "/")
	if endpoint == "" {
		return defaultTelegramAPIEndpoint
	}
	return endpoint
}

func telegramBotTargetKey(cfg telegramBotConfig) (targetKey, apiEndpoint string, userIDs []int64, active bool) {
	token := strings.TrimSpace(cfg.Token)
	userIDs = normalizeTelegramUserIDs(cfg.UserIDs)
	if token == "" || len(userIDs) == 0 {
		return "", "", nil, false
	}
	apiEndpoint = normalizeTelegramBotAPIEndpoint(cfg.APIEndpoint)
	return fmt.Sprintf("%s|%s|%t", apiEndpoint, token, cfg.AllowPrivate), apiEndpoint, userIDs, true
}

func telegramAllowedUserSet(userIDs []int64) map[int64]struct{} {
	allowed := make(map[int64]struct{}, len(userIDs))
	for _, id := range userIDs {
		if id > 0 {
			allowed[id] = struct{}{}
		}
	}
	return allowed
}

func startTelegramBot(ctx context.Context, store *Store) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		restrictedClient := telegramBotHTTPClient(15*time.Second, false)
		allowPrivateClient := telegramBotHTTPClient(15*time.Second, true)
		defer restrictedClient.CloseIdleConnections()
		defer allowPrivateClient.CloseIdleConnections()
		var offset int64
		var lastTarget string
		menuSetupPending := false
		for {
			select {
			case <-ctx.Done():
				return
			default:
			}

			botCfg := store.TelegramBotConfig()
			targetKey, apiEndpoint, _, active := telegramBotTargetKey(botCfg)
			if !active {
				if lastTarget != "" {
					lastTarget = ""
					offset = 0
					menuSetupPending = false
					restrictedClient.CloseIdleConnections()
					allowPrivateClient.CloseIdleConnections()
				}
				if !waitTelegramPollOrConfigChange(ctx, store, "", false, telegramPollIdleDelay) {
					return
				}
				continue
			}
			token := strings.TrimSpace(botCfg.Token)
			client := restrictedClient
			if botCfg.AllowPrivate {
				client = allowPrivateClient
			}
			if apiEndpoint != defaultTelegramAPIEndpoint {
				if err := validateNotifyBaseURL(apiEndpoint, botCfg.AllowPrivate); err != nil {
					log.Printf("Telegram API 地址无效，跳过轮询: %v", err)
					if !waitTelegramPollOrConfigChange(ctx, store, targetKey, true, 30*time.Second) {
						return
					}
					continue
				}
			}
			if targetKey != lastTarget {
				offset = 0
				lastTarget = targetKey
				menuSetupPending = true
			}
			if menuSetupPending {
				if err := setTelegramCommandsWithEndpoint(ctx, client, apiEndpoint, token); err != nil {
					log.Printf("Telegram 菜单设置失败，将自动重试: %v", err)
				} else {
					menuSetupPending = false
				}
			}

			// 轮询期间监听配置变化：一旦 Bot 被停用、切换 Token 或切换端点，立即取消在途长轮询。
			pollCtx, pollCancel := context.WithCancel(ctx)
			watchDone := make(chan struct{})
			go func() {
				defer close(watchDone)
				watchInterval := telegramConfigWatchInterval
				if watchInterval <= 0 {
					watchInterval = 250 * time.Millisecond
				}
				ticker := time.NewTicker(watchInterval)
				defer ticker.Stop()
				for {
					select {
					case <-pollCtx.Done():
						return
					case <-ticker.C:
						nextKey, _, _, nextActive := telegramBotTargetKey(store.TelegramBotConfig())
						if !nextActive || nextKey != targetKey {
							pollCancel()
							return
						}
					}
				}
			}()
			updates, err := fetchTelegramUpdatesWithEndpoint(pollCtx, client, apiEndpoint, token, offset)
			configChanged := pollCtx.Err() != nil && ctx.Err() == nil
			pollCancel()
			<-watchDone
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				if configChanged {
					continue
				}
				log.Printf("Telegram 轮询失败: %v", err)
				if !waitTelegramPollOrConfigChange(ctx, store, targetKey, true, telegramBackoffDelay(err)) {
					return
				}
				continue
			}
			for _, update := range updates {
				if update.UpdateID >= offset {
					offset = update.UpdateID + 1
				}
				// 每条消息执行前复核最新配置，防止 10s 长轮询返回期间 Bot 停用、轮换 Token 或移除用户。
				freshKey, _, freshUserIDs, freshActive := telegramBotTargetKey(store.TelegramBotConfig())
				if !freshActive || freshKey != targetKey {
					break
				}
				if update.Message == nil || update.Message.From == nil || update.Message.Chat == nil {
					continue
				}
				if update.Message.From.IsBot {
					continue
				}
				if update.Message.Chat.Type != "private" {
					continue
				}
				allowed := telegramAllowedUserSet(freshUserIDs)
				if !isAllowedTelegramUser(allowed, update.Message.From.ID, update.Message.Chat.ID) {
					continue
				}
				command := strings.TrimSpace(update.Message.Text)
				if command == "" {
					continue
				}
				reply := handleTelegramCommand(ctx, command, store, update.Message.From.ID, update.Message.Chat.ID)
				if reply == "" {
					continue
				}
				// 回复前再次复核，避免长耗时 /ai 结束后向已停用/已吊销权限的会话回发。
				replyKey, _, replyUserIDs, replyActive := telegramBotTargetKey(store.TelegramBotConfig())
				if !replyActive || replyKey != targetKey || !isAllowedTelegramUser(telegramAllowedUserSet(replyUserIDs), update.Message.From.ID, update.Message.Chat.ID) {
					break
				}
				if err := sendTelegramMessageWithEndpoint(ctx, client, apiEndpoint, token, update.Message.Chat.ID, reply); err != nil {
					log.Printf("Telegram 回复失败: %v", err)
				}
			}
		}
	}()
	return done
}

func waitTelegramPoll(ctx context.Context, delay time.Duration) bool {
	if delay <= 0 {
		return true
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func waitTelegramPollOrConfigChange(ctx context.Context, store *Store, currentKey string, currentActive bool, delay time.Duration) bool {
	if delay <= 0 {
		return true
	}
	watchInterval := telegramConfigWatchInterval
	if watchInterval <= 0 {
		watchInterval = 250 * time.Millisecond
	}
	if store == nil || watchInterval >= delay {
		return waitTelegramPoll(ctx, delay)
	}
	deadline := time.NewTimer(delay)
	defer deadline.Stop()
	ticker := time.NewTicker(watchInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return false
		case <-deadline.C:
			return true
		case <-ticker.C:
			nextKey, _, _, nextActive := telegramBotTargetKey(store.TelegramBotConfig())
			if nextActive != currentActive || nextKey != currentKey {
				return true
			}
		}
	}
}

func fetchTelegramUpdates(ctx context.Context, client *http.Client, token string, offset int64) ([]telegramUpdate, error) {
	return fetchTelegramUpdatesWithEndpoint(ctx, client, defaultTelegramAPIEndpoint, token, offset)
}

func fetchTelegramUpdatesWithEndpoint(ctx context.Context, client *http.Client, apiEndpoint, token string, offset int64) ([]telegramUpdate, error) {
	if client == nil {
		client = defaultTelegramBotClient()
	}
	if err := validateTelegramToken(token); err != nil {
		return nil, err
	}
	baseURL := normalizeTelegramBotAPIEndpoint(apiEndpoint)
	values := url.Values{}
	values.Set("timeout", "10")
	values.Set("allowed_updates", "[\"message\"]")
	if offset > 0 {
		values.Set("offset", fmt.Sprintf("%d", offset))
	}
	endpoint := fmt.Sprintf("%s/bot%s/getUpdates?%s", baseURL, token, values.Encode())
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("请求更新失败: %s", telegramRequestErrorMessage(err))
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("请求更新失败: %s", telegramRequestErrorMessage(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, &telegramAPIError{
			statusCode: resp.StatusCode,
			err:        fmt.Errorf("更新返回重定向(%d)，已拒绝跟随重定向", resp.StatusCode),
		}
	}
	if resp.StatusCode >= 300 {
		body, _ := readResponseBodyLimited(resp.Body)
		apiErr := &telegramAPIError{
			statusCode: resp.StatusCode,
			err:        fmt.Errorf("更新响应错误: %d %s", resp.StatusCode, sampleNotifyBody(body)),
		}
		if seconds, parseErr := strconv.Atoi(strings.TrimSpace(resp.Header.Get("Retry-After"))); parseErr == nil && seconds > 0 {
			apiErr.retryAfter = time.Duration(seconds) * time.Second
		}
		return nil, apiErr
	}
	var payload telegramUpdateResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&payload); err != nil {
		return nil, fmt.Errorf("解析更新失败: %w", err)
	}
	if !payload.Ok {
		return nil, errors.New(formatTelegramError(payload.Description, "更新返回失败"))
	}
	return payload.Result, nil
}

const telegramMessageLimit = 4000

// sendTelegramTest 维持旧测试推送语义（消息文案、错误聚合不变），内部改走 F5 的
// telegram Notifier（parse_mode=HTML + 文本转义，经 SSRF 防护客户端发送）。
func sendTelegramTest(token string, userIDs []int64, siteTitle string) []string {
	notifier, err := newNotifier(NotifyChannel{
		ID:      legacyTelegramChannelID,
		Type:    notifyChannelTypeTelegram,
		Enabled: true,
		Config:  map[string]string{"chat_ids": joinTelegramChatIDs(userIDs)},
		Secrets: map[string]string{"bot_token": strings.TrimSpace(token)},
	})
	if err != nil {
		return []string{err.Error()}
	}
	message := fmt.Sprintf("【%s】Telegram 告警测试 %s", normalizeSiteTitle(siteTitle), time.Now().Format("2006-01-02 15:04:05"))
	ctx, cancel := context.WithTimeout(context.Background(), notifySendTimeout)
	defer cancel()
	if err := notifier.Send(ctx, NotifyMessage{Text: message}); err != nil {
		return []string{err.Error()}
	}
	return nil
}

type telegramAPIError struct {
	statusCode int
	retryAfter time.Duration
	err        error
}

func (e *telegramAPIError) Error() string { return e.err.Error() }
func (e *telegramAPIError) Unwrap() error { return e.err }

func (e *telegramAPIError) permanent() bool {
	return e.statusCode == 400 || e.statusCode == 401 || e.statusCode == 403 || e.statusCode == 404
}

func telegramBotAPICall(ctx context.Context, client *http.Client, token, method string, payload any, label string) (telegramSendResponse, error) {
	return telegramBotAPICallWithEndpoint(ctx, client, defaultTelegramAPIEndpoint, token, method, payload, label)
}

func telegramBotAPICallWithEndpoint(ctx context.Context, client *http.Client, apiEndpoint, token, method string, payload any, label string) (telegramSendResponse, error) {
	if err := validateTelegramToken(token); err != nil {
		return telegramSendResponse{}, err
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return telegramSendResponse{}, fmt.Errorf("telegram %s编码失败: %w", label, err)
	}
	baseURL := normalizeTelegramBotAPIEndpoint(apiEndpoint)
	endpoint := fmt.Sprintf("%s/bot%s/%s", baseURL, token, method)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(data))
	if err != nil {
		return telegramSendResponse{}, fmt.Errorf("telegram %s请求创建失败: %s", label, telegramRequestErrorMessage(err))
	}
	req.Header.Set("Content-Type", "application/json")
	if client == nil {
		client = defaultTelegramBotClient()
	}
	resp, err := client.Do(req)
	if err != nil {
		return telegramSendResponse{}, fmt.Errorf("telegram %s发送失败: %s", label, telegramRequestErrorMessage(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return telegramSendResponse{}, &telegramAPIError{
			statusCode: resp.StatusCode,
			err:        fmt.Errorf("telegram %s返回重定向(%d)，已拒绝跟随重定向", label, resp.StatusCode),
		}
	}
	if resp.StatusCode >= 300 {
		body, _ := readResponseBodyLimited(resp.Body)
		return telegramSendResponse{}, &telegramAPIError{
			statusCode: resp.StatusCode,
			err:        fmt.Errorf("telegram %s响应错误: %d %s", label, resp.StatusCode, sampleNotifyBody(body)),
		}
	}
	var result telegramSendResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&result); err != nil {
		return telegramSendResponse{}, fmt.Errorf("telegram %s响应解析失败: %w", label, err)
	}
	if !result.Ok {
		return telegramSendResponse{}, errors.New(formatTelegramError(result.Description, "telegram "+label+"失败"))
	}
	return result, nil
}

func sendTelegramMessage(ctx context.Context, token string, userID int64, text string) error {
	return sendTelegramMessageWithEndpoint(ctx, nil, defaultTelegramAPIEndpoint, token, userID, text)
}

func sendTelegramMessageWithEndpoint(ctx context.Context, client *http.Client, apiEndpoint, token string, userID int64, text string) error {
	if userID <= 0 {
		return errors.New("telegram 用户 ID 无效")
	}
	if strings.TrimSpace(text) == "" {
		return errors.New("telegram 消息为空")
	}
	chunks := splitTelegramMessage(text, telegramMessageLimit, nil)
	for _, chunk := range chunks {
		payload := map[string]any{
			"chat_id": userID,
			"text":    chunk,
		}
		if _, err := telegramBotAPICallWithEndpoint(ctx, client, apiEndpoint, token, "sendMessage", payload, "消息"); err != nil {
			return err
		}
	}
	return nil
}

func handleTelegramCommand(ctx context.Context, command string, store *Store, userID, chatID int64) string {
	parts := strings.Fields(command)
	if len(parts) == 0 {
		return ""
	}
	cmd := parts[0]
	if idx := strings.Index(cmd, "@"); idx > 0 {
		cmd = cmd[:idx]
	}
	switch cmd {
	case "/start", "/help":
		return buildTelegramHelp()
	case "/cmall":
		return buildTelegramAllStats(store)
	case "/server":
		return buildTelegramServerList(store)
	case "/status":
		if len(parts) < 2 {
			return "用法: /status 服务器ID"
		}
		return buildTelegramServerStatus(store, parts[1])
	case "/alarmson":
		return handleTelegramAlarmToggle(store, parts, true)
	case "/alarmsoff":
		return handleTelegramAlarmToggle(store, parts, false)
	case "/ai":
		return handleTelegramAICommand(ctx, command, store, userID, chatID)
	default:
		return buildTelegramHelp()
	}
}

func buildTelegramHelp() string {
	return strings.Join([]string{
		"已启用 CyberMonitor 告警机器人",
		"可用命令：",
		"/cmall 查看所有服务器统计",
		"/server 查看服务器列表",
		"/status <服务器ID> 查看服务器状态",
		"/alarmson <服务器ID> 开启告警",
		"/alarmsoff <服务器ID> 关闭告警",
		"/ai <问题> AI 运维查询",
	}, "\n")
}

func handleTelegramAICommand(ctx context.Context, command string, store *Store, userID, chatID int64) string {
	parts := strings.Fields(command)
	if len(parts) < 2 {
		return "用法: /ai 你的问题"
	}
	query := strings.TrimSpace(strings.Join(parts[1:], " "))
	if query == "" {
		return "用法: /ai 你的问题"
	}
	if enabled, serverID, ok := parseAIAlertToggle(query, store); ok {
		return toggleAlertForServer(store, serverID, enabled)
	}
	rateKey := fmt.Sprintf("telegram-ai:%d:%d", userID, chatID)
	if !store.allowAgentRate(rateKey, telegramAIWindow, telegramAILimit, time.Now(), false) {
		return "AI 查询过于频繁，请稍后再试"
	}
	ctx, cancel := context.WithTimeout(ctx, 18*time.Second)
	defer cancel()
	answer, err := runAIQuery(ctx, store, query)
	if err != nil {
		return fmt.Sprintf("AI 查询失败: %s", err.Error())
	}
	return answer
}

func handleTelegramAlarmToggle(store *Store, parts []string, enabled bool) string {
	if len(parts) < 2 {
		if enabled {
			return "用法: /alarmson 服务器ID"
		}
		return "用法: /alarmsoff 服务器ID"
	}
	serverID := strings.TrimSpace(parts[1])
	if serverID == "" {
		if enabled {
			return "用法: /alarmson 服务器ID"
		}
		return "用法: /alarmsoff 服务器ID"
	}
	return toggleAlertForServer(store, serverID, enabled)
}

func toggleAlertForServer(store *Store, serverID string, enabled bool) string {
	_, display, ok, err := store.UpdateAlertEnabledByServerID(serverID, enabled)
	if err != nil {
		return "操作已生效但落盘失败，重启后可能回退，请检查服务端磁盘"
	}
	if !ok {
		return fmt.Sprintf("未找到服务器: %s", serverID)
	}
	action := "已开启"
	if !enabled {
		action = "已关闭"
	}
	if strings.TrimSpace(display) == "" {
		display = serverID
	}
	return fmt.Sprintf("%s告警：%s （%s）", action, display, serverID)
}

func parseAIAlertToggle(query string, store *Store) (bool, string, bool) {
	query = strings.TrimSpace(query)
	if query == "" {
		return false, "", false
	}
	enableKeywords := []string{"开启告警", "打开告警", "启用告警", "恢复告警", "开告警"}
	disableKeywords := []string{"关闭告警", "禁用告警", "停用告警", "关掉告警", "关告警", "关停告警"}
	enableMatched := false
	for _, word := range enableKeywords {
		if strings.Contains(query, word) {
			enableMatched = true
			break
		}
	}
	disableMatched := false
	for _, word := range disableKeywords {
		if strings.Contains(query, word) {
			disableMatched = true
			break
		}
	}
	if enableMatched == disableMatched {
		// 未命中关键词，或同时出现开启与关闭关键词（存在歧义），交由 AI 正常问答而非误切换告警。
		return false, "", false
	}
	enabled := enableMatched
	nodes := store.AdminSnapshot()
	matched := 0
	serverID := ""
	for _, node := range nodes {
		if node.ServerID != "" && strings.Contains(query, node.ServerID) {
			matched++
			serverID = node.ServerID
		}
	}
	if matched == 0 {
		for _, node := range nodes {
			display := resolveNodeDisplayName(node)
			if display == "" || display == "未命名节点" {
				continue
			}
			if strings.Contains(query, display) && node.ServerID != "" {
				matched++
				serverID = node.ServerID
			}
		}
	}
	if matched == 1 {
		return enabled, serverID, true
	}
	return false, "", false
}

func buildTelegramAllStats(store *Store) string {
	nodes := store.AdminSnapshot()
	total := len(nodes)
	if total == 0 {
		return "暂无服务器数据"
	}
	online := 0
	offline := 0
	waiting := 0
	cpuSum := 0.0
	memSum := 0.0
	sampled := 0
	for _, node := range nodes {
		switch node.Status {
		case "offline":
			offline++
			continue
		case nodeStatusWaitingRegistration:
			waiting++
			continue
		default:
			online++
		}
		cpuSum += node.Stats.CPU.UsagePercent
		memSum += node.Stats.Memory.UsedPercent
		sampled++
	}
	avgCPU := 0.0
	avgMem := 0.0
	if sampled > 0 {
		avgCPU = cpuSum / float64(sampled)
		avgMem = memSum / float64(sampled)
	}
	statsText := fmt.Sprintf(
		"服务器统计\n总数: %d\n在线: %d\n离线: %d",
		total, online, offline,
	)
	if waiting > 0 {
		statsText += fmt.Sprintf("\n待接入: %d", waiting)
	}
	statsText += fmt.Sprintf(
		"\n平均CPU: %.1f%%\n平均内存: %.1f%%\n统计时间: %s",
		avgCPU,
		avgMem,
		time.Now().Format("2006-01-02 15:04:05"),
	)
	return statsText
}

func buildTelegramServerList(store *Store) string {
	nodes := store.AdminSnapshot()
	if len(nodes) == 0 {
		return "暂无服务器数据"
	}
	online := make([]NodeView, 0)
	offline := make([]NodeView, 0)
	waiting := make([]NodeView, 0)
	for _, node := range nodes {
		switch node.Status {
		case "offline":
			offline = append(offline, node)
		case nodeStatusWaitingRegistration:
			waiting = append(waiting, node)
		default:
			online = append(online, node)
		}
	}
	sort.Slice(online, func(i, j int) bool {
		return resolveNodeDisplayName(online[i]) < resolveNodeDisplayName(online[j])
	})
	sort.Slice(offline, func(i, j int) bool {
		return resolveNodeDisplayName(offline[i]) < resolveNodeDisplayName(offline[j])
	})
	sort.Slice(waiting, func(i, j int) bool {
		return resolveNodeDisplayName(waiting[i]) < resolveNodeDisplayName(waiting[j])
	})
	lines := []string{"服务器列表：", "在线服务器："}
	if len(online) == 0 {
		lines = append(lines, "• 无")
	} else {
		for _, node := range online {
			display := resolveNodeDisplayName(node)
			lines = append(lines, fmt.Sprintf("• %s （%s）", display, node.ServerID))
		}
	}
	lines = append(lines, "", "离线服务器：")
	if len(offline) == 0 {
		lines = append(lines, "• 无")
	} else {
		for _, node := range offline {
			display := resolveNodeDisplayName(node)
			lines = append(lines, fmt.Sprintf("• %s （%s）", display, node.ServerID))
		}
	}
	if len(waiting) > 0 {
		lines = append(lines, "", "待接入（已配置未上报）：")
		for _, node := range waiting {
			display := resolveNodeDisplayName(node)
			lines = append(lines, fmt.Sprintf("• %s （%s）", display, node.ServerID))
		}
	}
	return strings.Join(lines, "\n")
}

func buildTelegramServerStatus(store *Store, serverID string) string {
	serverID = strings.TrimSpace(serverID)
	if serverID == "" {
		return "用法: /status 服务器ID"
	}
	nodes := store.AdminSnapshot()
	for _, node := range nodes {
		if node.ServerID != serverID {
			continue
		}
		statusLabel := "在线"
		switch node.Status {
		case "offline":
			statusLabel = "离线"
		case nodeStatusWaitingRegistration:
			statusLabel = "待接入"
		}
		display := resolveNodeDisplayName(node)
		lastSeen := formatTelegramTime(node.LastSeen)
		firstSeen := formatTelegramTime(node.FirstSeen)
		uptime := formatAlertDuration(int64(node.Stats.UptimeSec))
		hostName := strings.TrimSpace(node.Stats.Hostname)
		if hostName == "" {
			hostName = strings.TrimSpace(node.Stats.NodeName)
		}
		if hostName == "" {
			hostName = strings.TrimSpace(node.Stats.NodeID)
		}
		network := node.Stats.Network
		uplinkRate := formatTelegramRate(network.TxBytesPerSec)
		downlinkRate := formatTelegramRate(network.RxBytesPerSec)
		uplinkTotal := formatTelegramBytes(float64(network.BytesSent))
		downlinkTotal := formatTelegramBytes(float64(network.BytesRecv))
		linkSpeed := formatTelegramLinkSpeed(node)
		detail := []string{
			"服务器状态",
			fmt.Sprintf("ID: %s", node.ServerID),
			fmt.Sprintf("名称: %s", display),
			fmt.Sprintf("状态: %s", statusLabel),
			fmt.Sprintf("系统: %s / %s", node.Stats.OS, node.Stats.Arch),
			fmt.Sprintf("CPU: %.1f%%", node.Stats.CPU.UsagePercent),
			fmt.Sprintf("内存: %.1f%%", node.Stats.Memory.UsedPercent),
			fmt.Sprintf("网速: ↑ %s / ↓ %s", uplinkRate, downlinkRate),
			fmt.Sprintf("累计流量: ↑ %s / ↓ %s", uplinkTotal, downlinkTotal),
			fmt.Sprintf("带宽: %s", linkSpeed),
			fmt.Sprintf("运行时长: %s", uptime),
			fmt.Sprintf("最后上报: %s", lastSeen),
			fmt.Sprintf("首次上线: %s", firstSeen),
			fmt.Sprintf("主机名: %s", hostName),
		}
		if node.Status == "offline" && node.LastSeen > 0 {
			offlineFor := formatAlertDuration(int64(time.Since(time.Unix(node.LastSeen, 0)).Seconds()))
			detail = append(detail, fmt.Sprintf("离线时长: %s", offlineFor))
		}
		return strings.Join(detail, "\n")
	}
	return fmt.Sprintf("未找到服务器: %s", serverID)
}

func setTelegramCommands(ctx context.Context, token string) error {
	return setTelegramCommandsWithEndpoint(ctx, nil, defaultTelegramAPIEndpoint, token)
}

func setTelegramCommandsWithEndpoint(ctx context.Context, client *http.Client, apiEndpoint, token string) error {
	commands := []map[string]string{
		{"command": "cmall", "description": "查看所有服务器统计"},
		{"command": "server", "description": "查看服务器列表"},
		{"command": "status", "description": "查看服务器状态 /status 服务器ID"},
		{"command": "alarmson", "description": "开启告警 /alarmson 服务器ID"},
		{"command": "alarmsoff", "description": "关闭告警 /alarmsoff 服务器ID"},
		{"command": "ai", "description": "AI 运维 /ai 你的问题"},
		{"command": "help", "description": "查看可用命令"},
	}
	payload := map[string]any{"commands": commands}
	_, err := telegramBotAPICallWithEndpoint(ctx, client, apiEndpoint, token, "setMyCommands", payload, "菜单")
	return err
}

func isAllowedTelegramUser(allowed map[int64]struct{}, fromID, chatID int64) bool {
	if fromID <= 0 || chatID <= 0 || fromID != chatID {
		return false
	}
	if _, ok := allowed[fromID]; !ok {
		return false
	}
	return true
}

func formatTelegramTime(value int64) string {
	if value <= 0 {
		return "--"
	}
	return time.Unix(value, 0).Format("2006-01-02 15:04:05")
}

func formatTelegramBytes(value float64) string {
	if math.IsNaN(value) || math.IsInf(value, 0) || value < 0 {
		value = 0
	}
	units := []string{"B", "KB", "MB", "GB", "TB", "PB", "EB"}
	unitIndex := 0
	for value >= 1024 && unitIndex < len(units)-1 {
		value /= 1024
		unitIndex++
	}
	if value >= 100 {
		return fmt.Sprintf("%.0f %s", value, units[unitIndex])
	}
	if value >= 10 {
		return fmt.Sprintf("%.1f %s", value, units[unitIndex])
	}
	return fmt.Sprintf("%.2f %s", value, units[unitIndex])
}

func formatTelegramRate(value float64) string {
	return fmt.Sprintf("%s/s", formatTelegramBytes(value))
}

func formatTelegramLinkSpeed(node NodeView) string {
	if node.NetSpeedMbps > 0 {
		return fmt.Sprintf("%d Mbps", node.NetSpeedMbps)
	}
	if node.Stats.NetSpeedMbps > 0 {
		if node.Stats.NetSpeedMbps >= 100 {
			return fmt.Sprintf("%.0f Mbps", node.Stats.NetSpeedMbps)
		}
		return fmt.Sprintf("%.1f Mbps", node.Stats.NetSpeedMbps)
	}
	return "--"
}

func formatTelegramError(description, fallback string) string {
	if strings.TrimSpace(description) == "" {
		return fallback
	}
	return description
}

func validateTelegramToken(token string) error {
	value := strings.TrimSpace(token)
	if value == "" {
		return errors.New("telegram token 不能为空")
	}
	if strings.ContainsAny(value, " \t\r\n/?#@\\") || strings.ContainsFunc(value, func(r rune) bool {
		return r < 0x20 || r == 0x7f
	}) {
		return errors.New("telegram token 格式不正确")
	}
	if len(value) < 10 || len(value) > 128 {
		return errors.New("telegram token 格式不正确")
	}
	parts := strings.SplitN(value, ":", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return errors.New("telegram token 格式不正确")
	}
	return nil
}
