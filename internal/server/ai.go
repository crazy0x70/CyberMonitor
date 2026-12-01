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
	"net"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"cyber_monitor/internal/metrics"
	"cyber_monitor/internal/server/history"
)

const (
	aiProviderOpenAI            = "openai"
	aiProviderOpenAICompatible  = "openai_compatible"
	defaultOpenAIBaseURL        = "https://api.openai.com/v1"
	defaultOpenAIModel          = "gpt-5.2"
	defaultAIMaxOutputTokens    = 512
	defaultAITemperature        = 0.2
	aiSnapshotConcurrency       = 4
	aiCompactFleetThreshold     = 40
	aiOfflineQueryFleetCap      = 80
	maxAISnapshotJSONBytes      = 48 * 1024
	defaultAITestPrompt         = "请仅回复 ok"
	maxTelegramMessageRunes     = 3500
	maxAIPromptRunes            = 2000
	maxHTTPErrorBodyBytes       = 4096
	maxAISuccessBodyBytes       = 1 << 20
	aiOfflineRecentSessionLimit = 3
	aiHTTPTimeout               = 18 * time.Second
)

// aiPrivateTargetHint 在默认拒绝内网目标时随错误一并返回，指引管理员显式开启开关。
const aiPrivateTargetHint = "如确需访问内网端点，请在提供商配置中显式开启内网地址"

var (
	// aiHTTPClient 默认受限客户端：拒绝解析到私网/环回/链路本地/未指定地址的目标。
	aiHTTPClient = newAIRestrictedHTTPClient(aiHTTPTimeout)
	// aiAllowPrivateHTTPClient 在管理员显式开启内网地址后使用：保留原超时与禁重定向语义，
	// 但不限制目标地址，使 10.x 上的 vLLM/ollama 等内网网关可用。
	aiAllowPrivateHTTPClient = noRedirectHTTPClient(aiHTTPTimeout)
)

// aiHTTPClientFor 按提供商配置选择出站客户端：默认走受限拨号器；
// 仅当 AllowPrivateBaseURL 显式开启时才放行内网目标。
func aiHTTPClientFor(cfg AIProviderConfig) *http.Client {
	if cfg.AllowPrivateBaseURL {
		return aiAllowPrivateHTTPClient
	}
	return aiHTTPClient
}

// newAIRestrictedHTTPClient 构造 AI 出站客户端：保留原有超时与禁止重定向行为，
// 并挂上与 webhook 相同的受限拨号器（restrictedCallbackDialContext），
// 拒绝解析到私网/环回/链路本地/未指定地址的目标，阻断管理员改写 base_url 后
// 借真实 AI API Key 探测内网（含云元数据地址）。
//
// 超时语义与被替换的 noRedirectHTTPClient（http.DefaultTransport）保持一致：
// 只保留客户端整体 Timeout，不设 ResponseHeaderTimeout。非流式的
// chat/completions 只有在模型生成结束后才返回响应头，任何早于整体超时的
// 响应头级上限都会把正常推理误判为 "timeout awaiting response headers"。
//
// 代理与协议行为同样与被替换的 http.DefaultTransport 对齐：显式读取
// HTTP_PROXY/HTTPS_PROXY/NO_PROXY，并允许 HTTP/2 升级（自定义 DialContext
// 会让 Transport 保守地关闭 HTTP/2，需显式开启）。注意：配置代理后，
// 拨号器校验的是代理地址而非 base_url 主机，此时内网阻断由代理侧策略承担。
func newAIRestrictedHTTPClient(timeout time.Duration) *http.Client {
	restrictedDial := restrictedCallbackDialContext(defaultCallbackResolver, defaultCallbackDialer)
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy: http.ProxyFromEnvironment,
			DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
				conn, err := restrictedDial(ctx, network, address)
				if err != nil {
					return nil, decorateAIPrivateTargetError(err)
				}
				return conn, nil
			},
			TLSHandshakeTimeout:   5 * time.Second,
			ExpectContinueTimeout: time.Second,
			IdleConnTimeout:       60 * time.Second,
			ForceAttemptHTTP2:     true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// decorateAIPrivateTargetError 将受限拨号器或静态校验的内网拒绝错误改写为对管理员有
// 指引意义的文案。只针对内网/环回确定性拒绝，不影响普通网络错误的原样透出。
func decorateAIPrivateTargetError(err error) error {
	if err == nil {
		return nil
	}
	var target *privateTargetError
	if errors.As(err, &target) {
		return fmt.Errorf("目标 %s 是内网/环回地址，已被安全策略拒绝，%s", target.target(), aiPrivateTargetHint)
	}
	if strings.Contains(err.Error(), "callback private ip rejected") || strings.Contains(err.Error(), "callback private host rejected") {
		return fmt.Errorf("目标地址解析为内网/环回地址，已被安全策略拒绝，%s", aiPrivateTargetHint)
	}
	return err
}

func isAITimeoutError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func readResponseBodyLimited(body io.Reader) ([]byte, error) {
	if body == nil {
		return nil, nil
	}
	return io.ReadAll(io.LimitReader(body, maxHTTPErrorBodyBytes))
}

// truncateUTF8Bytes 按字节上限截断字符串，保证不切断多字节 UTF-8 字符。
func truncateUTF8Bytes(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	cut := 0
	for i := range s {
		if i > maxBytes {
			break
		}
		cut = i
	}
	return s[:cut]
}

func aiRequestErrorMessage(err error) string {
	if err == nil {
		return ""
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) && urlErr.Err != nil {
		err = urlErr.Err
	}
	msg := strings.TrimSpace(err.Error())
	if msg == "" {
		return "请求失败"
	}
	return truncateUTF8Bytes(msg, 180)
}

type aiProviderErrorDetail struct {
	Message string `json:"message"`
}

type aiProviderErrorEnvelope struct {
	Error *aiProviderErrorDetail `json:"error,omitempty"`
}

func aiDoJSON(ctx context.Context, client *http.Client, method, endpoint string, headers map[string]string, body []byte, out any) error {
	var payload io.Reader
	if body != nil {
		payload = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, payload)
	if err != nil {
		return err
	}
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	if client == nil {
		client = aiHTTPClient
	}
	resp, err := client.Do(req)
	if err != nil {
		if isAITimeoutError(err) {
			return fmt.Errorf("AI 请求超时（超过 %ds），请检查网络连通性、模型响应速度或代理配置", int(aiHTTPTimeout/time.Second))
		}
		return fmt.Errorf("AI 请求失败: %s", aiRequestErrorMessage(err))
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxAISuccessBodyBytes+1))
	if err != nil {
		if isAITimeoutError(err) {
			return fmt.Errorf("读取 AI 响应超时（超过 %ds），请稍后重试", int(aiHTTPTimeout/time.Second))
		}
		return fmt.Errorf("读取 AI 响应失败: %w", err)
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return fmt.Errorf("AI 响应重定向(%d)，已拒绝跟随重定向，请检查 Base URL（如使用 https:// 或完整路径）", resp.StatusCode)
	}
	if resp.StatusCode >= 300 {
		var envelope aiProviderErrorEnvelope
		if json.Unmarshal(raw, &envelope) == nil && envelope.Error != nil && strings.TrimSpace(envelope.Error.Message) != "" {
			errMsg := strings.TrimSpace(truncateUTF8Bytes(envelope.Error.Message, maxHTTPErrorBodyBytes))
			return fmt.Errorf("AI 响应错误: %d %s", resp.StatusCode, errMsg)
		}
		errBody := strings.TrimSpace(truncateUTF8Bytes(string(raw), maxHTTPErrorBodyBytes))
		return fmt.Errorf("AI 响应错误: %d %s", resp.StatusCode, errBody)
	}
	if int64(len(raw)) > maxAISuccessBodyBytes {
		return fmt.Errorf("AI 响应超过 %d 字节上限，已截断", maxAISuccessBodyBytes)
	}
	if err := json.Unmarshal(raw, out); err != nil {
		var envelope aiProviderErrorEnvelope
		if json.Unmarshal(raw, &envelope) == nil && envelope.Error != nil && envelope.Error.Message != "" {
			return errors.New(strings.TrimSpace(truncateUTF8Bytes(envelope.Error.Message, maxHTTPErrorBodyBytes)))
		}
		return fmt.Errorf("AI 响应解析失败: %w", err)
	}
	return nil
}

type AIProviderConfig struct {
	APIKey    string `json:"api_key,omitempty"`
	APIKeySet bool   `json:"api_key_set,omitempty"`
	BaseURL   string `json:"base_url,omitempty"`
	Model     string `json:"model,omitempty"`
	// 显式放行解析到私网/环回地址的 base_url；默认 false 即拒绝（刻意加固）。
	// 兼容性：存量配置反序列化后为零值，原先指向内网 LLM 网关（10.x vLLM/ollama）
	// 的部署升级后 AI 查询与 /ai/test、/ai/models 会直接失败，需在提供商配置中
	// 开启“内网地址”开关恢复——此行为变更须在发布说明中明示。
	AllowPrivateBaseURL bool `json:"allow_private_base_url,omitempty"`
}

type AISettings struct {
	CommandProvider   string              `json:"command_provider,omitempty"`
	Prompt            string              `json:"prompt,omitempty"`
	OpenAI            AIProviderConfig    `json:"openai,omitempty"`
	OpenAICompatibles []AIProviderProfile `json:"openai_compatibles,omitempty"`
}

type AIProviderProfile struct {
	ID   string `json:"id,omitempty"`
	Name string `json:"name,omitempty"`
	AIProviderConfig
}

type aiProviderSelection struct {
	Provider string
	Label    string
	Config   AIProviderConfig
}

type aiFleetOverview struct {
	TotalNodes        int     `json:"total_nodes"`
	OnlineNodes       int     `json:"online_nodes"`
	OfflineNodes      int     `json:"offline_nodes"`
	IncludedNodes     int     `json:"included_nodes"`
	OmittedNodes      int     `json:"omitted_nodes,omitempty"`
	AvgCPUPercent     float64 `json:"avg_cpu_percent"`
	AvgMemPercent     float64 `json:"avg_mem_percent"`
	HighLoadNodes     int     `json:"high_load_nodes,omitempty"`
	FailingProbeNodes int     `json:"failing_probe_nodes,omitempty"`
}

type aiSnapshot struct {
	GeneratedAt   string            `json:"generated_at"`
	FleetOverview *aiFleetOverview  `json:"fleet_overview,omitempty"`
	Servers       []aiServerSummary `json:"servers"`
	Diagnostics   []string          `json:"diagnostics,omitempty"`
}

type aiServerSummary struct {
	ServerID          string                 `json:"server_id"`
	DisplayName       string                 `json:"display_name"`
	Hostname          string                 `json:"hostname,omitempty"`
	Status            string                 `json:"status"`
	Group             string                 `json:"group,omitempty"`
	Tags              []string               `json:"tags,omitempty"`
	Groups            []string               `json:"groups,omitempty"`
	Region            string                 `json:"region,omitempty"`
	OS                string                 `json:"os,omitempty"`
	Arch              string                 `json:"arch,omitempty"`
	AgentVersion      string                 `json:"agent_version,omitempty"`
	Virtualization    string                 `json:"virtualization,omitempty"`
	CPUModel          string                 `json:"cpu_model,omitempty"`
	CPUCores          int                    `json:"cpu_cores,omitempty"`
	CPUUsage          float64                `json:"cpu_usage_percent"`
	Load1             float64                `json:"load1,omitempty"`
	MemUsage          float64                `json:"mem_usage_percent"`
	MemTotalBytes     uint64                 `json:"mem_total_bytes,omitempty"`
	DiskUsed          float64                `json:"disk_used_percent,omitempty"`
	DiskTotalBytes    uint64                 `json:"disk_total_bytes,omitempty"`
	DiskUsedBytes     uint64                 `json:"disk_used_bytes,omitempty"`
	DiskType          string                 `json:"disk_type,omitempty"`
	GPUs              []aiGPUSummary         `json:"gpus,omitempty"`
	Disks             []aiDiskSummary        `json:"disks,omitempty"`
	NetSpeedMbps      float64                `json:"net_speed_mbps,omitempty"`
	NetRecvBytes      uint64                 `json:"net_recv_bytes"`
	NetSendBytes      uint64                 `json:"net_send_bytes"`
	RxBytesPerSec     float64                `json:"rx_bytes_per_sec"`
	TxBytesPerSec     float64                `json:"tx_bytes_per_sec"`
	ProcessCount      int                    `json:"process_count,omitempty"`
	TCPConns          int                    `json:"tcp_conns,omitempty"`
	UDPConns          int                    `json:"udp_conns,omitempty"`
	UptimeSec         uint64                 `json:"uptime_sec"`
	LastSeen          int64                  `json:"last_seen"`
	FirstSeen         int64                  `json:"first_seen"`
	ExpireAt          int64                  `json:"expire_at,omitempty"`
	RenewIntervalSec  int64                  `json:"renew_interval_sec,omitempty"`
	AlertEnabled      bool                   `json:"alert_enabled"`
	OfflineSummary    *aiOfflineSummary      `json:"offline_summary,omitempty"`
	NetworkTests      []aiNetworkTestSummary `json:"network_tests,omitempty"`
	NetworkTestTrends []aiNetworkTrend       `json:"network_test_trends,omitempty"`
	ResourceHistory   []aiResourceWindow     `json:"resource_history,omitempty"`
	Diagnostics       []string               `json:"diagnostics,omitempty"`
}

type aiGPUSummary struct {
	Name               string  `json:"name,omitempty"`
	Vendor             string  `json:"vendor,omitempty"`
	UtilizationPercent float64 `json:"utilization_percent"`
	MemoryUsedBytes    uint64  `json:"memory_used_bytes,omitempty"`
	MemoryTotalBytes   uint64  `json:"memory_total_bytes,omitempty"`
	TemperatureC       float64 `json:"temperature_c,omitempty"`
	PowerW             float64 `json:"power_w,omitempty"`
}

type aiDiskSummary struct {
	Name         string  `json:"name"`
	Model        string  `json:"model,omitempty"`
	Type         string  `json:"type,omitempty"`
	System       bool    `json:"system,omitempty"`
	TotalBytes   uint64  `json:"total_bytes,omitempty"`
	UsedPercent  float64 `json:"used_percent,omitempty"`
	PowerOnHours *uint64 `json:"power_on_hours,omitempty"`
}

// aiResourceWindow 是单个时间窗口内的资源历史摘要：只给平均值、峰值与峰值时间，
// 不回传原始序列（避免快照体积随时间窗口膨胀）。数值直接来自存储层已保存的 30 秒点
// （不经过面向图表的降采样）：avg 是窗口内真实点的等权平均，max 是这些点中的最大值，
// max_at 是该点的采集时间，window_start 是窗口内首个真实样本时间（不是请求窗口
// 起点或降采样桶起点）。samples 是窗口内点最多的序列的样本数。
type aiResourceWindow struct {
	Window  string          `json:"window"`
	Samples int             `json:"samples"`
	Start   int64           `json:"window_start,omitempty"`
	CPU     aiResourceStats `json:"cpu_percent"`
	Memory  aiResourceStats `json:"mem_percent"`
	Rx      aiResourceStats `json:"rx_bytes_per_sec"`
	Tx      aiResourceStats `json:"tx_bytes_per_sec"`
}

type aiResourceStats struct {
	Avg   float64 `json:"avg"`
	Max   float64 `json:"max"`
	MaxAt int64   `json:"max_at,omitempty"`
}

type aiOfflineSummary struct {
	TotalCount             int                      `json:"total_count"`
	Last30dCount           int                      `json:"last_30d_count"`
	LongestDurationSec     float64                  `json:"longest_duration_sec"`
	AvgDurationSec         float64                  `json:"avg_duration_sec"`
	LastOfflineRecoveredAt int64                    `json:"last_offline_recovered_at,omitempty"`
	RecentSessions         []aiOfflineRecentSession `json:"recent_sessions,omitempty"`
}

type aiOfflineRecentSession struct {
	StartedAt   int64   `json:"started_at,omitempty"`
	RecoveredAt int64   `json:"recovered_at,omitempty"`
	DurationSec float64 `json:"duration_sec"`
}

type aiNetworkTestSummary struct {
	Name       string   `json:"name,omitempty"`
	Type       string   `json:"type"`
	Host       string   `json:"host,omitempty"`
	Port       int      `json:"port,omitempty"`
	Status     string   `json:"status,omitempty"`
	Error      string   `json:"error,omitempty"`
	CheckedAt  int64    `json:"checked_at,omitempty"`
	LatencyMs  *float64 `json:"latency_ms,omitempty"`
	PacketLoss float64  `json:"packet_loss"`
}

type aiNetworkTrend struct {
	Name            string   `json:"name,omitempty"`
	Type            string   `json:"type"`
	Host            string   `json:"host,omitempty"`
	Port            int      `json:"port,omitempty"`
	Samples         int      `json:"samples"`
	WindowStart     int64    `json:"window_start,omitempty"`
	WindowEnd       int64    `json:"window_end,omitempty"`
	LatestCheckedAt int64    `json:"latest_checked_at,omitempty"`
	LatestLatencyMs *float64 `json:"latest_latency_ms,omitempty"`
	LatestLoss      *float64 `json:"latest_loss,omitempty"`
	AvgLatencyMs    *float64 `json:"avg_latency_ms,omitempty"`
	MaxLatencyMs    *float64 `json:"max_latency_ms,omitempty"`
	AvgLoss         *float64 `json:"avg_loss,omitempty"`
	MinIntervalSec  int64    `json:"min_interval_sec,omitempty"`
	AvgIntervalSec  float64  `json:"avg_interval_sec,omitempty"`
	StatusHint      string   `json:"status_hint,omitempty"`
}

type openAIChatResponse struct {
	Choices []struct {
		Message struct {
			Content          string `json:"content"`
			ReasoningContent string `json:"reasoning_content"`
		} `json:"message"`
	} `json:"choices"`
	Error *aiProviderErrorDetail `json:"error,omitempty"`
}

type openAIModelsResponse struct {
	Data []struct {
		ID string `json:"id"`
	} `json:"data"`
	Error *aiProviderErrorDetail `json:"error,omitempty"`
}

func defaultAISettings() AISettings {
	return AISettings{
		CommandProvider: aiProviderOpenAI,
		Prompt:          "",
		OpenAI: AIProviderConfig{
			BaseURL: defaultOpenAIBaseURL,
			Model:   defaultOpenAIModel,
		},
		OpenAICompatibles: []AIProviderProfile{},
	}
}

func mergeAISettings(existing, fallback AISettings) (AISettings, error) {
	var err error
	existing, err = normalizeAISettings(existing)
	if err != nil {
		return AISettings{}, err
	}
	fallback, err = normalizeAISettings(fallback)
	if err != nil {
		return AISettings{}, err
	}
	if existing.CommandProvider == "" {
		existing.CommandProvider = fallback.CommandProvider
	}
	if existing.Prompt == "" {
		existing.Prompt = fallback.Prompt
	}
	existing.OpenAI = mergeAIProviderConfig(existing.OpenAI, fallback.OpenAI)
	if len(existing.OpenAICompatibles) == 0 {
		existing.OpenAICompatibles = fallback.OpenAICompatibles
	}
	existing.OpenAICompatibles, err = normalizeAICompatibles(existing.OpenAICompatibles)
	if err != nil {
		return AISettings{}, err
	}
	return existing, nil
}

func mergeAIProviderConfig(existing, fallback AIProviderConfig) AIProviderConfig {
	if strings.TrimSpace(existing.APIKey) == "" {
		existing.APIKey = fallback.APIKey
	}
	if strings.TrimSpace(existing.BaseURL) == "" {
		existing.BaseURL = fallback.BaseURL
	}
	if strings.TrimSpace(existing.Model) == "" {
		existing.Model = fallback.Model
	}
	return normalizeAIProviderConfig(existing)
}

func normalizeAISettings(settings AISettings) (AISettings, error) {
	commandProvider := normalizeAIProviderSelector(settings.CommandProvider)
	if commandProvider == "" {
		commandProvider = aiProviderOpenAI
	}
	settings.CommandProvider = commandProvider
	settings.Prompt = normalizeAIPrompt(settings.Prompt)
	settings.OpenAI = normalizeAIProviderConfig(settings.OpenAI)
	compatibles, err := normalizeAICompatibles(settings.OpenAICompatibles)
	if err != nil {
		return AISettings{}, err
	}
	settings.OpenAICompatibles = compatibles
	return settings, nil
}

func normalizeAIProviderName(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case aiProviderOpenAI, "open_ai":
		return aiProviderOpenAI
	case aiProviderOpenAICompatible, "openai-compatible", "openai_compat":
		return aiProviderOpenAICompatible
	default:
		return ""
	}
}

func normalizeAIProviderSelector(value string) string {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return ""
	}
	if strings.HasPrefix(trimmed, aiProviderOpenAICompatible+":") {
		id := strings.TrimSpace(strings.TrimPrefix(trimmed, aiProviderOpenAICompatible+":"))
		if id == "" {
			return aiProviderOpenAICompatible
		}
		return fmt.Sprintf("%s:%s", aiProviderOpenAICompatible, id)
	}
	return normalizeAIProviderName(trimmed)
}

func normalizeAICompatibles(items []AIProviderProfile) ([]AIProviderProfile, error) {
	seen := make(map[string]struct{})
	normalized := make([]AIProviderProfile, 0, len(items))
	for _, item := range items {
		item.ID = strings.TrimSpace(item.ID)
		item.Name = strings.TrimSpace(item.Name)
		item.AIProviderConfig = normalizeAIProviderConfig(item.AIProviderConfig)
		if item.Name == "" && item.APIKey == "" && item.BaseURL == "" && item.Model == "" {
			continue
		}
		for {
			if _, exists := seen[item.ID]; item.ID != "" && !exists {
				break
			}
			id, err := randomToken(8)
			if err != nil {
				return nil, err
			}
			item.ID = id
		}
		seen[item.ID] = struct{}{}
		normalized = append(normalized, item)
	}
	return normalized, nil
}

func normalizeAIProviderConfig(cfg AIProviderConfig) AIProviderConfig {
	cfg.APIKey = strings.TrimSpace(cfg.APIKey)
	cfg.BaseURL = strings.TrimSpace(cfg.BaseURL)
	cfg.Model = strings.TrimSpace(cfg.Model)
	return cfg
}

func normalizeAIBaseURL(raw string) string {
	trimmed := strings.TrimRight(strings.TrimSpace(raw), "/")
	if trimmed == "" {
		return ""
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Host == "" {
		return trimmed
	}
	path := strings.TrimRight(parsed.Path, "/")
	lowerPath := strings.ToLower(path)
	switch {
	case strings.HasSuffix(lowerPath, "/chat/completions"):
		path = strings.TrimRight(path[:len(path)-len("/chat/completions")], "/")
	case strings.HasSuffix(lowerPath, "/models"):
		path = strings.TrimRight(path[:len(path)-len("/models")], "/")
	}
	parsed.Path = path
	parsed.RawPath = ""
	return strings.TrimRight(parsed.String(), "/")
}

func validateAIBaseURL(raw string) error {
	return validateAIBaseURLPolicy(raw, false)
}

func validateAIBaseURLPolicy(raw string, allowPrivate bool) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	if strings.ContainsAny(trimmed, "?#") {
		return errors.New("AI base url 不允许包含查询参数或锚点")
	}
	if err := validateHTTPBaseURL(trimmed); err != nil {
		if errors.Is(err, errHTTPBaseURLScheme) {
			return errors.New("AI base url 需为 http 或 https")
		}
		return errors.New("AI base url 无效")
	}
	if !allowPrivate {
		if err := validateHTTPCallbackURLPolicy(trimmed, false); err != nil {
			var target *privateTargetError
			if errors.As(err, &target) {
				return decorateAIPrivateTargetError(err)
			}
			return errors.New("AI base url 无效")
		}
	}
	return nil
}

func validateAISettings(settings AISettings) error {
	if err := validateAICommandProvider(settings); err != nil {
		return err
	}
	configs := []AIProviderConfig{
		settings.OpenAI,
	}
	for _, cfg := range configs {
		if err := validateAIBaseURLPolicy(cfg.BaseURL, cfg.AllowPrivateBaseURL); err != nil {
			return err
		}
	}
	if err := validateAICompatibles(settings.OpenAICompatibles); err != nil {
		return err
	}
	if err := validateAIPrompt(settings.Prompt); err != nil {
		return err
	}
	return nil
}

func validateAICommandProvider(settings AISettings) error {
	provider, providerID := parseAIProviderSelector(settings.CommandProvider)
	switch provider {
	case aiProviderOpenAI:
		if providerID != "" {
			return errors.New("AI 指令服务商无效")
		}
		return nil
	case aiProviderOpenAICompatible:
		if providerID == "" {
			if len(settings.OpenAICompatibles) == 0 {
				return errors.New("未配置 OpenAI 兼容服务商")
			}
			return nil
		}
		if _, ok := findAICompatibleProvider(settings, providerID); !ok {
			return errors.New("未找到指定的兼容服务商")
		}
		return nil
	default:
		return errors.New("AI 指令服务商无效")
	}
}

func validateAICompatibles(items []AIProviderProfile) error {
	for _, item := range items {
		name := strings.TrimSpace(item.Name)
		if name == "" {
			return errors.New("OpenAI 兼容服务商名称不能为空")
		}
		if err := validateAIBaseURLPolicy(item.BaseURL, item.AllowPrivateBaseURL); err != nil {
			return fmt.Errorf("OpenAI 兼容服务商 %s: %w", name, err)
		}
	}
	return nil
}

func normalizeAIPrompt(value string) string {
	value = strings.TrimSpace(value)
	return value
}

func validateAIPrompt(value string) error {
	if value == "" {
		return nil
	}
	if len([]rune(value)) > maxAIPromptRunes {
		return fmt.Errorf("AI Prompt 过长，最多 %d 字符", maxAIPromptRunes)
	}
	return nil
}

func applyAIProviderDefaults(provider string, cfg AIProviderConfig) AIProviderConfig {
	cfg = normalizeAIProviderConfig(cfg)
	switch provider {
	case aiProviderOpenAI:
		if cfg.BaseURL == "" {
			cfg.BaseURL = defaultOpenAIBaseURL
		}
		if cfg.Model == "" {
			cfg.Model = defaultOpenAIModel
		}
	}
	cfg.BaseURL = normalizeAIBaseURL(cfg.BaseURL)
	return cfg
}

func resolveAIProviderSelection(settings AISettings, selector string, override *AIProviderConfig) (aiProviderSelection, error) {
	return resolveAIProviderSelectionWithOptions(settings, selector, override, true)
}

// resolveAIProviderSelectionForModels 供 /api/v1/admin/ai/models 使用：拉取模型列表
// 只需要 BaseURL 与 APIKey，尚未选择模型时不应因为 model 为空而拒绝。
func resolveAIProviderSelectionForModels(settings AISettings, selector string, override *AIProviderConfig) (aiProviderSelection, error) {
	return resolveAIProviderSelectionWithOptions(settings, selector, override, false)
}

func sameAIBaseURL(a, b string) bool {
	left := normalizeAIBaseURL(a)
	right := normalizeAIBaseURL(b)
	if left == "" || right == "" {
		return false
	}
	lp, lerr := url.Parse(left)
	rp, rerr := url.Parse(right)
	if lerr != nil || rerr != nil {
		return left == right
	}
	return strings.EqualFold(lp.Scheme, rp.Scheme) &&
		strings.EqualFold(lp.Host, rp.Host) &&
		strings.TrimRight(lp.Path, "/") == strings.TrimRight(rp.Path, "/") &&
		lp.RawQuery == rp.RawQuery
}

func resolveAIProviderSelectionWithOptions(settings AISettings, selector string, override *AIProviderConfig, requireModel bool) (aiProviderSelection, error) {
	selector = normalizeAIProviderSelector(selector)
	if selector == "" {
		selector = settings.CommandProvider
	}
	provider, providerID := parseAIProviderSelector(selector)
	var selection aiProviderSelection
	switch provider {
	case aiProviderOpenAICompatible:
		switch {
		case providerID != "":
			item, ok := findAICompatibleProvider(settings, providerID)
			if !ok {
				return aiProviderSelection{}, errors.New("未找到指定的兼容服务商")
			}
			selection = aiCompatibleSelection(item)
		case override != nil:
			selection = aiCompatibleSelection(AIProviderProfile{})
		case len(settings.OpenAICompatibles) > 0:
			selection = aiCompatibleSelection(settings.OpenAICompatibles[0])
		default:
			return aiProviderSelection{}, errors.New("未配置 OpenAI 兼容服务商")
		}
	case aiProviderOpenAI:
		selection = aiProviderSelection{Provider: provider, Label: "OpenAI", Config: settings.OpenAI}
	default:
		return aiProviderSelection{}, errors.New("AI 提供商无效")
	}
	if override != nil {
		storedCfg := applyAIProviderDefaults(selection.Provider, normalizeAIProviderConfig(selection.Config))
		overrideCfg := normalizeAIProviderConfig(*override)
		if overrideCfg.APIKey == "" && storedCfg.APIKey != "" {
			effectiveOverride := applyAIProviderDefaults(selection.Provider, overrideCfg)
			if sameAIBaseURL(effectiveOverride.BaseURL, storedCfg.BaseURL) {
				overrideCfg.APIKey = storedCfg.APIKey
			}
		}
		selection.Config = overrideCfg
	}
	return finalizeAIProviderSelectionWithOptions(selection, requireModel)
}

func aiCompatibleSelection(provider AIProviderProfile) aiProviderSelection {
	label := strings.TrimSpace(provider.Name)
	if label == "" {
		label = "OpenAI 兼容提供商"
	}
	return aiProviderSelection{
		Provider: aiProviderOpenAICompatible,
		Label:    label,
		Config:   provider.AIProviderConfig,
	}
}

func parseAIProviderSelector(selector string) (string, string) {
	if strings.HasPrefix(selector, aiProviderOpenAICompatible+":") {
		return aiProviderOpenAICompatible, strings.TrimSpace(strings.TrimPrefix(selector, aiProviderOpenAICompatible+":"))
	}
	return normalizeAIProviderName(selector), ""
}

func findAICompatibleProvider(settings AISettings, providerID string) (AIProviderProfile, bool) {
	for _, item := range settings.OpenAICompatibles {
		if item.ID == providerID {
			return item, true
		}
	}
	return AIProviderProfile{}, false
}

func finalizeAIProviderSelection(selection aiProviderSelection) (aiProviderSelection, error) {
	return finalizeAIProviderSelectionWithOptions(selection, true)
}

func finalizeAIProviderSelectionWithOptions(selection aiProviderSelection, requireModel bool) (aiProviderSelection, error) {
	selection.Config = applyAIProviderDefaults(selection.Provider, selection.Config)
	if err := validateResolvedAISelection(selection, requireModel); err != nil {
		return aiProviderSelection{}, err
	}
	return selection, nil
}

func validateResolvedAISelection(selection aiProviderSelection, requireModel bool) error {
	if err := validateAIBaseURLPolicy(selection.Config.BaseURL, selection.Config.AllowPrivateBaseURL); err != nil {
		return err
	}
	if selection.Config.APIKey == "" {
		return fmt.Errorf("%s API Key 未配置", selection.Label)
	}
	if selection.Provider != aiProviderOpenAICompatible {
		return nil
	}
	if selection.Config.BaseURL == "" {
		return errors.New("OpenAI 兼容服务商需填写 Base URL")
	}
	if requireModel && selection.Config.Model == "" {
		return errors.New("OpenAI 兼容服务商需填写模型")
	}
	return nil
}

func (s *Store) AISettings() (AISettings, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return normalizeAISettings(s.settings.AISettings)
}

func runAIQuery(ctx context.Context, store *Store, question string) (string, error) {
	settings, err := store.AISettings()
	if err != nil {
		return "", err
	}
	provider := settings.CommandProvider
	selection, err := resolveAIProviderSelection(settings, provider, nil)
	if err != nil {
		return "", err
	}
	systemPrompt := buildAISystemPrompt(settings.Prompt)
	userPrompt, err := buildAIUserPrompt(ctx, store, question)
	if err != nil {
		return "", err
	}
	answer, err := callAIProvider(ctx, selection.Provider, selection.Config, systemPrompt, userPrompt)
	if err != nil {
		return "", err
	}
	return trimTelegramMessage(answer), nil
}

func testAIProvider(ctx context.Context, provider string, config AIProviderConfig) error {
	systemPrompt := "你是 CyberMonitor 的 API 测试助手"
	userPrompt := defaultAITestPrompt
	_, err := callAIProvider(ctx, provider, config, systemPrompt, userPrompt)
	return err
}

func listAIModels(ctx context.Context, provider string, config AIProviderConfig) ([]string, error) {
	switch provider {
	case aiProviderOpenAI, aiProviderOpenAICompatible:
		return listOpenAIModels(ctx, config)
	default:
		return nil, errors.New("AI 提供商无效")
	}
}

func listOpenAIModels(ctx context.Context, config AIProviderConfig) ([]string, error) {
	if config.APIKey == "" {
		return nil, errors.New("API Key 不能为空")
	}
	baseURL := normalizeAIBaseURL(config.BaseURL)
	if baseURL == "" {
		return nil, errors.New("Base URL 不能为空")
	}
	if err := validateAIBaseURLPolicy(baseURL, config.AllowPrivateBaseURL); err != nil {
		return nil, err
	}
	endpoint := fmt.Sprintf("%s/models", baseURL)
	headers := map[string]string{"Authorization": fmt.Sprintf("Bearer %s", config.APIKey)}
	var parsed openAIModelsResponse
	if err := aiDoJSON(ctx, aiHTTPClientFor(config), http.MethodGet, endpoint, headers, nil, &parsed); err != nil {
		return nil, err
	}
	if parsed.Error != nil && strings.TrimSpace(parsed.Error.Message) != "" {
		return nil, errors.New(strings.TrimSpace(truncateUTF8Bytes(parsed.Error.Message, maxHTTPErrorBodyBytes)))
	}
	seen := make(map[string]struct{})
	models := make([]string, 0, len(parsed.Data))
	for _, item := range parsed.Data {
		id := strings.TrimSpace(item.ID)
		if id == "" {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		models = append(models, id)
	}
	return models, nil
}

func buildAISystemPrompt(custom string) string {
	lines := []string{
		"你是 CyberMonitor 的 AI 运维助手。",
		"只能基于给定的数据回答问题，不要编造不存在的信息。",
		"如果数据不足以回答，请直接说明原因。",
		"回答简洁，必要时给出服务器名称和 ID，并指出关键指标依据。",
		"resource_history 是采集数据汇总出的 CPU / 内存 / 网络历史摘要（各时间窗口的平均值、峰值及峰值时间），回答「负载峰值出现在什么时候」「过去一天平均情况」这类问题时直接用它。平均值与峰值都取自保存的 30 秒平均点，max_at 是峰值那个点的采集时间，window_start 是窗口内首个样本时间。",
		"diagnostics 里出现 *_unavailable（例如 resource_history_unavailable:7d）表示对应历史数据缺失，不要当成 0；出现 fleet_context_bounded 表示集群规模较大，fleet_overview 给出全量统计，servers 优先保留问题提及及离线/异常/高负载节点。",
	}
	if strings.TrimSpace(custom) != "" {
		lines = append(lines, fmt.Sprintf("管理员提示: %s", strings.TrimSpace(custom)))
	}
	return strings.Join(lines, "\n")
}

func buildAIUserPrompt(ctx context.Context, store *Store, question string) (string, error) {
	snapshot := buildAISnapshotForQuestion(ctx, store, question)
	payload, err := json.Marshal(snapshot)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("问题: %s\n数据(JSON): %s", question, payload), nil
}

// aiSummaryResult 由并发 goroutine 通过 channel 回传，避免多个 goroutine 直接写同一个切片。
type aiSummaryResult struct {
	index   int
	summary aiServerSummary
}

func buildAISnapshot(ctx context.Context, store *Store) aiSnapshot {
	return buildAISnapshotForQuestion(ctx, store, "")
}

func buildAISnapshotForQuestion(ctx context.Context, store *Store, question string) aiSnapshot {
	snapshotTime := time.Now().UTC()
	nodes := store.AdminSnapshot()
	filteredNodes := nodes[:0]
	for _, node := range nodes {
		if node.Status == nodeStatusWaitingRegistration {
			continue
		}
		filteredNodes = append(filteredNodes, node)
	}
	nodes = filteredNodes
	compact := len(nodes) > aiCompactFleetThreshold
	overview := summarizeAIFleetOverview(nodes)
	questionLower := strings.ToLower(strings.TrimSpace(question))
	offlineStore := resolveAIOfflineStore(store)
	// 超大规模集群（> aiOfflineQueryFleetCap）优先按问题提及与异常程度排序，只对头部节点
	// 查 TSDB 离线历史，避免百台以上集群单次 AI 查询触发数百次磁盘扫描。
	if len(nodes) > aiOfflineQueryFleetCap {
		sort.SliceStable(nodes, func(i, j int) bool {
			si := aiNodeViewPriorityScore(nodes[i], questionLower)
			sj := aiNodeViewPriorityScore(nodes[j], questionLower)
			if si != sj {
				return si > sj
			}
			return nodes[i].ServerID < nodes[j].ServerID
		})
	}
	servers := make([]aiServerSummary, len(nodes))
	var (
		wg        sync.WaitGroup
		sem       = make(chan struct{}, aiSnapshotConcurrency)
		completed atomic.Int32
		// 结果通过缓冲 channel 回收，切片只在主 goroutine 写。
		results = make(chan aiSummaryResult, len(nodes))
	)
	for i := range nodes {
		if ctx.Err() != nil {
			break
		}
		nodeOfflineStore := offlineStore
		if len(nodes) > aiOfflineQueryFleetCap && i >= aiOfflineQueryFleetCap {
			nodeOfflineStore = nil
		}
		wg.Add(1)
		go func(i int, node NodeView, nodeOffline *history.OfflineStore) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-sem }()
			results <- aiSummaryResult{index: i, summary: buildAIServerSummaryWithBudget(ctx, node, nodeOffline, store, snapshotTime, compact)}
			completed.Add(1)
		}(i, nodes[i], nodeOfflineStore)
	}
	wg.Wait()
	close(results)
	for result := range results {
		servers[result.index] = result.summary
	}
	truncated := completed.Load() < int32(len(nodes))
	filtered := servers[:0]
	for _, server := range servers {
		if server.ServerID != "" {
			filtered = append(filtered, server)
		}
	}
	var diagnostics []string
	if compact {
		diagnostics = append(diagnostics, "compact_fleet_budget")
	}
	if truncated {
		diagnostics = append(diagnostics, "snapshot_truncated")
	}
	snap := aiSnapshot{
		GeneratedAt: snapshotTime.Format("2006-01-02 15:04:05"),
		Servers:     filtered,
		Diagnostics: diagnostics,
	}
	if compact {
		overviewCopy := overview
		overviewCopy.IncludedNodes = len(filtered)
		if overviewCopy.TotalNodes > overviewCopy.IncludedNodes {
			overviewCopy.OmittedNodes = overviewCopy.TotalNodes - overviewCopy.IncludedNodes
		}
		snap.FleetOverview = &overviewCopy
	}
	return boundAISnapshotToBudget(snap, overview, questionLower, maxAISnapshotJSONBytes)
}

func summarizeAIFleetOverview(nodes []NodeView) aiFleetOverview {
	overview := aiFleetOverview{TotalNodes: len(nodes)}
	var cpuSum, memSum float64
	sampled := 0
	for _, node := range nodes {
		if node.Status == "offline" {
			overview.OfflineNodes++
		} else {
			overview.OnlineNodes++
			cpuSum += node.Stats.CPU.UsagePercent
			memSum += node.Stats.Memory.UsedPercent
			sampled++
			_, _, diskPct, _ := nodeDiskUsage(node.Stats.Disk)
			if node.Stats.CPU.UsagePercent >= 80 || node.Stats.Memory.UsedPercent >= 85 || diskPct >= 85 {
				overview.HighLoadNodes++
			}
		}
		for _, test := range node.Stats.NetworkTests {
			if test.Status != "ok" || test.PacketLoss > 0 {
				overview.FailingProbeNodes++
				break
			}
		}
	}
	if sampled > 0 {
		overview.AvgCPUPercent = roundTo(cpuSum/float64(sampled), 1)
		overview.AvgMemPercent = roundTo(memSum/float64(sampled), 1)
	}
	return overview
}

func aiNodeViewPriorityScore(node NodeView, questionLower string) int {
	score := 0
	if questionLower != "" && aiMatchesQuestion(questionLower, node.ServerID, resolveNodeDisplayName(node), resolveHostName(node.Stats), node.Group, node.Groups) {
		score += 10000
	}
	if node.Status == "offline" {
		score += 1000
	}
	for _, test := range node.Stats.NetworkTests {
		if test.Status != "ok" || test.PacketLoss > 0 {
			score += 500
			break
		}
	}
	_, _, diskPct, _ := nodeDiskUsage(node.Stats.Disk)
	peak := max(node.Stats.CPU.UsagePercent, max(node.Stats.Memory.UsedPercent, diskPct))
	if node.Stats.CPU.UsagePercent >= 80 || node.Stats.Memory.UsedPercent >= 85 || diskPct >= 85 {
		score += 200
	}
	score += int(peak)
	return score
}

func aiServerSummaryPriorityScore(server aiServerSummary, questionLower string) int {
	score := 0
	if questionLower != "" && aiMatchesQuestion(questionLower, server.ServerID, server.DisplayName, server.Hostname, server.Group, server.Groups) {
		score += 10000
	}
	if server.Status == "offline" {
		score += 1000
	}
	if len(server.NetworkTests) > 0 {
		score += 500
	}
	peak := max(server.CPUUsage, max(server.MemUsage, server.DiskUsed))
	if server.CPUUsage >= 80 || server.MemUsage >= 85 || server.DiskUsed >= 85 {
		score += 200
	}
	score += int(peak)
	return score
}

func aiMatchesQuestion(questionLower, serverID, displayName, hostName, group string, groups []string) bool {
	matchToken := func(raw string, minLen int) bool {
		token := strings.ToLower(strings.TrimSpace(raw))
		if len([]rune(token)) < minLen {
			return false
		}
		return strings.Contains(questionLower, token)
	}
	if matchToken(serverID, 2) || matchToken(displayName, 2) || matchToken(hostName, 2) || matchToken(group, 2) {
		return true
	}
	for _, g := range groups {
		if matchToken(g, 2) {
			return true
		}
	}
	return false
}

func compactAIServerSummaryForBudget(server aiServerSummary) aiServerSummary {
	server.ResourceHistory = nil
	server.NetworkTestTrends = nil
	server.GPUs = nil
	server.Disks = nil
	server.CPUModel = ""
	server.OS = ""
	server.Arch = ""
	server.Virtualization = ""
	server.AgentVersion = ""
	server.DiskType = ""
	server.NetRecvBytes = 0
	server.NetSendBytes = 0
	server.FirstSeen = 0
	server.RenewIntervalSec = 0
	if server.OfflineSummary != nil {
		if server.OfflineSummary.TotalCount == 0 {
			server.OfflineSummary = nil
		} else {
			copied := *server.OfflineSummary
			copied.RecentSessions = nil
			server.OfflineSummary = &copied
		}
	}
	if len(server.NetworkTests) > 0 {
		failing := make([]aiNetworkTestSummary, 0, len(server.NetworkTests))
		for _, item := range server.NetworkTests {
			if item.Status != "ok" || item.PacketLoss > 0 {
				failing = append(failing, item)
			}
		}
		server.NetworkTests = failing
	}
	return server
}

func boundAISnapshotToBudget(snap aiSnapshot, overview aiFleetOverview, questionLower string, maxBytes int) aiSnapshot {
	if maxBytes <= 0 || len(snap.Servers) == 0 {
		return snap
	}
	if raw, err := json.Marshal(snap); err == nil && len(raw) <= maxBytes {
		return snap
	}
	overviewCopy := overview
	if overviewCopy.TotalNodes < len(snap.Servers) {
		overviewCopy.TotalNodes = len(snap.Servers)
	}
	snap.FleetOverview = &overviewCopy

	ranked := make([]aiServerSummary, len(snap.Servers))
	for i, server := range snap.Servers {
		ranked[i] = compactAIServerSummaryForBudget(server)
	}
	sort.SliceStable(ranked, func(i, j int) bool {
		si := aiServerSummaryPriorityScore(ranked[i], questionLower)
		sj := aiServerSummaryPriorityScore(ranked[j], questionLower)
		if si != sj {
			return si > sj
		}
		return ranked[i].ServerID < ranked[j].ServerID
	})

	snap.Servers = ranked
	overviewCopy.IncludedNodes = len(ranked)
	overviewCopy.OmittedNodes = max(0, overviewCopy.TotalNodes-len(ranked))
	if !slices.Contains(snap.Diagnostics, "compact_fleet_budget") {
		snap.Diagnostics = append(snap.Diagnostics, "compact_fleet_budget")
	}
	if raw, err := json.Marshal(snap); err == nil && len(raw) <= maxBytes {
		return snap
	}

	if !slices.Contains(snap.Diagnostics, "fleet_context_bounded") {
		snap.Diagnostics = append(snap.Diagnostics, "fleet_context_bounded")
	}
	lo, hi := 0, len(ranked)
	best := 0
	for lo <= hi {
		mid := lo + (hi-lo)/2
		candidate := snap
		candidateOverview := overviewCopy
		candidateOverview.IncludedNodes = mid
		candidateOverview.OmittedNodes = max(0, candidateOverview.TotalNodes-mid)
		candidate.FleetOverview = &candidateOverview
		candidate.Servers = ranked[:mid]
		raw, err := json.Marshal(candidate)
		if err == nil && len(raw) <= maxBytes {
			best = mid
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	overviewCopy.IncludedNodes = best
	overviewCopy.OmittedNodes = max(0, overviewCopy.TotalNodes-best)
	snap.FleetOverview = &overviewCopy
	snap.Servers = ranked[:best]
	return snap
}

func buildAIServerSummary(ctx context.Context, node NodeView, offlineStore *history.OfflineStore, store *Store, snapshotTime time.Time) aiServerSummary {
	return buildAIServerSummaryWithBudget(ctx, node, offlineStore, store, snapshotTime, false)
}

func buildAIServerSummaryWithBudget(ctx context.Context, node NodeView, offlineStore *history.OfflineStore, store *Store, snapshotTime time.Time, compact bool) aiServerSummary {
	stats := node.Stats

	// B-06（D-02）：磁盘使用率 = Σused / Σtotal（服务器总硬盘口径）；总量未知时为 0。
	diskUsedBytes, diskTotalBytes, diskUsed, _ := nodeDiskUsage(stats.Disk)
	name := resolveNodeDisplayName(node)
	offlineSummary, offlineHistoryUnavailable := buildAIOfflineSummary(ctx, offlineStore, stats.NodeID, snapshotTime)
	hostName := resolveHostName(stats)
	virtualization := resolveVirtualization(node, stats)
	diskType := resolveDiskType(node, stats)
	netSpeedMbps := resolveNetSpeed(node, stats)
	testSummaries, testsByKey := buildAINetworkTestSummaries(stats.NetworkTests)

	var (
		networkHistoryUnavailable bool
		testTrends                []aiNetworkTrend
		resourceHistory           []aiResourceWindow
		resourceUnavailable       []string
		gpus                      []aiGPUSummary
		disks                     []aiDiskSummary
	)
	if compact {
		if offlineSummary != nil {
			offlineSummary.RecentSessions = nil
		}
		// 紧凑模式下只保留异常/丢包探测项，裁剪历史曲线与硬件明细以控制大规模集群 prompt 体积。
		if len(testSummaries) > 0 {
			failing := make([]aiNetworkTestSummary, 0, len(testSummaries))
			for _, item := range testSummaries {
				if item.Status != "ok" || item.PacketLoss > 0 {
					failing = append(failing, item)
				}
			}
			testSummaries = failing
		}
	} else {
		var networkHistory map[string]*TestHistoryEntry
		networkHistory, networkHistoryUnavailable = queryAINetworkHistory(ctx, store, stats.NodeID, snapshotTime)
		testTrends = buildAINetworkTrendSummaries(testsByKey, networkHistory)
		resourceHistory, resourceUnavailable = buildAIResourceHistory(
			ctx,
			store,
			stats.NodeID,
			snapshotTime,
			store.ResourceHistoryDays(),
		)
		gpus = buildAIGPUSummaries(stats.GPU)
		disks = buildAIDiskSummaries(stats.DiskDetails)
	}
	diagnostics := make([]string, 0, 3+len(resourceUnavailable))
	if networkHistoryUnavailable {
		diagnostics = append(diagnostics, "network_history_unavailable")
	}
	if offlineHistoryUnavailable {
		diagnostics = append(diagnostics, "offline_history_unavailable")
	}
	diagnostics = append(diagnostics, resourceHistoryDiagnostics(resourceUnavailable)...)

	return aiServerSummary{
		ServerID:          node.ServerID,
		DisplayName:       name,
		Hostname:          hostName,
		Status:            node.Status,
		Group:             strings.TrimSpace(node.Group),
		Tags:              append([]string{}, node.Tags...),
		Groups:            append([]string{}, node.Groups...),
		Region:            strings.TrimSpace(node.Region),
		OS:                stats.OS,
		Arch:              stats.Arch,
		Virtualization:    virtualization,
		AgentVersion:      strings.TrimSpace(stats.AgentVersion),
		CPUModel:          strings.TrimSpace(stats.CPU.Model),
		CPUCores:          stats.CPU.Cores,
		CPUUsage:          stats.CPU.UsagePercent,
		Load1:             stats.CPU.Load1,
		MemUsage:          stats.Memory.UsedPercent,
		MemTotalBytes:     stats.Memory.Total,
		DiskUsed:          diskUsed,
		DiskTotalBytes:    diskTotalBytes,
		DiskUsedBytes:     diskUsedBytes,
		DiskType:          diskType,
		GPUs:              gpus,
		Disks:             disks,
		NetSpeedMbps:      netSpeedMbps,
		NetRecvBytes:      stats.Network.BytesRecv,
		NetSendBytes:      stats.Network.BytesSent,
		RxBytesPerSec:     stats.Network.RxBytesPerSec,
		TxBytesPerSec:     stats.Network.TxBytesPerSec,
		ProcessCount:      stats.ProcessCount,
		TCPConns:          stats.TCPConns,
		UDPConns:          stats.UDPConns,
		UptimeSec:         stats.UptimeSec,
		LastSeen:          node.LastSeen,
		FirstSeen:         node.FirstSeen,
		ExpireAt:          node.ExpireAt,
		RenewIntervalSec:  node.RenewIntervalSec,
		AlertEnabled:      node.AlertEnabled,
		OfflineSummary:    offlineSummary,
		NetworkTests:      testSummaries,
		NetworkTestTrends: testTrends,
		ResourceHistory:   resourceHistory,
		Diagnostics:       diagnostics,
	}
}

func buildAIGPUSummaries(gpus []metrics.GPUInfo) []aiGPUSummary {
	if len(gpus) == 0 {
		return nil
	}
	out := make([]aiGPUSummary, 0, len(gpus))
	for _, g := range gpus {
		out = append(out, aiGPUSummary{
			Name:               strings.TrimSpace(g.Name),
			Vendor:             strings.TrimSpace(g.Vendor),
			UtilizationPercent: g.UtilizationPercent,
			MemoryUsedBytes:    g.MemoryUsed,
			MemoryTotalBytes:   g.MemoryTotal,
			TemperatureC:       g.TemperatureC,
			PowerW:             g.PowerW,
		})
	}
	return out
}

func buildAIDiskSummaries(disks []metrics.DiskDevice) []aiDiskSummary {
	if len(disks) == 0 {
		return nil
	}
	out := make([]aiDiskSummary, 0, len(disks))
	for _, d := range disks {
		var poh *uint64
		if d.PowerOnHours != nil {
			v := *d.PowerOnHours
			poh = &v
		}
		out = append(out, aiDiskSummary{
			Name:         strings.TrimSpace(d.Name),
			Model:        strings.TrimSpace(d.Model),
			Type:         strings.TrimSpace(d.Type),
			System:       d.System,
			TotalBytes:   d.Total,
			UsedPercent:  d.UsedPercent,
			PowerOnHours: poh,
		})
	}
	return out
}

func resolveHostName(stats metrics.NodeStats) string {
	if hostName := strings.TrimSpace(stats.Hostname); hostName != "" {
		return hostName
	}
	if nodeName := strings.TrimSpace(stats.NodeName); nodeName != "" {
		return nodeName
	}
	return strings.TrimSpace(stats.NodeID)
}

func resolveVirtualization(node NodeView, stats metrics.NodeStats) string {
	if override := strings.TrimSpace(node.Virtualization); override != "" {
		if metrics.IsPhysicalHostMarker(override) {
			return ""
		}
		return override
	}
	detected := strings.TrimSpace(stats.Virtualization)
	if metrics.IsPhysicalHostMarker(detected) {
		return ""
	}
	return detected
}

func resolveDiskType(node NodeView, stats metrics.NodeStats) string {
	if diskType := strings.TrimSpace(node.DiskType); diskType != "" {
		return diskType
	}
	if diskType := strings.TrimSpace(stats.DiskType); diskType != "" {
		return diskType
	}
	for _, disk := range stats.DiskDetails {
		if disk.System {
			if diskType := metrics.NormalizeDiskMediaType(disk.Type); diskType != "" {
				return diskType
			}
		}
	}
	for _, disk := range stats.DiskDetails {
		if diskType := metrics.NormalizeDiskMediaType(disk.Type); diskType != "" {
			return diskType
		}
	}
	return ""
}

func resolveNetSpeed(node NodeView, stats metrics.NodeStats) float64 {
	if netSpeedMbps := float64(node.NetSpeedMbps); netSpeedMbps > 0 {
		return netSpeedMbps
	}
	return stats.NetSpeedMbps
}

func queryAINetworkHistory(ctx context.Context, store *Store, nodeID string, now time.Time) (map[string]*TestHistoryEntry, bool) {
	if store == nil {
		return nil, false
	}
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		return nil, false
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	from := now.Add(-24 * time.Hour)
	entries, err := store.QueryPublicNodeHistory(ctx, nodeID, from, now)
	if err != nil {
		log.Printf("AI 网络历史查询失败 node=%s: %v", nodeID, err)
		return nil, true
	}
	if len(entries) == 0 {
		return nil, false
	}
	return entries, false
}

// aiResourceHistoryWindows 是资源历史摘要的时间窗口；超出保留期的窗口不输出。
var aiResourceHistoryWindows = []struct {
	Key      string
	Duration time.Duration
}{
	{Key: "1h", Duration: time.Hour},
	{Key: "24h", Duration: 24 * time.Hour},
	{Key: "7d", Duration: 7 * 24 * time.Hour},
}

// aiResourceStatsQuerier 是 AI 资源摘要依赖的最小查询接口：生产实现是
// history.ResourceStore，测试可用它单独注入某个窗口失败。
type aiResourceStatsQuerier interface {
	QueryResourceStats(ctx context.Context, nodeID string, from, to time.Time) (*history.ResourceStatsEntry, error)
}

type aiResourceMultiWindowQuerier interface {
	QueryResourceStatsWindows(ctx context.Context, nodeID string, to time.Time, windows []history.ResourceWindowSpec) (map[string]*history.ResourceStatsEntry, error)
}

func resolveAIResourceStore(store *Store) aiResourceStatsQuerier {
	if store == nil {
		return nil
	}
	store.mu.RLock()
	historyManager := store.historyManager
	store.mu.RUnlock()
	if historyManager == nil {
		return nil
	}
	resourceStore := historyManager.ResourceStore()
	if resourceStore == nil {
		return nil
	}
	return resourceStore
}

// resourceHistoryDiagnostics 把查询失败的窗口名拼成诊断标记（resource_history_unavailable:7d），
// 与 network_history_unavailable 一样带进快照，便于模型区分「没有数据」与「没查到」。
func resourceHistoryDiagnostics(failedWindows []string) []string {
	diagnostics := make([]string, 0, len(failedWindows))
	for _, key := range failedWindows {
		key = strings.TrimSpace(key)
		if key == "" {
			continue
		}
		diagnostics = append(diagnostics, "resource_history_unavailable:"+key)
	}
	return diagnostics
}

// buildAIResourceHistory 汇总节点的 CPU / 内存 / 网络资源历史：每个可用窗口给平均值、
// 峰值与峰值时间，以及样本数。统计直走 ResourceStore 已保存的 30 秒点（不经降采样），
// 并发与超时沿用 buildAISnapshot 的 aiSnapshotConcurrency / ctx。
// failedWindows 是查询失败的窗口名：成功的窗口照常保留，只要有一个窗口失败就返回，
// 供 buildAIServerSummary 写成 resource_history_unavailable:<窗口> 诊断；查询成功但
// 无数据时返回空切片，同样不输出窗口。
func buildAIResourceHistory(ctx context.Context, store *Store, nodeID string, now time.Time, retentionDays int) ([]aiResourceWindow, []string) {
	return buildAIResourceHistoryWith(ctx, resolveAIResourceStore(store), nodeID, now, retentionDays)
}

func buildAIResourceHistoryWith(ctx context.Context, resourceStore aiResourceStatsQuerier, nodeID string, now time.Time, retentionDays int) ([]aiResourceWindow, []string) {
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" || resourceStore == nil {
		return nil, nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	retention := time.Duration(retentionDays) * 24 * time.Hour
	activeSpecs := make([]history.ResourceWindowSpec, 0, len(aiResourceHistoryWindows))
	for _, window := range aiResourceHistoryWindows {
		// 超出保留期的窗口没有可信数据，直接不给，而不是给出只有尾部数据的平均值。
		if retentionDays > 0 && window.Duration > retention {
			continue
		}
		activeSpecs = append(activeSpecs, history.ResourceWindowSpec{
			Key:  window.Key,
			From: now.Add(-window.Duration),
		})
	}
	if len(activeSpecs) == 0 {
		return nil, nil
	}
	windows := make([]aiResourceWindow, 0, len(activeSpecs))
	if multi, ok := resourceStore.(aiResourceMultiWindowQuerier); ok {
		statsByWindow, err := multi.QueryResourceStatsWindows(ctx, nodeID, now, activeSpecs)
		if err != nil {
			failed := make([]string, 0, len(activeSpecs))
			for _, spec := range activeSpecs {
				failed = append(failed, spec.Key)
			}
			if ctx.Err() == nil {
				log.Printf("AI 资源历史查询失败 node=%s: %v", nodeID, err)
			}
			return windows, failed
		}
		for _, spec := range activeSpecs {
			if summary, ok := summarizeAIResourceWindow(spec.Key, statsByWindow[spec.Key]); ok {
				windows = append(windows, summary)
			}
		}
		return windows, nil
	}
	var failed []string
	for _, spec := range activeSpecs {
		stats, err := resourceStore.QueryResourceStats(ctx, nodeID, spec.From, now)
		if err != nil {
			failed = append(failed, spec.Key)
			if ctx.Err() != nil {
				return windows, failed
			}
			log.Printf("AI 资源历史查询失败 node=%s window=%s: %v", nodeID, spec.Key, err)
			continue
		}
		if summary, ok := summarizeAIResourceWindow(spec.Key, stats); ok {
			windows = append(windows, summary)
		}
	}
	return windows, failed
}

func summarizeAIResourceWindow(key string, stats *history.ResourceStatsEntry) (aiResourceWindow, bool) {
	if stats == nil || stats.MaxCount() == 0 {
		return aiResourceWindow{}, false
	}
	return aiResourceWindow{
		Window:  key,
		Samples: stats.MaxCount(),
		Start:   stats.FirstSampleAt(),
		CPU:     summarizeAIResourceSeries(stats.CPU, 1),
		Memory:  summarizeAIResourceSeries(stats.Memory, 1),
		Rx:      summarizeAIResourceSeries(stats.Rx, 0),
		Tx:      summarizeAIResourceSeries(stats.Tx, 0),
	}, true
}

// summarizeAIResourceSeries 把存储层统计转成快照字段；precision 是保留的小数位数
// （百分比 1 位、速率取整），避免快照里出现一长串无意义小数。
func summarizeAIResourceSeries(series history.ResourceSeriesStats, precision int) aiResourceStats {
	if series.Count == 0 {
		return aiResourceStats{}
	}
	return aiResourceStats{
		Avg:   roundTo(series.Avg(), precision),
		Max:   roundTo(series.Max, precision),
		MaxAt: series.MaxAt,
	}
}

func roundTo(value float64, precision int) float64 {
	factor := math.Pow(10, float64(precision))
	return math.Round(value*factor) / factor
}

func resolveAIOfflineStore(store *Store) *history.OfflineStore {
	if store == nil {
		return nil
	}
	store.mu.RLock()
	historyManager := store.historyManager
	store.mu.RUnlock()
	if historyManager == nil {
		return nil
	}
	return historyManager.OfflineStore()
}

func buildAIOfflineSummary(ctx context.Context, offlineStore *history.OfflineStore, nodeID string, now time.Time) (*aiOfflineSummary, bool) {
	if offlineStore == nil {
		return nil, false
	}
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		return nil, false
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	insights, err := offlineStore.QueryInsights(ctx, nodeID, now, aiOfflineRecentSessionLimit)
	if err != nil {
		log.Printf("AI 离线历史查询失败 node=%s: %v", nodeID, err)
		return nil, true
	}

	summary := &aiOfflineSummary{
		TotalCount:         insights.TotalCount,
		Last30dCount:       insights.Last30dCount,
		LongestDurationSec: insights.LongestDurationSec,
		AvgDurationSec:     insights.AvgDurationSec,
	}
	if !insights.LastOfflineRecoveredAt.IsZero() {
		summary.LastOfflineRecoveredAt = insights.LastOfflineRecoveredAt.Unix()
	}
	if len(insights.RecentSessions) > 0 {
		summary.RecentSessions = make([]aiOfflineRecentSession, len(insights.RecentSessions))
		for i, session := range insights.RecentSessions {
			summary.RecentSessions[i] = aiOfflineRecentSession{
				StartedAt:   session.StartedAt.Unix(),
				RecoveredAt: session.RecoveredAt.Unix(),
				DurationSec: session.DurationSec,
			}
		}
	}
	return summary, false
}

func buildAINetworkTestSummaries(tests []metrics.NetworkTestResult) ([]aiNetworkTestSummary, map[string]metrics.NetworkTestResult) {
	if len(tests) == 0 {
		return nil, nil
	}
	testsByKey := make(map[string]metrics.NetworkTestResult)
	keys := make([]string, 0, len(tests))
	for _, test := range tests {
		key := history.BuildNetworkTestKey(test)
		if key == "" {
			continue
		}
		existing, ok := testsByKey[key]
		if !ok || test.CheckedAt >= existing.CheckedAt {
			if !ok {
				keys = append(keys, key)
			}
			testsByKey[key] = test
		}
	}
	sort.Strings(keys)

	summaries := make([]aiNetworkTestSummary, 0, len(keys))
	for _, key := range keys {
		test := testsByKey[key]
		summaries = append(summaries, aiNetworkTestSummary{
			Name:       strings.TrimSpace(test.Name),
			Type:       strings.ToLower(strings.TrimSpace(test.Type)),
			Host:       strings.TrimSpace(test.Host),
			Port:       test.Port,
			Status:     strings.TrimSpace(test.Status),
			Error:      strings.TrimSpace(test.Error),
			CheckedAt:  test.CheckedAt,
			LatencyMs:  history.CloneFloatPtr(test.LatencyMs),
			PacketLoss: test.PacketLoss,
		})
	}
	return summaries, testsByKey
}

func buildAINetworkTrendSummaries(
	currentByKey map[string]metrics.NetworkTestResult,
	nodeHistory map[string]*TestHistoryEntry,
) []aiNetworkTrend {
	if len(nodeHistory) == 0 {
		return nil
	}

	keys := make([]string, 0, len(nodeHistory))
	for key, entry := range nodeHistory {
		if key == "" || entry == nil || len(entry.Times) == 0 {
			continue
		}
		keys = append(keys, key)
	}
	if len(keys) == 0 {
		return nil
	}
	sort.Strings(keys)

	trends := make([]aiNetworkTrend, 0, len(keys))
	for _, key := range keys {
		entry := nodeHistory[key]
		identity, err := history.ParseNetworkSeriesKey(key)
		if err != nil {
			log.Printf("AI 趋势跳过非法序列键 %q: %v", key, err)
			continue
		}
		kind, host, port, name := identity.Type, identity.Host, identity.Port, identity.Name
		var current *metrics.NetworkTestResult
		if currentByKey != nil {
			if test, ok := currentByKey[key]; ok {
				current = &test
				if strings.TrimSpace(test.Type) != "" {
					kind = strings.ToLower(strings.TrimSpace(test.Type))
				}
				if strings.TrimSpace(test.Host) != "" {
					host = strings.TrimSpace(test.Host)
				}
				if test.Port > 0 {
					port = test.Port
				}
				if strings.TrimSpace(test.Name) != "" {
					name = strings.TrimSpace(test.Name)
				}
			}
		}
		trends = append(trends, summarizeAINetworkTrend(kind, host, port, name, entry, current))
	}
	return trends
}

func summarizeAINetworkTrend(
	kind string,
	host string,
	port int,
	name string,
	entry *TestHistoryEntry,
	current *metrics.NetworkTestResult,
) aiNetworkTrend {
	normalizeHistoryEntry(entry)
	windowStart := int64(0)
	windowEnd := int64(0)
	if len(entry.Times) > 0 {
		windowStart = entry.Times[0]
		windowEnd = entry.Times[len(entry.Times)-1]
	}
	latestCheckedAt := entry.LastAt
	if latestCheckedAt <= 0 {
		latestCheckedAt = windowEnd
	}
	latestLatency := latestNonNilFloat(entry.Latency)
	latestLoss := latestNonNilFloat(entry.Loss)
	if current != nil {
		currentCheckedAt := current.CheckedAt
		if currentCheckedAt <= 0 {
			currentCheckedAt = latestCheckedAt
		}
		if currentCheckedAt >= latestCheckedAt {
			latestCheckedAt = currentCheckedAt
			latestLatency = history.CloneFloatPtr(current.LatencyMs)
			latestLoss = history.NormalizeFloat(current.PacketLoss)
		}
	}
	avgLatency := averageNonNilFloat(entry.Latency)
	maxLatency := maxNonNilFloat(entry.Latency)
	avgLoss := averageNonNilFloat(entry.Loss)

	return aiNetworkTrend{
		Name:            strings.TrimSpace(name),
		Type:            strings.ToLower(strings.TrimSpace(kind)),
		Host:            strings.TrimSpace(host),
		Port:            port,
		Samples:         len(entry.Times),
		WindowStart:     windowStart,
		WindowEnd:       windowEnd,
		LatestCheckedAt: latestCheckedAt,
		LatestLatencyMs: latestLatency,
		LatestLoss:      latestLoss,
		AvgLatencyMs:    avgLatency,
		MaxLatencyMs:    maxLatency,
		AvgLoss:         avgLoss,
		MinIntervalSec:  entry.MinIntervalSec,
		AvgIntervalSec:  entry.AvgIntervalSec,
		StatusHint:      deriveAINetworkStatusHint(current, latestLatency, latestLoss, avgLatency),
	}
}

func latestNonNilFloat(values []*float64) *float64 {
	for idx := len(values) - 1; idx >= 0; idx-- {
		if value := values[idx]; value != nil {
			cloned := *value
			return &cloned
		}
	}
	return nil
}

func averageNonNilFloat(values []*float64) *float64 {
	total := 0.0
	count := 0
	for _, raw := range values {
		if raw == nil {
			continue
		}
		total += *raw
		count++
	}
	if count == 0 {
		return nil
	}
	avg := total / float64(count)
	return &avg
}

func maxNonNilFloat(values []*float64) *float64 {
	var maxValue *float64
	for _, raw := range values {
		if raw == nil {
			continue
		}
		if maxValue == nil || *raw > *maxValue {
			cloned := *raw
			maxValue = &cloned
		}
	}
	return maxValue
}

func deriveAINetworkStatusHint(
	current *metrics.NetworkTestResult,
	latestLatency *float64,
	latestLoss *float64,
	avgLatency *float64,
) string {
	if current != nil {
		if status := strings.ToLower(strings.TrimSpace(current.Status)); status != "" {
			return status
		}
		if errText := strings.TrimSpace(current.Error); errText != "" {
			return "error"
		}
	}
	if latestLoss != nil {
		if *latestLoss >= 99.9 {
			return "unreachable"
		}
		if *latestLoss > 0 {
			return "packet_loss"
		}
	}
	if latestLatency == nil {
		return "unknown"
	}
	if avgLatency != nil && *avgLatency > 0 && *latestLatency > *avgLatency*1.5 {
		return "latency_spike"
	}
	return "healthy"
}

func resolveNodeDisplayName(node NodeView) string {
	if value := strings.TrimSpace(node.Alias); value != "" {
		return value
	}
	if value := strings.TrimSpace(node.Stats.NodeName); value != "" {
		return value
	}
	if value := strings.TrimSpace(node.Stats.Hostname); value != "" {
		return value
	}
	if value := strings.TrimSpace(node.Stats.NodeID); value != "" {
		return value
	}
	return "未命名节点"
}

func callAIProvider(ctx context.Context, provider string, config AIProviderConfig, systemPrompt, userPrompt string) (string, error) {
	switch provider {
	case aiProviderOpenAI, aiProviderOpenAICompatible:
		return callOpenAICompatible(ctx, config, systemPrompt, userPrompt)
	default:
		return "", errors.New("AI 提供商无效")
	}
}

func callOpenAICompatible(ctx context.Context, config AIProviderConfig, systemPrompt, userPrompt string) (string, error) {
	if config.APIKey == "" {
		return "", errors.New("API Key 不能为空")
	}
	baseURL := normalizeAIBaseURL(config.BaseURL)
	if baseURL == "" {
		return "", errors.New("Base URL 不能为空")
	}
	if err := validateAIBaseURLPolicy(baseURL, config.AllowPrivateBaseURL); err != nil {
		return "", err
	}
	if config.Model == "" {
		return "", errors.New("模型不能为空")
	}
	payload := map[string]any{
		"model": config.Model,
		"messages": []map[string]string{
			{"role": "system", "content": systemPrompt},
			{"role": "user", "content": userPrompt},
		},
		"temperature": defaultAITemperature,
		"max_tokens":  defaultAIMaxOutputTokens,
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	endpoint := fmt.Sprintf("%s/chat/completions", baseURL)
	headers := map[string]string{
		"Content-Type":  "application/json",
		"Authorization": fmt.Sprintf("Bearer %s", config.APIKey),
	}
	var parsed openAIChatResponse
	if err := aiDoJSON(ctx, aiHTTPClientFor(config), http.MethodPost, endpoint, headers, data, &parsed); err != nil {
		return "", err
	}
	if parsed.Error != nil && strings.TrimSpace(parsed.Error.Message) != "" {
		return "", errors.New(strings.TrimSpace(truncateUTF8Bytes(parsed.Error.Message, maxHTTPErrorBodyBytes)))
	}
	if len(parsed.Choices) == 0 {
		return "", errors.New("AI 未返回结果")
	}
	answer := strings.TrimSpace(parsed.Choices[0].Message.Content)
	if answer == "" {
		if reasoning := strings.TrimSpace(parsed.Choices[0].Message.ReasoningContent); reasoning != "" {
			return "", fmt.Errorf("模型仅返回推理内容未输出回答，推理消耗了全部 max_tokens=%d 预算", defaultAIMaxOutputTokens)
		}
		return "", errors.New("AI 未返回有效内容")
	}
	return answer, nil
}

func trimTelegramMessage(text string) string {
	trimmed := strings.TrimSpace(text)
	if trimmed == "" {
		return ""
	}
	runes := []rune(trimmed)
	if len(runes) <= maxTelegramMessageRunes {
		return trimmed
	}
	return string(runes[:maxTelegramMessageRunes]) + "..."
}
