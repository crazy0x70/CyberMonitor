package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"math"
	"net"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"cyber_monitor/internal/metrics"
	"cyber_monitor/internal/server/history"
)

const (
	aiProviderOpenAI           = "openai"
	aiProviderOpenAICompatible = "openai_compatible"
	maxAISnapshotJSONBytes     = 48 * 1024
	maxHTTPErrorBodyBytes      = 4096
	sfAIPrivateTargetHint      = "如确需访问内网端点，请在提供商配置中显式开启内网地址"
)

var (
	sfAIHTTPClient             = sfNewHTTPClient(18*time.Second, 0, false, true, sfDecorateAIPrivateErr)
	sfAIAllowPrivateHTTPClient = noRedirectHTTPClient(18 * time.Second)
)

func sfDecorateAIPrivateErr(err error) error {
	var target *privateTargetError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &target):
		return fmt.Errorf("目标 %s 是内网/环回地址，已被安全策略拒绝，%s", target.target(), sfAIPrivateTargetHint)
	case strings.Contains(err.Error(), "callback private ip rejected") || strings.Contains(err.Error(), "callback private host rejected"):
		return fmt.Errorf("目标地址解析为内网/环回地址，已被安全策略拒绝，%s", sfAIPrivateTargetHint)
	default:
		return err
	}
}
func sfIsTimeoutErr(err error) bool {
	var netErr net.Error
	return err != nil && (errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()))
}
func readResponseBodyLimited(body io.Reader) ([]byte, error) {
	if body == nil {
		return nil, nil
	}
	return io.ReadAll(io.LimitReader(body, maxHTTPErrorBodyBytes))
}
func sfTruncateUTF8Bytes(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return scIf(maxBytes <= 0, "", s)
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
	return sfTruncateUTF8Bytes(scDefaultedTrim(sanitizeLogSecrets(err.Error()), "请求失败"), 180)
}
func aiDoJSON(ctx context.Context, client *http.Client, method, endpoint string, headers map[string]string, body []byte, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, endpoint, scIf[io.Reader](body != nil, bytes.NewReader(body), nil))
	if err != nil {
		return err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := scIf(client != nil, client, sfAIHTTPClient).Do(req)
	if err != nil {
		return scIf(sfIsTimeoutErr(err), errors.New("AI 请求超时（超过 18s），请检查网络连通性、模型响应速度或代理配置"), fmt.Errorf("AI 请求失败: %s", aiRequestErrorMessage(err)))
	}
	defer resp.Body.Close()
	const maxSuccess = 1 << 20
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxSuccess+1))
	if err != nil {
		return scIf(sfIsTimeoutErr(err), errors.New("读取 AI 响应超时（超过 18s），请稍后重试"), fmt.Errorf("读取 AI 响应失败: %s", sanitizeLogSecrets(err.Error())))
	}
	env, envMsg := struct{ Error *struct{ Message string } }{}, ""
	if json.Unmarshal(raw, &env) == nil && env.Error != nil {
		envMsg = strings.TrimSpace(sfTruncateUTF8Bytes(sanitizeLogSecrets(sfTruncateUTF8Bytes(env.Error.Message, maxHTTPErrorBodyBytes+512)), maxHTTPErrorBodyBytes))
	}
	if resp.StatusCode >= 300 {
		rawMsg := strings.TrimSpace(sfTruncateUTF8Bytes(sanitizeLogSecrets(sfTruncateUTF8Bytes(string(raw), maxHTTPErrorBodyBytes+512)), maxHTTPErrorBodyBytes))
		return scIf(resp.StatusCode < 400, fmt.Errorf("AI 响应重定向(%d)，已拒绝跟随重定向，请检查 Base URL（如使用 https:// 或完整路径）", resp.StatusCode), fmt.Errorf("AI 响应错误: %d %s", resp.StatusCode, scDefaultedTrim(envMsg, rawMsg)))
	}
	if err := sfFirstErr(
		sfRuleCheck{len(raw) > maxSuccess, fmt.Sprintf("AI 响应超过 %d 字节上限，已截断", maxSuccess)},
		sfRuleCheck{envMsg != "", envMsg},
	); err != nil {
		return err
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("AI 响应解析失败: %w", err)
	}
	return nil
}

type AIProviderConfig struct {
	APIKey              string `json:"api_key,omitempty"`
	APIKeySet           bool   `json:"api_key_set,omitempty"`
	BaseURL             string `json:"base_url,omitempty"`
	Model               string `json:"model,omitempty"`
	AllowPrivateBaseURL bool   `json:"allow_private_base_url,omitempty"`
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
type sfAIProviderSelection struct {
	Provider, Label string
	Config          AIProviderConfig
}
type sfAIFleetOverview struct {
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
type sfAISnapshot struct {
	GeneratedAt   string              `json:"generated_at"`
	FleetOverview *sfAIFleetOverview  `json:"fleet_overview,omitempty"`
	Servers       []sfAIServerSummary `json:"servers"`
	Diagnostics   []string            `json:"diagnostics,omitempty"`
}
type sfAIServerSummary struct {
	ServerID          string               `json:"server_id"`
	DisplayName       string               `json:"display_name"`
	Hostname          string               `json:"hostname,omitempty"`
	Status            string               `json:"status"`
	Group             string               `json:"group,omitempty"`
	Tags              []string             `json:"tags,omitempty"`
	Groups            []string             `json:"groups,omitempty"`
	Region            string               `json:"region,omitempty"`
	OS                string               `json:"os,omitempty"`
	Arch              string               `json:"arch,omitempty"`
	AgentVersion      string               `json:"agent_version,omitempty"`
	Virtualization    string               `json:"virtualization,omitempty"`
	CPUModel          string               `json:"cpu_model,omitempty"`
	CPUCores          int                  `json:"cpu_cores,omitempty"`
	CPUUsage          float64              `json:"cpu_usage_percent"`
	Load1             float64              `json:"load1,omitempty"`
	MemUsage          float64              `json:"mem_usage_percent"`
	MemTotalBytes     uint64               `json:"mem_total_bytes,omitempty"`
	DiskUsed          float64              `json:"disk_used_percent,omitempty"`
	DiskTotalBytes    uint64               `json:"disk_total_bytes,omitempty"`
	DiskUsedBytes     uint64               `json:"disk_used_bytes,omitempty"`
	DiskType          string               `json:"disk_type,omitempty"`
	GPUs              []sfAIGPUSummary     `json:"gpus,omitempty"`
	Disks             []sfAIDiskSummary    `json:"disks,omitempty"`
	NetSpeedMbps      float64              `json:"net_speed_mbps,omitempty"`
	NetRecvBytes      uint64               `json:"net_recv_bytes"`
	NetSendBytes      uint64               `json:"net_send_bytes"`
	RxBytesPerSec     float64              `json:"rx_bytes_per_sec"`
	TxBytesPerSec     float64              `json:"tx_bytes_per_sec"`
	ProcessCount      int                  `json:"process_count,omitempty"`
	TCPConns          int                  `json:"tcp_conns,omitempty"`
	UDPConns          int                  `json:"udp_conns,omitempty"`
	UptimeSec         uint64               `json:"uptime_sec"`
	LastSeen          int64                `json:"last_seen"`
	FirstSeen         int64                `json:"first_seen"`
	ExpireAt          int64                `json:"expire_at,omitempty"`
	RenewIntervalSec  int64                `json:"renew_interval_sec,omitempty"`
	AlertEnabled      bool                 `json:"alert_enabled"`
	OfflineSummary    map[string]any       `json:"offline_summary,omitempty"`
	NetworkTests      []sfAINetTestSummary `json:"network_tests,omitempty"`
	NetworkTestTrends []sfAINetTrend       `json:"network_test_trends,omitempty"`
	ResourceHistory   []map[string]any     `json:"resource_history,omitempty"`
	Diagnostics       []string             `json:"diagnostics,omitempty"`
}
type sfAIGPUSummary struct {
	Name               string  `json:"name,omitempty"`
	Vendor             string  `json:"vendor,omitempty"`
	UtilizationPercent float64 `json:"utilization_percent"`
	MemoryUsedBytes    uint64  `json:"memory_used_bytes,omitempty"`
	MemoryTotalBytes   uint64  `json:"memory_total_bytes,omitempty"`
	TemperatureC       float64 `json:"temperature_c,omitempty"`
	PowerW             float64 `json:"power_w,omitempty"`
}
type sfAIDiskSummary struct {
	Name         string  `json:"name"`
	Model        string  `json:"model,omitempty"`
	Type         string  `json:"type,omitempty"`
	System       bool    `json:"system,omitempty"`
	TotalBytes   uint64  `json:"total_bytes,omitempty"`
	UsedPercent  float64 `json:"used_percent,omitempty"`
	PowerOnHours *uint64 `json:"power_on_hours,omitempty"`
}
type sfAINetTestSummary struct {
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
type sfAINetTrend struct {
	Name            string   `json:"name,omitempty"`
	Type            string   `json:"type"`
	Host            string   `json:"host,omitempty"`
	Port            int      `json:"port,omitempty"`
	Samples         int      `json:"samples"`
	WindowStart     int64    `json:"window_start,omitempty"`
	WindowEnd       int64    `json:"window_end,omitempty"`
	LatestCheckedAt int64    `json:"latest_checked_at,omitempty"`
	MinIntervalSec  int64    `json:"min_interval_sec,omitempty"`
	AvgIntervalSec  float64  `json:"avg_interval_sec,omitempty"`
	LatestLatencyMs *float64 `json:"latest_latency_ms,omitempty"`
	LatestLoss      *float64 `json:"latest_loss,omitempty"`
	AvgLatencyMs    *float64 `json:"avg_latency_ms,omitempty"`
	MaxLatencyMs    *float64 `json:"max_latency_ms,omitempty"`
	AvgLoss         *float64 `json:"avg_loss,omitempty"`
	StatusHint      string   `json:"status_hint"`
}

func defaultAISettings() AISettings {
	return AISettings{CommandProvider: aiProviderOpenAI, OpenAI: AIProviderConfig{BaseURL: "https://api.openai.com/v1", Model: "gpt-5.2"}, OpenAICompatibles: []AIProviderProfile{}}
}
func sfTrimAICfg(cfg AIProviderConfig) AIProviderConfig {
	cfg.APIKey, cfg.BaseURL, cfg.Model = strings.TrimSpace(cfg.APIKey), strings.TrimSpace(cfg.BaseURL), strings.TrimSpace(cfg.Model)
	return cfg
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
func sfParseAISelector(selector string) (string, string) {
	if id, ok := strings.CutPrefix(strings.TrimSpace(selector), aiProviderOpenAICompatible+":"); ok {
		return aiProviderOpenAICompatible, strings.TrimSpace(id)
	}
	return normalizeAIProviderName(selector), ""
}
func mergeAISettings(existing, fallback AISettings) (AISettings, error) {
	var err error
	if existing, err = normalizeAISettings(existing); err != nil {
		return AISettings{}, err
	}
	if fallback, err = normalizeAISettings(fallback); err != nil {
		return AISettings{}, err
	}
	existing.CommandProvider, existing.Prompt = scDefaultedTrim(existing.CommandProvider, fallback.CommandProvider), scDefaultedTrim(existing.Prompt, fallback.Prompt)
	existing.OpenAI.APIKey, existing.OpenAI.BaseURL, existing.OpenAI.Model = scDefaultedTrim(existing.OpenAI.APIKey, fallback.OpenAI.APIKey), scDefaultedTrim(existing.OpenAI.BaseURL, fallback.OpenAI.BaseURL), scDefaultedTrim(existing.OpenAI.Model, fallback.OpenAI.Model)
	if len(existing.OpenAICompatibles) == 0 {
		existing.OpenAICompatibles = fallback.OpenAICompatibles
	}
	return normalizeAISettings(existing)
}
func normalizeAISettings(s AISettings) (AISettings, error) {
	p, id := sfParseAISelector(s.CommandProvider)
	s.CommandProvider, s.Prompt, s.OpenAI = scDefaultedTrim(scIf(p == aiProviderOpenAICompatible && id != "", p+":"+id, p), aiProviderOpenAI), strings.TrimSpace(s.Prompt), sfTrimAICfg(s.OpenAI)
	seen, out := make(map[string]struct{}), make([]AIProviderProfile, 0, len(s.OpenAICompatibles))
	for _, item := range s.OpenAICompatibles {
		item.ID, item.Name, item.AIProviderConfig = strings.TrimSpace(item.ID), strings.TrimSpace(item.Name), sfTrimAICfg(item.AIProviderConfig)
		if item.Name == "" && item.APIKey == "" && item.BaseURL == "" && item.Model == "" {
			continue
		}
		for _, dup := seen[item.ID]; item.ID == "" || dup; _, dup = seen[item.ID] {
			id, err := randomToken(8)
			if err != nil {
				return AISettings{}, err
			}
			item.ID = id
		}
		seen[item.ID] = struct{}{}
		out = append(out, item)
	}
	s.OpenAICompatibles = out
	return s, nil
}
func normalizeAIBaseURL(raw string) string {
	trimmed := strings.TrimRight(strings.TrimSpace(raw), "/")
	parsed, err := url.Parse(trimmed)
	if trimmed == "" || err != nil || parsed.Host == "" {
		return trimmed
	}
	path := strings.TrimRight(parsed.Path, "/")
	for _, suffix := range []string{"/chat/completions", "/models"} {
		if strings.HasSuffix(strings.ToLower(path), suffix) {
			path = strings.TrimRight(path[:len(path)-len(suffix)], "/")
			break
		}
	}
	parsed.Path, parsed.RawPath = path, ""
	return strings.TrimRight(parsed.String(), "/")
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
		return errors.New(scIf(errors.Is(err, errHTTPBaseURLScheme), "AI base url 需为 http 或 https", "AI base url 无效"))
	}
	if !allowPrivate {
		if err := validateHTTPCallbackURLPolicy(trimmed, false); err != nil {
			var target *privateTargetError
			return scIf(errors.As(err, &target), sfDecorateAIPrivateErr(err), errors.New("AI base url 无效"))
		}
	}
	return nil
}
func validateAISettings(s AISettings) error {
	provider, providerID := sfParseAISelector(s.CommandProvider)
	if err := sfFirstErr(
		sfRuleCheck{provider != aiProviderOpenAI && provider != aiProviderOpenAICompatible, "AI 指令服务商无效"},
		sfRuleCheck{provider == aiProviderOpenAI && providerID != "", "AI 指令服务商无效"},
		sfRuleCheck{provider == aiProviderOpenAICompatible && providerID == "" && len(s.OpenAICompatibles) == 0, "未配置 OpenAI 兼容服务商"},
		sfRuleCheck{provider == aiProviderOpenAICompatible && providerID != "" && !slices.ContainsFunc(s.OpenAICompatibles, func(p AIProviderProfile) bool { return p.ID == providerID }), "未找到指定的兼容服务商"},
		sfRuleCheck{len([]rune(s.Prompt)) > 2000, "AI Prompt 过长，最多 2000 字符"},
	); err != nil {
		return err
	}
	if err := validateAIBaseURLPolicy(s.OpenAI.BaseURL, s.OpenAI.AllowPrivateBaseURL); err != nil {
		return err
	}
	for _, item := range s.OpenAICompatibles {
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
func applyAIProviderDefaults(provider string, cfg AIProviderConfig) AIProviderConfig {
	cfg = sfTrimAICfg(cfg)
	if provider == aiProviderOpenAI {
		cfg.BaseURL, cfg.Model = scDefaultedTrim(cfg.BaseURL, "https://api.openai.com/v1"), scDefaultedTrim(cfg.Model, "gpt-5.2")
	}
	cfg.BaseURL = normalizeAIBaseURL(cfg.BaseURL)
	return cfg
}
func sameAIBaseURL(a, b string) bool {
	left, right := normalizeAIBaseURL(a), normalizeAIBaseURL(b)
	lp, lerr := url.Parse(left)
	rp, rerr := url.Parse(right)
	if left == "" || right == "" {
		return false
	}
	if lerr != nil || rerr != nil {
		return left == right
	}
	return strings.EqualFold(lp.Scheme, rp.Scheme) && strings.EqualFold(lp.Host, rp.Host) && strings.TrimRight(lp.Path, "/") == strings.TrimRight(rp.Path, "/") && lp.RawQuery == rp.RawQuery
}
func resolveAIProviderSelection(settings AISettings, selector string, override *AIProviderConfig) (sfAIProviderSelection, error) {
	return resolveAIProviderSelectionWithOptions(settings, selector, override, true)
}
func resolveAIProviderSelectionForModels(settings AISettings, selector string, override *AIProviderConfig) (sfAIProviderSelection, error) {
	return resolveAIProviderSelectionWithOptions(settings, selector, override, false)
}
func resolveAIProviderSelectionWithOptions(settings AISettings, selector string, override *AIProviderConfig, requireModel bool) (sfAIProviderSelection, error) {
	p, id := sfParseAISelector(selector)
	if p == "" {
		p, id = sfParseAISelector(settings.CommandProvider)
	}
	var sel sfAIProviderSelection
	switch p {
	case aiProviderOpenAICompatible:
		var prof AIProviderProfile
		if id != "" {
			if idx := slices.IndexFunc(settings.OpenAICompatibles, func(x AIProviderProfile) bool { return x.ID == id }); idx < 0 {
				return sfAIProviderSelection{}, errors.New("未找到指定的兼容服务商")
			} else {
				prof = settings.OpenAICompatibles[idx]
			}
		} else if override == nil {
			if len(settings.OpenAICompatibles) == 0 {
				return sfAIProviderSelection{}, errors.New("未配置 OpenAI 兼容服务商")
			}
			prof = settings.OpenAICompatibles[0]
		}
		sel = sfAIProviderSelection{p, scDefaultedTrim(prof.Name, "OpenAI 兼容提供商"), prof.AIProviderConfig}
	case aiProviderOpenAI:
		sel = sfAIProviderSelection{p, "OpenAI", settings.OpenAI}
	default:
		return sfAIProviderSelection{}, errors.New("AI 提供商无效")
	}
	if override != nil {
		stored, over := applyAIProviderDefaults(sel.Provider, sel.Config), sfTrimAICfg(*override)
		if over.APIKey == "" && stored.APIKey != "" && sameAIBaseURL(applyAIProviderDefaults(sel.Provider, over).BaseURL, stored.BaseURL) {
			over.APIKey = stored.APIKey
		}
		sel.Config = over
	}
	sel.Config = applyAIProviderDefaults(sel.Provider, sel.Config)
	if err := validateAIBaseURLPolicy(sel.Config.BaseURL, sel.Config.AllowPrivateBaseURL); err != nil {
		return sfAIProviderSelection{}, err
	}
	return sel, sfFirstErr(
		sfRuleCheck{sel.Config.APIKey == "", sel.Label + " API Key 未配置"},
		sfRuleCheck{sel.Provider == aiProviderOpenAICompatible && sel.Config.BaseURL == "", "OpenAI 兼容服务商需填写 Base URL"},
		sfRuleCheck{sel.Provider == aiProviderOpenAICompatible && requireModel && sel.Config.Model == "", "OpenAI 兼容服务商需填写模型"},
	)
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
	sel, err := resolveAIProviderSelection(settings, settings.CommandProvider, nil)
	if err != nil {
		return "", err
	}
	sysPrompt := "你是 CyberMonitor 的 AI 运维助手。\n只能基于给定的数据回答问题，不要编造不存在的信息。\n如果数据不足以回答，请直接说明原因。\n回答简洁，必要时给出服务器名称和 ID，并指出关键指标依据。\nresource_history 是采集数据汇总出的 CPU / 内存 / 网络历史摘要（各时间窗口的平均值、峰值及峰值时间），回答「负载峰值出现在什么时候」「过去一天平均情况」这类问题时直接用它。平均值与峰值都取自保存的 30 秒平均点，max_at 是峰值那个点的采集时间，window_start 是窗口内首个样本时间。\ndiagnostics 里出现 *_unavailable（例如 resource_history_unavailable:7d）表示对应历史数据缺失，不要当成 0；出现 fleet_context_bounded 表示集群规模较大，fleet_overview 给出全量统计，servers 优先保留问题提及及离线/异常/高负载节点。"
	if custom := strings.TrimSpace(settings.Prompt); custom != "" {
		sysPrompt += "\n管理员提示: " + custom
	}
	payload, err := json.Marshal(buildAISnapshotForQuestion(ctx, store, question))
	if err != nil {
		return "", err
	}
	answer, err := callOpenAICompatible(ctx, sel.Config, sysPrompt, fmt.Sprintf("问题: %s\n数据(JSON): %s", question, payload))
	if err != nil {
		return "", err
	}
	answer = strings.TrimSpace(answer)
	if runes := []rune(answer); len(runes) > 3500 {
		return string(runes[:3500]) + "...", nil
	}
	return answer, nil
}
func sfOpenAIDoJSON(ctx context.Context, provider string, cfg AIProviderConfig, requireModel bool, method, path string, body []byte, out any) error {
	baseURL := normalizeAIBaseURL(cfg.BaseURL)
	if err := sfFirstErr(
		sfRuleCheck{provider != "" && provider != aiProviderOpenAI && provider != aiProviderOpenAICompatible, "AI 提供商无效"},
		sfRuleCheck{cfg.APIKey == "", "API Key 不能为空"},
		sfRuleCheck{baseURL == "", "Base URL 不能为空"},
		sfRuleCheck{requireModel && cfg.Model == "", "模型不能为空"},
	); err != nil {
		return err
	}
	if err := validateAIBaseURLPolicy(baseURL, cfg.AllowPrivateBaseURL); err != nil {
		return err
	}
	headers := map[string]string{"Authorization": "Bearer " + cfg.APIKey}
	if body != nil {
		headers["Content-Type"] = "application/json"
	}
	return aiDoJSON(ctx, scIf(cfg.AllowPrivateBaseURL, sfAIAllowPrivateHTTPClient, sfAIHTTPClient), method, baseURL+path, headers, body, out)
}
func testAIProvider(ctx context.Context, provider string, config AIProviderConfig) error {
	if provider != aiProviderOpenAI && provider != aiProviderOpenAICompatible {
		return errors.New("AI 提供商无效")
	}
	_, err := callOpenAICompatible(ctx, config, "你是 CyberMonitor 的 API 测试助手", "请仅回复 ok")
	return err
}
func listAIModels(ctx context.Context, provider string, config AIProviderConfig) ([]string, error) {
	var parsed struct{ Data []struct{ ID string } }
	if err := sfOpenAIDoJSON(ctx, provider, config, false, http.MethodGet, "/models", nil, &parsed); err != nil {
		return nil, err
	}
	raw := make([]string, len(parsed.Data))
	for i, d := range parsed.Data {
		raw[i] = d.ID
	}
	return sfNormalizeList(raw, nil, false), nil
}
func sfChatCompletionParams(model string) (tokenParam string, tokenLimit int, includeTemp bool) {
	base := strings.ToLower(strings.TrimSpace(model))
	if i := strings.LastIndex(base, "/"); i >= 0 {
		base = base[i+1:]
	}
	hasFamily := func(p string) bool {
		return base == p || strings.HasPrefix(base, p+"-") || strings.HasPrefix(base, p+".")
	}
	if hasFamily("gpt-5") && strings.Contains(base, "-chat") {
		return "max_completion_tokens", 512, true
	}
	if hasFamily("gpt-5") || hasFamily("o1") || hasFamily("o3") || hasFamily("o4") {
		return "max_completion_tokens", 2048, false
	}
	return "max_tokens", 512, true
}
func callOpenAICompatible(ctx context.Context, config AIProviderConfig, systemPrompt, userPrompt string) (string, error) {
	tokenParam, tokenLimit, includeTemp := sfChatCompletionParams(config.Model)
	reqBody := map[string]any{
		"model":    config.Model,
		tokenParam: tokenLimit,
		"messages": []map[string]string{{"role": "system", "content": systemPrompt}, {"role": "user", "content": userPrompt}},
	}
	if includeTemp {
		reqBody["temperature"] = 0.2
	}
	data, err := json.Marshal(reqBody)
	if err != nil {
		return "", err
	}
	var parsed struct {
		Choices []struct {
			FinishReason string `json:"finish_reason"`
			Message      struct {
				Content          string `json:"content"`
				ReasoningContent string `json:"reasoning_content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := sfOpenAIDoJSON(ctx, "", config, true, http.MethodPost, "/chat/completions", data, &parsed); err != nil {
		return "", err
	}
	if len(parsed.Choices) == 0 {
		return "", errors.New("AI 未返回结果")
	}
	choice := parsed.Choices[0]
	if answer := strings.TrimSpace(choice.Message.Content); answer != "" {
		return answer, nil
	}
	if strings.TrimSpace(choice.Message.ReasoningContent) != "" {
		return "", fmt.Errorf("模型仅返回推理内容未输出回答，推理消耗了全部 %s=%d 预算", tokenParam, tokenLimit)
	}
	if strings.EqualFold(strings.TrimSpace(choice.FinishReason), "length") {
		return "", fmt.Errorf("模型输出达到长度上限（%s=%d）但未返回回答内容，可能是推理消耗了全部预算", tokenParam, tokenLimit)
	}
	return "", errors.New("AI 未返回有效内容")
}
func buildAISnapshot(ctx context.Context, store *Store) sfAISnapshot {
	return buildAISnapshotForQuestion(ctx, store, "")
}
func sfSortByPriority[T any](items []T, score func(T) int, id func(T) string) {
	sort.SliceStable(items, func(i, j int) bool {
		si, sj := score(items[i]), score(items[j])
		return scIf(si != sj, si > sj, id(items[i]) < id(items[j]))
	})
}
func buildAISnapshotForQuestion(ctx context.Context, store *Store, question string) sfAISnapshot {
	now := time.Now().UTC()
	nodes := slices.DeleteFunc(store.AdminSnapshot(), func(n NodeView) bool { return n.Status == nodeStatusWaitingRegistration })
	compact, qLower, overview, cpuSum, memSum := len(nodes) > 40, strings.ToLower(strings.TrimSpace(question)), sfAIFleetOverview{TotalNodes: len(nodes)}, 0.0, 0.0
	hasFailProbe := func(tests []metrics.NetworkTestResult) bool {
		return slices.ContainsFunc(tests, func(t metrics.NetworkTestResult) bool { return t.Status != "ok" || t.PacketLoss > 0 })
	}
	for _, n := range nodes {
		if n.Status == "offline" {
			overview.OfflineNodes++
		} else {
			overview.OnlineNodes, cpuSum, memSum = overview.OnlineNodes+1, cpuSum+n.Stats.CPU.UsagePercent, memSum+n.Stats.Memory.UsedPercent
			if _, _, diskPct, _ := nodeDiskUsage(n.Stats.Disk); n.Stats.CPU.UsagePercent >= 80 || n.Stats.Memory.UsedPercent >= 85 || diskPct >= 85 {
				overview.HighLoadNodes++
			}
		}
		if hasFailProbe(n.Stats.NetworkTests) {
			overview.FailingProbeNodes++
		}
	}
	if overview.OnlineNodes > 0 {
		overview.AvgCPUPercent, overview.AvgMemPercent = math.Round(cpuSum/float64(overview.OnlineNodes)*10)/10, math.Round(memSum/float64(overview.OnlineNodes)*10)/10
	}
	var offlineStore *history.OfflineStore
	if store != nil {
		store.mu.RLock()
		if store.historyManager != nil {
			offlineStore = store.historyManager.OfflineStore()
		}
		store.mu.RUnlock()
	}
	if len(nodes) > 80 {
		sfSortByPriority(nodes, func(n NodeView) int {
			_, _, diskPct, _ := nodeDiskUsage(n.Stats.Disk)
			return sfAIPriorityScore(qLower, n.ServerID, resolveNodeDisplayName(n), sfFirstNonEmpty(n.Stats.Hostname, n.Stats.NodeName, n.Stats.NodeID), n.Group, n.Groups, n.Status, hasFailProbe(n.Stats.NetworkTests), n.Stats.CPU.UsagePercent, n.Stats.Memory.UsedPercent, diskPct)
		}, func(n NodeView) string { return n.ServerID })
	}
	var completed atomic.Int32
	servers := slices.DeleteFunc(sfRunPool(nodes, 4, func(idx int, node NodeView) sfAIServerSummary {
		if ctx.Err() != nil {
			return sfAIServerSummary{}
		}
		completed.Add(1)
		return sfBuildAIServerSummary(ctx, node, scIf(len(nodes) > 80 && idx >= 80, (*history.OfflineStore)(nil), offlineStore), store, now, compact)
	}), func(s sfAIServerSummary) bool { return s.ServerID == "" })
	snap := sfAISnapshot{GeneratedAt: now.Format("2006-01-02 15:04:05"), Servers: servers}
	if compact {
		ov := overview
		ov.IncludedNodes, ov.OmittedNodes, snap.FleetOverview, snap.Diagnostics = len(servers), max(0, ov.TotalNodes-len(servers)), &ov, append(snap.Diagnostics, "compact_fleet_budget")
	}
	if completed.Load() < int32(len(nodes)) {
		snap.Diagnostics = append(snap.Diagnostics, "snapshot_truncated")
	}
	return sfBoundAISnapshot(snap, overview, qLower, maxAISnapshotJSONBytes)
}
func sfAIPriorityScore(qLower, id, name, host, group string, groups []string, status string, failingProbe bool, cpu, mem, disk float64) int {
	score := int(max(cpu, max(mem, disk))) + scIf(status == "offline", 1000, 0) + scIf(failingProbe, 500, 0) + scIf(cpu >= 80 || mem >= 85 || disk >= 85, 200, 0)
	if qLower != "" {
		match := func(raw string) bool {
			tok := strings.ToLower(strings.TrimSpace(raw))
			return len([]rune(tok)) >= 2 && strings.Contains(qLower, tok)
		}
		if match(id) || match(name) || match(host) || match(group) || slices.ContainsFunc(groups, match) {
			score += 10000
		}
	}
	return score
}
func sfBoundAISnapshot(snap sfAISnapshot, overview sfAIFleetOverview, qLower string, maxBytes int) sfAISnapshot {
	fits := func(s sfAISnapshot) bool {
		raw, err := json.Marshal(s)
		return err == nil && len(raw) <= maxBytes
	}
	if maxBytes <= 0 || len(snap.Servers) == 0 || fits(snap) {
		return snap
	}
	ov, ranked := overview, slices.Clone(snap.Servers)
	ov.TotalNodes = max(ov.TotalNodes, len(ranked))
	for i := range ranked {
		s := &ranked[i]
		s.ResourceHistory, s.NetworkTestTrends, s.GPUs, s.Disks = nil, nil, nil, nil
		s.CPUModel, s.OS, s.Arch, s.Virtualization, s.AgentVersion, s.DiskType = "", "", "", "", "", ""
		s.NetRecvBytes, s.NetSendBytes, s.FirstSeen, s.RenewIntervalSec = 0, 0, 0, 0
		if s.OfflineSummary != nil {
			if tc, _ := s.OfflineSummary["total_count"].(int); tc == 0 {
				s.OfflineSummary = nil
			} else {
				s.OfflineSummary = maps.Clone(s.OfflineSummary)
				delete(s.OfflineSummary, "recent_sessions")
			}
		}
		s.NetworkTests = slices.DeleteFunc(slices.Clone(s.NetworkTests), func(t sfAINetTestSummary) bool { return t.Status == "ok" && t.PacketLoss <= 0 })
	}
	sfSortByPriority(ranked, func(a sfAIServerSummary) int {
		return sfAIPriorityScore(qLower, a.ServerID, a.DisplayName, a.Hostname, a.Group, a.Groups, a.Status, len(a.NetworkTests) > 0, a.CPUUsage, a.MemUsage, a.DiskUsed)
	}, func(a sfAIServerSummary) string { return a.ServerID })
	addDiag := func(d string) {
		if !slices.Contains(snap.Diagnostics, d) {
			snap.Diagnostics = append(snap.Diagnostics, d)
		}
	}
	snap.Servers, ov.IncludedNodes, ov.OmittedNodes, snap.FleetOverview = ranked, len(ranked), max(0, ov.TotalNodes-len(ranked)), &ov
	addDiag("compact_fleet_budget")
	if fits(snap) {
		return snap
	}
	addDiag("fleet_context_bounded")
	best := max(0, sort.Search(len(ranked)+1, func(k int) bool {
		cand, candOv := snap, ov
		candOv.IncludedNodes, candOv.OmittedNodes = k, max(0, candOv.TotalNodes-k)
		cand.FleetOverview, cand.Servers = &candOv, ranked[:k]
		return !fits(cand)
	})-1)
	ov.IncludedNodes, ov.OmittedNodes, snap.FleetOverview, snap.Servers = best, max(0, ov.TotalNodes-best), &ov, ranked[:best]
	return snap
}
func buildAIServerSummary(ctx context.Context, node NodeView, offlineStore *history.OfflineStore, store *Store, snapshotTime time.Time) sfAIServerSummary {
	return sfBuildAIServerSummary(ctx, node, offlineStore, store, snapshotTime, false)
}
func sfBuildAIServerSummary(ctx context.Context, node NodeView, offlineStore *history.OfflineStore, store *Store, now time.Time, compact bool) sfAIServerSummary {
	st := node.Stats
	diskUsedB, diskTotalB, diskPct, _ := nodeDiskUsage(st.Disk)
	offSum, offUnavail := sfBuildOfflineSummary(ctx, offlineStore, st.NodeID, now)
	testSums, testsByKey := sfBuildAINetTests(st.NetworkTests)
	out := sfAIServerSummary{
		ServerID: node.ServerID, DisplayName: resolveNodeDisplayName(node), Hostname: sfFirstNonEmpty(st.Hostname, st.NodeName, st.NodeID),
		Status: node.Status, Group: strings.TrimSpace(node.Group), Tags: slices.Clone(node.Tags), Groups: slices.Clone(node.Groups),
		Region: strings.TrimSpace(node.Region), OS: st.OS, Arch: st.Arch, Virtualization: resolveVirtualization(node, st),
		AgentVersion: strings.TrimSpace(st.AgentVersion), CPUModel: strings.TrimSpace(st.CPU.Model), CPUCores: st.CPU.Cores,
		CPUUsage: st.CPU.UsagePercent, Load1: st.CPU.Load1, MemUsage: st.Memory.UsedPercent, MemTotalBytes: st.Memory.Total,
		DiskUsed: diskPct, DiskTotalBytes: diskTotalB, DiskUsedBytes: diskUsedB, DiskType: resolveDiskType(node, st),
		NetSpeedMbps: scIf(node.NetSpeedMbps > 0, float64(node.NetSpeedMbps), st.NetSpeedMbps),
		NetRecvBytes: st.Network.BytesRecv, NetSendBytes: st.Network.BytesSent, RxBytesPerSec: st.Network.RxBytesPerSec, TxBytesPerSec: st.Network.TxBytesPerSec,
		ProcessCount: st.ProcessCount, TCPConns: st.TCPConns, UDPConns: st.UDPConns, UptimeSec: st.UptimeSec,
		LastSeen: node.LastSeen, FirstSeen: node.FirstSeen, ExpireAt: node.ExpireAt, RenewIntervalSec: node.RenewIntervalSec,
		AlertEnabled: node.AlertEnabled, OfflineSummary: offSum, NetworkTests: testSums,
	}
	if compact {
		delete(out.OfflineSummary, "recent_sessions")
		out.NetworkTests = slices.DeleteFunc(out.NetworkTests, func(t sfAINetTestSummary) bool { return t.Status == "ok" && t.PacketLoss <= 0 })
	} else {
		var netHist map[string]*TestHistoryEntry
		if store != nil && strings.TrimSpace(st.NodeID) != "" {
			t := sfUTCNow(now)
			if entries, err := store.QueryPublicNodeHistory(ctx, strings.TrimSpace(st.NodeID), t.Add(-24*time.Hour), t); err != nil {
				log.Printf("AI 网络历史查询失败 node=%s: %v", st.NodeID, err)
				out.Diagnostics = append(out.Diagnostics, "network_history_unavailable")
			} else {
				netHist = entries
			}
		}
		out.NetworkTestTrends = sfBuildAINetTrends(testsByKey, netHist)
		var resUnavail []string
		out.ResourceHistory, resUnavail = sfBuildAIResourceHistory(ctx, store, st.NodeID, now, store.ResourceHistoryDays())
		for _, g := range st.GPU {
			out.GPUs = append(out.GPUs, sfAIGPUSummary{strings.TrimSpace(g.Name), strings.TrimSpace(g.Vendor), g.UtilizationPercent, g.MemoryUsed, g.MemoryTotal, g.TemperatureC, g.PowerW})
		}
		for _, d := range st.DiskDetails {
			out.Disks = append(out.Disks, sfAIDiskSummary{strings.TrimSpace(d.Name), strings.TrimSpace(d.Model), strings.TrimSpace(d.Type), d.System, d.Total, d.UsedPercent, scClonePtr(d.PowerOnHours)})
		}
		for _, k := range resUnavail {
			if k = strings.TrimSpace(k); k != "" {
				out.Diagnostics = append(out.Diagnostics, "resource_history_unavailable:"+k)
			}
		}
	}
	if offUnavail {
		out.Diagnostics = append(out.Diagnostics, "offline_history_unavailable")
	}
	return out
}
func resolveVirtualization(node NodeView, stats metrics.NodeStats) string {
	v := sfFirstNonEmpty(node.Virtualization, stats.Virtualization)
	return scIf(metrics.IsPhysicalHostMarker(v), "", v)
}
func resolveDiskType(node NodeView, stats metrics.NodeStats) string {
	if v := sfFirstNonEmpty(node.DiskType, stats.DiskType); v != "" {
		return v
	}
	for _, wantSys := range []bool{true, false} {
		for _, d := range stats.DiskDetails {
			if (!wantSys || d.System) && metrics.NormalizeDiskMediaType(d.Type) != "" {
				return metrics.NormalizeDiskMediaType(d.Type)
			}
		}
	}
	return ""
}
func sfBuildAIResourceHistory(ctx context.Context, store *Store, nodeID string, now time.Time, retentionDays int) ([]map[string]any, []string) {
	if nodeID = strings.TrimSpace(nodeID); nodeID == "" || store == nil {
		return nil, nil
	}
	store.mu.RLock()
	hm := store.historyManager
	store.mu.RUnlock()
	if hm == nil || hm.ResourceStore() == nil {
		return nil, nil
	}
	now, retention, specs, keys := sfUTCNow(now), time.Duration(retentionDays)*24*time.Hour, make([]history.ResourceWindowSpec, 0, 3), make([]string, 0, 3)
	for _, w := range [3]struct {
		k string
		d time.Duration
	}{{"1h", time.Hour}, {"24h", 24 * time.Hour}, {"7d", 7 * 24 * time.Hour}} {
		if retentionDays <= 0 || w.d <= retention {
			specs, keys = append(specs, history.ResourceWindowSpec{Key: w.k, From: now.Add(-w.d)}), append(keys, w.k)
		}
	}
	statsByWin, err := hm.ResourceStore().QueryResourceStatsWindows(ctx, nodeID, now, specs)
	if err != nil {
		if ctx.Err() == nil {
			log.Printf("AI 资源历史查询失败 node=%s: %v", nodeID, err)
		}
		return nil, keys
	}
	toStat := func(s history.ResourceSeriesStats, mult float64) map[string]any {
		if s.Count == 0 {
			return map[string]any{"avg": 0.0, "max": 0.0}
		}
		m := map[string]any{"avg": math.Round(s.Avg()*mult) / mult, "max": math.Round(s.Max*mult) / mult}
		if s.MaxAt != 0 {
			m["max_at"] = s.MaxAt
		}
		return m
	}
	var windows []map[string]any
	for _, sp := range specs {
		if st := statsByWin[sp.Key]; st != nil && st.MaxCount() > 0 {
			w := map[string]any{"window": sp.Key, "samples": st.MaxCount(), "cpu_percent": toStat(st.CPU, 10), "mem_percent": toStat(st.Memory, 10), "rx_bytes_per_sec": toStat(st.Rx, 1), "tx_bytes_per_sec": toStat(st.Tx, 1)}
			if start := st.FirstSampleAt(); start != 0 {
				w["window_start"] = start
			}
			windows = append(windows, w)
		}
	}
	return windows, nil
}
func sfBuildOfflineSummary(ctx context.Context, offlineStore *history.OfflineStore, nodeID string, now time.Time) (map[string]any, bool) {
	if nodeID = strings.TrimSpace(nodeID); offlineStore == nil || nodeID == "" {
		return nil, false
	}
	ins, err := offlineStore.QueryInsights(ctx, nodeID, sfUTCNow(now), 3)
	if err != nil {
		log.Printf("AI 离线历史查询失败 node=%s: %v", nodeID, err)
		return nil, true
	}
	sum := map[string]any{"total_count": ins.TotalCount, "last_30d_count": ins.Last30dCount, "longest_duration_sec": ins.LongestDurationSec, "avg_duration_sec": ins.AvgDurationSec}
	if !ins.LastOfflineRecoveredAt.IsZero() {
		sum["last_offline_recovered_at"] = ins.LastOfflineRecoveredAt.Unix()
	}
	if len(ins.RecentSessions) > 0 {
		sess := make([]map[string]any, len(ins.RecentSessions))
		for i, s := range ins.RecentSessions {
			sess[i] = map[string]any{"started_at": s.StartedAt.Unix(), "recovered_at": s.RecoveredAt.Unix(), "duration_sec": s.DurationSec}
		}
		sum["recent_sessions"] = sess
	}
	return sum, false
}
func sfBuildAINetTests(tests []metrics.NetworkTestResult) ([]sfAINetTestSummary, map[string]metrics.NetworkTestResult) {
	if len(tests) == 0 {
		return nil, nil
	}
	byKey := make(map[string]metrics.NetworkTestResult, len(tests))
	for _, t := range tests {
		if key := history.BuildNetworkTestKey(t); key != "" {
			if cur, ok := byKey[key]; !ok || t.CheckedAt >= cur.CheckedAt {
				byKey[key] = t
			}
		}
	}
	keys := slices.Sorted(maps.Keys(byKey))
	out := make([]sfAINetTestSummary, len(keys))
	for i, k := range keys {
		t := byKey[k]
		out[i] = sfAINetTestSummary{strings.TrimSpace(t.Name), strings.ToLower(strings.TrimSpace(t.Type)), strings.TrimSpace(t.Host), t.Port, strings.TrimSpace(t.Status), strings.TrimSpace(t.Error), t.CheckedAt, history.CloneFloatPtr(t.LatencyMs), t.PacketLoss}
	}
	return out, byKey
}
func sfFloatSeriesStats(values []*float64) (latest, avg, mx *float64) {
	sum, count := 0.0, 0
	for _, raw := range values {
		if raw != nil {
			v := *raw
			latest, sum, count = &v, sum+v, count+1
			if mx == nil || v > *mx {
				mx = scPtr(v)
			}
		}
	}
	if count > 0 {
		avg = scPtr(sum / float64(count))
	}
	return latest, avg, mx
}
func sfBuildAINetTrends(currentByKey map[string]metrics.NetworkTestResult, nodeHistory map[string]*TestHistoryEntry) (trends []sfAINetTrend) {
	for _, key := range slices.Sorted(maps.Keys(nodeHistory)) {
		entry := nodeHistory[key]
		if key == "" || entry == nil || len(entry.Times) == 0 {
			continue
		}
		id, err := history.ParseNetworkSeriesKey(key)
		if err != nil {
			log.Printf("AI 趋势跳过非法序列键 %q: %v", key, err)
			continue
		}
		normalizeHistoryEntry(entry)
		if len(entry.Times) == 0 {
			continue
		}
		kind, host, port, name := id.Type, id.Host, id.Port, id.Name
		var cur *metrics.NetworkTestResult
		if test, ok := currentByKey[key]; ok {
			cur, kind, host, name, port = &test, scDefaultedTrim(strings.ToLower(strings.TrimSpace(test.Type)), kind), scDefaultedTrim(test.Host, host), scDefaultedTrim(test.Name, name), scIf(test.Port > 0, test.Port, port)
		}
		winStart, winEnd := entry.Times[0], entry.Times[len(entry.Times)-1]
		latestAt := scIf(entry.LastAt > 0, entry.LastAt, winEnd)
		latestLat, avgLat, maxLat := sfFloatSeriesStats(entry.Latency)
		latestLoss, avgLoss, _ := sfFloatSeriesStats(entry.Loss)
		if cur != nil && scIf(cur.CheckedAt > 0, cur.CheckedAt, latestAt) >= latestAt {
			latestAt, latestLat, latestLoss = scIf(cur.CheckedAt > 0, cur.CheckedAt, latestAt), history.CloneFloatPtr(cur.LatencyMs), history.NormalizeFloat(cur.PacketLoss)
		}
		hint := "healthy"
		switch {
		case cur != nil && strings.TrimSpace(cur.Status) != "":
			hint = strings.ToLower(strings.TrimSpace(cur.Status))
		case cur != nil && strings.TrimSpace(cur.Error) != "":
			hint = "error"
		case latestLoss != nil && *latestLoss >= 99.9:
			hint = "unreachable"
		case latestLoss != nil && *latestLoss > 0:
			hint = "packet_loss"
		case latestLat == nil:
			hint = "unknown"
		case avgLat != nil && *avgLat > 0 && *latestLat > *avgLat*1.5:
			hint = "latency_spike"
		}
		trends = append(trends, sfAINetTrend{strings.TrimSpace(name), strings.ToLower(strings.TrimSpace(kind)), strings.TrimSpace(host), port, len(entry.Times), winStart, winEnd, latestAt, entry.MinIntervalSec, entry.AvgIntervalSec, latestLat, latestLoss, avgLat, maxLat, avgLoss, hint})
	}
	return trends
}
func resolveNodeDisplayName(node NodeView) string {
	return scDefaultedTrim(sfFirstNonEmpty(node.Alias, node.Stats.NodeName, node.Stats.Hostname, node.Stats.NodeID), "未命名节点")
}
