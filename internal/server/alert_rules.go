package server

// F4（evolution_log.md 第 4 轮 §5）告警规则：模型规范化、加载迁移、评估引擎。
//
// 结构：
//   - 规则模型（AlertRule/AlertScope/RuleAlertState/TrafficCounter）定义在 persist.go；
//   - offline 规则由现有离线引擎（CollectAlertEvents + AlertedState）实现，本文件
//     只负责保证该规则存在、duration_sec 镜像 AlertOfflineSec、不可删除；
//   - 阈值类指标走样本环 + 三态（unknown/fail/pass）+ 状态机 OK→FIRING→OK；
//   - expiry（每天本地 09:00 + 启动后立即一次）与 traffic_quota（每分钟）为事件类
//     规则，分别用 SentLeadDays / LastStepPct 做提醒点去重；
//   - 同一 tick 中同一规则的多节点事件合并为一条消息（dispatchRuleBatchNotice）。

import (
	"errors"
	"fmt"
	"log"
	"math"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode"

	"cyber_monitor/internal/metrics"
)

// ===== 指标常量与元数据 =====

const (
	offlineAlertRuleID = "offline"

	alertMetricOffline      = "offline"
	alertMetricCPU          = "cpu"
	alertMetricLoad1        = "load1"
	alertMetricLoad5        = "load5"
	alertMetricLoad15       = "load15"
	alertMetricMemory       = "memory"
	alertMetricDisk         = "disk"
	alertMetricGPU          = "gpu"
	alertMetricGPUTemp      = "gpu_temp"
	alertMetricNetIn        = "net_in"
	alertMetricNetOut       = "net_out"
	alertMetricTCPConn      = "tcp_conn"
	alertMetricProcessCount = "process_count"
	alertMetricProbeLatency = "probe_latency"
	alertMetricProbeLoss    = "probe_loss"
	alertMetricExpiry       = "expiry"
	alertMetricTrafficQuota = "traffic_quota"

	ruleStateOK     = "OK"
	ruleStateFiring = "FIRING"

	alertOpGT = "gt"
	alertOpLT = "lt"

	alertRepeatOnce    = "once"
	alertRepeatBackoff = "backoff"

	alertScopeAll     = "all"
	alertScopeInclude = "include"

	defaultAlertRuleRatio   = 0.7
	defaultTrafficStartPct  = 80
	trafficQuotaStepPct     = 5
	trafficQuotaMaxStepPct  = 100
	alertSampleRetentionPad = 10 * time.Second
	// alertRepeatFirstInterval 是 backoff 重发的首个间隔（15 分钟起 ×2，上限 24h）。
	alertRepeatFirstInterval = 15 * time.Minute
	alertRepeatMaxInterval   = 24 * time.Hour

	defaultExpiryLeadDay1 = 7
	defaultExpiryLeadDay2 = 3
	defaultExpiryLeadDay3 = 1

	alertRuleIDPrefix       = "r_"
	maxAlertRuleIDLen       = 64
	maxThresholdDurationSec = 86400
)

// alertMetricMeta 描述单个指标的展示单位与归类。
type alertMetricMeta struct {
	unit        string // 消息中的单位后缀（net_in/net_out 特殊处理为 Mbps 展示）
	resource    bool   // 资源类：节点离线时保持原状态（unknown）
	threshold   bool   // 阈值类：走样本环 + 状态机；否则为事件类规则
	defaultName string // 迁移/默认规则名参考
}

var alertRuleMetricTable = map[string]alertMetricMeta{
	alertMetricCPU:          {unit: "%", resource: true, threshold: true},
	alertMetricLoad1:        {unit: "", resource: true, threshold: true},
	alertMetricLoad5:        {unit: "", resource: true, threshold: true},
	alertMetricLoad15:       {unit: "", resource: true, threshold: true},
	alertMetricMemory:       {unit: "%", resource: true, threshold: true},
	alertMetricDisk:         {unit: "%", resource: true, threshold: true},
	alertMetricGPU:          {unit: "%", resource: true, threshold: true},
	alertMetricGPUTemp:      {unit: "℃", resource: true, threshold: true},
	alertMetricNetIn:        {unit: "B/s", resource: true, threshold: true},
	alertMetricNetOut:       {unit: "B/s", resource: true, threshold: true},
	alertMetricTCPConn:      {unit: "个", resource: true, threshold: true},
	alertMetricProcessCount: {unit: "个", resource: true, threshold: true},
	alertMetricProbeLatency: {unit: "ms", resource: true, threshold: true},
	alertMetricProbeLoss:    {unit: "%", resource: true, threshold: true},
	alertMetricExpiry:       {unit: "天"},
	alertMetricTrafficQuota: {unit: "%"},
}

func isValidAlertMetric(metric string) bool {
	if metric == alertMetricOffline {
		return true
	}
	_, ok := alertRuleMetricTable[metric]
	return ok
}

// ===== 规则规范化 / 加载迁移 =====

// ensureOfflineAlertRule 是加载迁移（mergeSettings / initSettings 调用）：保证规则表
// 含且仅含一条 metric=offline 的内置规则，且 duration_sec 镜像 AlertOfflineSec。
// 旧 state.json（无 alert_rules）由此合成 {ID:"offline", Name:"节点离线", ...}。
func ensureOfflineAlertRule(settings *Settings) {
	if settings == nil {
		return
	}
	found := false
	kept := make([]AlertRule, 0, len(settings.AlertRules))
	for _, rule := range settings.AlertRules {
		if rule.Metric != alertMetricOffline {
			kept = append(kept, rule)
			continue
		}
		if found {
			continue // 重复的 offline 规则丢弃，只保留第一条
		}
		found = true
		if scope, err := normalizeAlertScope(rule.Scope); err == nil {
			rule.Scope = scope
		} else {
			rule.Scope = AlertScope{
				Mode:    alertScopeAll,
				Nodes:   normalizeUniqueStrings(rule.Scope.Nodes, nil),
				Groups:  normalizeUniqueStrings(rule.Scope.Groups, nil),
				Exclude: normalizeUniqueStrings(rule.Scope.Exclude, nil),
			}
		}
		rule.ChannelIDs = normalizeUniqueStrings(rule.ChannelIDs, nil)
		kept = append(kept, enforceOfflineAlertRuleShape(rule, mirrorOfflineSec(settings)))
	}
	if !found {
		kept = append([]AlertRule{builtinOfflineAlertRule(mirrorOfflineSec(settings))}, kept...)
	}
	settings.AlertRules = kept
}

func mirrorOfflineSec(settings *Settings) int64 {
	if settings == nil || settings.AlertOfflineSec <= 0 {
		return defaultAlertOfflineSec
	}
	return settings.AlertOfflineSec
}

func builtinOfflineAlertRule(offlineSec int64) AlertRule {
	return AlertRule{
		ID:            offlineAlertRuleID,
		Name:          "节点离线",
		Enabled:       true,
		Metric:        alertMetricOffline,
		Op:            alertOpGT,
		Threshold:     float64(offlineSec),
		DurationSec:   offlineSec,
		Ratio:         defaultAlertRuleRatio,
		Scope:         AlertScope{Mode: alertScopeAll},
		NotifyRecover: true,
		Repeat:        alertRepeatOnce,
	}
}

// enforceOfflineAlertRuleShape 固化内置 offline 规则的可变面：只能停用或修改范围与
// 渠道；ID/Metric/名称/持续时间等一律按镜像值重写。
func enforceOfflineAlertRuleShape(rule AlertRule, offlineSec int64) AlertRule {
	base := builtinOfflineAlertRule(offlineSec)
	rule.ID = base.ID
	rule.Name = base.Name
	rule.Metric = base.Metric
	rule.Op = base.Op
	rule.Threshold = base.Threshold
	rule.DurationSec = base.DurationSec
	rule.Ratio = base.Ratio
	rule.ProbeName = ""
	rule.LeadDays = nil
	rule.NotifyRecover = true
	rule.Repeat = base.Repeat
	return rule
}

// syncOfflineAlertRuleDuration 在 AlertOfflineSec 单独变更（本次请求未携带规则列表）
// 时，把内置 offline 规则的 duration_sec 同步为新的镜像值。
func syncOfflineAlertRuleDuration(rules []AlertRule, offlineSec int64) []AlertRule {
	if offlineSec <= 0 {
		offlineSec = defaultAlertOfflineSec
	}
	for i := range rules {
		if rules[i].Metric == alertMetricOffline {
			rules[i].DurationSec = offlineSec
			rules[i].Threshold = float64(offlineSec)
		}
	}
	return rules
}

// offlineAlertRuleLocked 返回内置 offline 规则；加载迁移保证其存在。
// 找不到时返回按当前设置镜像合成的内置规则（直接构造 Store 的旧路径兜底）。
func (s *Store) offlineAlertRuleLocked() AlertRule {
	for _, rule := range s.settings.AlertRules {
		if rule.Metric == alertMetricOffline {
			return rule
		}
	}
	return builtinOfflineAlertRule(mirrorOfflineSec(&s.settings))
}

// normalizeAlertRules 规范化并校验整份规则列表（SettingsUpdate.AlertRules 用）。
// 内置 offline 规则不可删除：列表缺失时自动补回；重复时只保留第一条。
func normalizeAlertRules(rules []AlertRule, offlineSec int64) ([]AlertRule, error) {
	if len(rules) == 0 {
		return []AlertRule{builtinOfflineAlertRule(offlineSec)}, nil
	}
	normalized := make([]AlertRule, 0, len(rules)+1)
	seenIDs := make(map[string]struct{}, len(rules))
	hasOffline := false
	for _, rule := range rules {
		item, err := normalizeAlertRule(rule, offlineSec)
		if err != nil {
			return nil, err
		}
		if item.Metric == alertMetricOffline {
			if hasOffline {
				continue
			}
			hasOffline = true
		}
		if _, dup := seenIDs[item.ID]; dup {
			return nil, fmt.Errorf("告警规则 ID 重复：%s", item.ID)
		}
		seenIDs[item.ID] = struct{}{}
		normalized = append(normalized, item)
	}
	if !hasOffline {
		normalized = append([]AlertRule{builtinOfflineAlertRule(offlineSec)}, normalized...)
	}
	return normalized, nil
}

// validateAlertRuleChannelRefs 校验规则引用的通知渠道都还存在（保存/导入时用）。
// 规则引用已删除渠道后既不会发送也不会报错，等于静默改写规则语义，因此拒绝保存；
// 加载旧 state.json 不走这里（历史数据可能已带失效引用，不能阻止启动）。
func validateAlertRuleChannelRefs(rules []AlertRule, channels []NotifyChannel) error {
	if len(rules) == 0 {
		return nil
	}
	exists := make(map[string]struct{}, len(channels))
	for _, channel := range channels {
		exists[channel.ID] = struct{}{}
	}
	for _, rule := range rules {
		for _, channelID := range rule.ChannelIDs {
			if _, ok := exists[channelID]; ok {
				continue
			}
			name := strings.TrimSpace(rule.Name)
			if name == "" {
				name = rule.ID
			}
			return fmt.Errorf("告警规则「%s」引用了不存在的通知渠道：%s", name, channelID)
		}
	}
	return nil
}

func normalizeAlertRule(rule AlertRule, offlineSec int64) (AlertRule, error) {
	if offlineSec <= 0 {
		offlineSec = defaultAlertOfflineSec
	}
	rule.ID = strings.TrimSpace(rule.ID)
	if rule.ID == "" {
		id, err := randomToken(10)
		if err != nil {
			return AlertRule{}, err
		}
		rule.ID = alertRuleIDPrefix + id
	} else {
		if len(rule.ID) > maxAlertRuleIDLen {
			return AlertRule{}, fmt.Errorf("告警规则 ID 长度不能超过 %d 字节", maxAlertRuleIDLen)
		}
		for _, r := range rule.ID {
			if r == '|' || unicode.IsSpace(r) || unicode.IsControl(r) {
				return AlertRule{}, errors.New("告警规则 ID 不能包含 '|'、空白或控制字符")
			}
		}
	}
	rule.Name = strings.TrimSpace(rule.Name)
	rule.Metric = strings.TrimSpace(rule.Metric)
	if !isValidAlertMetric(rule.Metric) {
		return AlertRule{}, fmt.Errorf("未知的告警指标：%s", rule.Metric)
	}
	if rule.Metric == alertMetricOffline {
		scope, err := normalizeAlertScope(rule.Scope)
		if err != nil {
			return AlertRule{}, err
		}
		rule.Scope = scope
		rule.ChannelIDs = normalizeUniqueStrings(rule.ChannelIDs, nil)
		return enforceOfflineAlertRuleShape(rule, offlineSec), nil
	}
	rule.Op = strings.TrimSpace(rule.Op)
	if rule.Op == "" {
		rule.Op = alertOpGT
	}
	if rule.Op != alertOpGT && rule.Op != alertOpLT {
		return AlertRule{}, fmt.Errorf("告警比较符仅支持 > 或 <（%s）", rule.Op)
	}
	if math.IsNaN(rule.Threshold) || math.IsInf(rule.Threshold, 0) {
		return AlertRule{}, errors.New("告警阈值无效")
	}
	if math.IsNaN(rule.Ratio) || math.IsInf(rule.Ratio, 0) {
		return AlertRule{}, errors.New("告警越限占比无效")
	}
	if rule.Threshold < 0 {
		rule.Threshold = 0
	}
	if rule.DurationSec < 0 {
		rule.DurationSec = 0
	}
	if alertRuleMetricTable[rule.Metric].threshold {
		if rule.DurationSec > maxThresholdDurationSec {
			rule.DurationSec = maxThresholdDurationSec
		}
	} else if rule.DurationSec > maxDurationSettingSec {
		rule.DurationSec = maxDurationSettingSec
	}
	if rule.Ratio <= 0 {
		rule.Ratio = defaultAlertRuleRatio
	}
	if rule.Ratio > 1 {
		rule.Ratio = 1
	}
	rule.Repeat = strings.TrimSpace(rule.Repeat)
	if rule.Repeat == "" {
		rule.Repeat = alertRepeatOnce
	}
	if rule.Repeat != alertRepeatOnce && rule.Repeat != alertRepeatBackoff {
		return AlertRule{}, fmt.Errorf("重复提醒仅支持 once 或 backoff（%s）", rule.Repeat)
	}
	scope, err := normalizeAlertScope(rule.Scope)
	if err != nil {
		return AlertRule{}, err
	}
	rule.Scope = scope
	rule.ChannelIDs = normalizeUniqueStrings(rule.ChannelIDs, nil)
	rule.ProbeName = strings.TrimSpace(rule.ProbeName)
	if (rule.Metric == alertMetricProbeLatency || rule.Metric == alertMetricProbeLoss) && rule.ProbeName == "" {
		return AlertRule{}, errors.New("探测类指标需要指定探测目标（probe_name）")
	}
	rule.LeadDays = normalizeAlertLeadDays(rule.LeadDays)
	return rule, nil
}

func normalizeAlertScope(scope AlertScope) (AlertScope, error) {
	scope.Mode = strings.TrimSpace(scope.Mode)
	if scope.Mode == "" {
		scope.Mode = alertScopeAll
	}
	if scope.Mode != alertScopeAll && scope.Mode != alertScopeInclude {
		return AlertScope{}, fmt.Errorf("规则范围仅支持 all 或 include（%s）", scope.Mode)
	}
	scope.Nodes = normalizeUniqueStrings(scope.Nodes, nil)
	scope.Groups = normalizeUniqueStrings(scope.Groups, nil)
	// D-05：exclude 在 all 与 include 两种模式下都生效，include 不再丢弃。
	scope.Exclude = normalizeUniqueStrings(scope.Exclude, nil)
	return scope, nil
}

func normalizeAlertLeadDays(days []int) []int {
	if len(days) == 0 {
		return nil
	}
	seen := make(map[int]struct{}, len(days))
	normalized := make([]int, 0, len(days))
	for _, day := range days {
		if day <= 0 {
			continue
		}
		if _, dup := seen[day]; dup {
			continue
		}
		seen[day] = struct{}{}
		normalized = append(normalized, day)
	}
	if len(normalized) == 0 {
		return nil
	}
	sort.Sort(sort.Reverse(sort.IntSlice(normalized)))
	return normalized
}

func alertRuleLeadDays(rule AlertRule) []int {
	if len(rule.LeadDays) > 0 {
		return rule.LeadDays
	}
	return []int{defaultExpiryLeadDay1, defaultExpiryLeadDay2, defaultExpiryLeadDay3}
}

// cloneAlertRules 深拷贝规则列表（含 Scope 内的切片与 ChannelIDs / LeadDays）。
func cloneAlertRules(rules []AlertRule) []AlertRule {
	if rules == nil {
		return nil
	}
	cloned := make([]AlertRule, len(rules))
	for i, rule := range rules {
		rule.Scope.Nodes = slices.Clone(rule.Scope.Nodes)
		rule.Scope.Groups = slices.Clone(rule.Scope.Groups)
		rule.Scope.Exclude = slices.Clone(rule.Scope.Exclude)
		rule.ChannelIDs = slices.Clone(rule.ChannelIDs)
		rule.LeadDays = slices.Clone(rule.LeadDays)
		cloned[i] = rule
	}
	return cloned
}

// normalizeAlertStates 在加载时校验 AlertStates 的 key（nodeID|ruleID）与状态值，
// 丢弃非法条目并记录警告，单个坏 key 不阻止启动。
func normalizeAlertStates(states map[string]RuleAlertState) map[string]RuleAlertState {
	normalized := make(map[string]RuleAlertState, len(states))
	for key, state := range states {
		nodeID, ruleID, ok := parseRuleStateKey(key)
		if !ok || nodeID == "" || ruleID == "" {
			log.Printf("忽略 alert_states 中非法的键: %q", key)
			continue
		}
		if state.State != ruleStateFiring {
			state.State = ruleStateOK
		}
		normalized[ruleStateKey(nodeID, ruleID)] = state
	}
	return normalized
}

func ruleStateKey(nodeID, ruleID string) string {
	return nodeID + "|" + ruleID
}

// parseRuleStateKey 按最后一个 "|" 拆分（nodeID 允许包含 "|"，规则 ID 不允许）。
func parseRuleStateKey(key string) (string, string, bool) {
	idx := strings.LastIndex(key, "|")
	if idx <= 0 || idx == len(key)-1 {
		return "", "", false
	}
	return key[:idx], key[idx+1:], true
}

// ===== 范围匹配 / 指标取值 =====

// ruleScopeMatches 判断节点是否落在规则范围内（调用方已另行校验 AlertEnabled）。
// D-05：exclude 在 all 与 include 两种模式下都生效——命中 exclude 的节点一律不匹配。
func ruleScopeMatches(scope AlertScope, nodeID string, profile *NodeProfile) bool {
	if slices.Contains(scope.Exclude, nodeID) {
		return false
	}
	mode := strings.TrimSpace(scope.Mode)
	if mode == alertScopeInclude {
		if slices.Contains(scope.Nodes, nodeID) {
			return true
		}
		if profile == nil {
			return false
		}
		for _, selection := range scope.Groups {
			if alertGroupSelectionMatches(selection, profile) {
				return true
			}
		}
		return false
	}
	return true
}

func alertGroupSelectionMatches(selection string, profile *NodeProfile) bool {
	group, tag := parseGroupSelection(selection)
	if group == "" {
		return false
	}
	selections := normalizeGroupSelections(profile.Groups)
	if len(selections) == 0 {
		selections = selectionsFromGroupTags(profile.Group, profile.Tags)
	}
	for _, item := range selections {
		itemGroup, itemTag := parseGroupSelection(item)
		if itemGroup != group {
			continue
		}
		if tag == "" || itemTag == tag {
			return true
		}
	}
	return false
}

// alertMetricValue 从节点统计中提取指标当前值。known=false 表示指标缺失或非法
// （无 GPU、memory.total == 0、探测目标不存在、NaN/Inf 等），评估为 unknown。
func alertMetricValue(metric, probeName string, stats metrics.NodeStats) (float64, bool) {
	value, ok := rawAlertMetricValue(metric, probeName, stats)
	if !ok || math.IsNaN(value) || math.IsInf(value, 0) {
		return 0, false
	}
	return value, true
}

func rawAlertMetricValue(metric, probeName string, stats metrics.NodeStats) (float64, bool) {
	switch metric {
	case alertMetricCPU:
		return stats.CPU.UsagePercent, true
	case alertMetricLoad1:
		return stats.CPU.Load1, true
	case alertMetricLoad5:
		return stats.CPU.Load5, true
	case alertMetricLoad15:
		return stats.CPU.Load15, true
	case alertMetricMemory:
		if stats.Memory.Total == 0 {
			return 0, false
		}
		return stats.Memory.UsedPercent, true
	case alertMetricDisk:
		// B-06（D-02）：磁盘使用率 = Σused / Σtotal（服务器总硬盘口径）。
		_, _, pct, ok := nodeDiskUsage(stats.Disk)
		if !ok {
			return 0, false
		}
		return pct, true
	case alertMetricGPU:
		if len(stats.GPU) == 0 {
			return 0, false
		}
		maxUtilization := 0.0
		for _, gpu := range stats.GPU {
			if gpu.UtilizationPercent > maxUtilization {
				maxUtilization = gpu.UtilizationPercent
			}
		}
		return maxUtilization, true
	case alertMetricGPUTemp:
		if len(stats.GPU) == 0 {
			return 0, false
		}
		maxTemp := 0.0
		for _, gpu := range stats.GPU {
			if gpu.TemperatureC > maxTemp {
				maxTemp = gpu.TemperatureC
			}
		}
		if maxTemp <= 0 {
			return 0, false
		}
		return maxTemp, true
	case alertMetricNetIn:
		return stats.Network.RxBytesPerSec, true
	case alertMetricNetOut:
		return stats.Network.TxBytesPerSec, true
	case alertMetricTCPConn:
		return float64(stats.TCPConns), true
	case alertMetricProcessCount:
		return float64(stats.ProcessCount), true
	case alertMetricProbeLatency:
		test, ok := findNetworkTestResult(stats.NetworkTests, probeName)
		if !ok || test.LatencyMs == nil {
			return 0, false
		}
		return *test.LatencyMs, true
	case alertMetricProbeLoss:
		test, ok := findNetworkTestResult(stats.NetworkTests, probeName)
		if !ok {
			return 0, false
		}
		return test.PacketLoss, true
	}
	return 0, false
}

func findNetworkTestResult(tests []metrics.NetworkTestResult, name string) (metrics.NetworkTestResult, bool) {
	name = strings.TrimSpace(name)
	for _, test := range tests {
		if strings.TrimSpace(test.Name) == name {
			return test, true
		}
	}
	return metrics.NetworkTestResult{}, false
}

func alertValueViolated(rule AlertRule, value float64) bool {
	if rule.Op == alertOpLT {
		return value < rule.Threshold
	}
	return value > rule.Threshold
}

// ===== 样本环与窗口判定 =====

// ruleSample 使用游程压缩（RLE）记录连续相同 violated 状态的区间：
// [startAt, nextSpan.startAt) 视为同一状态，endAt 记录该段内最新采样时间（供空档判定）。
type ruleSample struct {
	startAt  time.Time
	endAt    time.Time
	violated bool
}

// appendRuleSample 追加样本（连续相同 violated 合并到尾段）并按 duration_sec + 10s 修剪。
func appendRuleSample(samples []ruleSample, at time.Time, violated bool, durationSec int64) []ruleSample {
	if n := len(samples); n > 0 && at.Before(samples[n-1].endAt) {
		// 时钟回拨：清空未来时间戳样本，避免 RLE 区间乱序导致窗口计算失真。
		samples = samples[:0]
	}
	if n := len(samples); n > 0 && samples[n-1].violated == violated {
		if at.After(samples[n-1].endAt) {
			samples[n-1].endAt = at
		}
	} else {
		samples = append(samples, ruleSample{startAt: at, endAt: at, violated: violated})
	}
	retention := time.Duration(durationSec)*time.Second + alertSampleRetentionPad
	cutoff := at.Add(-retention)
	// 仅保留对 [cutoff, at] 有影响的区间：若下一段起点已早于 cutoff，则当前段完全落出窗口。
	keep := 0
	for keep+1 < len(samples) && samples[keep+1].startAt.Before(cutoff) {
		keep++
	}
	if keep > 0 {
		remaining := len(samples) - keep
		if cap(samples) > 256 && remaining*4 <= cap(samples) {
			compacted := make([]ruleSample, remaining)
			copy(compacted, samples[keep:])
			samples = compacted
		} else {
			copy(samples, samples[keep:])
			samples = samples[:remaining]
		}
	}
	return samples
}

// ruleSampleWindow 是一次窗口判定结果：ready 表示样本是否已覆盖整个窗口（可判定）；
// violated 是窗口内越限时长；pending 是 duration_sec<=0（单次采样判定）时最新样本
// 是否越限（此时 window 为 0）。越限占比既用于告警/恢复判定，也用于告警文案。
type ruleSampleWindow struct {
	ready    bool
	window   time.Duration
	violated time.Duration
	pending  bool
}

// ratio 返回窗口内越限时间占比（0..1）；单次采样判定按 0/1 返回。
func (w ruleSampleWindow) ratio() float64 {
	if w.window <= 0 {
		if w.pending {
			return 1
		}
		return 0
	}
	return float64(w.violated) / float64(w.window)
}

// exceeds 判断窗口内越限时间是否超过 limit 比例的窗口（严格大于）。limit>=1 表示
// 「整个窗口持续越限」，用精确时间比较，避免浮点乘法把 100% 变成永远达不到的门槛；
// limit<=0 时只要窗口内有过越限就算超过（即 !exceeds 要求整窗无越限）。
// 单次采样判定只看最新样本。
func (w ruleSampleWindow) exceeds(limit float64) bool {
	if w.window <= 0 {
		return w.pending
	}
	switch {
	case limit >= 1:
		return w.violated >= w.window
	case limit <= 0:
		return w.violated > 0
	}
	return w.violated > time.Duration(float64(w.window)*limit)
}

// ruleRecoverMaxRatio 返回恢复门槛：恢复要求越限占比 ≤ 该比例，即
// min(1-ratio, ratio/2)。ratio=0.7 → 0.3（占 70% 告警、降到 30% 以下才恢复）、
// ratio=0.5 → 0.25、ratio=1 → 0（整个窗口都不越限才恢复）。
// 告警与恢复共用同一门槛时，越限占比在门槛附近抖动会反复告警/恢复刷屏；
// 两者之间就是滞回带：保持原状态、不产生事件、不推进 Repeat/补发调度。
func ruleRecoverMaxRatio(alertRatio float64) float64 {
	recover := alertRatio / 2
	if rest := 1 - alertRatio; rest < recover {
		recover = rest
	}
	if recover < 0 {
		return 0
	}
	return recover
}

// evaluateSampleWindow 汇总窗口为 [now-duration, now] 的越限时长：ready 表示样本
// 是否已覆盖整个窗口（可判定），结论由调用方按告警/恢复两个门槛判定。
// durationSec <= 0 表示单次采样即判定（取最新样本，恒 ready，无窗口）。最新样本在
// now 不贡献时长，carry-in 样本按窗口起点裁剪。
func evaluateSampleWindow(samples []ruleSample, now time.Time, durationSec int64) ruleSampleWindow {
	if len(samples) == 0 {
		return ruleSampleWindow{}
	}
	if durationSec <= 0 {
		return ruleSampleWindow{ready: true, pending: samples[len(samples)-1].violated}
	}
	window := time.Duration(durationSec) * time.Second
	windowStart := now.Add(-window)
	// 窗口未就绪：最早样本必须已覆盖到窗口起点（含），否则窗口内有一段没有样本，
	// 结论不可信——调用方据此保持原状态，不做任何状态转换。
	if samples[0].startAt.After(windowStart) {
		return ruleSampleWindow{window: window}
	}
	var violatedTime time.Duration
	for i, sample := range samples {
		segmentStart := sample.startAt
		if segmentStart.Before(windowStart) {
			segmentStart = windowStart
		}
		segmentEnd := now
		if i+1 < len(samples) && samples[i+1].startAt.Before(now) {
			segmentEnd = samples[i+1].startAt
		}
		if segmentEnd.After(segmentStart) && sample.violated {
			violatedTime += segmentEnd.Sub(segmentStart)
		}
	}
	return ruleSampleWindow{ready: true, window: window, violated: violatedTime}
}

// ruleAlertRatio 把窗口占比挂到事件上；单次采样判定没有窗口，返回 nil。
func ruleAlertRatio(rule AlertRule, window ruleSampleWindow) *float64 {
	if rule.DurationSec <= 0 {
		return nil
	}
	ratio := window.ratio()
	return &ratio
}

// ===== 评估引擎 =====

// RuleEvalCadence 由 tickRunner 计算：expiry 每天 09:00（+启动一次）、traffic_quota
// 每分钟；阈值类规则每个 tick 都评估。存在待重试事件时事件类规则也会被评估。
type RuleEvalCadence struct {
	ExpiryScan  bool
	TrafficScan bool
}

type ruleNoticeKind string

const (
	ruleNoticeAlert    ruleNoticeKind = "alert"
	ruleNoticeRecovery ruleNoticeKind = "recovery"
)

// RuleAlertEvent 是一个 (rule, node) 的待投递通知，Delivered 记录已送达渠道
// （只补发失败渠道，与离线引擎语义一致）。
type RuleAlertEvent struct {
	RuleID  string
	NodeID  string
	Display string
	// 消息素材
	Value       float64 // 阈值类：当前值；expiry：剩余天数；traffic：使用百分比
	UsedBytes   uint64  // traffic_quota
	QuotaBytes  uint64  // traffic_quota
	Days        int     // expiry：剩余天数
	ExpireDate  string  // expiry（本地日期）
	DurationSec int64   // 告警：规则持续窗口；恢复：实际持续时长
	// ViolatedRatio 是阈值类窗口规则触发那一刻的窗口内越限时间占比（0..1），
	// 告警/恢复文案据此说「近 N 内 X% 时间越限」。nil 表示没有记录：单次采样
	// 判定（duration_sec<=0）没有窗口，或旧 state.json 的补发事件。
	ViolatedRatio *float64
	Delivered     map[string]bool
	// EventID 是本条事件的内部标识（不落盘、不对外）：投递异步，回执返回时
	// 同一 (node, rule) 可能已产生新事件，RecordRuleDelivery 只接受与当前
	// state.EventID 相等的事件，避免迟到回执污染新事件。旧 state 与旧事件都
	// 为空字符串时仍按原语义生效（向后兼容）。
	EventID string
	// Retry 标记该事件来自失败补发（内部字段，不落盘、不对外）：日志只在事件
	// 首次产生时记录一次，退避补发不再重复记录成新事件。
	Retry bool
	// RecoverySnapshotMissing 为恢复补发的内部标记（不落盘、不对外）：表示该待
	// 补发状态来自旧 state.json，没有恢复快照，消息只能显示未知而不伪造数值。
	RecoverySnapshotMissing bool
	// ValueUnknown 标记该事件的「当前值」不成立（内部字段，不落盘、不对外）：节点
	// 离线或指标缺失时的补发/Repeat 只有上次上报值或零值可用，文案据此显示“当前值
	// 未知”，不把陈旧值/零值当成当前值（与恢复快照同一原则：不编造数值）。
	ValueUnknown bool
}

// ruleEventSeq 保证同一纳秒内多次调用也能得到不同的 EventID。
var ruleEventSeq atomic.Uint64

// newRuleEventID 生成一条通知事件的唯一标识（时间戳 + 进程内自增序号）。
func newRuleEventID(now time.Time) string {
	return strconv.FormatInt(now.UnixNano(), 10) + "-" + strconv.FormatUint(ruleEventSeq.Add(1), 10)
}

// RuleNoticeBatch 是同一 tick 中同一规则（同一种通知类型）的合并批次。
type RuleNoticeBatch struct {
	Rule      AlertRule
	Kind      ruleNoticeKind
	SiteTitle string
	Channels  []NotifyChannel
	Events    []RuleAlertEvent
}

// CollectRuleEvents 评估所有启用的非 offline 规则并产出待投递批次。
// 调用方（runOnce）负责在锁外投递与记录回执。
func (s *Store) CollectRuleEvents(now time.Time, cadence RuleEvalCadence) []RuleNoticeBatch {
	s.mu.Lock()

	siteTitle := normalizeSiteTitle(s.settings.SiteTitle)
	channels := enabledNotifyChannels(s.settings)
	if s.alertStates == nil {
		s.alertStates = make(map[string]RuleAlertState)
	}
	if s.ruleSamples == nil {
		s.ruleSamples = make(map[string][]ruleSample)
	}

	nodeIDs := make([]string, 0, len(s.nodes))
	for nodeID := range s.nodes {
		nodeIDs = append(nodeIDs, nodeID)
	}
	sort.Strings(nodeIDs)
	offlineThreshold := s.offlineAlertThreshold()

	type ruleBatchPair struct {
		rule          AlertRule
		channels      []NotifyChannel
		alertEvents   []RuleAlertEvent
		recoverEvents []RuleAlertEvent
	}
	batches := map[string]*ruleBatchPair{}
	var order []string
	addEvent := func(rule AlertRule, ruleChannels []NotifyChannel, event RuleAlertEvent, recovery bool) {
		pair, ok := batches[rule.ID]
		if !ok {
			pair = &ruleBatchPair{rule: rule, channels: ruleChannels}
			batches[rule.ID] = pair
			order = append(order, rule.ID)
		}
		if recovery {
			pair.recoverEvents = append(pair.recoverEvents, event)
		} else {
			pair.alertEvents = append(pair.alertEvents, event)
		}
	}

	needsPersist := false
	liveRuleIDs := make(map[string]struct{}, len(s.settings.AlertRules))
	for _, rule := range s.settings.AlertRules {
		if !rule.Enabled || rule.Metric == alertMetricOffline {
			continue
		}
		liveRuleIDs[rule.ID] = struct{}{}
		ruleChannels := ruleChannelsFor(rule, channels)
		meta := alertRuleMetricTable[rule.Metric]
		switch {
		case meta.threshold:
			alertEvents, recoveryEvents, changed := s.evaluateThresholdRuleLocked(rule, nodeIDs, now, offlineThreshold)
			needsPersist = needsPersist || changed
			for _, event := range alertEvents {
				addEvent(rule, ruleChannels, event, false)
			}
			for _, event := range recoveryEvents {
				addEvent(rule, ruleChannels, event, true)
			}
		case rule.Metric == alertMetricExpiry:
			if !cadence.ExpiryScan && !s.ruleRetryDueLocked(rule.ID, now) {
				continue
			}
			events, changed := s.collectExpiryEventsLocked(rule, now)
			needsPersist = needsPersist || changed
			for _, event := range events {
				addEvent(rule, ruleChannels, event, false)
			}
		case rule.Metric == alertMetricTrafficQuota:
			if !cadence.TrafficScan && !s.ruleRetryDueLocked(rule.ID, now) {
				continue
			}
			events, changed := s.collectTrafficQuotaEventsLocked(rule, now)
			needsPersist = needsPersist || changed
			for _, event := range events {
				addEvent(rule, ruleChannels, event, false)
			}
		}
	}

	// 清理：节点已删除 / 规则已删除（含停用后残留样本）。
	for key := range s.alertStates {
		nodeID, ruleID, ok := parseRuleStateKey(key)
		if !ok {
			delete(s.alertStates, key)
			delete(s.ruleSamples, key)
			needsPersist = true
			continue
		}
		if _, nodeExists := s.nodes[nodeID]; nodeExists {
			if _, ruleExists := liveRuleIDs[ruleID]; ruleExists {
				continue
			}
		}
		delete(s.alertStates, key)
		delete(s.ruleSamples, key)
		needsPersist = true
	}
	for key := range s.ruleSamples {
		nodeID, ruleID, ok := parseRuleStateKey(key)
		if !ok {
			delete(s.ruleSamples, key)
			continue
		}
		if _, nodeExists := s.nodes[nodeID]; !nodeExists {
			delete(s.ruleSamples, key)
			continue
		}
		if _, ruleExists := liveRuleIDs[ruleID]; !ruleExists {
			delete(s.ruleSamples, key)
		}
	}

	s.mu.Unlock()
	if needsPersist {
		s.persistLogged()
	}

	if len(order) == 0 {
		return nil
	}
	notices := make([]RuleNoticeBatch, 0, len(order)*2)
	for _, ruleID := range order {
		pair := batches[ruleID]
		if len(pair.alertEvents) > 0 {
			notices = append(notices, RuleNoticeBatch{
				Rule: pair.rule, Kind: ruleNoticeAlert,
				SiteTitle: siteTitle, Channels: pair.channels, Events: pair.alertEvents,
			})
		}
		if len(pair.recoverEvents) > 0 {
			notices = append(notices, RuleNoticeBatch{
				Rule: pair.rule, Kind: ruleNoticeRecovery,
				SiteTitle: siteTitle, Channels: pair.channels, Events: pair.recoverEvents,
			})
		}
	}
	return notices
}

func ruleChannelsFor(rule AlertRule, enabled []NotifyChannel) []NotifyChannel {
	if len(rule.ChannelIDs) == 0 {
		return enabled
	}
	wanted := make(map[string]struct{}, len(rule.ChannelIDs))
	for _, id := range rule.ChannelIDs {
		wanted[id] = struct{}{}
	}
	var selected []NotifyChannel
	for _, channel := range enabled {
		if _, ok := wanted[channel.ID]; ok {
			selected = append(selected, channel)
		}
	}
	return selected
}

// ruleRetryDueLocked 检查某条规则是否存在已到期的失败补发（事件类规则在非扫描
// tick 也能补发未送达的提醒）。
func (s *Store) ruleRetryDueLocked(ruleID string, now time.Time) bool {
	for key, state := range s.alertStates {
		if _, rID, ok := parseRuleStateKey(key); !ok || rID != ruleID {
			continue
		}
		if !state.NextRetryAt.IsZero() && !now.Before(state.NextRetryAt) {
			return true
		}
	}
	return false
}

// evaluateThresholdRuleLocked 评估阈值类规则：三态 + 状态机 OK→FIRING→OK。
func (s *Store) evaluateThresholdRuleLocked(rule AlertRule, nodeIDs []string, now time.Time, offlineThreshold time.Duration) (alertEvents, recoveryEvents []RuleAlertEvent, changed bool) {
	for _, nodeID := range nodeIDs {
		node := s.nodes[nodeID]
		profile := s.profiles[nodeID]
		key := ruleStateKey(nodeID, rule.ID)
		if !isAlertEnabled(profile) || !ruleScopeMatches(rule.Scope, nodeID, profile) {
			if _, exists := s.alertStates[key]; exists {
				delete(s.alertStates, key)
				changed = true
			}
			delete(s.ruleSamples, key)
			continue
		}
		state, hasState := s.alertStates[key]

		// 待恢复补发：OK 状态但上一轮恢复通知未送达全部渠道。恢复素材只读恢复瞬间
		// 的快照（RecoveryValue/RecoveryDurationSec），不用补发时刻的当前值，也不
		// 用 now-FiringSince 推算时长；旧 state.json 缺失快照时标记为未知。
		if hasState && state.State == ruleStateOK && !state.NextRetryAt.IsZero() {
			if !rule.NotifyRecover {
				delete(s.alertStates, key)
				changed = true
				hasState = false
				state = RuleAlertState{}
			} else if ruleNotifyRetryDue(state, now) {
				event := RuleAlertEvent{
					RuleID: rule.ID, NodeID: nodeID,
					Display:       resolveRuleNodeDisplay(profile, node.Stats, nodeID),
					ViolatedRatio: cloneFloat64Ptr(state.ViolatedRatio), // 同一恢复事件的快照
					Delivered:     cloneNotifyBoolMap(state.Delivered),
					EventID:       state.EventID, // 同一恢复事件的补发
					Retry:         true,
				}
				if state.RecoveryValue != nil && state.RecoveryDurationSec != nil {
					event.Value = *state.RecoveryValue
					event.DurationSec = *state.RecoveryDurationSec
				} else {
					event.RecoverySnapshotMissing = true
				}
				recoveryEvents = append(recoveryEvents, event)
				state.NextRetryAt = time.Time{}
				s.alertStates[key] = state
				changed = true
				continue
			}
		}

		value, known := alertMetricValue(rule.Metric, rule.ProbeName, node.Stats)
		offline := now.Sub(node.LastSeen) >= offlineThreshold
		var window ruleSampleWindow
		switch {
		case offline:
			// offline：断开窗口——清空样本环、保留状态机（不做窗口内的状态转换）。
			// 若保留旧样本，节点切回来首样本会把整段空档当成持续越限。
			delete(s.ruleSamples, key)
		case known:
			// 长时间 unknown 后重新 known：样本环会跨越整段空档，carry-in 会把空档
			// 当成持续越限/持续正常。空档超过一个窗口长度时先清空，让窗口重新预热。
			// duration_sec<=0 为单次采样判定，不受空档影响。
			if rule.DurationSec > 0 {
				if samples := s.ruleSamples[key]; len(samples) > 0 {
					if now.Sub(samples[len(samples)-1].endAt) > time.Duration(rule.DurationSec)*time.Second {
						delete(s.ruleSamples, key)
					}
				}
			}
			violated := alertValueViolated(rule, value)
			samples := appendRuleSample(s.ruleSamples[key], now, violated, rule.DurationSec)
			s.ruleSamples[key] = samples
			window = evaluateSampleWindow(samples, now, rule.DurationSec)
		}
		// 告警门槛与恢复门槛分开：两者之间为滞回带。firing=false 且 recovered=false
		// 时不做状态转换（既不 OK→FIRING，也不 FIRING→OK），避免越限占比在门槛附近
		// 抖动时告警→恢复→告警刷屏；但 FIRING 的补发与 Repeat 仍照常推进（见下方）。
		// 单次采样判定没有窗口，两个门槛都退化为「最新样本是否越限」，行为与滞回前
		// 一致。
		firing := window.ready && window.exceeds(rule.Ratio)
		recovered := window.ready && !window.exceeds(ruleRecoverMaxRatio(rule.Ratio))
		// 本次窗口占比：新告警/恢复事件与状态快照共用；补发沿用快照而非重算。
		// nil 表示没有可信占比：窗口未就绪，或单次采样判定（没有窗口）。
		var currentRatio *float64
		if window.ready {
			currentRatio = ruleAlertRatio(rule, window)
		}

		// FIRING 维持：失败补发与 Repeat 重发不受窗口就绪影响。服务重启（样本环
		// 不落盘）、保存规则后清环、节点离线 / 断连 / 指标缺失时窗口都在重新预热
		// （UI 上最长一个窗口），而告警状态其实仍是 FIRING：若把补发/重发放在就绪
		// 判断之后，这段时间里首次失败的告警永远补不出去，Repeat 也会停摆。
		// 节点离线时也照常补发与 Repeat：阈值告警与离线告警是两条独立通道，前者
		// 仍未解除；事件里的 ValueUnknown 让文案只说“当前值未知”，不拿上次上报值
		// 冒充当前值。已到恢复门槛（recovered）时不补发，交给下面的 FIRING→OK。
		valueUnknown := offline || !known
		if hasState && state.State == ruleStateFiring && !recovered {
			if rule.Repeat != alertRepeatBackoff && !state.NextRepeatAt.IsZero() {
				state.NextRepeatAt = time.Time{}
				s.alertStates[key] = state
				changed = true
			}
			if ruleNotifyRetryDue(state, now) {
				alertEvents = append(alertEvents, RuleAlertEvent{
					RuleID: rule.ID, NodeID: nodeID,
					Display:       resolveRuleNodeDisplay(profile, node.Stats, nodeID),
					Value:         value,
					ValueUnknown:  valueUnknown,
					ViolatedRatio: cloneFloat64Ptr(state.ViolatedRatio), // 同一事件的补发
					DurationSec:   rule.DurationSec,
					Delivered:     cloneNotifyBoolMap(state.Delivered),
					EventID:       state.EventID, // 同一事件的补发
					Retry:         true,
				})
				// 失败补发不算 Repeat 重发：不推进 LastNotifiedAt，保证倍增基数
				// step = NextRepeatAt - LastNotifiedAt 不被补发压缩（文档：15min
				// 起 ×2，上限 24h；补发紧邻 NextRepeatAt 到期时尤甚）。
				state.NextRetryAt = time.Time{}
				s.alertStates[key] = state
				changed = true
			} else if rule.Repeat == alertRepeatBackoff && !state.NextRepeatAt.IsZero() && !now.Before(state.NextRepeatAt) {
				// Repeat 重发是一条新事件：生成新 EventID 并作废旧的在途回执。
				// 窗口未就绪时没有本次占比，沿用 state 里触发那一刻的快照，不用
				// 零值窗口算出一个无意义的百分比。
				repeatRatio := cloneFloat64Ptr(state.ViolatedRatio)
				if window.ready {
					repeatRatio = cloneFloat64Ptr(currentRatio)
				}
				repeatID := newRuleEventID(now)
				alertEvents = append(alertEvents, RuleAlertEvent{
					RuleID: rule.ID, NodeID: nodeID,
					Display:       resolveRuleNodeDisplay(profile, node.Stats, nodeID),
					Value:         value,
					ValueUnknown:  valueUnknown,
					ViolatedRatio: repeatRatio,
					DurationSec:   rule.DurationSec,
					EventID:       repeatID,
				})
				step := state.NextRepeatAt.Sub(state.LastNotifiedAt)
				if step <= 0 {
					step = alertRepeatFirstInterval
				}
				interval := step * 2
				if interval > alertRepeatMaxInterval {
					interval = alertRepeatMaxInterval
				}
				state.EventID = repeatID
				state.ViolatedRatio = cloneFloat64Ptr(repeatRatio)
				state.Delivered = nil
				state.RetryCount = 0
				state.NextRetryAt = time.Time{}
				state.LastNotifiedAt = now
				state.NextRepeatAt = now.Add(interval)
				s.alertStates[key] = state
				changed = true
			}
		}

		if offline {
			continue
		}
		if !known {
			// unknown（节点在线但指标缺失，例如 TCP 探测超时把 LatencyMs 置空）：
			// 只跳过本 tick 的样本与状态转换，不追加样本、不清空样本环。清空会让
			// 「高延迟 + 偶发超时」的不稳定链路永远凑不满窗口，延迟规则永不触发。
			// 上面的补发/Repeat 已按 NextRetryAt / NextRepeatAt 照常处理。
			continue
		}
		if !window.ready {
			// 窗口未就绪（例如重启/保存规则后样本环被清空）：不做 OK→FIRING、
			// FIRING→OK 任何状态转换，状态原样保留。FIRING 的补发/Repeat 已在上方
			// 处理，OK 的待恢复补发已按 NextRetryAt 处理。
			continue
		}

		switch {
		case firing && (!hasState || state.State != ruleStateFiring):
			// OK→FIRING：发告警。新事件生成新 EventID，旧的在途回执随之作废。
			eventID := newRuleEventID(now)
			alertEvents = append(alertEvents, RuleAlertEvent{
				RuleID: rule.ID, NodeID: nodeID,
				Display:       resolveRuleNodeDisplay(profile, node.Stats, nodeID),
				Value:         value,
				ViolatedRatio: cloneFloat64Ptr(currentRatio),
				DurationSec:   rule.DurationSec,
				EventID:       eventID,
			})
			next := RuleAlertState{
				State:          ruleStateFiring,
				FiringSince:    now,
				LastNotifiedAt: now,
				EventID:        eventID,
				ViolatedRatio:  cloneFloat64Ptr(currentRatio),
			}
			if rule.Repeat == alertRepeatBackoff {
				next.NextRepeatAt = now.Add(alertRepeatFirstInterval)
			}
			s.alertStates[key] = next
			changed = true
		case recovered && hasState && state.State == ruleStateFiring:
			// FIRING→OK：按 NotifyRecover 发恢复。若首次告警尝试全部失败（或无可用渠道）
			// 且从未送达任何渠道，则跳过孤立恢复通知，与离线引擎语义保持一致。
			duration := int64(now.Sub(state.FiringSince).Seconds())
			if state.FiringSince.IsZero() {
				duration = 0
			}
			// B-05：恢复事件的 Delivered 不携带告警阶段的送达记录——否则已送达过
			// 告警的渠道会被认为无需恢复通知。
			event := RuleAlertEvent{
				RuleID: rule.ID, NodeID: nodeID,
				Display:       resolveRuleNodeDisplay(profile, node.Stats, nodeID),
				Value:         value,
				ViolatedRatio: cloneFloat64Ptr(currentRatio),
				DurationSec:   duration,
			}
			initialNeverDelivered := !state.FiringSince.IsZero() &&
				state.LastNotifiedAt.Equal(state.FiringSince) &&
				state.RetryCount > 0 && len(state.Delivered) == 0
			if rule.NotifyRecover && !initialNeverDelivered {
				// 恢复是另一条新事件：生成新 EventID 让告警阶段在途的回执作废。
				newID := newRuleEventID(now)
				event.EventID = newID
				recoveryEvents = append(recoveryEvents, event)
				state.State = ruleStateOK
				state.EventID = newID
				state.NextRetryAt = time.Time{}
				state.NextRepeatAt = time.Time{}
				state.Delivered = nil
				state.RetryCount = 0
				// 恢复快照：补发/重试只读这里的 value 与时长，不随补发时刻的
				// 当前值变化。
				snapshotValue := value
				snapshotDuration := duration
				state.RecoveryValue = &snapshotValue
				state.ViolatedRatio = cloneFloat64Ptr(currentRatio)
				state.RecoveryDurationSec = &snapshotDuration
				s.alertStates[key] = state
			} else {
				delete(s.alertStates, key)
			}
			delete(s.ruleSamples, key)
			changed = true
		}
	}
	return alertEvents, recoveryEvents, changed
}

func ruleNotifyRetryDue(state RuleAlertState, now time.Time) bool {
	return !state.NextRetryAt.IsZero() && !now.Before(state.NextRetryAt)
}

// collectExpiryEventsLocked 评估到期提醒：命中 lead_days 中任一天时提醒一次，
// 以 (node, ExpireAt, leadDay) 去重（SentLeadDays；到期时间后移导致 daysLeft
// 回升时整体清零重置）。
func (s *Store) collectExpiryEventsLocked(rule AlertRule, now time.Time) ([]RuleAlertEvent, bool) {
	var events []RuleAlertEvent
	changed := false
	leadDays := alertRuleLeadDays(rule)
	for nodeID := range s.nodes {
		profile := s.profiles[nodeID]
		key := ruleStateKey(nodeID, rule.ID)
		if profile == nil {
			if _, has := s.alertStates[key]; has {
				delete(s.alertStates, key)
				changed = true
			}
			continue
		}
		// B-04：与阈值类规则一致，尊重节点总开关与规则范围。
		if !isAlertEnabled(profile) || !ruleScopeMatches(rule.Scope, nodeID, profile) {
			if _, has := s.alertStates[key]; has {
				delete(s.alertStates, key)
				changed = true
			}
			continue
		}
		node := s.nodes[nodeID]
		state, hasState := s.alertStates[key]
		if profile.ExpireAt <= 0 || profile.AutoRenew {
			if hasState {
				delete(s.alertStates, key)
				changed = true
			}
			continue
		}
		daysLeft := alertCalendarDaysUntil(now, profile.ExpireAt)
		if daysLeft < 0 {
			if hasState {
				delete(s.alertStates, key)
				changed = true
			}
			continue
		}
		if len(state.SentLeadDays) > 0 {
			minSent := state.SentLeadDays[0]
			for _, day := range state.SentLeadDays {
				if day < minSent {
					minSent = day
				}
			}
			if daysLeft > minSent {
				// 到期时间被后移：重置提醒点与失败重试状态。这是持久化字段的变更，
				// 当 tick 没命中任何 lead day 时也要落盘，否则重置丢失，之后的提醒点
				// 会被旧值去重而静默跳过。
				state.SentLeadDays = nil
				state.NextRetryAt = time.Time{}
				state.RetryCount = 0
				state.Delivered = nil
				s.alertStates[key] = state
				changed = true
			}
		}
		matchedAny := false
		hit := 0
		for _, day := range leadDays {
			if daysLeft <= day {
				matchedAny = true
				if !slices.Contains(state.SentLeadDays, day) && (hit == 0 || day < hit) {
					hit = day
				}
			}
		}
		expireDate := time.Unix(profile.ExpireAt, 0).Local().Format("2006-01-02")
		display := resolveRuleNodeDisplay(profile, node.Stats, nodeID)
		if hit > 0 {
			// 新 lead day 是一条新提醒：生成新 EventID 并重置回执；同时将所有 >= hit 的阈值
			// 一并记入 SentLeadDays，防止跳天场景重复触发更高天数的提醒。
			leadDayID := newRuleEventID(now)
			events = append(events, RuleAlertEvent{
				RuleID: rule.ID, NodeID: nodeID, Display: display,
				Value: float64(daysLeft), Days: daysLeft, ExpireDate: expireDate,
				EventID: leadDayID,
			})
			for _, day := range leadDays {
				if day >= hit && !slices.Contains(state.SentLeadDays, day) {
					state.SentLeadDays = append(state.SentLeadDays, day)
				}
			}
			state.State = ruleStateFiring
			if state.FiringSince.IsZero() {
				state.FiringSince = now
			}
			state.LastNotifiedAt = now
			state.EventID = leadDayID
			// 新 lead day 是一条新提醒：回执从头开始，不继承上一个提醒的送达记录。
			state.Delivered = nil
			state.RetryCount = 0
			state.NextRetryAt = time.Time{}
			s.alertStates[key] = state
			changed = true
			continue
		}
		if matchedAny {
			if ruleNotifyRetryDue(state, now) {
				// 已提醒但未送达全部渠道：补发。
				events = append(events, RuleAlertEvent{
					RuleID: rule.ID, NodeID: nodeID, Display: display,
					Value: float64(daysLeft), Days: daysLeft, ExpireDate: expireDate,
					Delivered: cloneNotifyBoolMap(state.Delivered),
					EventID:   state.EventID, // 同一提醒的补发
					Retry:     true,
				})
				state.NextRetryAt = time.Time{}
				state.LastNotifiedAt = now
				s.alertStates[key] = state
				changed = true
			}
			continue
		}
		if hasState && (state.State == ruleStateFiring || !state.NextRetryAt.IsZero() || state.RetryCount > 0 || len(state.Delivered) > 0) {
			// 已不在提醒点：清掉失败重试调度（防止 ruleRetryDueLocked 每秒空转）；
			// 若 SentLeadDays 也已清空（例如已续费），直接删除状态键。
			if len(state.SentLeadDays) == 0 {
				delete(s.alertStates, key)
			} else {
				state.State = ruleStateOK
				state.FiringSince = time.Time{}
				state.NextRetryAt = time.Time{}
				state.RetryCount = 0
				state.Delivered = nil
				// 回 OK 也是一次事件切换：更换 EventID 作废在途回执。
				state.EventID = newRuleEventID(now)
				s.alertStates[key] = state
			}
			changed = true
		}
	}
	sort.Slice(events, func(i, j int) bool { return events[i].NodeID < events[j].NodeID })
	return events, changed
}

// alertCalendarDaysUntil 计算与 now 同处一个时区的日历日差（now → expireAt）。
// 转为 UTC 零点后再相减，避免夏令时 23h/25h 切换日导致按 24 小时整除时跳过提醒点。
func alertCalendarDaysUntil(now time.Time, expireAt int64) int {
	expire := time.Unix(expireAt, 0).In(now.Location())
	nowDayUTC := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	expireDayUTC := time.Date(expire.Year(), expire.Month(), expire.Day(), 0, 0, 0, 0, time.UTC)
	return int(expireDayUTC.Sub(nowDayUTC) / (24 * time.Hour))
}

// collectTrafficQuotaEventsLocked 评估流量配额（每分钟）：从 threshold（默认 80）起
// 每 5% 一个台阶，LastStepPct 台阶去重，周期重置清零（见 resetTrafficStepStatesLocked）。
func (s *Store) collectTrafficQuotaEventsLocked(rule AlertRule, now time.Time) ([]RuleAlertEvent, bool) {
	var events []RuleAlertEvent
	changed := false
	startPct := effectiveTrafficStartPct(rule)
	for nodeID := range s.nodes {
		profile := s.profiles[nodeID]
		key := ruleStateKey(nodeID, rule.ID)
		if profile == nil || profile.TrafficLimitBytes == 0 || profile.TrafficCounter == nil {
			if _, hasState := s.alertStates[key]; hasState {
				delete(s.alertStates, key)
				changed = true
			}
			continue
		}
		// B-04：与阈值类规则一致，尊重节点总开关与规则范围。
		if !isAlertEnabled(profile) || !ruleScopeMatches(rule.Scope, nodeID, profile) {
			if _, has := s.alertStates[key]; has {
				delete(s.alertStates, key)
				changed = true
			}
			continue
		}
		// 节点跨计费周期重置日离线/未上报时，定时扫描主动归零上月累计并重置台阶状态，
		// 避免新周期继续残留上月 FIRING 状态或重试旧提醒。
		if trafficCounterNeedsCycleReset(profile, now) {
			cycleStart := trafficCycleStartFor(now, profile.TrafficResetDay)
			profile.TrafficCounter.CycleStart = cycleStart.Unix()
			profile.TrafficCounter.AccSent = 0
			profile.TrafficCounter.AccRecv = 0
			s.resetTrafficStepStatesLocked(nodeID)
			changed = true
		}
		node := s.nodes[nodeID]
		state, hasState := s.alertStates[key]
		used := trafficUsedBytes(profile)
		pct := float64(used) / float64(profile.TrafficLimitBytes) * 100
		step := trafficQuotaStepFor(pct, startPct)
		if step <= 0 {
			if hasState {
				// 使用率回到起报线以下（例如周期重置、调高配额或切换统计口径）：清空
				// 状态、LastStepPct 与失败重试调度，防止 1s tick 空转及后续再达标被吞。
				delete(s.alertStates, key)
				changed = true
			}
			continue
		}
		if step < state.LastStepPct {
			// 调高配额/口径变化导致当前仍超起报线但低于旧台阶：回落去重水位，
			// 让后续再次攀升到更高台阶时仍能正常提醒。
			state.LastStepPct = step
			s.alertStates[key] = state
			changed = true
		}
		display := resolveRuleNodeDisplay(profile, node.Stats, nodeID)
		if step > state.LastStepPct {
			// 新台阶是一条新提醒：生成新 EventID 并重置回执。
			stepID := newRuleEventID(now)
			events = append(events, RuleAlertEvent{
				RuleID: rule.ID, NodeID: nodeID, Display: display,
				Value: pct, UsedBytes: used, QuotaBytes: profile.TrafficLimitBytes,
				EventID: stepID,
			})
			state.LastStepPct = step
			state.State = ruleStateFiring
			if state.FiringSince.IsZero() {
				state.FiringSince = now
			}
			state.LastNotifiedAt = now
			state.EventID = stepID
			// 新台阶是一条新提醒：回执从头开始，不继承旧台阶的送达记录/重试计数。
			state.Delivered = nil
			state.RetryCount = 0
			state.NextRetryAt = time.Time{}
			s.alertStates[key] = state
			changed = true
			continue
		}
		if state.LastStepPct > 0 && ruleNotifyRetryDue(state, now) {
			// 有台阶未送达全部渠道：补发。
			events = append(events, RuleAlertEvent{
				RuleID: rule.ID, NodeID: nodeID, Display: display,
				Value: pct, UsedBytes: used, QuotaBytes: profile.TrafficLimitBytes,
				Delivered: cloneNotifyBoolMap(state.Delivered),
				EventID:   state.EventID, // 同一台阶的补发
				Retry:     true,
			})
			state.NextRetryAt = time.Time{}
			state.LastNotifiedAt = now
			s.alertStates[key] = state
			changed = true
		}
	}
	sort.Slice(events, func(i, j int) bool { return events[i].NodeID < events[j].NodeID })
	return events, changed
}

// trafficCounterNeedsCycleReset 判断已有周期起点的流量计数器是否已跨越新的计费重置日。
// CycleStart <= 0 视为未初始化（兼容直接构造 TrafficCounter 的测试夹具），不在此清零。
func trafficCounterNeedsCycleReset(profile *NodeProfile, now time.Time) bool {
	if profile == nil || profile.TrafficCounter == nil || profile.TrafficCounter.CycleStart <= 0 {
		return false
	}
	cycleStart := trafficCycleStartFor(now, profile.TrafficResetDay)
	return cycleStart.Unix() > profile.TrafficCounter.CycleStart
}

// trafficQuotaStepFor 返回 pct 当前跨到的最高台阶（pct < start 时为 0，封顶 100）。
func trafficQuotaStepFor(pct, startPct float64) float64 {
	if pct < startPct {
		return 0
	}
	steps := math.Floor((pct - startPct) / trafficQuotaStepPct)
	step := startPct + steps*trafficQuotaStepPct
	if step > trafficQuotaMaxStepPct {
		step = trafficQuotaMaxStepPct
	}
	return step
}

func trafficUsedBytes(profile *NodeProfile) uint64 {
	if profile == nil || profile.TrafficCounter == nil {
		return 0
	}
	counter := profile.TrafficCounter
	switch normalizeTrafficLimitType(profile.TrafficLimitType) {
	case "up":
		return counter.AccSent
	case "down":
		return counter.AccRecv
	case "max":
		return max(counter.AccSent, counter.AccRecv)
	default: // sum
		return addUint64Saturating(counter.AccSent, counter.AccRecv)
	}
}

func normalizeTrafficLimitType(raw string) string {
	switch strings.TrimSpace(raw) {
	case "up", "down", "max":
		return strings.TrimSpace(raw)
	default:
		return "sum"
	}
}

func normalizeTrafficResetDay(day int) int {
	if day < 1 || day > 31 {
		return 1
	}
	return day
}

func daysInMonth(year int, month time.Month) int {
	return time.Date(year, month+1, 0, 0, 0, 0, 0, time.UTC).Day()
}

// clearNodeRuleStatesLocked 清理单节点的全部规则评估状态与样本环（禁用告警或删除节点时调用，
// 防止残留 FIRING 状态永久污染首页告警计数）。
func (s *Store) clearNodeRuleStatesLocked(nodeID string) {
	deleteRuleAlertStatesForNode(s.alertStates, nodeID)
	for key := range s.ruleSamples {
		if nID, _, ok := parseRuleStateKey(key); ok && nID == nodeID {
			delete(s.ruleSamples, key)
		}
	}
}

// clearRuleSamplesLocked 清空全部阈值类样本环，并立即清理因规则停用/删除/缩范围而
// 失效的告警状态，避免设置保存后首页与规则列表残留幽灵告警计数或产生伪恢复通知。
func (s *Store) clearRuleSamplesLocked() {
	s.ruleSamples = make(map[string][]ruleSample)
	s.pruneStaleAlertStatesLocked()
}

func (s *Store) pruneStaleAlertStatesLocked() {
	enabledRules := make(map[string]AlertRule, len(s.settings.AlertRules))
	for _, rule := range s.settings.AlertRules {
		if !rule.Enabled {
			continue
		}
		enabledRules[rule.ID] = rule
	}
	for key, state := range s.alertStates {
		nodeID, ruleID, ok := parseRuleStateKey(key)
		if !ok {
			delete(s.alertStates, key)
			continue
		}
		if _, nodeExists := s.nodes[nodeID]; !nodeExists {
			delete(s.alertStates, key)
			continue
		}
		rule, ruleEnabled := enabledRules[ruleID]
		if !ruleEnabled || rule.Metric == alertMetricOffline {
			delete(s.alertStates, key)
			continue
		}
		profile := s.profiles[nodeID]
		if !isAlertEnabled(profile) || !ruleScopeMatches(rule.Scope, nodeID, profile) {
			delete(s.alertStates, key)
			continue
		}
		if (len(state.SentLeadDays) > 0 && rule.Metric != alertMetricExpiry) ||
			(state.LastStepPct > 0 && rule.Metric != alertMetricTrafficQuota) {
			delete(s.alertStates, key)
			continue
		}
		if rule.Repeat != alertRepeatBackoff && !state.NextRepeatAt.IsZero() {
			state.NextRepeatAt = time.Time{}
			s.alertStates[key] = state
		}
	}
	offlineRule, offlineEnabled := enabledRules[offlineAlertRuleID]
	if !offlineEnabled || s.settings.AlertOfflineSec <= 0 {
		for nodeID := range s.alerted {
			delete(s.alerted, nodeID)
		}
		return
	}
	for nodeID := range s.alerted {
		if _, nodeExists := s.nodes[nodeID]; !nodeExists {
			delete(s.alerted, nodeID)
			continue
		}
		profile := s.profiles[nodeID]
		if !isAlertEnabled(profile) || !ruleScopeMatches(offlineRule.Scope, nodeID, profile) {
			delete(s.alerted, nodeID)
		}
	}
}

// resolveRuleNodeDisplay 返回告警文案使用的节点展示名（优先别名，再退回节点名/主机名/ID），
// 对 nil profile 安全，避免缺少 profile 记录的节点触发空指针崩溃。
func resolveRuleNodeDisplay(profile *NodeProfile, stats metrics.NodeStats, nodeID string) string {
	if profile != nil {
		if alias := strings.TrimSpace(profile.Alias); alias != "" {
			return alias
		}
	}
	if name := strings.TrimSpace(stats.NodeName); name != "" {
		return name
	}
	if host := strings.TrimSpace(stats.Hostname); host != "" {
		return host
	}
	return nodeID
}

// deleteRuleAlertStatesForNode 删除某节点的全部规则评估状态（pending deletes 快照用）。
func deleteRuleAlertStatesForNode(states map[string]RuleAlertState, nodeID string) {
	for key := range states {
		if nID, _, ok := parseRuleStateKey(key); ok && nID == nodeID {
			delete(states, key)
		}
	}
}

// resetTrafficStepStatesLocked 在流量周期重置时清理该节点全部 traffic_quota 规则的
// 台阶去重与 FIRING 状态，同时自动作废在途的旧周期投递回执。
func (s *Store) resetTrafficStepStatesLocked(nodeID string) {
	for _, rule := range s.settings.AlertRules {
		if rule.Metric != alertMetricTrafficQuota {
			continue
		}
		delete(s.alertStates, ruleStateKey(nodeID, rule.ID))
	}
}

// ===== 流量计数（updateNodeStats 挂钩） =====

// applyTrafficCounterLocked 按增量累加节点月度流量：新值小于上次值（agent 重启回绕）
// 时把新值本身当增量；到达 TrafficResetDay 时清零并重置台阶状态。changed 表示计数
// 数据有变化；cycleReset 表示周期起点确立（计数器创建或跨重置日），调用方仅据此
// 立即落盘——普通累加交给 shouldPersistLocked 节流（B-02）。
// B-01：静态信息上报（StaticInfo=true）同样携带完整的 Network.BytesSent/BytesRecv
// （见 metrics.Collect），不再用它阻断计数。
func (s *Store) applyTrafficCounterLocked(nodeID string, profile *NodeProfile, stats metrics.NodeStats, prevUptimeSec uint64, now time.Time) (changed, cycleReset bool) {
	if profile == nil {
		return false, false
	}
	sent := stats.Network.BytesSent
	recv := stats.Network.BytesRecv
	resetDay := normalizeTrafficResetDay(profile.TrafficResetDay)
	cycleStart := trafficCycleStartFor(now, resetDay)

	counter := profile.TrafficCounter
	if counter == nil {
		profile.TrafficCounter = &TrafficCounter{
			CycleStart: cycleStart.Unix(),
			LastSent:   sent,
			LastRecv:   recv,
		}
		return true, true
	}
	// 保护：在线上报节点的收发总字节不可能同时跌回 0（瞬时 net.IOCounters 失败会导致
	// Agent 上报 0/0）；忽略该帧避免 LastSent/LastRecv 归零后在下一秒把整机开机以来
	// 的历史总流量一次性累加进月度配额。
	if sent == 0 && recv == 0 && (counter.LastSent > 0 || counter.LastRecv > 0) {
		return false, false
	}
	if counter.CycleStart <= 0 || cycleStart.Unix() > counter.CycleStart {
		// 新周期：清零累计，Last 基线切换为当前上报值。
		counter.CycleStart = cycleStart.Unix()
		counter.AccSent = 0
		counter.AccRecv = 0
		counter.LastSent = sent
		counter.LastRecv = recv
		changed = true
		cycleReset = true
		s.resetTrafficStepStatesLocked(nodeID)
	}
	// 仅在宿主机重启（或无历史 uptime 参照）时将回绕后的新值当增量；
	// 宿主机未重启而聚合流量下降（例如副网卡卸载/重置）时仅重设基线，避免把主网卡历史流量误计入月度配额。
	rebooted := prevUptimeSec == 0 || (stats.UptimeSec > 0 && stats.UptimeSec < prevUptimeSec)
	incSent := uint64(0)
	if sent >= counter.LastSent {
		incSent = sent - counter.LastSent
	} else if rebooted {
		incSent = sent
	}
	incRecv := uint64(0)
	if recv >= counter.LastRecv {
		incRecv = recv - counter.LastRecv
	} else if rebooted {
		incRecv = recv
	}
	if incSent > 0 || incRecv > 0 || sent != counter.LastSent || recv != counter.LastRecv {
		if incSent > 0 {
			counter.AccSent = addUint64Saturating(counter.AccSent, incSent)
		}
		if incRecv > 0 {
			counter.AccRecv = addUint64Saturating(counter.AccRecv, incRecv)
		}
		counter.LastSent = sent
		counter.LastRecv = recv
		changed = true
	}
	return changed, cycleReset
}

// trafficCycleStartFor 返回 t 所处流量周期的起点（本地时区每月 resetDay 日 00:00，
// 超过当月天数时钳位到当月最后一天）。
func trafficCycleStartFor(t time.Time, resetDay int) time.Time {
	resetDay = normalizeTrafficResetDay(resetDay)
	local := t.Local()
	day := min(resetDay, daysInMonth(local.Year(), local.Month()))
	candidate := time.Date(local.Year(), local.Month(), day, 0, 0, 0, 0, local.Location())
	if candidate.After(local) {
		prevMonthFirst := time.Date(local.Year(), local.Month()-1, 1, 0, 0, 0, 0, local.Location())
		prevDay := min(resetDay, daysInMonth(prevMonthFirst.Year(), prevMonthFirst.Month()))
		candidate = time.Date(prevMonthFirst.Year(), prevMonthFirst.Month(), prevDay, 0, 0, 0, 0, local.Location())
	}
	return candidate
}

// ===== 投递与回执 =====

// dispatchRuleBatchNotice 把一个批次按渠道投递（每个渠道只发它尚未送达的事件），
// 返回渠道 ID → 是否全部成功。日志不输出 token / webhook 全文。
func dispatchRuleBatchNotice(batch RuleNoticeBatch) map[string]bool {
	return dispatchNotifyChannels(
		batch.Channels,
		func(channelID string) (string, bool) {
			owed := owedRuleAlertEvents(batch.Events, channelID)
			if len(owed) == 0 {
				return "", false
			}
			return buildRuleNoticeMessage(batch, owed), true
		},
		func(channelID string, err error) {
			log.Printf("规则告警发送失败（规则 %s，渠道 %s）: %v", batch.Rule.ID, channelID, err)
		},
	)
}

// ruleDisplayName 返回日志里使用的规则名（空名/仅控制字符时回退 ID）：
// formatAlertValue 会去掉控制字符与换行，避免内部换行把一行日志拆成多行；
// 它先去空白再删控制字符，故这里再 trim 一次，让「控制字符 + 空格」也回退 ID。
func ruleDisplayName(rule AlertRule) string {
	name := strings.TrimSpace(formatAlertValue(rule.Name, ""))
	if name == "" {
		return rule.ID
	}
	return name
}

// countFreshRuleEvents 统计批次里首次产生（非失败补发）的事件数。
func countFreshRuleEvents(events []RuleAlertEvent) int {
	fresh := 0
	for _, event := range events {
		if !event.Retry {
			fresh++
		}
	}
	return fresh
}

// deliverRuleBatches 投递一个 tick 产出的规则批次并记录回执（runOnce 的规则投递
// 循环提取为可测函数）：
//   - 无渠道时记一条可排查的日志，并保持原有语义按 nil 结果推进状态（安排退避
//     补发，便于补配渠道后补发未送达的事件）；
//   - 有渠道时无论全部成功还是部分失败都写回执：全部成功同样要落盘完成态（取消
//     重试、保留/删除状态），不能只在失败时记录导致完成态丢失。
func deliverRuleBatches(store *Store, batches []RuleNoticeBatch) {
	needsPersist := false
	for _, batch := range batches {
		if len(batch.Channels) == 0 {
			// 规则引用的渠道全部被删除/停用时，事件会被状态机消费却一条都发不出去，
			// 必须留下可排查的日志（管理后台「日志」页可见）。只对首次产生的事件
			// 记一条；补发批次不再重复打印，避免同一事件每次退避重试都刷一条。
			if fresh := countFreshRuleEvents(batch.Events); fresh > 0 {
				log.Printf("告警未发送：规则「%s」没有可用的通知渠道（%d 条事件）", ruleDisplayName(batch.Rule), fresh)
			}
			if store.recordRuleDelivery(batch, nil) {
				needsPersist = true
			}
			continue
		}
		results := dispatchRuleBatchNotice(batch)
		if store.recordRuleDelivery(batch, results) {
			needsPersist = true
		}
	}
	if needsPersist {
		store.persistLogged()
	}
}

func owedRuleAlertEvents(events []RuleAlertEvent, channelID string) []RuleAlertEvent {
	owed := make([]RuleAlertEvent, 0, len(events))
	for _, event := range events {
		if event.Delivered[channelID] {
			continue
		}
		owed = append(owed, event)
	}
	return owed
}

// RecordRuleDelivery 按 results（渠道 ID → 是否成功）记录批次内事件的投递进度：
// 只有全部渠道送达才取消重试；阈值类告警保持 FIRING（等待 Repeat/恢复），恢复与
// 事件类规则（expiry 已过提醒点、流量台阶已记）送达后按各自语义收敛。
// 只接受与当前 state.EventID 严格相等的事件：投递期间同一 (node, rule) 可能已产生
// 新事件（新台阶/新 lead day/再次 FIRING/恢复），迟到的旧事件回执一律忽略。旧
// state 与旧事件都为空字符串时仍按原语义生效（向后兼容）。
func (s *Store) RecordRuleDelivery(batch RuleNoticeBatch, results map[string]bool) {
	if s.recordRuleDelivery(batch, results) {
		s.persistLogged()
	}
}

func (s *Store) recordRuleDelivery(batch RuleNoticeBatch, results map[string]bool) bool {
	needsPersist := false
	s.mu.Lock()
	now := time.Now()
	for _, event := range batch.Events {
		key := ruleStateKey(event.NodeID, event.RuleID)
		state, ok := s.alertStates[key]
		if !ok {
			continue
		}
		if state.EventID != event.EventID {
			// 迟到回执：状态已轮转到另一条事件，不得写回执/重试/删除。
			continue
		}
		for channelID, success := range results {
			if success {
				if state.Delivered == nil {
					state.Delivered = make(map[string]bool)
				}
				state.Delivered[channelID] = true
			}
		}
		allDelivered := len(results) > 0
		for channelID := range results {
			if !state.Delivered[channelID] {
				allDelivered = false
				break
			}
		}
		if allDelivered {
			switch {
			case batch.Kind == ruleNoticeRecovery:
				delete(s.alertStates, key)
			case batch.Rule.Metric == alertMetricExpiry || batch.Rule.Metric == alertMetricTrafficQuota:
				state.RetryCount = 0
				state.NextRetryAt = time.Time{}
				state.Delivered = nil
				s.alertStates[key] = state
			default:
				state.RetryCount = 0
				state.NextRetryAt = time.Time{}
				s.alertStates[key] = state
			}
			needsPersist = true
			continue
		}
		state.RetryCount++
		state.NextRetryAt = now.Add(alertRetryBackoff(state.RetryCount))
		s.alertStates[key] = state
		needsPersist = true
	}
	s.mu.Unlock()
	return needsPersist
}

// logRuleNoticeEvents 输出评估事件日志（不含敏感信息）。只有首次产生的事件
// 记一行：失败补发（RuleAlertEvent.Retry）不重复记录；规则名缺失时回退 ID。
func logRuleNoticeEvents(batches []RuleNoticeBatch) {
	for _, batch := range batches {
		for _, event := range batch.Events {
			if event.Retry {
				continue
			}
			reportLogger.Printf("[%s] 规则告警（%s/%s）：%s（node=%s）",
				batch.SiteTitle,
				string(batch.Kind),
				ruleDisplayName(batch.Rule),
				formatAlertValue(event.Display, "未命名节点"),
				formatAlertValue(event.NodeID, "unknown"),
			)
		}
	}
}

// ===== 消息泛化（buildEventMessage 四类示例格式） =====

// buildRuleNoticeMessage 组装一个批次的完整消息：首行作为各渠道推送标题/邮件主题，
// 后续行展示精炼结构化详情；多节点事件合并为标题 + 项目符号列表。
func buildRuleNoticeMessage(batch RuleNoticeBatch, events []RuleAlertEvent) string {
	siteTitle := normalizeSiteTitle(batch.SiteTitle)
	rule := batch.Rule
	ruleTitle := ruleDisplayName(rule)
	displayOf := func(event RuleAlertEvent) string {
		return formatAlertValue(event.Display, "未命名节点")
	}
	switch rule.Metric {
	case alertMetricExpiry:
		if len(events) == 1 {
			return strings.Join([]string{
				fmt.Sprintf("【%s】⏳ 到期提醒 · %s", siteTitle, displayOf(events[0])),
				fmt.Sprintf("剩余时间：%d 天（%s 到期）", events[0].Days, events[0].ExpireDate),
			}, "\n")
		}
		lines := []string{fmt.Sprintf("【%s】⏳ 节点到期提醒（%d 台）", siteTitle, len(events))}
		for _, event := range events {
			lines = append(lines, fmt.Sprintf("• %s · 剩余 %d 天（%s 到期）", displayOf(event), event.Days, event.ExpireDate))
		}
		return strings.Join(lines, "\n")
	case alertMetricTrafficQuota:
		if len(events) == 1 {
			return strings.Join([]string{
				fmt.Sprintf("【%s】📶 流量提醒 · %s", siteTitle, displayOf(events[0])),
				fmt.Sprintf("本月已用：%s（%s / %s）",
					formatTrafficPercent(events[0].Value),
					formatTrafficBytes(events[0].UsedBytes),
					formatTrafficBytes(events[0].QuotaBytes),
				),
			}, "\n")
		}
		lines := []string{fmt.Sprintf("【%s】📶 节点流量提醒（%d 台）", siteTitle, len(events))}
		for _, event := range events {
			lines = append(lines, fmt.Sprintf("• %s · 本月已用 %s（%s / %s）",
				displayOf(event),
				formatTrafficPercent(event.Value),
				formatTrafficBytes(event.UsedBytes),
				formatTrafficBytes(event.QuotaBytes),
			))
		}
		return strings.Join(lines, "\n")
	}

	meta := alertRuleMetricTable[rule.Metric]
	condition := ruleConditionText(rule)
	// 窗口类阈值规则（duration_sec>0）：告警主信息是判定依据（窗口内越限时间占比），
	// 瞬时值降为括号里的次要信息。
	windowAlert := rule.DurationSec > 0
	if batch.Kind == ruleNoticeRecovery {
		formatRecoverDetail := func(event RuleAlertEvent) string {
			if event.RecoverySnapshotMissing {
				return "恢复时数值未知，持续时长未知"
			}
			return fmt.Sprintf("当前 %s，持续 %s%s",
				formatRuleMetricValue(rule.Metric, meta, event.Value),
				formatAlertDuration(event.DurationSec),
				ruleRecoveredRatioText(rule, event.ViolatedRatio),
			)
		}
		if len(events) == 1 {
			return strings.Join([]string{
				fmt.Sprintf("【%s】✅ 告警恢复 · %s", siteTitle, ruleTitle),
				fmt.Sprintf("节点：%s", displayOf(events[0])),
				fmt.Sprintf("详情：%s", formatRecoverDetail(events[0])),
			}, "\n")
		}
		lines := []string{fmt.Sprintf("【%s】✅ 告警恢复 · %s（%d 台）", siteTitle, ruleTitle, len(events))}
		for _, event := range events {
			lines = append(lines, fmt.Sprintf("• %s · %s", displayOf(event), formatRecoverDetail(event)))
		}
		return strings.Join(lines, "\n")
	}
	formatAlertDetail := func(event RuleAlertEvent) string {
		if windowAlert {
			return fmt.Sprintf("%s（%s）",
				ruleWindowAlertText(rule, event.ViolatedRatio),
				ruleAlertValueText(rule, meta, event),
			)
		}
		return fmt.Sprintf("%s（%s）",
			ruleAlertValueText(rule, meta, event),
			condition,
		)
	}
	if len(events) == 1 {
		return strings.Join([]string{
			fmt.Sprintf("【%s】⚠️ 告警触发 · %s", siteTitle, ruleTitle),
			fmt.Sprintf("节点：%s", displayOf(events[0])),
			fmt.Sprintf("详情：%s", formatAlertDetail(events[0])),
		}, "\n")
	}
	lines := []string{fmt.Sprintf("【%s】⚠️ 告警触发 · %s（%d 台）", siteTitle, ruleTitle, len(events))}
	for _, event := range events {
		lines = append(lines, fmt.Sprintf("• %s · %s", displayOf(event), formatAlertDetail(event)))
	}
	return strings.Join(lines, "\n")
}

// ruleAlertValueText 生成告警文案里的「当前值」片段。节点离线或指标缺失时的补发与
// Repeat 只有上次上报值或零值可用，此时说“当前值未知”，不拿陈旧值当当前值。
func ruleAlertValueText(rule AlertRule, meta alertMetricMeta, event RuleAlertEvent) string {
	if event.ValueUnknown {
		return "当前值未知"
	}
	return "当前 " + formatRuleMetricValue(rule.Metric, meta, event.Value)
}

// ruleWindowAlertText 生成窗口类阈值告警的主信息：「近 1分钟内 82% 时间 >30.0%」。
// 占比取告警事件记录的窗口值（补发沿用快照，不重算）；旧 state.json 的补发事件
// 没有占比记录，退化为「近 1分钟内超过 70% 时间 >30.0%」，不编造数字。
func ruleWindowAlertText(rule AlertRule, violatedRatio *float64) string {
	meta := alertRuleMetricTable[rule.Metric]
	op := ">"
	if rule.Op == alertOpLT {
		op = "<"
	}
	threshold := formatRuleMetricValue(rule.Metric, meta, rule.Threshold)
	window := formatAlertDuration(rule.DurationSec)
	if violatedRatio == nil {
		return fmt.Sprintf("近 %s内超过 %s 时间 %s%s", window, formatAlertRatio(rule.Ratio), op, threshold)
	}
	return fmt.Sprintf("近 %s内 %s 时间 %s%s", window, formatAlertRatio(*violatedRatio), op, threshold)
}

// ruleRecoveredRatioText 给恢复文案补一句判定依据：「（近 1分钟内 12% 时间越限）」。
// 单次采样规则没有窗口，旧 state.json 的补发没有占比快照，均返回空字符串。
func ruleRecoveredRatioText(rule AlertRule, violatedRatio *float64) string {
	if rule.DurationSec <= 0 || violatedRatio == nil {
		return ""
	}
	return fmt.Sprintf("（近 %s内 %s 时间越限）", formatAlertDuration(rule.DurationSec), formatAlertRatio(*violatedRatio))
}

// ruleConditionText 生成「阈值 >90%，近 5分钟内 70% 时间越限」这类条件描述。
func ruleConditionText(rule AlertRule) string {
	meta := alertRuleMetricTable[rule.Metric]
	op := ">"
	if rule.Op == alertOpLT {
		op = "<"
	}
	threshold := formatRuleMetricValue(rule.Metric, meta, rule.Threshold)
	condition := fmt.Sprintf("阈值 %s%s", op, threshold)
	if rule.DurationSec > 0 {
		// 不说「持续」：窗口类规则判的是“窗口内越限时间占比”，不是连续越限。
		condition += fmt.Sprintf("，近 %s内 %s 时间越限", formatAlertDuration(rule.DurationSec), formatAlertRatio(rule.Ratio))
	}
	return condition
}

// formatAlertRatio 把 0..1 的占比格式化为整数百分比（占比保留整数即可，不吹精度）。
func formatAlertRatio(ratio float64) string {
	if ratio < 0 {
		ratio = 0
	}
	if ratio > 1 {
		ratio = 1
	}
	return strconv.FormatFloat(math.Round(ratio*100), 'f', 0, 64) + "%"
}

// formatRuleMetricValue 按指标单位格式化数值；net_in/net_out 以 B/s 存储但按
// Mbps 展示（与 UI 输入口径一致）。
func formatRuleMetricValue(metric string, meta alertMetricMeta, value float64) string {
	switch metric {
	case alertMetricNetIn, alertMetricNetOut:
		return strconv.FormatFloat(value*8/1e6, 'f', 1, 64) + " Mbps"
	case alertMetricLoad1, alertMetricLoad5, alertMetricLoad15:
		return strconv.FormatFloat(value, 'f', 2, 64)
	case alertMetricTCPConn, alertMetricProcessCount:
		return strconv.FormatFloat(value, 'f', 0, 64) + meta.unit
	default:
		return strconv.FormatFloat(value, 'f', 1, 64) + meta.unit
	}
}

func formatTrafficPercent(pct float64) string {
	return strconv.FormatFloat(pct, 'f', 1, 64) + "%"
}

// formatTrafficBytes 输出 850 GB / 1.2 TB / 2.5 PB 这类人类可读流量。
func formatTrafficBytes(value uint64) string {
	const (
		kb = 1000
		mb = 1000 * kb
		gb = 1000 * mb
		tb = 1000 * gb
		pb = 1000 * tb
		eb = 1000 * pb
	)
	switch {
	case value >= eb:
		return strconv.FormatFloat(float64(value)/eb, 'f', 1, 64) + " EB"
	case value >= pb:
		return strconv.FormatFloat(float64(value)/pb, 'f', 1, 64) + " PB"
	case value >= tb:
		return strconv.FormatFloat(float64(value)/tb, 'f', 1, 64) + " TB"
	case value >= gb:
		return strconv.FormatFloat(float64(value)/gb, 'f', 0, 64) + " GB"
	case value >= mb:
		return strconv.FormatFloat(float64(value)/mb, 'f', 0, 64) + " MB"
	case value >= kb:
		return strconv.FormatFloat(float64(value)/kb, 'f', 0, 64) + " KB"
	default:
		return strconv.FormatUint(value, 10) + " B"
	}
}

// ===== 模拟评估（preview） =====

// AlertRulePreviewItem 是 preview 接口的单节点结果。
type AlertRulePreviewItem struct {
	NodeID string  `json:"node_id"`
	Name   string  `json:"name"`
	Value  float64 `json:"value"`
	State  string  `json:"state"` // pass | fail | unknown
}

const (
	rulePreviewPass    = "pass"
	rulePreviewFail    = "fail"
	rulePreviewUnknown = "unknown"
)

// PreviewAlertRule 对一条规则草稿做单次模拟评估：返回每个适用节点（Scope 匹配且
// 节点告警开关未关）的当前值与三态结论。不修改样本环与状态机。
func (s *Store) PreviewAlertRule(rule AlertRule, now time.Time) ([]AlertRulePreviewItem, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	normalized, err := normalizeAlertRule(rule, s.settings.AlertOfflineSec)
	if err != nil {
		return nil, err
	}

	nodeIDs := make([]string, 0, len(s.nodes))
	for nodeID := range s.nodes {
		nodeIDs = append(nodeIDs, nodeID)
	}
	sort.Strings(nodeIDs)

	items := make([]AlertRulePreviewItem, 0, len(nodeIDs))
	for _, nodeID := range nodeIDs {
		node := s.nodes[nodeID]
		profile := s.profiles[nodeID]
		if !isAlertEnabled(profile) {
			continue
		}
		if !ruleScopeMatches(normalized.Scope, nodeID, profile) {
			continue
		}
		item := AlertRulePreviewItem{
			NodeID: nodeID,
			Name:   resolveRuleNodeDisplay(profile, node.Stats, nodeID),
			State:  rulePreviewUnknown,
		}
		switch normalized.Metric {
		case alertMetricOffline:
			if node.LastSeen.IsZero() {
				break
			}
			offlineFor := now.Sub(node.LastSeen).Seconds()
			if offlineFor < 0 {
				offlineFor = 0
			}
			item.Value = offlineFor
			if offlineFor >= s.offlineAlertThreshold().Seconds() {
				item.State = rulePreviewFail
			} else {
				item.State = rulePreviewPass
			}
		case alertMetricExpiry:
			if profile != nil && profile.ExpireAt > 0 && !profile.AutoRenew {
				daysLeft := alertCalendarDaysUntil(now, profile.ExpireAt)
				item.Value = float64(daysLeft)
				item.State = rulePreviewPass
				if daysLeft >= 0 {
					for _, day := range alertRuleLeadDays(normalized) {
						if daysLeft <= day {
							item.State = rulePreviewFail
							break
						}
					}
				}
			}
		case alertMetricTrafficQuota:
			if profile != nil && profile.TrafficLimitBytes > 0 && profile.TrafficCounter != nil {
				used := trafficUsedBytes(profile)
				if trafficCounterNeedsCycleReset(profile, now) {
					used = 0
				}
				pct := float64(used) / float64(profile.TrafficLimitBytes) * 100
				item.Value = pct
				if pct >= effectiveTrafficStartPct(normalized) {
					item.State = rulePreviewFail
				} else {
					item.State = rulePreviewPass
				}
			}
		default:
			value, known := alertMetricValue(normalized.Metric, normalized.ProbeName, node.Stats)
			offline := now.Sub(node.LastSeen) >= s.offlineAlertThreshold()
			if !known || offline {
				break
			}
			item.Value = value
			if alertValueViolated(normalized, value) {
				item.State = rulePreviewFail
			} else {
				item.State = rulePreviewPass
			}
		}
		items = append(items, item)
	}
	return items, nil
}

func effectiveTrafficStartPct(rule AlertRule) float64 {
	if rule.Threshold > 0 {
		return rule.Threshold
	}
	return defaultTrafficStartPct
}

// ===== tick 节奏（tickRunner 挂钩） =====

// expiryScanDue：启动后立即一次；之后每天本地 09:00 过后的第一次 tick。
func (t *tickRunner) expiryScanDue(now time.Time) bool {
	if t.lastExpiryScan.IsZero() {
		return true
	}
	last := t.lastExpiryScan
	if last.Year() == now.Year() && last.YearDay() == now.YearDay() && last.Location() == now.Location() {
		return false
	}
	nine := time.Date(now.Year(), now.Month(), now.Day(), 9, 0, 0, 0, now.Location())
	return !now.Before(nine)
}

// trafficEvalDue：每分钟一次。
func (t *tickRunner) trafficEvalDue(now time.Time) bool {
	if t.lastTrafficEval.IsZero() {
		return true
	}
	return now.Sub(t.lastTrafficEval) >= time.Minute
}
