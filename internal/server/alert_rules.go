package server

import (
	"cmp"
	"fmt"
	"log"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode"

	"cyber_monitor/internal/metrics"
)

const (
	offlineAlertRuleID      = "offline"
	alertMetricOffline      = "offline"
	alertMetricCPU          = "cpu"
	alertMetricMemory       = "memory"
	alertMetricExpiry       = "expiry"
	alertMetricTrafficQuota = "traffic_quota"
	ruleStateOK             = "OK"
	ruleStateFiring         = "FIRING"
	alertOpGT               = "gt"
	alertOpLT               = "lt"
	alertRepeatOnce         = "once"
	alertRepeatBackoff      = "backoff"
	alertScopeAll           = "all"
	alertScopeInclude       = "include"
	maxThresholdDurationSec = 86400
	rulePreviewPass         = "pass"
	rulePreviewFail         = "fail"
	rulePreviewUnknown      = "unknown"
)

type alertMetricMeta struct {
	unit      string
	threshold bool
}

var (
	alertRuleMetricTable = map[string]alertMetricMeta{
		alertMetricCPU: {"%", true}, "load1": {"", true}, "load5": {"", true}, "load15": {"", true},
		alertMetricMemory: {"%", true}, "disk": {"%", true}, "gpu": {"%", true}, "gpu_temp": {"℃", true},
		"net_in": {"B/s", true}, "net_out": {"B/s", true}, "tcp_conn": {"个", true}, "process_count": {"个", true},
		"probe_latency": {"ms", true}, "probe_loss": {"%", true}, alertMetricExpiry: {"天", false}, alertMetricTrafficQuota: {"%", false},
	}
	sfScalarMetricFns = map[string]func(metrics.NodeStats) (float64, bool){
		alertMetricCPU:    func(s metrics.NodeStats) (float64, bool) { return s.CPU.UsagePercent, true },
		"load1":           func(s metrics.NodeStats) (float64, bool) { return s.CPU.Load1, true },
		"load5":           func(s metrics.NodeStats) (float64, bool) { return s.CPU.Load5, true },
		"load15":          func(s metrics.NodeStats) (float64, bool) { return s.CPU.Load15, true },
		alertMetricMemory: func(s metrics.NodeStats) (float64, bool) { return s.Memory.UsedPercent, s.Memory.Total > 0 },
		"disk": func(s metrics.NodeStats) (float64, bool) {
			_, _, v, ok := nodeDiskUsage(s.Disk)
			return v, ok
		},
		"net_in":        func(s metrics.NodeStats) (float64, bool) { return s.Network.RxBytesPerSec, true },
		"net_out":       func(s metrics.NodeStats) (float64, bool) { return s.Network.TxBytesPerSec, true },
		"tcp_conn":      func(s metrics.NodeStats) (float64, bool) { return float64(s.TCPConns), true },
		"process_count": func(s metrics.NodeStats) (float64, bool) { return float64(s.ProcessCount), true },
	}
	sfRuleEventSeq atomic.Uint64
)

func sfMirrorOfflineSec(s *Settings) int64 {
	if s == nil || s.AlertOfflineSec <= 0 {
		return defaultAlertOfflineSec
	}
	return s.AlertOfflineSec
}
func builtinOfflineAlertRule(sec int64) AlertRule {
	return AlertRule{ID: offlineAlertRuleID, Name: "节点离线", Enabled: true, Metric: alertMetricOffline, Op: alertOpGT, Threshold: float64(sec), DurationSec: sec, Ratio: 0.7, Scope: AlertScope{Mode: alertScopeAll}, NotifyRecover: true, Repeat: alertRepeatOnce}
}
func sfEnforceOfflineShape(r AlertRule, sec int64) AlertRule {
	base := builtinOfflineAlertRule(sec)
	base.Enabled, base.Scope, base.ChannelIDs = r.Enabled, r.Scope, r.ChannelIDs
	return base
}
func ruleStateKey(nodeID, ruleID string) string { return nodeID + "|" + ruleID }
func normalizeTrafficResetDay(day int) int      { return scIf(day >= 1 && day <= 31, day, 1) }
func daysInMonth(year int, month time.Month) int {
	return time.Date(year, month+1, 0, 0, 0, 0, 0, time.UTC).Day()
}
func sfNewRuleEventID(now time.Time) string {
	return strconv.FormatInt(now.UnixNano(), 10) + "-" + strconv.FormatUint(sfRuleEventSeq.Add(1), 10)
}
func sfRetryDue(st RuleAlertState, now time.Time) bool {
	return !st.NextRetryAt.IsZero() && !now.Before(st.NextRetryAt)
}
func sfAlertViolated(rule AlertRule, v float64) bool {
	return scIf(rule.Op == alertOpLT, v < rule.Threshold, v > rule.Threshold)
}
func sfRuleDisplayName(rule AlertRule) string {
	return scDefaultedTrim(formatAlertValue(rule.Name, ""), rule.ID)
}
func parseRuleStateKey(key string) (string, string, bool) {
	if idx := strings.LastIndex(key, "|"); idx > 0 && idx < len(key)-1 {
		return key[:idx], key[idx+1:], true
	}
	return "", "", false
}
func ensureOfflineAlertRule(settings *Settings) {
	if settings == nil {
		return
	}
	found, kept, offSec := false, make([]AlertRule, 0, len(settings.AlertRules)+1), sfMirrorOfflineSec(settings)
	for _, r := range settings.AlertRules {
		if r.Metric != alertMetricOffline {
			kept = append(kept, r)
		} else if !found {
			found, r.ChannelIDs = true, normalizeUniqueStrings(r.ChannelIDs, nil)
			r.Scope.Mode = scIf(r.Scope.Mode == alertScopeInclude, alertScopeInclude, alertScopeAll)
			r.Scope, _ = normalizeAlertScope(r.Scope)
			kept = append(kept, sfEnforceOfflineShape(r, offSec))
		}
	}
	if !found {
		kept = append([]AlertRule{builtinOfflineAlertRule(offSec)}, kept...)
	}
	settings.AlertRules = kept
}
func syncOfflineAlertRuleDuration(rules []AlertRule, offlineSec int64) []AlertRule {
	offlineSec = scIf(offlineSec > 0, offlineSec, defaultAlertOfflineSec)
	for i := range rules {
		if rules[i].Metric == alertMetricOffline {
			rules[i].DurationSec, rules[i].Threshold = offlineSec, float64(offlineSec)
		}
	}
	return rules
}
func (s *Store) offlineAlertRuleLocked() AlertRule {
	if i := slices.IndexFunc(s.settings.AlertRules, func(r AlertRule) bool { return r.Metric == alertMetricOffline }); i >= 0 {
		return s.settings.AlertRules[i]
	}
	return builtinOfflineAlertRule(sfMirrorOfflineSec(&s.settings))
}
func normalizeAlertRules(rules []AlertRule, offlineSec int64) ([]AlertRule, error) {
	out, seen, hasOffline := make([]AlertRule, 0, len(rules)+1), make(map[string]struct{}, len(rules)), false
	for _, r := range rules {
		item, err := normalizeAlertRule(r, offlineSec)
		if err != nil {
			return nil, err
		}
		if item.Metric == alertMetricOffline {
			if hasOffline {
				continue
			}
			hasOffline = true
		}
		if _, dup := seen[item.ID]; dup {
			return nil, fmt.Errorf("告警规则 ID 重复：%s", item.ID)
		}
		seen[item.ID] = struct{}{}
		out = append(out, item)
	}
	if !hasOffline {
		out = append([]AlertRule{builtinOfflineAlertRule(offlineSec)}, out...)
	}
	return out, nil
}
func validateAlertRuleChannelRefs(rules []AlertRule, channels []NotifyChannel) error {
	for _, r := range rules {
		for _, chID := range r.ChannelIDs {
			if !slices.ContainsFunc(channels, func(ch NotifyChannel) bool { return ch.ID == chID }) {
				return fmt.Errorf("告警规则「%s」引用了不存在的通知渠道：%s", scDefaultedTrim(r.Name, r.ID), chID)
			}
		}
	}
	return nil
}
func normalizeAlertRule(rule AlertRule, offlineSec int64) (AlertRule, error) {
	offlineSec = scIf(offlineSec > 0, offlineSec, defaultAlertOfflineSec)
	rule.ID, rule.Name, rule.Metric = strings.TrimSpace(rule.ID), strings.TrimSpace(rule.Name), strings.TrimSpace(rule.Metric)
	if rule.ID == "" {
		id, err := randomToken(10)
		if err != nil {
			return AlertRule{}, err
		}
		rule.ID = "r_" + id
	} else if err := sfFirstErr(
		sfRuleCheck{len(rule.ID) > 64, "告警规则 ID 长度不能超过 64 字节"},
		sfRuleCheck{strings.ContainsFunc(rule.ID, func(r rune) bool { return r == '|' || unicode.IsSpace(r) || unicode.IsControl(r) }), "告警规则 ID 不能包含 '|'、空白或控制字符"},
	); err != nil {
		return AlertRule{}, err
	}
	meta, okMetric := alertRuleMetricTable[rule.Metric]
	if rule.Metric != alertMetricOffline && !okMetric {
		return AlertRule{}, fmt.Errorf("未知的告警指标：%s", rule.Metric)
	}
	scope, err := normalizeAlertScope(rule.Scope)
	if err != nil {
		return AlertRule{}, err
	}
	rule.Scope, rule.ChannelIDs = scope, normalizeUniqueStrings(rule.ChannelIDs, nil)
	if rule.Metric == alertMetricOffline {
		return sfEnforceOfflineShape(rule, offlineSec), nil
	}
	rule.Op, rule.Repeat, rule.ProbeName = scDefaultedTrim(rule.Op, alertOpGT), scDefaultedTrim(rule.Repeat, alertRepeatOnce), strings.TrimSpace(rule.ProbeName)
	if err := sfFirstErr(
		sfRuleCheck{rule.Op != alertOpGT && rule.Op != alertOpLT, fmt.Sprintf("告警比较符仅支持 > 或 <（%s）", rule.Op)},
		sfRuleCheck{math.IsNaN(rule.Threshold) || math.IsInf(rule.Threshold, 0), "告警阈值无效"},
		sfRuleCheck{math.IsNaN(rule.Ratio) || math.IsInf(rule.Ratio, 0), "告警越限占比无效"},
		sfRuleCheck{rule.Repeat != alertRepeatOnce && rule.Repeat != alertRepeatBackoff, fmt.Sprintf("重复提醒仅支持 once 或 backoff（%s）", rule.Repeat)},
		sfRuleCheck{(rule.Metric == "probe_latency" || rule.Metric == "probe_loss") && rule.ProbeName == "", "探测类指标需要指定探测目标（probe_name）"},
	); err != nil {
		return AlertRule{}, err
	}
	rule.Threshold, rule.Ratio = max(0.0, rule.Threshold), min(1.0, scIf(rule.Ratio <= 0, 0.7, rule.Ratio))
	rule.DurationSec = max(int64(0), min(rule.DurationSec, scIf(meta.threshold, int64(maxThresholdDurationSec), int64(maxDurationSettingSec))))
	if days := slices.DeleteFunc(slices.Clone(rule.LeadDays), func(d int) bool { return d <= 0 }); len(days) > 0 {
		slices.SortFunc(days, func(a, b int) int { return cmp.Compare(b, a) })
		rule.LeadDays = slices.Compact(days)
	} else {
		rule.LeadDays = nil
	}
	return rule, nil
}
func normalizeAlertScope(scope AlertScope) (AlertScope, error) {
	scope.Mode = scDefaultedTrim(scope.Mode, alertScopeAll)
	if scope.Mode != alertScopeAll && scope.Mode != alertScopeInclude {
		return AlertScope{}, fmt.Errorf("规则范围仅支持 all 或 include（%s）", scope.Mode)
	}
	scope.Nodes, scope.Groups, scope.Exclude = normalizeUniqueStrings(scope.Nodes, nil), normalizeUniqueStrings(scope.Groups, nil), normalizeUniqueStrings(scope.Exclude, nil)
	return scope, nil
}
func cloneAlertRules(rules []AlertRule) []AlertRule {
	if rules == nil {
		return nil
	}
	out := make([]AlertRule, len(rules))
	for i, r := range rules {
		r.Scope.Nodes, r.Scope.Groups, r.Scope.Exclude, r.ChannelIDs, r.LeadDays = slices.Clone(r.Scope.Nodes), slices.Clone(r.Scope.Groups), slices.Clone(r.Scope.Exclude), slices.Clone(r.ChannelIDs), slices.Clone(r.LeadDays)
		out[i] = r
	}
	return out
}
func normalizeAlertStates(states map[string]RuleAlertState) map[string]RuleAlertState {
	out := make(map[string]RuleAlertState, len(states))
	for key, st := range states {
		if nID, rID, ok := parseRuleStateKey(key); !ok {
			log.Printf("忽略 alert_states 中非法的键: %q", key)
		} else {
			st.State = scIf(st.State == ruleStateFiring, ruleStateFiring, ruleStateOK)
			out[ruleStateKey(nID, rID)] = st
		}
	}
	return out
}

type sfGroupSel struct{ group, tag string }
type sfCompiledScope struct {
	include        bool
	exclude, nodes map[string]struct{}
	groups         []sfGroupSel
}

func sfParseGroupSels(items []string) (out []sfGroupSel) {
	for _, item := range items {
		if g, t := parseGroupSelection(item); g != "" {
			out = append(out, sfGroupSel{g, t})
		}
	}
	return out
}
func sfCompileScope(scope AlertScope) sfCompiledScope {
	toSet := func(items []string) map[string]struct{} {
		m := make(map[string]struct{}, len(items))
		for _, id := range items {
			m[id] = struct{}{}
		}
		return m
	}
	cs := sfCompiledScope{include: strings.TrimSpace(scope.Mode) == alertScopeInclude, exclude: toSet(scope.Exclude)}
	if cs.include {
		cs.nodes, cs.groups = toSet(scope.Nodes), sfParseGroupSels(scope.Groups)
	}
	return cs
}
func (cs sfCompiledScope) matches(nodeID string, profile *NodeProfile, cache map[string][]sfGroupSel) bool {
	if _, ex := cs.exclude[nodeID]; ex {
		return false
	}
	if _, ok := cs.nodes[nodeID]; !cs.include || ok {
		return true
	}
	if len(cs.groups) == 0 || profile == nil {
		return false
	}
	sels, ok := cache[nodeID]
	if !ok {
		raw := normalizeGroupSelections(profile.Groups)
		if len(raw) == 0 {
			raw = selectionsFromGroupTags(profile.Group, profile.Tags)
		}
		sels = sfParseGroupSels(raw)
		if cache != nil {
			cache[nodeID] = sels
		}
	}
	return slices.ContainsFunc(cs.groups, func(w sfGroupSel) bool {
		return slices.ContainsFunc(sels, func(h sfGroupSel) bool { return h.group == w.group && (w.tag == "" || h.tag == w.tag) })
	})
}
func ruleScopeMatches(scope AlertScope, nodeID string, profile *NodeProfile) bool {
	return sfCompileScope(scope).matches(nodeID, profile, nil)
}
func sfAlertMetricValue(metric, probeName string, st metrics.NodeStats) (float64, bool) {
	var v float64
	var ok bool
	if fn, exists := sfScalarMetricFns[metric]; exists {
		v, ok = fn(st)
	} else if metric == "gpu" || metric == "gpu_temp" {
		for _, g := range st.GPU {
			v = max(v, scIf(metric == "gpu", g.UtilizationPercent, g.TemperatureC))
		}
		ok = len(st.GPU) > 0 && (metric == "gpu" || v > 0)
	} else if metric == "probe_latency" || metric == "probe_loss" {
		if i := slices.IndexFunc(st.NetworkTests, func(t metrics.NetworkTestResult) bool {
			return strings.TrimSpace(t.Name) == strings.TrimSpace(probeName)
		}); i >= 0 {
			if metric == "probe_loss" {
				v, ok = st.NetworkTests[i].PacketLoss, true
			} else if st.NetworkTests[i].LatencyMs != nil {
				v, ok = *st.NetworkTests[i].LatencyMs, true
			}
		}
	}
	if !ok || math.IsNaN(v) || math.IsInf(v, 0) {
		return 0, false
	}
	return v, true
}

type ruleSample struct {
	startAt, endAt time.Time
	violated       bool
}
type ruleSampleWindow struct {
	ready, pending   bool
	window, violated time.Duration
}

func (w ruleSampleWindow) ratio() float64 {
	return scIf(w.window <= 0, scIf(w.pending, 1.0, 0.0), float64(w.violated)/float64(max(time.Duration(1), w.window)))
}
func (w ruleSampleWindow) exceeds(limit float64) bool {
	if w.window <= 0 {
		return w.pending
	}
	return scIf(limit >= 1, w.violated >= w.window, scIf(limit <= 0, w.violated > 0, w.violated > time.Duration(float64(w.window)*limit)))
}
func appendRuleSample(samples []ruleSample, at time.Time, violated bool, durationSec int64) []ruleSample {
	if n := len(samples); n > 0 && at.Before(samples[n-1].endAt) {
		samples = samples[:0]
	}
	if n := len(samples); n > 0 && samples[n-1].violated == violated {
		if at.After(samples[n-1].endAt) {
			samples[n-1].endAt = at
		}
	} else {
		samples = append(samples, ruleSample{at, at, violated})
	}
	cutoff, keep := at.Add(-(time.Duration(durationSec)*time.Second + 10*time.Second)), 0
	for keep+1 < len(samples) && samples[keep+1].startAt.Before(cutoff) {
		keep++
	}
	if keep == 0 {
		return samples
	}
	if rem := len(samples) - keep; cap(samples) > 256 && rem*4 <= cap(samples) {
		return append(make([]ruleSample, 0, rem), samples[keep:]...)
	}
	return append(samples[:0], samples[keep:]...)
}
func evaluateSampleWindow(samples []ruleSample, now time.Time, durationSec int64) ruleSampleWindow {
	if len(samples) == 0 {
		return ruleSampleWindow{}
	}
	if durationSec <= 0 {
		return ruleSampleWindow{ready: true, pending: samples[len(samples)-1].violated}
	}
	window := time.Duration(durationSec) * time.Second
	winStart := now.Add(-window)
	if samples[0].startAt.After(winStart) {
		return ruleSampleWindow{window: window}
	}
	var violated time.Duration
	for i, s := range samples {
		if !s.violated {
			continue
		}
		start, end := scIf(s.startAt.Before(winStart), winStart, s.startAt), now
		if i+1 < len(samples) && samples[i+1].startAt.Before(now) {
			end = samples[i+1].startAt
		}
		if end.After(start) {
			violated += end.Sub(start)
		}
	}
	return ruleSampleWindow{ready: true, window: window, violated: violated}
}

type RuleEvalCadence struct{ ExpiryScan, TrafficScan bool }
type ruleNoticeKind string

const (
	ruleNoticeAlert    ruleNoticeKind = "alert"
	ruleNoticeRecovery ruleNoticeKind = "recovery"
)

type RuleAlertEvent struct {
	RuleID, NodeID, Display, ExpireDate, EventID string
	Value                                        float64
	UsedBytes, QuotaBytes                        uint64
	Days                                         int
	DurationSec                                  int64
	ViolatedRatio                                *float64
	Delivered                                    map[string]bool
	Retry, RecoverySnapshotMissing, ValueUnknown bool
}
type RuleNoticeBatch struct {
	Rule      AlertRule
	Kind      ruleNoticeKind
	SiteTitle string
	Channels  []NotifyChannel
	Events    []RuleAlertEvent
}

func (s *Store) sfRuleKeyLiveLocked(key string) bool {
	nID, rID, ok := parseRuleStateKey(key)
	_, nOK := s.nodes[nID]
	return ok && nOK && slices.ContainsFunc(s.settings.AlertRules, func(r AlertRule) bool { return r.ID == rID && r.Enabled && r.Metric != alertMetricOffline })
}
func (s *Store) sfRuleEventsFastSkip(now time.Time, cadence RuleEvalCadence) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	hasActive := false
	for i := range s.settings.AlertRules {
		r := &s.settings.AlertRules[i]
		if !r.Enabled || r.Metric == alertMetricOffline {
			continue
		}
		hasActive = true
		if alertRuleMetricTable[r.Metric].threshold || (r.Metric == alertMetricExpiry && cadence.ExpiryScan) || (r.Metric == alertMetricTrafficQuota && cadence.TrafficScan) {
			return false
		}
	}
	if len(s.alertStates)+len(s.ruleSamples) == 0 {
		return true
	}
	if !hasActive {
		return false
	}
	for key, st := range s.alertStates {
		if !s.sfRuleKeyLiveLocked(key) || sfRetryDue(st, now) {
			return false
		}
	}
	for key := range s.ruleSamples {
		if !s.sfRuleKeyLiveLocked(key) {
			return false
		}
	}
	return true
}
func (s *Store) CollectRuleEvents(now time.Time, cadence RuleEvalCadence) []RuleNoticeBatch {
	if s.sfRuleEventsFastSkip(now, cadence) {
		return nil
	}
	s.mu.Lock()
	siteTitle, channels := normalizeSiteTitle(s.settings.SiteTitle), enabledNotifyChannels(s.settings)
	if s.alertStates == nil {
		s.alertStates = make(map[string]RuleAlertState)
	}
	if s.ruleSamples == nil {
		s.ruleSamples = make(map[string][]ruleSample)
	}
	nodeIDs, offlineThreshold, needsPersist := slices.Sorted(maps.Keys(s.nodes)), s.offlineAlertThreshold(), false
	var notices []RuleNoticeBatch
	var nodeGroups map[string][]sfGroupSel
	for _, rule := range s.settings.AlertRules {
		if !rule.Enabled || rule.Metric == alertMetricOffline {
			continue
		}
		scope := sfCompileScope(rule.Scope)
		if len(scope.groups) > 0 && nodeGroups == nil {
			nodeGroups = make(map[string][]sfGroupSel, len(nodeIDs))
		}
		var alerts, recs []RuleAlertEvent
		var chg bool
		switch {
		case alertRuleMetricTable[rule.Metric].threshold:
			alerts, recs, chg = s.sfEvalThresholdRuleLocked(rule, scope, nodeGroups, nodeIDs, now, offlineThreshold)
		case rule.Metric == alertMetricExpiry && (cadence.ExpiryScan || s.ruleRetryDueLocked(rule.ID, now)):
			alerts, chg = s.sfCollectExpiryLocked(rule, scope, nodeGroups, nodeIDs, now)
		case rule.Metric == alertMetricTrafficQuota && (cadence.TrafficScan || s.ruleRetryDueLocked(rule.ID, now)):
			alerts, chg = s.sfCollectTrafficQuotaLocked(rule, scope, nodeGroups, nodeIDs, now)
		}
		needsPersist = needsPersist || chg
		if len(alerts) > 0 {
			notices = append(notices, RuleNoticeBatch{rule, ruleNoticeAlert, siteTitle, ruleChannelsFor(rule, channels), alerts})
		}
		if len(recs) > 0 {
			notices = append(notices, RuleNoticeBatch{rule, ruleNoticeRecovery, siteTitle, ruleChannelsFor(rule, channels), recs})
		}
	}
	maps.DeleteFunc(s.alertStates, func(k string, _ RuleAlertState) bool {
		if s.sfRuleKeyLiveLocked(k) {
			return false
		}
		delete(s.ruleSamples, k)
		needsPersist = true
		return true
	})
	maps.DeleteFunc(s.ruleSamples, func(k string, _ []ruleSample) bool { return !s.sfRuleKeyLiveLocked(k) })
	s.mu.Unlock()
	if needsPersist {
		s.persistLogged()
	}
	return notices
}
func ruleChannelsFor(rule AlertRule, enabled []NotifyChannel) []NotifyChannel {
	if len(rule.ChannelIDs) == 0 {
		return enabled
	}
	return slices.DeleteFunc(slices.Clone(enabled), func(ch NotifyChannel) bool { return !slices.Contains(rule.ChannelIDs, ch.ID) })
}
func (s *Store) ruleRetryDueLocked(ruleID string, now time.Time) bool {
	for key, st := range s.alertStates {
		if _, rID, ok := parseRuleStateKey(key); ok && rID == ruleID && sfRetryDue(st, now) {
			return true
		}
	}
	return false
}
func (s *Store) sfDropStateLocked(key string, dropSample bool) bool {
	if dropSample {
		delete(s.ruleSamples, key)
	}
	if _, ok := s.alertStates[key]; ok {
		delete(s.alertStates, key)
		return true
	}
	return false
}
func (s *Store) sfEvalThresholdRuleLocked(rule AlertRule, scope sfCompiledScope, groupCache map[string][]sfGroupSel, nodeIDs []string, now time.Time, offlineThr time.Duration) (alertEvents, recoveryEvents []RuleAlertEvent, changed bool) {
	for _, nodeID := range nodeIDs {
		node, profile, key := s.nodes[nodeID], s.profiles[nodeID], ruleStateKey(nodeID, rule.ID)
		if !isAlertEnabled(profile) || !scope.matches(nodeID, profile, groupCache) {
			changed = s.sfDropStateLocked(key, true) || changed
			continue
		}
		state, hasState := s.alertStates[key]
		disp := sfRuleNodeDisplay(profile, node.Stats, nodeID)
		save := func(st RuleAlertState) { s.alertStates[key], changed = st, true }
		mkEv := func(evID string, ratio *float64, val float64, dur int64, delivered map[string]bool, retry, valUnk bool) RuleAlertEvent {
			return RuleAlertEvent{RuleID: rule.ID, NodeID: nodeID, Display: disp, Value: val, ValueUnknown: valUnk, ViolatedRatio: scClonePtr(ratio), DurationSec: dur, Delivered: cloneNotifyBoolMap(delivered), EventID: evID, Retry: retry}
		}
		if hasState && state.State == ruleStateOK && !state.NextRetryAt.IsZero() {
			if !rule.NotifyRecover {
				delete(s.alertStates, key)
				changed, hasState, state = true, false, RuleAlertState{}
			} else if sfRetryDue(state, now) {
				ev := mkEv(state.EventID, state.ViolatedRatio, 0, 0, state.Delivered, true, false)
				if state.RecoveryValue != nil && state.RecoveryDurationSec != nil {
					ev.Value, ev.DurationSec = *state.RecoveryValue, *state.RecoveryDurationSec
				} else {
					ev.RecoverySnapshotMissing = true
				}
				recoveryEvents, state.NextRetryAt = append(recoveryEvents, ev), time.Time{}
				save(state)
				continue
			}
		}
		value, known, offline, window := 0.0, false, now.Sub(node.LastSeen) >= offlineThr, ruleSampleWindow{}
		value, known = sfAlertMetricValue(rule.Metric, rule.ProbeName, node.Stats)
		if offline {
			delete(s.ruleSamples, key)
		} else if known {
			sm := s.ruleSamples[key]
			if rule.DurationSec > 0 && len(sm) > 0 && now.Sub(sm[len(sm)-1].endAt) > time.Duration(rule.DurationSec)*time.Second {
				sm = nil
			}
			sm = appendRuleSample(sm, now, sfAlertViolated(rule, value), rule.DurationSec)
			s.ruleSamples[key], window = sm, evaluateSampleWindow(sm, now, rule.DurationSec)
		}
		firing, recovered, isFiring := window.ready && window.exceeds(rule.Ratio), window.ready && !window.exceeds(max(0.0, min(rule.Ratio/2, 1-rule.Ratio))), hasState && state.State == ruleStateFiring
		curRatio := scIf(window.ready && rule.DurationSec > 0, scPtr(window.ratio()), nil)
		if isFiring && !recovered {
			if rule.Repeat != alertRepeatBackoff && !state.NextRepeatAt.IsZero() {
				state.NextRepeatAt = time.Time{}
				save(state)
			}
			if sfRetryDue(state, now) {
				alertEvents, state.NextRetryAt = append(alertEvents, mkEv(state.EventID, state.ViolatedRatio, value, rule.DurationSec, state.Delivered, true, offline || !known)), time.Time{}
				save(state)
			} else if !offline && known && window.ready && rule.Repeat == alertRepeatBackoff && !state.NextRepeatAt.IsZero() && !now.Before(state.NextRepeatAt) {
				repRatio, repID, step := curRatio, sfNewRuleEventID(now), state.NextRepeatAt.Sub(state.LastNotifiedAt)
				alertEvents = append(alertEvents, mkEv(repID, repRatio, value, rule.DurationSec, nil, false, false))
				state.EventID, state.ViolatedRatio, state.Delivered, state.RetryCount = repID, scClonePtr(repRatio), nil, 0
				state.NextRetryAt, state.LastNotifiedAt, state.NextRepeatAt = time.Time{}, now, now.Add(min(scIf(step > 0, step, 15*time.Minute)*2, 24*time.Hour))
				save(state)
			}
		}
		if offline || !known || !window.ready {
			continue
		}
		if firing && !isFiring {
			evID := sfNewRuleEventID(now)
			alertEvents = append(alertEvents, mkEv(evID, curRatio, value, rule.DurationSec, nil, false, false))
			save(RuleAlertState{State: ruleStateFiring, FiringSince: now, LastNotifiedAt: now, NextRepeatAt: scIf(rule.Repeat == alertRepeatBackoff, now.Add(15*time.Minute), time.Time{}), EventID: evID, ViolatedRatio: scClonePtr(curRatio)})
		} else if recovered && isFiring {
			dur := scIf(state.FiringSince.IsZero(), int64(0), int64(now.Sub(state.FiringSince).Seconds()))
			if rule.NotifyRecover && (state.FiringDelivered || len(state.Delivered) > 0) {
				newID := sfNewRuleEventID(now)
				recoveryEvents = append(recoveryEvents, mkEv(newID, curRatio, value, dur, nil, false, false))
				save(RuleAlertState{State: ruleStateOK, FiringSince: state.FiringSince, LastNotifiedAt: state.LastNotifiedAt, EventID: newID, ViolatedRatio: scClonePtr(curRatio), RecoveryValue: scPtr(value), RecoveryDurationSec: scPtr(dur)})
			} else {
				delete(s.alertStates, key)
				changed = true
			}
			delete(s.ruleSamples, key)
		}
	}
	return alertEvents, recoveryEvents, changed
}
func (s *Store) sfEmitEventRule(key string, state RuleAlertState, now time.Time, fresh, canRetry bool, ev RuleAlertEvent, out *[]RuleAlertEvent) bool {
	if fresh {
		ev.EventID = sfNewRuleEventID(now)
		state.State, state.LastNotifiedAt, state.EventID, state.Delivered, state.RetryCount, state.NextRetryAt, state.FiringSince = ruleStateFiring, now, ev.EventID, nil, 0, time.Time{}, scIf(state.FiringSince.IsZero(), now, state.FiringSince)
	} else if canRetry && sfRetryDue(state, now) {
		ev.Delivered, ev.EventID, ev.Retry, state.NextRetryAt, state.LastNotifiedAt = cloneNotifyBoolMap(state.Delivered), state.EventID, true, time.Time{}, now
	} else {
		return false
	}
	*out = append(*out, ev)
	s.alertStates[key] = state
	return true
}
func (s *Store) collectExpiryEventsLocked(rule AlertRule, now time.Time) ([]RuleAlertEvent, bool) {
	return s.sfCollectExpiryLocked(rule, sfCompileScope(rule.Scope), nil, slices.Sorted(maps.Keys(s.nodes)), now)
}
func (s *Store) sfCollectExpiryLocked(rule AlertRule, scope sfCompiledScope, groupCache map[string][]sfGroupSel, nodeIDs []string, now time.Time) ([]RuleAlertEvent, bool) {
	var events []RuleAlertEvent
	changed, leadDays := false, scIf(len(rule.LeadDays) > 0, rule.LeadDays, []int{7, 3, 1})
	for _, nodeID := range nodeIDs {
		node, profile, key := s.nodes[nodeID], s.profiles[nodeID], ruleStateKey(nodeID, rule.ID)
		if profile == nil || !isAlertEnabled(profile) || !scope.matches(nodeID, profile, groupCache) || profile.ExpireAt <= 0 || profile.AutoRenew || alertCalendarDaysUntil(now, profile.ExpireAt) < 0 {
			changed = s.sfDropStateLocked(key, false) || changed
			continue
		}
		daysLeft := alertCalendarDaysUntil(now, profile.ExpireAt)
		state, hasState := s.alertStates[key]
		if len(state.SentLeadDays) > 0 && daysLeft > slices.Min(state.SentLeadDays) {
			state.SentLeadDays, state.NextRetryAt, state.RetryCount, state.Delivered = nil, time.Time{}, 0, nil
			s.alertStates[key], changed = state, true
		}
		matchedAny, hit := false, 0
		for _, day := range leadDays {
			if daysLeft <= day {
				matchedAny = true
				if !slices.Contains(state.SentLeadDays, day) && (hit == 0 || day < hit) {
					hit = day
				}
			}
		}
		for _, day := range leadDays {
			if hit > 0 && day >= hit && !slices.Contains(state.SentLeadDays, day) {
				state.SentLeadDays = append(state.SentLeadDays, day)
			}
		}
		ev := RuleAlertEvent{RuleID: rule.ID, NodeID: nodeID, Display: sfRuleNodeDisplay(profile, node.Stats, nodeID), Value: float64(daysLeft), Days: daysLeft, ExpireDate: time.Unix(profile.ExpireAt, 0).Local().Format("2006-01-02")}
		if hit > 0 || matchedAny {
			changed = s.sfEmitEventRule(key, state, now, hit > 0, matchedAny, ev, &events) || changed
		} else if hasState && (state.State == ruleStateFiring || !state.NextRetryAt.IsZero() || state.RetryCount > 0 || len(state.Delivered) > 0) {
			if len(state.SentLeadDays) == 0 {
				delete(s.alertStates, key)
			} else {
				state.State, state.FiringSince, state.NextRetryAt, state.RetryCount, state.Delivered, state.EventID = ruleStateOK, time.Time{}, time.Time{}, 0, nil, sfNewRuleEventID(now)
				s.alertStates[key] = state
			}
			changed = true
		}
	}
	return events, changed
}
func alertCalendarDaysUntil(now time.Time, expireAt int64) int {
	exp := time.Unix(expireAt, 0).In(now.Location())
	return int(time.Date(exp.Year(), exp.Month(), exp.Day(), 0, 0, 0, 0, time.UTC).Sub(time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)) / (24 * time.Hour))
}
func (s *Store) sfCollectTrafficQuotaLocked(rule AlertRule, scope sfCompiledScope, groupCache map[string][]sfGroupSel, nodeIDs []string, now time.Time) ([]RuleAlertEvent, bool) {
	var events []RuleAlertEvent
	changed, startPct := false, scIf(rule.Threshold > 0, rule.Threshold, 80.0)
	for _, nodeID := range nodeIDs {
		node, profile, key := s.nodes[nodeID], s.profiles[nodeID], ruleStateKey(nodeID, rule.ID)
		if profile == nil || profile.TrafficLimitBytes == 0 || profile.TrafficCounter == nil || !isAlertEnabled(profile) || !scope.matches(nodeID, profile, groupCache) {
			changed = s.sfDropStateLocked(key, false) || changed
			continue
		}
		if trafficCounterNeedsCycleReset(profile, now) {
			c, _ := s.reconcileTrafficCounterCycleLocked(nodeID, profile, now)
			changed = changed || c
		}
		state, used := s.alertStates[key], trafficUsedBytes(profile)
		pct := float64(used) / float64(profile.TrafficLimitBytes) * 100
		step := scIf(pct < startPct, 0.0, min(100.0, startPct+math.Floor((pct-startPct)/5)*5))
		if step <= 0 {
			changed = s.sfDropStateLocked(key, false) || changed
			continue
		}
		fresh := step > state.LastStepPct
		if step != state.LastStepPct {
			state.LastStepPct = step
			if !fresh {
				s.alertStates[key], changed = state, true
			}
		}
		ev := RuleAlertEvent{RuleID: rule.ID, NodeID: nodeID, Display: sfRuleNodeDisplay(profile, node.Stats, nodeID), Value: pct, UsedBytes: used, QuotaBytes: profile.TrafficLimitBytes}
		changed = s.sfEmitEventRule(key, state, now, fresh, state.LastStepPct > 0, ev, &events) || changed
	}
	return events, changed
}
func trafficCounterNeedsCycleReset(profile *NodeProfile, now time.Time) bool {
	if profile == nil || profile.TrafficCounter == nil || profile.TrafficCounter.CycleStart <= 0 {
		return false
	}
	start, next := trafficCycleWindowFor(now, profile.TrafficResetDay)
	return profile.TrafficCounter.CycleStart < start.Unix() || profile.TrafficCounter.CycleStart >= next.Unix()
}
func (s *Store) sfSyncTrafficCycleLocked(nodeID string, c *TrafficCounter, start, next time.Time) (reset, clamped bool) {
	if c.CycleStart <= 0 || c.CycleStart < start.Unix() || c.CycleStart >= next.Unix() {
		c.CycleStart, c.AccSent, c.AccRecv = start.Unix(), 0, 0
		for _, r := range s.settings.AlertRules {
			if r.Metric == alertMetricTrafficQuota {
				delete(s.alertStates, ruleStateKey(nodeID, r.ID))
			}
		}
		return true, false
	}
	if c.CycleStart > start.Unix() {
		c.CycleStart = start.Unix()
		return false, true
	}
	return false, false
}
func (s *Store) reconcileTrafficCounterCycleLocked(nodeID string, profile *NodeProfile, now time.Time) (bool, bool) {
	if profile == nil || profile.TrafficCounter == nil {
		return false, false
	}
	start, next := trafficCycleWindowFor(scIf(now.IsZero(), time.Now(), now), profile.TrafficResetDay)
	reset, clamped := s.sfSyncTrafficCycleLocked(nodeID, profile.TrafficCounter, start, next)
	if node, ok := s.nodes[nodeID]; reset && ok && (node.Stats.Network.BytesSent > 0 || node.Stats.Network.BytesRecv > 0) {
		profile.TrafficCounter.LastSent, profile.TrafficCounter.LastRecv = node.Stats.Network.BytesSent, node.Stats.Network.BytesRecv
	}
	return reset || clamped, reset || clamped
}
func trafficUsedBytes(profile *NodeProfile) uint64 {
	if profile == nil || profile.TrafficCounter == nil {
		return 0
	}
	c := profile.TrafficCounter
	switch normalizeTrafficLimitType(profile.TrafficLimitType) {
	case "up":
		return c.AccSent
	case "down":
		return c.AccRecv
	case "max":
		return max(c.AccSent, c.AccRecv)
	default:
		return addUint64Saturating(c.AccSent, c.AccRecv)
	}
}
func effectiveTrafficView(profile *NodeProfile, now time.Time) (uint64, int64) {
	if profile == nil {
		return 0, 0
	}
	now = scIf(now.IsZero(), time.Now(), now)
	start, _ := trafficCycleWindowFor(now, profile.TrafficResetDay)
	if trafficCounterNeedsCycleReset(profile, now) {
		return 0, start.Unix()
	}
	return trafficUsedBytes(profile), scIf(profile.TrafficLimitBytes > 0 || (profile.TrafficCounter != nil && profile.TrafficCounter.CycleStart > 0), start.Unix(), int64(0))
}
func normalizeTrafficLimitType(raw string) string {
	return scIf(slices.Contains([]string{"up", "down", "max"}, strings.TrimSpace(raw)), strings.TrimSpace(raw), "sum")
}
func (s *Store) clearNodeRuleStatesLocked(nodeID string) {
	deleteRuleAlertStatesForNode(s.alertStates, nodeID)
	maps.DeleteFunc(s.ruleSamples, func(k string, _ []ruleSample) bool {
		nID, _, ok := parseRuleStateKey(k)
		return ok && nID == nodeID
	})
}
func (s *Store) clearRuleSamplesLocked() {
	s.ruleSamples = make(map[string][]ruleSample)
	s.pruneStaleAlertStatesLocked()
}
func (s *Store) pruneStaleAlertStatesLocked() {
	enabled := make(map[string]AlertRule, len(s.settings.AlertRules))
	for _, r := range s.settings.AlertRules {
		if r.Enabled {
			enabled[r.ID] = r
		}
	}
	for key, st := range s.alertStates {
		nID, rID, ok := parseRuleStateKey(key)
		_, nOK := s.nodes[nID]
		rule, rOK := enabled[rID]
		profile := s.profiles[nID]
		if !ok || !nOK || !rOK || rule.Metric == alertMetricOffline || !isAlertEnabled(profile) || !ruleScopeMatches(rule.Scope, nID, profile) ||
			(len(st.SentLeadDays) > 0 && rule.Metric != alertMetricExpiry) || (st.LastStepPct > 0 && rule.Metric != alertMetricTrafficQuota) {
			delete(s.alertStates, key)
		} else if rule.Repeat != alertRepeatBackoff && !st.NextRepeatAt.IsZero() {
			st.NextRepeatAt = time.Time{}
			s.alertStates[key] = st
		}
	}
	offlineRule, offlineOK := enabled[offlineAlertRuleID]
	if !offlineOK || s.settings.AlertOfflineSec <= 0 {
		clear(s.alerted)
		return
	}
	maps.DeleteFunc(s.alerted, func(id string, _ AlertedState) bool {
		_, ok := s.nodes[id]
		return !ok || !isAlertEnabled(s.profiles[id]) || !ruleScopeMatches(offlineRule.Scope, id, s.profiles[id])
	})
}
func sfRuleNodeDisplay(profile *NodeProfile, stats metrics.NodeStats, nodeID string) string {
	alias := ""
	if profile != nil {
		alias = profile.Alias
	}
	return scDefaultedTrim(sfFirstNonEmpty(alias, stats.NodeName, stats.Hostname), nodeID)
}
func deleteRuleAlertStatesForNode(states map[string]RuleAlertState, nodeID string) {
	maps.DeleteFunc(states, func(k string, _ RuleAlertState) bool {
		nID, _, ok := parseRuleStateKey(k)
		return ok && nID == nodeID
	})
}
func (s *Store) applyTrafficCounterLocked(nodeID string, profile *NodeProfile, stats metrics.NodeStats, prevUptimeSec uint64, now time.Time) (changed, cycleReset bool) {
	if profile == nil {
		return false, false
	}
	sent, recv := stats.Network.BytesSent, stats.Network.BytesRecv
	start, next := trafficCycleWindowFor(now, normalizeTrafficResetDay(profile.TrafficResetDay))
	c := profile.TrafficCounter
	if c == nil {
		profile.TrafficCounter = &TrafficCounter{CycleStart: start.Unix(), LastSent: sent, LastRecv: recv}
		return true, true
	}
	reset, clamped := s.sfSyncTrafficCycleLocked(nodeID, c, start, next)
	changed, cycleReset = reset || clamped, reset || clamped
	if sent == 0 && recv == 0 && (c.LastSent > 0 || c.LastRecv > 0) {
		return changed, cycleReset
	}
	if reset {
		c.LastSent, c.LastRecv = sent, recv
	}
	rebooted := prevUptimeSec == 0 || (stats.UptimeSec > 0 && stats.UptimeSec < prevUptimeSec)
	inc := func(cur, last uint64) uint64 { return scIf(cur >= last, cur-last, scIf(rebooted, cur, uint64(0))) }
	if incS, incR := inc(sent, c.LastSent), inc(recv, c.LastRecv); incS > 0 || incR > 0 || sent != c.LastSent || recv != c.LastRecv {
		c.AccSent, c.AccRecv, c.LastSent, c.LastRecv, changed = addUint64Saturating(c.AccSent, incS), addUint64Saturating(c.AccRecv, incR), sent, recv, true
	}
	return changed, cycleReset
}
func sfMonthAnchor(y int, m time.Month, resetDay int, loc *time.Location) time.Time {
	t := time.Date(y, m, 1, 0, 0, 0, 0, loc)
	return time.Date(t.Year(), t.Month(), min(resetDay, daysInMonth(t.Year(), t.Month())), 0, 0, 0, 0, loc)
}
func trafficCycleWindowFor(t time.Time, resetDay int) (time.Time, time.Time) {
	resetDay = normalizeTrafficResetDay(resetDay)
	start := trafficCycleStartFor(t, resetDay)
	return start, sfMonthAnchor(start.Year(), start.Month()+1, resetDay, start.Location())
}
func trafficCycleStartFor(t time.Time, resetDay int) time.Time {
	resetDay, local := normalizeTrafficResetDay(resetDay), t.Local()
	if cand := sfMonthAnchor(local.Year(), local.Month(), resetDay, local.Location()); !cand.After(local) {
		return cand
	}
	return sfMonthAnchor(local.Year(), local.Month()-1, resetDay, local.Location())
}
func deliverRuleBatches(store *Store, batches []RuleNoticeBatch) {
	needsPersist := false
	for _, batch := range batches {
		var results map[string]bool
		if len(batch.Channels) == 0 {
			if fresh := len(slices.DeleteFunc(slices.Clone(batch.Events), func(ev RuleAlertEvent) bool { return ev.Retry })); fresh > 0 {
				log.Printf("告警未发送：规则「%s」没有可用的通知渠道（%d 条事件）", sfRuleDisplayName(batch.Rule), fresh)
			}
		} else {
			results = dispatchNotifyChannels(batch.Channels, func(chID string) (string, bool) {
				if owed := slices.DeleteFunc(slices.Clone(batch.Events), func(ev RuleAlertEvent) bool { return ev.Delivered[chID] }); len(owed) > 0 {
					return buildRuleNoticeMessage(batch, owed), true
				}
				return "", false
			}, func(chID string, err error) {
				log.Printf("规则告警发送失败（规则 %s，渠道 %s）: %v", batch.Rule.ID, chID, err)
			})
		}
		needsPersist = store.sfRecordRuleDelivery(batch, results) || needsPersist
	}
	if needsPersist {
		store.persistLogged()
	}
}
func (s *Store) RecordRuleDelivery(batch RuleNoticeBatch, results map[string]bool) {
	if s.sfRecordRuleDelivery(batch, results) {
		s.persistLogged()
	}
}
func (s *Store) sfRecordRuleDelivery(batch RuleNoticeBatch, results map[string]bool) (needsPersist bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for _, ev := range batch.Events {
		key := ruleStateKey(ev.NodeID, ev.RuleID)
		st, ok := s.alertStates[key]
		if !ok || st.EventID != ev.EventID {
			continue
		}
		if len(batch.Channels) == 0 && len(results) == 0 {
			if batch.Kind == ruleNoticeRecovery {
				delete(s.alertStates, key)
				needsPersist = true
			} else if st.RetryCount != 0 || !st.NextRetryAt.IsZero() {
				st.RetryCount, st.NextRetryAt = 0, time.Time{}
				s.alertStates[key] = st
				needsPersist = true
			}
			continue
		}
		allOK := len(results) > 0
		for chID, sent := range results {
			if sent {
				if st.Delivered == nil {
					st.Delivered = make(map[string]bool)
				}
				st.Delivered[chID] = true
				if batch.Kind == ruleNoticeAlert {
					st.FiringDelivered = true
				}
			}
			allOK = allOK && st.Delivered[chID]
		}
		if allOK && batch.Kind == ruleNoticeRecovery {
			delete(s.alertStates, key)
		} else {
			if allOK {
				st.RetryCount, st.NextRetryAt, st.Delivered = 0, time.Time{}, scIf(batch.Rule.Metric == alertMetricExpiry || batch.Rule.Metric == alertMetricTrafficQuota, nil, st.Delivered)
			} else {
				st.RetryCount++
				st.NextRetryAt = now.Add(alertRetryBackoff(st.RetryCount))
			}
			s.alertStates[key] = st
		}
		needsPersist = true
	}
	return needsPersist
}
func logRuleNoticeEvents(batches []RuleNoticeBatch) {
	for _, b := range batches {
		for _, ev := range b.Events {
			if !ev.Retry {
				reportLogger.Printf("[%s] 规则告警（%s/%s）：%s（node=%s）", b.SiteTitle, string(b.Kind), sfRuleDisplayName(b.Rule), formatAlertValue(ev.Display, "未命名节点"), formatAlertValue(ev.NodeID, "unknown"))
			}
		}
	}
}
func buildRuleNoticeMessage(batch RuleNoticeBatch, events []RuleAlertEvent) string {
	siteTitle, rule, ruleTitle := normalizeSiteTitle(batch.SiteTitle), batch.Rule, sfRuleDisplayName(batch.Rule)
	disp := func(ev RuleAlertEvent) string { return formatAlertValue(ev.Display, "未命名节点") }
	fmtRatio := func(r float64) string {
		return strconv.FormatFloat(math.Round(max(0.0, min(1.0, r))*100), 'f', 0, 64) + "%"
	}
	batchMsg := func(singleLines []string, multiHeader string, bullet func(RuleAlertEvent) string) string {
		if len(events) == 1 {
			return strings.Join(singleLines, "\n")
		}
		lines := append(make([]string, 0, len(events)+1), multiHeader)
		for _, ev := range events {
			lines = append(lines, "• "+bullet(ev))
		}
		return strings.Join(lines, "\n")
	}
	switch rule.Metric {
	case alertMetricExpiry:
		return batchMsg(
			[]string{fmt.Sprintf("【%s】⏳ 到期提醒 · %s", siteTitle, disp(events[0])), fmt.Sprintf("剩余时间：%d 天（%s 到期）", events[0].Days, events[0].ExpireDate)},
			fmt.Sprintf("【%s】⏳ 节点到期提醒（%d 台）", siteTitle, len(events)),
			func(ev RuleAlertEvent) string {
				return fmt.Sprintf("%s · 剩余 %d 天（%s 到期）", disp(ev), ev.Days, ev.ExpireDate)
			},
		)
	case alertMetricTrafficQuota:
		ft := func(ev RuleAlertEvent) string {
			return fmt.Sprintf("%.1f%%（%s / %s）", ev.Value, formatTrafficBytes(ev.UsedBytes), formatTrafficBytes(ev.QuotaBytes))
		}
		return batchMsg(
			[]string{fmt.Sprintf("【%s】📶 流量提醒 · %s", siteTitle, disp(events[0])), "本月已用：" + ft(events[0])},
			fmt.Sprintf("【%s】📶 节点流量提醒（%d 台）", siteTitle, len(events)),
			func(ev RuleAlertEvent) string { return fmt.Sprintf("%s · 本月已用 %s", disp(ev), ft(ev)) },
		)
	}
	fmtVal := func(v float64) string {
		if rule.Metric == "net_in" || rule.Metric == "net_out" {
			return strconv.FormatFloat(v*8/1e6, 'f', 1, 64) + " Mbps"
		}
		prec := scIf(slices.Contains([]string{"load1", "load5", "load15"}, rule.Metric), 2, scIf(rule.Metric == "tcp_conn" || rule.Metric == "process_count", 0, 1))
		return strconv.FormatFloat(v, 'f', prec, 64) + alertRuleMetricTable[rule.Metric].unit
	}
	prefix := fmt.Sprintf("【%s】%s · %s", siteTitle, scIf(batch.Kind == ruleNoticeRecovery, "✅ 告警恢复", "⚠️ 告警触发"), ruleTitle)
	detail := func(ev RuleAlertEvent) string {
		if batch.Kind == ruleNoticeRecovery {
			if ev.RecoverySnapshotMissing {
				return "恢复时数值未知，持续时长未知"
			}
			rt := ""
			if rule.DurationSec > 0 && ev.ViolatedRatio != nil {
				rt = fmt.Sprintf("（近 %s内 %s 时间越限）", formatAlertDuration(rule.DurationSec), fmtRatio(*ev.ViolatedRatio))
			}
			return fmt.Sprintf("当前 %s，持续 %s%s", fmtVal(ev.Value), formatAlertDuration(ev.DurationSec), rt)
		}
		op, thresh, valText := scIf(rule.Op == alertOpLT, "<", ">"), fmtVal(rule.Threshold), scIf(ev.ValueUnknown, "当前值未知", "当前 "+fmtVal(ev.Value))
		if rule.DurationSec <= 0 {
			return fmt.Sprintf("%s（阈值 %s%s）", valText, op, thresh)
		}
		if ev.ViolatedRatio == nil {
			return fmt.Sprintf("近 %s内超过 %s 时间 %s%s（%s）", formatAlertDuration(rule.DurationSec), fmtRatio(rule.Ratio), op, thresh, valText)
		}
		return fmt.Sprintf("近 %s内 %s 时间 %s%s（%s）", formatAlertDuration(rule.DurationSec), fmtRatio(*ev.ViolatedRatio), op, thresh, valText)
	}
	return batchMsg([]string{prefix, "节点：" + disp(events[0]), "详情：" + detail(events[0])}, fmt.Sprintf("%s（%d 台）", prefix, len(events)), func(ev RuleAlertEvent) string { return disp(ev) + " · " + detail(ev) })
}
func formatTrafficBytes(value uint64) string {
	for _, u := range []struct {
		base uint64
		unit string
		prec int
	}{{1e18, " EB", 1}, {1e15, " PB", 1}, {1e12, " TB", 1}, {1e9, " GB", 0}, {1e6, " MB", 0}, {1e3, " KB", 0}} {
		if value >= u.base {
			return strconv.FormatFloat(float64(value)/float64(u.base), 'f', u.prec, 64) + u.unit
		}
	}
	return strconv.FormatUint(value, 10) + " B"
}

type AlertRulePreviewItem struct {
	NodeID string  `json:"node_id"`
	Name   string  `json:"name"`
	Value  float64 `json:"value"`
	State  string  `json:"state"`
}

func (s *Store) PreviewAlertRule(rule AlertRule, now time.Time) ([]AlertRulePreviewItem, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	norm, err := normalizeAlertRule(rule, s.settings.AlertOfflineSec)
	if err != nil {
		return nil, err
	}
	scope, offlineThr, nodeIDs := sfCompileScope(norm.Scope), s.offlineAlertThreshold(), slices.Sorted(maps.Keys(s.nodes))
	items := make([]AlertRulePreviewItem, 0, len(nodeIDs))
	for _, nodeID := range nodeIDs {
		node, profile := s.nodes[nodeID], s.profiles[nodeID]
		if !isAlertEnabled(profile) || !scope.matches(nodeID, profile, nil) {
			continue
		}
		item := AlertRulePreviewItem{NodeID: nodeID, Name: sfRuleNodeDisplay(profile, node.Stats, nodeID), State: rulePreviewUnknown}
		switch {
		case norm.Metric == alertMetricOffline && !node.LastSeen.IsZero():
			item.Value = max(0.0, now.Sub(node.LastSeen).Seconds())
			item.State = scIf(item.Value >= offlineThr.Seconds(), rulePreviewFail, rulePreviewPass)
		case norm.Metric == alertMetricExpiry && profile != nil && profile.ExpireAt > 0 && !profile.AutoRenew:
			d, lead := alertCalendarDaysUntil(now, profile.ExpireAt), scIf(len(norm.LeadDays) > 0, norm.LeadDays, []int{7, 3, 1})
			item.Value, item.State = float64(d), scIf(d >= 0 && slices.ContainsFunc(lead, func(x int) bool { return d <= x }), rulePreviewFail, rulePreviewPass)
		case norm.Metric == alertMetricTrafficQuota && profile != nil && profile.TrafficLimitBytes > 0 && profile.TrafficCounter != nil:
			item.Value = float64(scIf(trafficCounterNeedsCycleReset(profile, now), uint64(0), trafficUsedBytes(profile))) / float64(profile.TrafficLimitBytes) * 100
			item.State = scIf(item.Value >= scIf(norm.Threshold > 0, norm.Threshold, 80.0), rulePreviewFail, rulePreviewPass)
		case norm.Metric != alertMetricOffline && norm.Metric != alertMetricExpiry && norm.Metric != alertMetricTrafficQuota:
			if val, known := sfAlertMetricValue(norm.Metric, norm.ProbeName, node.Stats); known && now.Sub(node.LastSeen) < offlineThr {
				item.Value, item.State = val, scIf(sfAlertViolated(norm, val), rulePreviewFail, rulePreviewPass)
			}
		}
		items = append(items, item)
	}
	return items, nil
}
func (t *tickRunner) expiryScanDue(now time.Time) bool {
	if last := t.lastExpiryScan; last.IsZero() {
		return true
	} else {
		return (last.Year() != now.Year() || last.YearDay() != now.YearDay() || last.Location() != now.Location()) && !now.Before(time.Date(now.Year(), now.Month(), now.Day(), 9, 0, 0, 0, now.Location()))
	}
}
func (t *tickRunner) trafficEvalDue(now time.Time) bool {
	return t.lastTrafficEval.IsZero() || now.Sub(t.lastTrafficEval) >= time.Minute
}
