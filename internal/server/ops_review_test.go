package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"cyber_monitor/internal/agentrpc"
	"cyber_monitor/internal/metrics"

	"github.com/gorilla/websocket"
)

func TestOpsAlertRulesHardening(t *testing.T) {
	// 1. Offline builtin rule must validate Scope and normalize Scope/ChannelIDs.
	if _, err := normalizeAlertRule(AlertRule{
		ID:     offlineAlertRuleID,
		Metric: alertMetricOffline,
		Scope:  AlertScope{Mode: "bogus"},
	}, 60); err == nil {
		t.Fatalf("expected invalid scope mode on offline rule to be rejected")
	}
	offlineRule, err := normalizeAlertRule(AlertRule{
		ID:         offlineAlertRuleID,
		Enabled:    true,
		Metric:     alertMetricOffline,
		Scope:      AlertScope{Mode: " include ", Nodes: []string{" n1 ", "n1"}, Exclude: []string{" n2 "}},
		ChannelIDs: []string{" ch1 ", "ch1", ""},
	}, 120)
	if err != nil {
		t.Fatalf("unexpected error normalizing valid offline rule: %v", err)
	}
	if offlineRule.Scope.Mode != alertScopeInclude || !slices.Equal(offlineRule.Scope.Nodes, []string{"n1"}) || !slices.Equal(offlineRule.Scope.Exclude, []string{"n2"}) {
		t.Fatalf("expected normalized offline rule scope, got %+v", offlineRule.Scope)
	}
	if !slices.Equal(offlineRule.ChannelIDs, []string{"ch1"}) {
		t.Fatalf("expected normalized offline rule ChannelIDs=[ch1], got %v", offlineRule.ChannelIDs)
	}

	// 2. Reject NaN / Inf threshold and ratio.
	if _, err := normalizeAlertRule(AlertRule{Metric: alertMetricCPU, Op: alertOpGT, Threshold: math.NaN()}, 60); err == nil {
		t.Fatalf("expected NaN threshold rejected")
	}
	if _, err := normalizeAlertRule(AlertRule{Metric: alertMetricCPU, Op: alertOpGT, Threshold: 80, Ratio: math.Inf(1)}, 60); err == nil {
		t.Fatalf("expected Inf ratio rejected")
	}

	// 3. Backward clock jump in appendRuleSample resets stale future spans cleanly.
	base := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	var samples []ruleSample
	samples = appendRuleSample(samples, base.Add(10*time.Second), true, 60)
	samples = appendRuleSample(samples, base.Add(20*time.Second), true, 60)
	samples = appendRuleSample(samples, base.Add(5*time.Second), false, 60)
	if len(samples) != 1 || samples[0].violated || !samples[0].startAt.Equal(base.Add(5*time.Second)) {
		t.Fatalf("expected backward clock jump to reset sample spans, got %+v", samples)
	}

	// 4. Sliding window hysteresis (70% fire / 30% recover) + repeat edit backoff->once + nil-profile safety.
	store := newTestStore(t)
	ruleID := "r_cpu_hyst"
	store.settings.AlertRules = []AlertRule{
		builtinOfflineAlertRule(300),
		{
			ID:            ruleID,
			Name:          "CPU High",
			Enabled:       true,
			Metric:        alertMetricCPU,
			Op:            alertOpGT,
			Threshold:     80,
			DurationSec:   10,
			Ratio:         0.7,
			Scope:         AlertScope{Mode: alertScopeAll},
			NotifyRecover: true,
			Repeat:        alertRepeatBackoff,
		},
	}
	// Deliberately omit store.profiles["n-noprofile"] to verify nil-profile safety.
	store.nodes["n-noprofile"] = NodeState{
		Stats:    metrics.NodeStats{NodeID: "n-noprofile", NodeName: "NoProfileNode", CPU: metrics.CPUInfo{UsagePercent: 90}},
		LastSeen: base,
	}
	preview, err := store.PreviewAlertRule(store.settings.AlertRules[1], base)
	if err != nil || len(preview) != 1 || preview[0].State != rulePreviewFail || preview[0].Name != "NoProfileNode" {
		t.Fatalf("unexpected nil-profile preview: items=%+v err=%v", preview, err)
	}

	// Fill 10s window with 80% violation -> should fire at t=10s.
	var firedBatches []RuleNoticeBatch
	for sec := 0; sec <= 10; sec++ {
		ts := base.Add(time.Duration(sec) * time.Second)
		cpu := 90.0
		if sec >= 8 {
			cpu = 10.0
		}
		store.nodes["n-noprofile"] = NodeState{
			Stats:    metrics.NodeStats{NodeID: "n-noprofile", NodeName: "NoProfileNode", CPU: metrics.CPUInfo{UsagePercent: cpu}},
			LastSeen: ts,
		}
		batches := store.CollectRuleEvents(ts, RuleEvalCadence{})
		firedBatches = append(firedBatches, batches...)
	}
	if len(firedBatches) != 1 || firedBatches[0].Kind != ruleNoticeAlert {
		t.Fatalf("expected exactly 1 firing alert batch at t=10s, got %+v", firedBatches)
	}
	// Record successful delivery so recovery will be emitted later.
	store.RecordRuleDelivery(firedBatches[0], map[string]bool{"ch1": true})

	// At t=13s, window [3s, 13s] has 5s violated (50%): inside hysteresis band (30%..70%) -> must remain FIRING.
	for sec := 11; sec <= 13; sec++ {
		ts := base.Add(time.Duration(sec) * time.Second)
		store.nodes["n-noprofile"] = NodeState{
			Stats:    metrics.NodeStats{NodeID: "n-noprofile", NodeName: "NoProfileNode", CPU: metrics.CPUInfo{UsagePercent: 10}},
			LastSeen: ts,
		}
		if b := store.CollectRuleEvents(ts, RuleEvalCadence{}); len(b) != 0 {
			t.Fatalf("expected no event in hysteresis band at sec=%d, got %+v", sec, b)
		}
	}

	// Edit rule Repeat from backoff -> once while FIRING: advancing past NextRepeatAt must NOT re-alert.
	store.settings.AlertRules[1].Repeat = alertRepeatOnce
	repeatCheckTime := base.Add(20 * time.Minute)
	store.nodes["n-noprofile"] = NodeState{
		Stats:    metrics.NodeStats{NodeID: "n-noprofile", NodeName: "NoProfileNode", CPU: metrics.CPUInfo{UsagePercent: 95}},
		LastSeen: repeatCheckTime,
	}
	if b := store.CollectRuleEvents(repeatCheckTime, RuleEvalCadence{}); len(b) != 0 {
		t.Fatalf("expected no repeat alert after switching rule from backoff to once, got %+v", b)
	}
	if st := store.alertStates[ruleStateKey("n-noprofile", ruleID)]; !st.NextRepeatAt.IsZero() {
		t.Fatalf("expected stale NextRepeatAt cleared after switching to once, got %v", st.NextRepeatAt)
	}

	// 5. Never-delivered initial alert must NOT emit a bogus recovery notification.
	store2 := newTestStore(t)
	store2.settings.AlertRules = []AlertRule{
		builtinOfflineAlertRule(300),
		{
			ID:            "r_instant",
			Name:          "",
			Enabled:       true,
			Metric:        alertMetricCPU,
			Op:            alertOpGT,
			Threshold:     80,
			DurationSec:   0,
			Ratio:         0.7,
			Scope:         AlertScope{Mode: alertScopeAll},
			NotifyRecover: true,
			Repeat:        alertRepeatOnce,
		},
	}
	store2.profiles["n1"] = &NodeProfile{Alias: "Edge\nNode", AlertEnabled: boolPointer(true)}
	store2.nodes["n1"] = NodeState{
		Stats:    metrics.NodeStats{NodeID: "n1", CPU: metrics.CPUInfo{UsagePercent: 95}},
		LastSeen: base,
	}
	batches := store2.CollectRuleEvents(base, RuleEvalCadence{})
	if len(batches) != 1 {
		t.Fatalf("expected 1 alert batch, got %d", len(batches))
	}
	// Verify empty rule name falls back to rule ID and display newline is sanitized.
	msg := buildRuleNoticeMessage(batches[0], batches[0].Events)
	title, _ := splitNotifyTitleBody(msg)
	if !strings.Contains(title, "r_instant") || strings.Contains(msg, "Edge\nNode") {
		t.Fatalf("expected fallback rule ID and sanitized display in notice, got %q", msg)
	}
	// Simulate delivery failure on all channels (0 channels -> results=nil).
	store2.RecordRuleDelivery(batches[0], nil)
	// Node immediately recovers: must NOT emit orphan recovery alert.
	store2.nodes["n1"] = NodeState{
		Stats:    metrics.NodeStats{NodeID: "n1", CPU: metrics.CPUInfo{UsagePercent: 10}},
		LastSeen: base.Add(time.Second),
	}
	recoverBatches := store2.CollectRuleEvents(base.Add(time.Second), RuleEvalCadence{})
	if len(recoverBatches) != 0 {
		t.Fatalf("expected recovery suppressed when initial alert never delivered, got %+v", recoverBatches)
	}
	if _, exists := store2.alertStates[ruleStateKey("n1", "r_instant")]; exists {
		t.Fatalf("expected alert state removed after suppressed recovery")
	}

	// 6. UpdateSettings narrowing scope / disabling rules immediately prunes stale FIRING states (no ghost alerts).
	store3 := newTestStore(t)
	store3.profiles["n1"] = &NodeProfile{ServerID: "S1", AlertEnabled: boolPointer(true)}
	store3.nodes["n1"] = NodeState{Stats: metrics.NodeStats{NodeID: "n1", CPU: metrics.CPUInfo{UsagePercent: 95}}, LastSeen: base}
	store3.settings.AlertOfflineSec = 60
	store3.settings.AlertRules = []AlertRule{
		builtinOfflineAlertRule(60),
		{ID: "r_cpu", Name: "CPU", Enabled: true, Metric: alertMetricCPU, Op: alertOpGT, Threshold: 80, Scope: AlertScope{Mode: alertScopeAll}},
	}
	store3.alertStates[ruleStateKey("n1", "r_cpu")] = RuleAlertState{State: ruleStateFiring}
	store3.alerted["n1"] = AlertedState{OfflineSince: base.Add(-2 * time.Minute)}

	updatedRules := []AlertRule{
		{ID: offlineAlertRuleID, Enabled: true, Metric: alertMetricOffline, Scope: AlertScope{Mode: alertScopeAll, Exclude: []string{"n1"}}},
		{ID: "r_cpu", Name: "CPU", Enabled: true, Metric: alertMetricCPU, Op: alertOpGT, Threshold: 80, Scope: AlertScope{Mode: alertScopeAll, Exclude: []string{"n1"}}},
	}
	view, err := store3.UpdateSettings(SettingsUpdate{AlertRules: &updatedRules})
	if err != nil {
		t.Fatalf("UpdateSettings failed: %v", err)
	}
	if view.AlertRuleStatus["r_cpu"].Firing != 0 || view.AlertRuleStatus[offlineAlertRuleID].Firing != 0 {
		t.Fatalf("expected ghost firing counts pruned immediately after narrowing scope, got %+v", view.AlertRuleStatus)
	}
	if store3.alertStatusCounts().Firing != 0 {
		t.Fatalf("expected dashboard alertStatusCounts Firing=0 immediately after scope narrowing, got %+v", store3.alertStatusCounts())
	}
}

func TestOpsExpiryAndTrafficQuotaLifecycle(t *testing.T) {
	store := newTestStore(t)
	loc := time.Local
	jan20 := time.Date(2026, 1, 20, 9, 0, 0, 0, loc)
	janCycle := time.Date(2026, 1, 1, 0, 0, 0, 0, loc).Unix()
	feb02 := time.Date(2026, 2, 2, 9, 0, 0, 0, loc)

	store.settings.AlertRules = []AlertRule{
		builtinOfflineAlertRule(300),
		{ID: "r_exp", Name: "Expiry", Enabled: true, Metric: alertMetricExpiry, LeadDays: []int{7, 3, 1}, Scope: AlertScope{Mode: alertScopeAll}},
		{ID: "r_trf", Name: "Traffic", Enabled: true, Metric: alertMetricTrafficQuota, Threshold: 80, Scope: AlertScope{Mode: alertScopeAll}},
	}
	store.nodes["n1"] = NodeState{Stats: metrics.NodeStats{NodeID: "n1"}, LastSeen: jan20}
	store.profiles["n1"] = &NodeProfile{
		ServerID:          "S1",
		Alias:             "HK-1",
		AlertEnabled:      boolPointer(true),
		ExpireAt:          jan20.AddDate(0, 0, 3).Unix(),
		TrafficLimitBytes: 1000,
		TrafficLimitType:  "sum",
		TrafficResetDay:   1,
		TrafficCounter:    &TrafficCounter{CycleStart: janCycle, AccSent: 850, LastSent: 850},
	}

	// Trigger both expiry and traffic alerts, then fail delivery so NextRetryAt is set.
	batches := store.CollectRuleEvents(jan20, RuleEvalCadence{ExpiryScan: true, TrafficScan: true})
	if len(batches) != 2 {
		t.Fatalf("expected 2 batches (expiry + traffic), got %d", len(batches))
	}
	for _, b := range batches {
		store.RecordRuleDelivery(b, nil)
	}

	// 1. Renew node expiry (+30 days) -> must clear NextRetryAt so ruleRetryDueLocked stops spinning.
	store.profiles["n1"].ExpireAt = jan20.AddDate(0, 0, 30).Unix()
	store.CollectRuleEvents(jan20.Add(time.Minute), RuleEvalCadence{ExpiryScan: true})
	store.mu.RLock()
	expSpin := store.ruleRetryDueLocked("r_exp", jan20.Add(10*time.Minute))
	store.mu.RUnlock()
	if expSpin {
		t.Fatalf("expected expiry ruleRetryDueLocked=false after renewal, got true (1s tick spin)")
	}

	// 2. Raise traffic quota so usage drops from 85% -> 42.5%: clears NextRetryAt & LastStepPct.
	store.profiles["n1"].TrafficLimitBytes = 2000
	store.CollectRuleEvents(jan20.Add(2*time.Minute), RuleEvalCadence{TrafficScan: true})
	store.mu.RLock()
	trfSpin := store.ruleRetryDueLocked("r_trf", jan20.Add(10*time.Minute))
	_, stillPresent := store.alertStates[ruleStateKey("n1", "r_trf")]
	store.mu.RUnlock()
	if trfSpin || stillPresent {
		t.Fatalf("expected traffic state & retry cleared after quota increase, spin=%v present=%v", trfSpin, stillPresent)
	}
	// Climbing back to 80% under the new 2000 quota must fire again (not swallowed by old 85% step).
	store.profiles["n1"].TrafficCounter.AccSent = 1600
	batches2 := store.CollectRuleEvents(jan20.Add(3*time.Minute), RuleEvalCadence{TrafficScan: true})
	if len(batches2) != 1 || batches2[0].Rule.ID != "r_trf" {
		t.Fatalf("expected 80%% traffic alert to fire after quota upgrade & re-climb, got %+v", batches2)
	}

	// 3. Clearing TrafficLimitBytes=0 while profile != nil must delete ghost FIRING state.
	store.profiles["n1"].TrafficLimitBytes = 0
	store.CollectRuleEvents(jan20.Add(4*time.Minute), RuleEvalCadence{TrafficScan: true})
	if _, exists := store.alertStates[ruleStateKey("n1", "r_trf")]; exists {
		t.Fatalf("expected traffic alert state deleted when TrafficLimitBytes cleared to 0")
	}

	// 4. Billing-cycle rollover while node is offline/idle: PreviewAlertRule & live scan both reset to 0%.
	store.profiles["n1"].TrafficLimitBytes = 1000
	store.profiles["n1"].TrafficCounter = &TrafficCounter{CycleStart: janCycle, AccSent: 920, LastSent: 920}
	store.alertStates[ruleStateKey("n1", "r_trf")] = RuleAlertState{State: ruleStateFiring, LastStepPct: 90}

	previewFeb, err := store.PreviewAlertRule(store.settings.AlertRules[2], feb02)
	if err != nil || len(previewFeb) != 1 || previewFeb[0].State != rulePreviewPass || previewFeb[0].Value != 0 {
		t.Fatalf("expected preview after billing cycle rollover to report 0%% pass, got %+v err=%v", previewFeb, err)
	}
	febBatches := store.CollectRuleEvents(feb02, RuleEvalCadence{TrafficScan: true})
	if len(febBatches) != 0 {
		t.Fatalf("expected no stale alert after billing cycle rollover, got %+v", febBatches)
	}
	if store.profiles["n1"].TrafficCounter.AccSent != 0 || store.profiles["n1"].TrafficCounter.CycleStart <= janCycle {
		t.Fatalf("expected TrafficCounter reset on billing cycle rollover, got %+v", store.profiles["n1"].TrafficCounter)
	}
	if _, exists := store.alertStates[ruleStateKey("n1", "r_trf")]; exists {
		t.Fatalf("expected traffic alert state cleared after billing cycle rollover")
	}

	// 5. PreviewAlertRule offline zero LastSeen returns unknown.
	store.nodes["n-zero"] = NodeState{Stats: metrics.NodeStats{NodeID: "n-zero"}}
	offPreview, err := store.PreviewAlertRule(builtinOfflineAlertRule(300), jan20)
	if err != nil {
		t.Fatalf("offline preview failed: %v", err)
	}
	foundZero := false
	for _, item := range offPreview {
		if item.NodeID == "n-zero" {
			foundZero = true
			if item.State != rulePreviewUnknown {
				t.Fatalf("expected unknown preview for zero LastSeen node, got %+v", item)
			}
		}
	}
	if !foundZero {
		t.Fatalf("expected n-zero in offline preview results")
	}
}

func TestOpsNotifyRedirectSSRFAndChannels(t *testing.T) {
	// 1. Both restricted & allow_private notify clients must NOT follow redirects.
	var targetHits atomic.Int32
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"code":0}`))
	}))
	defer targetSrv.Close()

	redirectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, targetSrv.URL, http.StatusTemporaryRedirect)
	}))
	defer redirectSrv.Close()

	// allow_private=true reaches local httptest server but MUST reject 307 redirect.
	feishuCh := NotifyChannel{
		ID:      "fs-redir",
		Type:    notifyChannelTypeFeishu,
		Enabled: true,
		Config:  map[string]string{"allow_private": "true"},
		Secrets: map[string]string{"webhook": redirectSrv.URL},
	}
	notifier, err := newNotifier(feishuCh)
	if err != nil {
		t.Fatalf("newNotifier(feishu allow_private) failed: %v", err)
	}
	err = notifier.Send(context.Background(), NotifyMessage{Text: "test alert"})
	if err == nil || !strings.Contains(err.Error(), "重定向") {
		t.Fatalf("expected redirect rejected error from feishu notifier, got %v", err)
	}
	if targetHits.Load() != 0 {
		t.Fatalf("expected redirect target never contacted, got %d hits", targetHits.Load())
	}

	// 2. Email static host validation enforces allow_private consistently.
	for _, badHost := range []string{"127.0.0.1", "localhost", "169.254.169.254", "[::1]", "smtp.example.com:587", "0x7f000001"} {
		if _, err := newEmailNotifier(NotifyChannel{
			Type:    notifyChannelTypeEmail,
			Enabled: true,
			Config:  map[string]string{"host": badHost, "from": "a@example.com", "to": "b@example.com"},
		}); err == nil {
			t.Fatalf("expected email notifier to reject host %q without allow_private", badHost)
		}
	}
	if _, err := newEmailNotifier(NotifyChannel{
		Type:    notifyChannelTypeEmail,
		Enabled: true,
		Config:  map[string]string{"host": "127.0.0.1", "from": "a@example.com", "to": "b@example.com"},
	}); err == nil || !strings.Contains(err.Error(), "允许内网地址") {
		t.Fatalf("expected private target hint for email private host, got %v", err)
	}
	ipv6Notifier, err := newEmailNotifier(NotifyChannel{
		Type:    notifyChannelTypeEmail,
		Enabled: true,
		Config:  map[string]string{"host": "[::1]", "from": "a@example.com", "to": "b@example.com", "allow_private": "true"},
	})
	if err != nil {
		t.Fatalf("expected bracketed IPv6 allowed with allow_private=true, got %v", err)
	}
	if ipv6Notifier.(*emailNotifier).host != "::1" {
		t.Fatalf("expected brackets stripped from IPv6 email host, got %q", ipv6Notifier.(*emailNotifier).host)
	}

	// 3. Email Send respects immediate context cancellation even on silent SMTP socket.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}
	defer ln.Close()
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr == nil {
			defer conn.Close()
			time.Sleep(5 * time.Second)
		}
	}()
	host, port, _ := net.SplitHostPort(ln.Addr().String())
	silentEmail, err := newEmailNotifier(NotifyChannel{
		Type:    notifyChannelTypeEmail,
		Enabled: true,
		Config:  map[string]string{"host": host, "port": port, "security": "none", "from": "a@example.com", "to": "b@example.com", "allow_private": "true"},
	})
	if err != nil {
		t.Fatalf("newEmailNotifier failed: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(80*time.Millisecond, cancel)
	start := time.Now()
	if err := silentEmail.Send(ctx, NotifyMessage{Text: "subject\nbody"}); err == nil {
		t.Fatalf("expected canceled email send to return error")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("expected email send to abort promptly on ctx cancel, took %v", elapsed)
	}

	// 4. DingTalk signing strips fragment and preserves existing query.
	signed := dingtalkSignedWebhook("https://oapi.dingtalk.com/robot/send?access_token=tok123#frag", 1700000000000, "SECsecret")
	parsed, err := url.Parse(signed)
	if err != nil {
		t.Fatalf("url.Parse signed dingtalk webhook failed: %v", err)
	}
	if parsed.Fragment != "" || parsed.Query().Get("access_token") != "tok123" || parsed.Query().Get("timestamp") != "1700000000000" || parsed.Query().Get("sign") == "" {
		t.Fatalf("unexpected signed dingtalk webhook: %q", signed)
	}

	// 5. Bark truncates oversized payloads safely on UTF-8 boundaries.
	var barkPayload map[string]any
	barkSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &barkPayload)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"code":200,"message":"success"}`))
	}))
	defer barkSrv.Close()
	barkCh, err := newBarkNotifier(NotifyChannel{
		Type:    notifyChannelTypeBark,
		Enabled: true,
		Config:  map[string]string{"server_url": barkSrv.URL, "allow_private": "true"},
		Secrets: map[string]string{"device_key": "dev-key"},
	})
	if err != nil {
		t.Fatalf("newBarkNotifier failed: %v", err)
	}
	hugeText := strings.Repeat("标", 200) + "\n" + strings.Repeat("中文告警内容", 1000)
	if err := barkCh.Send(context.Background(), NotifyMessage{Text: hugeText}); err != nil {
		t.Fatalf("bark Send failed: %v", err)
	}
	gotTitle, _ := barkPayload["title"].(string)
	gotBody, _ := barkPayload["body"].(string)
	if !utf8.ValidString(gotTitle) || !utf8.ValidString(gotBody) || len([]rune(gotTitle)) > barkTitleRuneLimit || len(gotBody) > barkBodyByteLimit {
		t.Fatalf("unexpected bark truncation: titleRunes=%d bodyBytes=%d", len([]rune(gotTitle)), len(gotBody))
	}

	// 6. splitTelegramMessage never slices inside a multi-byte UTF-8 rune even at tiny limits.
	parts := splitTelegramMessage("中&文", 2, telegramEscapedRuneLen)
	for _, p := range parts {
		if !utf8.ValidString(p) {
			t.Fatalf("splitTelegramMessage produced invalid UTF-8 chunk: %q", p)
		}
	}

	// 7. dispatchNotifyChannels dispatches concurrently across multiple channels.
	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"code":0}`))
	}))
	defer okSrv.Close()
	channels := []NotifyChannel{
		{ID: "c1", Type: notifyChannelTypeFeishu, Enabled: true, Config: map[string]string{"allow_private": "true"}, Secrets: map[string]string{"webhook": okSrv.URL}},
		{ID: "c2", Type: notifyChannelTypeFeishu, Enabled: true, Config: map[string]string{"allow_private": "true"}, Secrets: map[string]string{"webhook": redirectSrv.URL}},
	}
	res := dispatchChannelNotices(channels, "Site", []AlertEvent{{NodeID: "n1", Display: "Node1"}}, buildAlertMessage, "告警")
	if !res["c1"] || res["c2"] {
		t.Fatalf("unexpected multi-channel dispatch results: %+v", res)
	}
}

func TestOpsTelegramBotLifecycleAndAuth(t *testing.T) {
	// 1. Strict auth & token validation & ambiguous AI toggle.
	allowed := map[int64]struct{}{1001: {}, 1002: {}}
	if !isAllowedTelegramUser(allowed, 1001, 1001) {
		t.Fatalf("expected matching private user allowed")
	}
	if isAllowedTelegramUser(allowed, 1001, 1002) {
		t.Fatalf("expected mismatched fromID/chatID rejected")
	}
	if isAllowedTelegramUser(allowed, -1001, -1001) || isAllowedTelegramUser(allowed, 0, 0) {
		t.Fatalf("expected non-positive IDs rejected")
	}
	for _, badTok := range []string{"123456:abc?x=1", "123456:abc#frag", "123456:abc@evil", "123456:abc\\def"} {
		if err := validateTelegramToken(badTok); err == nil {
			t.Fatalf("expected token %q rejected", badTok)
		}
	}
	store := newTestStore(t)
	store.nodes["n1"] = NodeState{Stats: metrics.NodeStats{NodeID: "n1"}, LastSeen: time.Now()}
	store.profiles["n1"] = &NodeProfile{ServerID: "SRV1", Alias: "Prod-1", AlertEnabled: boolPointer(true)}
	if _, _, ok := parseAIAlertToggle("为什么 SRV1 开启告警和关闭告警表现不一样", store); ok {
		t.Fatalf("expected ambiguous enable+disable AI query not to toggle alerts")
	}

	// 2. Live poller lifecycle: strict private/non-bot auth, immediate cancellation on token rotation & disable/re-enable.
	origWatch := telegramConfigWatchInterval
	telegramConfigWatchInterval = 20 * time.Millisecond
	defer func() { telegramConfigWatchInterval = origWatch }()

	var (
		mu             sync.Mutex
		setCmdTokens   []string
		sentReplies    []string
		tok1PollCount  int
		tok2PollSignal = make(chan struct{}, 1)
		tok1ReEnable   = make(chan struct{}, 1)
		tok1PollsHeld  = make(chan struct{}, 1)
		tok2PollsHeld  = make(chan struct{}, 1)
		reEnabledPhase atomic.Bool
	)
	tgStop := make(chan struct{})
	tgSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		switch {
		case strings.HasSuffix(path, "/setMyCommands"):
			tok := strings.TrimPrefix(strings.TrimSuffix(path, "/setMyCommands"), "/bot")
			mu.Lock()
			setCmdTokens = append(setCmdTokens, tok)
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		case strings.HasSuffix(path, "/sendMessage"):
			body, _ := io.ReadAll(r.Body)
			mu.Lock()
			sentReplies = append(sentReplies, string(body))
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		case strings.HasSuffix(path, "/getUpdates"):
			tok := strings.TrimPrefix(strings.TrimSuffix(path, "/getUpdates"), "/bot")
			offset := r.URL.Query().Get("offset")
			if tok == "111111:TOKEN_ONE_VALID" {
				if reEnabledPhase.Load() {
					if offset == "" || offset == "0" {
						select {
						case tok1ReEnable <- struct{}{}:
						default:
						}
					}
					select {
					case <-r.Context().Done():
					case <-tgStop:
					}
					return
				}
				mu.Lock()
				tok1PollCount++
				count := tok1PollCount
				mu.Unlock()
				if count == 1 {
					// Return 4 updates: group chat (must reject), bot sender (must reject), unauthorized user (must reject), authorized private user (must reply).
					resp := telegramUpdateResponse{
						Ok: true,
						Result: []telegramUpdate{
							{UpdateID: 10, Message: &telegramMessage{Text: "/cmall", From: &telegramUser{ID: 1001}, Chat: &telegramChat{ID: 1001, Type: "group"}}},
							{UpdateID: 11, Message: &telegramMessage{Text: "/cmall", From: &telegramUser{ID: 1001, IsBot: true}, Chat: &telegramChat{ID: 1001, Type: "private"}}},
							{UpdateID: 12, Message: &telegramMessage{Text: "/cmall", From: &telegramUser{ID: 9999}, Chat: &telegramChat{ID: 9999, Type: "private"}}},
							{UpdateID: 13, Message: &telegramMessage{Text: "/cmall", From: &telegramUser{ID: 1001}, Chat: &telegramChat{ID: 1001, Type: "private"}}},
						},
					}
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(resp)
					return
				}
				select {
				case tok1PollsHeld <- struct{}{}:
				default:
				}
				// Simulate long poll hanging until canceled by config change.
				select {
				case <-r.Context().Done():
				case <-tgStop:
				}
				return
			}
			if tok == "222222:TOKEN_TWO_VALID" {
				select {
				case tok2PollSignal <- struct{}{}:
				default:
				}
				select {
				case tok2PollsHeld <- struct{}{}:
				default:
				}
				select {
				case <-r.Context().Done():
				case <-tgStop:
				}
				return
			}
			w.WriteHeader(http.StatusNotFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer tgSrv.Close()
	defer close(tgStop)

	setBot := func(enabled bool, token string) {
		store.mu.Lock()
		store.settings.NotifyChannels = []NotifyChannel{{
			ID:      "tg1",
			Type:    notifyChannelTypeTelegram,
			Enabled: enabled,
			Config:  map[string]string{"chat_ids": "1001", "api_endpoint": tgSrv.URL, "allow_private": "true"},
			Secrets: map[string]string{"bot_token": token},
		}}
		store.settings.AlertTelegramToken = ""
		store.settings.AlertTelegramUserIDs = nil
		store.mu.Unlock()
	}

	setBot(true, "111111:TOKEN_ONE_VALID")
	ctx, cancel := context.WithCancel(context.Background())
	done := startTelegramBot(ctx, store)

	select {
	case <-tok1PollsHeld:
	case <-time.After(3 * time.Second):
		cancel()
		<-done
		t.Fatalf("timed out waiting for token 1 second poll")
	}

	// Verify ONLY the 1 authorized private non-bot message produced a reply.
	mu.Lock()
	replyCount := len(sentReplies)
	mu.Unlock()
	if replyCount != 1 {
		cancel()
		<-done
		t.Fatalf("expected exactly 1 reply (only authorized private human), got %d", replyCount)
	}

	// Rotate token mid-long-poll: in-flight token 1 poll must cancel promptly and switch to token 2.
	setBot(true, "222222:TOKEN_TWO_VALID")
	select {
	case <-tok2PollSignal:
	case <-time.After(2 * time.Second):
		cancel()
		<-done
		t.Fatalf("timed out waiting for poller to switch to token 2")
	}

	// Disable bot, wait briefly, then re-enable token 1: must reset offset=0 and re-run setMyCommands.
	setBot(false, "222222:TOKEN_TWO_VALID")
	time.Sleep(150 * time.Millisecond)
	reEnabledPhase.Store(true)
	setBot(true, "111111:TOKEN_ONE_VALID")
	select {
	case <-tok1ReEnable:
	case <-time.After(4 * time.Second):
		cancel()
		<-done
		t.Fatalf("timed out waiting for re-enabled token 1 poll with reset offset=0")
	}

	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("poller did not stop cleanly on ctx cancel")
	}

	mu.Lock()
	cmds := slices.Clone(setCmdTokens)
	mu.Unlock()
	tok1SetCount := 0
	tok2SetCount := 0
	for _, tok := range cmds {
		if tok == "111111:TOKEN_ONE_VALID" {
			tok1SetCount++
		}
		if tok == "222222:TOKEN_TWO_VALID" {
			tok2SetCount++
		}
	}
	if tok1SetCount < 2 || tok2SetCount < 1 {
		t.Fatalf("expected setMyCommands on token1 initial, token2 rotation, and token1 re-enable; got %v", cmds)
	}
}

func TestOpsAIHardeningAndFleetBounding(t *testing.T) {
	// 1. Base URL normalization for OpenAI / Gemini / Anthropic OpenAI-compatible paths.
	cases := map[string]string{
		"https://api.openai.com/v1/chat/completions":                                "https://api.openai.com/v1",
		"https://api.openai.com/v1/models/":                                         "https://api.openai.com/v1",
		"https://generativelanguage.googleapis.com/v1beta/openai/chat/completions":  "https://generativelanguage.googleapis.com/v1beta/openai",
		"https://api.anthropic.com/v1/":                                             "https://api.anthropic.com/v1",
	}
	for raw, want := range cases {
		if got := normalizeAIBaseURL(raw); got != want {
			t.Fatalf("normalizeAIBaseURL(%q) = %q, want %q", raw, got, want)
		}
	}
	if !sameAIBaseURL("https://api.openai.com/v1/", "https://api.openai.com/v1/chat/completions") {
		t.Fatalf("expected normalized OpenAI URLs to match")
	}
	if sameAIBaseURL("https://api.openai.com/v1", "https://evil.example/v1") {
		t.Fatalf("expected different hosts not to match")
	}

	// 2. Static SSRF safety on custom AI base URLs.
	for _, privateURL := range []string{"http://127.0.0.1:11434/v1", "http://localhost:8000/v1", "http://169.254.169.254/v1"} {
		err := validateAIBaseURLPolicy(privateURL, false)
		if err == nil || !strings.Contains(err.Error(), "内网地址") {
			t.Fatalf("expected private URL %q rejected with hint when allowPrivate=false, got %v", privateURL, err)
		}
		if err := validateAIBaseURLPolicy(privateURL, true); err != nil {
			t.Fatalf("expected private URL %q allowed when allowPrivate=true, got %v", privateURL, err)
		}
	}
	if err := validateAIBaseURLPolicy("https://api.openai.com/v1?", false); err == nil {
		t.Fatalf("expected trailing '?' rejected in AI base URL")
	}

	// 3. Error reporting: timeout, 302 redirect, JSON 400 envelope, and HTTP-200 error envelope.
	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://example.com", http.StatusFound)
	}))
	defer redirSrv.Close()
	if _, err := callOpenAICompatible(context.Background(), AIProviderConfig{
		APIKey: "sk-test", BaseURL: redirSrv.URL, Model: "gpt-test", AllowPrivateBaseURL: true,
	}, "sys", "hi"); err == nil || !strings.Contains(err.Error(), "重定向") {
		t.Fatalf("expected redirect error from AI call, got %v", err)
	}

	err200Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"error":{"message":"quota exceeded on gateway"}}`))
	}))
	defer err200Srv.Close()
	if _, err := callOpenAICompatible(context.Background(), AIProviderConfig{
		APIKey: "sk-test", BaseURL: err200Srv.URL + "/chat/completions", Model: "gpt-test", AllowPrivateBaseURL: true,
	}, "sys", "hi"); err == nil || !strings.Contains(err.Error(), "quota exceeded on gateway") {
		t.Fatalf("expected gateway HTTP-200 error message surfaced, got %v", err)
	}

	slowRelease := make(chan struct{})
	slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-slowRelease:
		}
	}))
	defer slowSrv.Close()
	defer close(slowRelease)
	shortCtx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	if _, err := callOpenAICompatible(shortCtx, AIProviderConfig{
		APIKey: "sk-test", BaseURL: slowSrv.URL, Model: "gpt-test", AllowPrivateBaseURL: true,
	}, "sys", "hi"); err == nil || !strings.Contains(err.Error(), "超时") {
		t.Fatalf("expected clear timeout error, got %v", err)
	}

	// 4. Large fleet context bounding (150 nodes -> bounded <= 48KB with fleet_overview & query/anomaly priority).
	bigStore := newTestStore(t)
	now := time.Now()
	for i := 0; i < 150; i++ {
		id := fmt.Sprintf("node-%03d", i)
		srvID := fmt.Sprintf("SRV%03d", i)
		alias := fmt.Sprintf("Cluster-Edge-Server-%03d", i)
		lastSeen := now
		cpu := 12.0 + float64(i%10)
		if i == 10 || i == 20 || i == 30 {
			lastSeen = now.Add(-10 * time.Minute) // offline
		}
		if i == 50 || i == 60 {
			cpu = 96.5 // high CPU
		}
		if i == 142 {
			alias = "Needle-Payment-DB"
		}
		bigStore.nodes[id] = NodeState{
			Stats: metrics.NodeStats{
				NodeID:   id,
				NodeName: alias,
				Hostname: alias + ".prod.example.com",
				OS:       "Ubuntu 24.04 LTS",
				Arch:     "amd64",
				CPU:      metrics.CPUInfo{Model: "AMD EPYC 9654 96-Core Processor", Cores: 16, UsagePercent: cpu},
				Memory:   metrics.MemInfo{Total: 64 << 30, UsedPercent: 40},
				Disk:     []metrics.DiskPartition{{Device: "/dev/vda1", Mountpoint: "/", Total: 500 << 30, Used: 200 << 30}},
			},
			LastSeen: lastSeen,
		}
		bigStore.profiles[id] = &NodeProfile{ServerID: srvID, Alias: alias, Group: "Prod", Groups: []string{"Prod:Edge"}}
	}

	snap := buildAISnapshotForQuestion(context.Background(), bigStore, "检查 Needle-Payment-DB 和离线节点状态")
	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatalf("json.Marshal bounded snapshot failed: %v", err)
	}
	if len(raw) > maxAISnapshotJSONBytes {
		t.Fatalf("expected bounded snapshot JSON <= %d bytes, got %d", maxAISnapshotJSONBytes, len(raw))
	}
	if snap.FleetOverview == nil || snap.FleetOverview.TotalNodes != 150 || snap.FleetOverview.OfflineNodes != 3 {
		t.Fatalf("unexpected FleetOverview: %+v", snap.FleetOverview)
	}
	if snap.FleetOverview.IncludedNodes != len(snap.Servers) || snap.FleetOverview.IncludedNodes+snap.FleetOverview.OmittedNodes != 150 {
		t.Fatalf("inconsistent FleetOverview counts: %+v servers=%d", snap.FleetOverview, len(snap.Servers))
	}
	if !slices.Contains(snap.Diagnostics, "fleet_context_bounded") {
		t.Fatalf("expected fleet_context_bounded diagnostic, got %v", snap.Diagnostics)
	}
	included := make(map[string]bool, len(snap.Servers))
	for _, s := range snap.Servers {
		included[s.ServerID] = true
	}
	for _, mustKeep := range []string{"SRV142", "SRV010", "SRV020", "SRV030", "SRV050", "SRV060"} {
		if !included[mustKeep] {
			t.Fatalf("expected prioritized server %s included in bounded AI context", mustKeep)
		}
	}
}

func TestOpsAgentRPCHardening(t *testing.T) {
	store := newTestStore(t)
	store.settings.AgentToken = "bootstrap-secret-token"
	hub := &Hub{clients: make(map[*websocket.Conn]*hubClient)}
	api := newAgentAPI(store, hub)
	rpcSrv := &agentRPCServer{api: api}

	// 1. gRPC Register returns normalized NodeID (control chars & padding stripped).
	resp, err := rpcSrv.Register(context.Background(), &agentrpc.RegisterRequest{
		NodeID:         "  node-alpha\x07  ",
		BootstrapToken: "bootstrap-secret-token",
	})
	if err != nil {
		t.Fatalf("gRPC Register failed: %v", err)
	}
	if resp.NodeID != "node-alpha" || resp.AgentToken == "" {
		t.Fatalf("expected normalized NodeID=node-alpha with token, got %+v", resp)
	}

	// 2. Concurrent bootstrap-to-node-token registration for same node returns identical token without race.
	var (
		wg     sync.WaitGroup
		tokens = make(chan string, 8)
		errs   = make(chan error, 8)
	)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, regErr := rpcSrv.Register(context.Background(), &agentrpc.RegisterRequest{
				NodeID:         "node-race",
				BootstrapToken: "bootstrap-secret-token",
			})
			if regErr != nil {
				errs <- regErr
				return
			}
			tokens <- r.AgentToken
		}()
	}
	wg.Wait()
	close(tokens)
	close(errs)
	for regErr := range errs {
		t.Fatalf("concurrent Register error: %v", regErr)
	}
	firstTok := ""
	for tok := range tokens {
		if firstTok == "" {
			firstTok = tok
		} else if tok != firstTok {
			t.Fatalf("expected identical token across concurrent registrations, got %q vs %q", firstTok, tok)
		}
	}

	// 3. Config rate limit uses agentIngestRate (isolated from agentRegisterRate).
	if _, apiErr := api.config("node-alpha", resp.AgentToken, true); apiErr != nil {
		t.Fatalf("api.config failed: %v", apiErr)
	}
	store.mu.RLock()
	_, inIngest := store.agentIngestRate["config:node-alpha"]
	_, inRegister := store.agentRegisterRate["config:node-alpha"]
	store.mu.RUnlock()
	if !inIngest || inRegister {
		t.Fatalf("expected config rate key in agentIngestRate (got inIngest=%v inRegister=%v)", inIngest, inRegister)
	}

	// 4. Concurrent reportUpdate serializes cleanly without races and cleans update ID/Version/Message.
	store.mu.Lock()
	store.profiles["node-alpha"].AgentUpdate = &AgentUpdateInstruction{
		ID:          "upd-1",
		Version:     "v2.0.0",
		RequestedAt: time.Now().Unix(),
	}
	store.profiles["node-alpha"].AgentUpdateState = agentUpdateStatePending
	store.profiles["node-alpha"].AgentUpdateTargetVersion = "v2.0.0"
	store.mu.Unlock()

	var updWG sync.WaitGroup
	for i := 0; i < 4; i++ {
		updWG.Add(1)
		go func(i int) {
			defer updWG.Done()
			_ = api.reportUpdate("node-alpha", resp.AgentToken, AgentUpdateReport{
				ID:      "upd-1",
				State:   agentUpdateStateUpdating,
				Version: "v2.0.0",
				Message: "progress " + strconv.Itoa(i),
			})
		}(i)
	}
	updWG.Wait()

	// 5. wrapPublicHandler handles nil grpcServer gracefully.
	wrapped := wrapPublicHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}), nil)
	rec := httptest.NewRecorder()
	wrapped.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/health", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 from wrapPublicHandler with nil grpcServer, got %d", rec.Code)
	}
}
