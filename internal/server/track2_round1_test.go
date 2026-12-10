package server

import (
	"context"
	"math"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"cyber_monitor/internal/metrics"
	"cyber_monitor/internal/server/history"
)

func TestMatchOAuthEmailVerifiedSecondaryEmails(t *testing.T) {
	identity := adminOAuthIdentity{
		Subject:        "42",
		Login:          "octocat",
		Email:          "personal@example.org",
		EmailVerified:  true,
		VerifiedEmails: []string{"personal@example.org", "ops@corp.example"},
	}
	if err := matchOAuthEmail(identity, []string{"ops@corp.example"}, nil, true); err != nil {
		t.Fatalf("expected secondary verified email to match allowedEmails, got %v", err)
	}
	if err := matchOAuthEmail(identity, nil, []string{"corp.example"}, true); err != nil {
		t.Fatalf("expected secondary verified email to match allowedDomains, got %v", err)
	}

	// Preserve OIDC RequireVerifiedEmail=false for explicit email allowlist,
	// while still requiring verification for domain allowlist and when requireVerified=true.
	unverifiedOIDC := adminOAuthIdentity{
		Subject:       "sub-1",
		Email:         "admin@corp.example",
		EmailVerified: false,
	}
	if err := matchOAuthEmail(unverifiedOIDC, []string{"admin@corp.example"}, nil, false); err != nil {
		t.Fatalf("expected unverified OIDC email allowed when requireVerified=false, got %v", err)
	}
	if err := matchOAuthEmail(unverifiedOIDC, []string{"admin@corp.example"}, nil, true); err == nil {
		t.Fatalf("expected unverified OIDC email rejected when requireVerified=true")
	}
	if err := matchOAuthEmail(unverifiedOIDC, nil, []string{"corp.example"}, false); err == nil {
		t.Fatalf("expected unverified OIDC email rejected for domain allowlist")
	}
}

func TestIsSameOriginAndOAuthRedirectURIProxyHeaders(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:25012/api/v1/login", nil)
	req.Host = "127.0.0.1:25012"
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("X-Forwarded-Host", "panel.example.com")
	req.Header.Set("Origin", "https://panel.example.com")

	if !isSameOrigin(req, true) {
		t.Fatalf("expected same-origin match with trusted proxy headers")
	}
	if isSameOrigin(req, false) {
		t.Fatalf("expected mismatch when proxy headers are not trusted")
	}
	if got := adminOAuthRedirectURI(req, true); got != "https://panel.example.com/api/v1/login/oauth/callback" {
		t.Fatalf("unexpected oauth redirect uri: %q", got)
	}

	// Scheme downgrade must fail.
	req.Header.Set("Origin", "http://panel.example.com")
	if isSameOrigin(req, true) {
		t.Fatalf("expected scheme downgrade origin to be rejected")
	}

	// Cross-origin Referer without Origin must fail.
	req.Header.Del("Origin")
	req.Header.Set("Referer", "https://evil.example/form")
	if isSameOrigin(req, true) {
		t.Fatalf("expected cross-origin Referer to be rejected")
	}
}

func TestAgentRateMapCapAndCompaction(t *testing.T) {
	store := newTestStore(t)
	now := time.Now()
	for i := 0; i < maxAgentRateEntries+100; i++ {
		store.allowAgentRate("k-"+strconv.Itoa(i), time.Minute, 10, now.Add(time.Duration(i)*time.Millisecond), true)
	}
	store.mu.RLock()
	size := len(store.agentIngestRate)
	store.mu.RUnlock()
	if size > maxAgentRateEntries {
		t.Fatalf("expected agentIngestRate capped at <= %d, got %d", maxAgentRateEntries, size)
	}
	store.sweepExpiredAgentRateWindows(now.Add(10 * time.Minute))
	store.mu.RLock()
	afterSweep := len(store.agentIngestRate)
	store.mu.RUnlock()
	if afterSweep != 0 {
		t.Fatalf("expected expired rate entries swept to 0, got %d", afterSweep)
	}
}

func TestAlertRuleIDValidationRLEAndExpiryScan(t *testing.T) {
	if _, err := normalizeAlertRule(AlertRule{ID: "bad|id", Metric: alertMetricCPU, Op: alertOpGT, Threshold: 80}, 60); err == nil {
		t.Fatalf("expected rule ID with '|' to be rejected")
	}
	if _, err := normalizeAlertRule(AlertRule{ID: "bad id", Metric: alertMetricCPU, Op: alertOpGT, Threshold: 80}, 60); err == nil {
		t.Fatalf("expected rule ID with space to be rejected")
	}
	if _, err := normalizeAlertRule(AlertRule{ID: strings.Repeat("a", 65), Metric: alertMetricCPU, Op: alertOpGT, Threshold: 80}, 60); err == nil {
		t.Fatalf("expected rule ID longer than 64 to be rejected")
	}
	rule, err := normalizeAlertRule(AlertRule{ID: "cpu_high", Metric: alertMetricCPU, Op: alertOpGT, Threshold: 80, DurationSec: 200000}, 60)
	if err != nil {
		t.Fatalf("unexpected error normalizing valid rule: %v", err)
	}
	if rule.DurationSec != maxThresholdDurationSec {
		t.Fatalf("expected threshold DurationSec capped to %d, got %d", maxThresholdDurationSec, rule.DurationSec)
	}

	// Verify clearNodeRuleStatesLocked does not clobber nodeIDs sharing a pipe prefix.
	store := newTestStore(t)
	store.alertStates[ruleStateKey("node", "r1")] = RuleAlertState{State: ruleStateFiring}
	store.alertStates[ruleStateKey("node|extra", "r1")] = RuleAlertState{State: ruleStateFiring}
	store.ruleSamples[ruleSampleKey{"node", "r1"}] = []ruleSample{{violated: true}}
	store.ruleSamples[ruleSampleKey{"node|extra", "r1"}] = []ruleSample{{violated: true}}
	store.clearNodeRuleStatesLocked("node")
	if _, ok := store.alertStates[ruleStateKey("node", "r1")]; ok {
		t.Fatalf("expected state for 'node' cleared")
	}
	if _, ok := store.alertStates[ruleStateKey("node|extra", "r1")]; !ok {
		t.Fatalf("expected state for 'node|extra' preserved")
	}
	if _, ok := store.ruleSamples[ruleSampleKey{"node|extra", "r1"}]; !ok {
		t.Fatalf("expected samples for 'node|extra' preserved")
	}

	// Verify RLE compaction & exact window math.
	base := time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC)
	var samples []ruleSample
	for i := 0; i <= 100; i++ {
		violated := i < 75 // 75s violated, 25s normal in a 100s window
		samples = appendRuleSample(samples, base.Add(time.Duration(i)*time.Second), violated, 100)
	}
	if len(samples) != 2 {
		t.Fatalf("expected RLE to compact 101 samples with 1 transition into 2 spans, got %d", len(samples))
	}
	win := evaluateSampleWindow(samples, base.Add(100*time.Second), 100)
	if !win.ready || math.Abs(win.ratio()-0.75) > 1e-6 {
		t.Fatalf("expected ready window ratio 0.75, got ready=%v ratio=%v", win.ready, win.ratio())
	}

	// Verify expiryScanDue triggers at exact 09:00 and collectExpiryEventsLocked catches skipped lead days.
	loc := time.FixedZone("UTC+8", 8*3600)
	runner := &tickRunner{lastExpiryScan: time.Date(2026, 5, 1, 9, 5, 0, 0, loc)}
	nineExact := time.Date(2026, 5, 2, 9, 0, 0, 0, loc)
	if !runner.expiryScanDue(nineExact) {
		t.Fatalf("expected expiryScanDue true at exact 09:00:00")
	}
	store.nodes["n-exp"] = NodeState{Stats: metrics.NodeStats{NodeID: "n-exp"}, LastSeen: nineExact}
	store.profiles["n-exp"] = &NodeProfile{
		AlertEnabled: boolPointer(true),
		ExpireAt:     nineExact.AddDate(0, 0, 2).Unix(), // 2 days left -> should hit threshold 3 and mark [7, 3]
	}
	expRule := AlertRule{
		ID:       "exp1",
		Enabled:  true,
		Metric:   alertMetricExpiry,
		LeadDays: []int{7, 3, 1},
		Scope:    AlertScope{Mode: alertScopeAll},
	}
	events, changed := store.collectExpiryEventsLocked(expRule, nineExact)
	if !changed || len(events) != 1 || events[0].Days != 2 {
		t.Fatalf("expected 1 expiry event for daysLeft=2, got changed=%v events=%+v", changed, events)
	}
	st := store.alertStates[ruleStateKey("n-exp", "exp1")]
	if len(st.SentLeadDays) != 2 {
		t.Fatalf("expected both 7 and 3 marked in SentLeadDays, got %v", st.SentLeadDays)
	}
	// Second scan on same day must not duplicate.
	events2, _ := store.collectExpiryEventsLocked(expRule, nineExact.Add(time.Hour))
	if len(events2) != 0 {
		t.Fatalf("expected no duplicate expiry alert, got %+v", events2)
	}
}

func TestTrafficCounterSecondaryNICDetachResetDay31AndAutoRenew(t *testing.T) {
	store := newTestStore(t)
	now := time.Date(2026, 2, 28, 12, 0, 0, 0, time.Local)
	profile := &NodeProfile{
		TrafficLimitBytes: 1000 * 1000 * 1000,
		TrafficLimitType:  "sum",
		TrafficResetDay:   31,
	}
	// Initial baseline at uptime=10000
	store.applyTrafficCounterLocked("n1", profile, metrics.NodeStats{
		UptimeSec: 10000,
		Network:   metrics.NetworkIO{BytesSent: 500_000, BytesRecv: 600_000},
	}, 0, now)
	// Verify TrafficResetDay=31 clamped to Feb 28 in Feb 2026.
	wantCycle := time.Date(2026, 2, 28, 0, 0, 0, 0, time.Local).Unix()
	if profile.TrafficCounter.CycleStart != wantCycle {
		t.Fatalf("expected CycleStart=%d (Feb 28), got %d", wantCycle, profile.TrafficCounter.CycleStart)
	}

	// Secondary NIC detaches while host stayed up (uptime increased 10000 -> 10005), bytes drop.
	store.applyTrafficCounterLocked("n1", profile, metrics.NodeStats{
		UptimeSec: 10005,
		Network:   metrics.NetworkIO{BytesSent: 400_000, BytesRecv: 450_000},
	}, 10000, now.Add(5*time.Second))
	if profile.TrafficCounter.AccSent != 0 || profile.TrafficCounter.AccRecv != 0 {
		t.Fatalf("expected 0 increment on secondary NIC detach without reboot, got %+v", profile.TrafficCounter)
	}
	if profile.TrafficCounter.LastSent != 400_000 || profile.TrafficCounter.LastRecv != 450_000 {
		t.Fatalf("expected re-baselined LastSent/LastRecv, got %+v", profile.TrafficCounter)
	}

	// Real OS reboot (uptime dropped 10005 -> 20): new bytes count as increment.
	store.applyTrafficCounterLocked("n1", profile, metrics.NodeStats{
		UptimeSec: 20,
		Network:   metrics.NetworkIO{BytesSent: 5_000, BytesRecv: 8_000},
	}, 10005, now.Add(30*time.Second))
	if profile.TrafficCounter.AccSent != 5_000 || profile.TrafficCounter.AccRecv != 8_000 {
		t.Fatalf("expected reboot increment 5000/8000, got %+v", profile.TrafficCounter)
	}

	// Saturating addition check.
	if got := addUint64Saturating(math.MaxUint64-10, 50); got != math.MaxUint64 {
		t.Fatalf("expected saturating MaxUint64, got %d", got)
	}

	// AutoRenew calendar anchoring with month-end clamping (Jan 31 -> Feb 28).
	loc := time.UTC
	renewProfile := &NodeProfile{
		AutoRenew:        true,
		ExpireAt:         time.Date(2026, 1, 31, 0, 0, 0, 0, loc).Unix(),
		RenewIntervalSec: 30 * 86400,
	}
	if !store.applyAutoRenewLocked(renewProfile, time.Date(2026, 2, 1, 0, 0, 0, 0, loc)) {
		t.Fatalf("expected auto-renew to advance past Feb 1")
	}
	gotExpire := time.Unix(renewProfile.ExpireAt, 0).In(loc)
	wantExpire := time.Date(2026, 2, 28, 0, 0, 0, 0, loc)
	if !gotExpire.Equal(wantExpire) {
		t.Fatalf("expected month-end clamped renewal %v, got %v", wantExpire, gotExpire)
	}

	// UpdateProfile ExpireAt-only update preserves existing RenewIntervalSec; turning AutoRenew off clears it.
	store.nodes["n-renew"] = NodeState{Stats: metrics.NodeStats{NodeID: "n-renew"}}
	store.profiles["n-renew"] = &NodeProfile{
		AutoRenew:        true,
		ExpireAt:         time.Now().Add(10 * 24 * time.Hour).Unix(),
		RenewIntervalSec: 90 * 86400,
	}
	newExpire := time.Now().Add(20 * 24 * time.Hour).Unix()
	updated, ok, err := store.UpdateProfile("n-renew", NodeProfileUpdate{ExpireAt: &newExpire})
	if err != nil || !ok {
		t.Fatalf("UpdateProfile failed: ok=%v err=%v", ok, err)
	}
	if updated.RenewIntervalSec != 90*86400 {
		t.Fatalf("expected existing RenewIntervalSec preserved on ExpireAt-only update, got %d", updated.RenewIntervalSec)
	}
	autoOff := false
	updated2, ok, err := store.UpdateProfile("n-renew", NodeProfileUpdate{AutoRenew: &autoOff})
	if err != nil || !ok {
		t.Fatalf("UpdateProfile failed: ok=%v err=%v", ok, err)
	}
	if updated2.RenewIntervalSec != 0 {
		t.Fatalf("expected RenewIntervalSec cleared when AutoRenew disabled, got %d", updated2.RenewIntervalSec)
	}
}

func TestHardeningNotifiersImportScopesProbesAIAndFormatters(t *testing.T) {
	// Bark / Telegram reject ?query and #fragment on base URLs.
	if _, err := newBarkNotifier(NotifyChannel{
		Type:    notifyChannelTypeBark,
		Enabled: true,
		Config:  map[string]string{"server_url": "https://api.day.app?foo=1"},
		Secrets: map[string]string{"device_key": "k"},
	}); err == nil {
		t.Fatalf("expected bark base URL with query to be rejected")
	}
	if _, err := newTelegramNotifier(NotifyChannel{
		Type:    notifyChannelTypeTelegram,
		Enabled: true,
		Config:  map[string]string{"chat_ids": "12345", "api_endpoint": "https://api.telegram.org#frag"},
		Secrets: map[string]string{"bot_token": "123456:ABCDEF_valid_token"},
	}); err == nil {
		t.Fatalf("expected telegram base URL with fragment to be rejected")
	}
	// Email rejects header injection and invalid addresses.
	if _, err := newEmailNotifier(NotifyChannel{
		Type:    notifyChannelTypeEmail,
		Enabled: true,
		Config:  map[string]string{"host": "smtp.example.com", "from": "a@example.com\r\nBcc: evil@example.com", "to": "b@example.com"},
	}); err == nil {
		t.Fatalf("expected CRLF in email from address to be rejected")
	}

	// ImportConfig carries forward live node runtime fields & DeleteNode prunes scopes.
	store := newTestStore(t)
	store.nodes["live-1"] = NodeState{Stats: metrics.NodeStats{NodeID: "live-1"}}
	store.profiles["live-1"] = &NodeProfile{
		ServerID:       "SRV01",
		AgentAuthToken: "secret-agent-token",
		TrafficCounter: &TrafficCounter{CycleStart: 100, AccSent: 1234, LastSent: 1234},
	}
	store.settings.AlertRules = []AlertRule{
		builtinOfflineAlertRule(60),
		{ID: "r1", Enabled: true, Metric: alertMetricCPU, Op: alertOpGT, Threshold: 80, Scope: AlertScope{Mode: alertScopeInclude, Nodes: []string{"live-1", "other"}, Exclude: []string{"live-1"}}},
	}
	store.settings.TestCatalog = []TestCatalogItem{
		{ID: "t1", Name: "CF", Type: "icmp", Host: "1.1.1.1", Scope: &AlertScope{Mode: alertScopeInclude, Nodes: []string{"live-1"}}},
	}
	if _, err := store.ImportConfig(ConfigTransferData{
		Version:  1,
		Settings: store.SettingsView(),
		Profiles: map[string]*ConfigTransferProfile{},
	}); err != nil {
		t.Fatalf("ImportConfig failed: %v", err)
	}
	store.mu.RLock()
	carried := store.profiles["live-1"]
	store.mu.RUnlock()
	if carried == nil || carried.AgentAuthToken != "secret-agent-token" || carried.ServerID != "SRV01" || carried.TrafficCounter == nil || carried.TrafficCounter.AccSent != 1234 {
		t.Fatalf("expected live node runtime fields carried forward across import, got %+v", carried)
	}

	deleted, err := store.DeleteNode("live-1")
	if err != nil || !deleted {
		t.Fatalf("DeleteNode failed: deleted=%v err=%v", deleted, err)
	}
	store.mu.RLock()
	ruleNodes := store.settings.AlertRules[1].Scope.Nodes
	catalogNodes := store.settings.TestCatalog[0].Scope.Nodes
	store.mu.RUnlock()
	if len(ruleNodes) != 1 || ruleNodes[0] != "other" || len(catalogNodes) != 0 {
		t.Fatalf("expected deleted node pruned from scopes, got ruleNodes=%v catalogNodes=%v", ruleNodes, catalogNodes)
	}

	// Probes overview canonical dedup on renamed probe & weighted reservoir merge.
	heavyLat := make([]float64, 100)
	for i := range heavyLat {
		heavyLat[i] = 10.0
	}
	lightLat := make([]float64, 100)
	for i := range lightLat {
		lightLat[i] = 500.0
	}
	targets := aggregateProbeTargetOverviewStats(map[string]map[string]*history.NetworkOverviewStats{
		"n1": {
			"icmp|1.1.1.1|0|old name": {AvailSamples: 50000, AvailOK: 50000, Latencies: heavyLat, LatencySum: 500000, LatencyCount: 50000},
			"icmp|1.1.1.1|0|new name": {AvailSamples: 100, AvailOK: 100, Latencies: lightLat, LatencySum: 50000, LatencyCount: 100},
		},
	})
	if len(targets) != 1 {
		t.Fatalf("expected renamed probe merged into 1 canonical target, got %d", len(targets))
	}
	if targets[0].P95LatencyMs == nil || *targets[0].P95LatencyMs > 50 {
		t.Fatalf("expected latencyCount-weighted P95 close to 10ms, got %v", targets[0].P95LatencyMs)
	}

	// AI resolveAIProviderSelectionWithOptions APIKey inheritance only when BaseURL matches.
	aiSettings := AISettings{
		OpenAI: AIProviderConfig{BaseURL: "https://api.openai.com/v1/", APIKey: "sk-stored", Model: "gpt-5.2"},
	}
	selMatch, err := resolveAIProviderSelectionWithOptions(aiSettings, "openai", &AIProviderConfig{BaseURL: "https://api.openai.com/v1", Model: "gpt-5.2"}, true)
	if err != nil || selMatch.Config.APIKey != "sk-stored" {
		t.Fatalf("expected stored APIKey inherited on matching normalized BaseURL, got sel=%+v err=%v", selMatch, err)
	}
	if _, err := resolveAIProviderSelectionWithOptions(aiSettings, "openai", &AIProviderConfig{BaseURL: "https://evil.example/v1", Model: "gpt-5.2"}, true); err == nil {
		t.Fatalf("expected stored APIKey NOT inherited when override BaseURL differs")
	}

	// AI compact fleet budget > 40 nodes.
	bigStore := newTestStore(t)
	for i := 0; i < 45; i++ {
		id := "n-" + strconv.Itoa(i)
		bigStore.nodes[id] = NodeState{
			Stats:    metrics.NodeStats{NodeID: id, GPU: []metrics.GPUInfo{{Name: "GPU0"}}},
			LastSeen: time.Now(),
		}
		bigStore.profiles[id] = &NodeProfile{ServerID: "S" + strconv.Itoa(i)}
	}
	snap := buildAISnapshot(context.Background(), bigStore)
	if len(snap.Servers) != 45 || len(snap.Servers[0].GPUs) != 0 {
		t.Fatalf("expected compact mode to omit verbose GPUs for >40 nodes, servers=%d gpus=%v", len(snap.Servers), snap.Servers[0].GPUs)
	}

	// Formatters PB/EB + NaN/Inf.
	if got := formatTelegramBytes(math.NaN()); got != "0.00 B" {
		t.Fatalf("expected NaN formatted as 0.00 B, got %q", got)
	}
	if got := formatTelegramBytes(math.Inf(1)); got != "0.00 B" {
		t.Fatalf("expected +Inf formatted as 0.00 B, got %q", got)
	}
	if got := formatTelegramBytes(2 * 1024 * 1024 * 1024 * 1024 * 1024); !strings.HasSuffix(got, "PB") {
		t.Fatalf("expected PB suffix, got %q", got)
	}
	if got := formatTrafficBytes(2 * 1000 * 1000 * 1000 * 1000 * 1000); got != "2.0 PB" {
		t.Fatalf("expected 2.0 PB, got %q", got)
	}
	if got := formatTrafficBytes(5000); got != "5 KB" {
		t.Fatalf("expected 5 KB, got %q", got)
	}
}
