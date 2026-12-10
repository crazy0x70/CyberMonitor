package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"cyber_monitor/internal/metrics"
	"cyber_monitor/internal/server/history"

	"github.com/gorilla/websocket"
)

func TestReverseProxySameOriginAndRequestIsSecure(t *testing.T) {
	// 1. Plain HTTP without trustedProxyHeaders must reject cross-scheme https:// Origin,
	// while TLS-terminating reverse proxy with X-Forwarded-Proto: https and trustedProxyHeaders=true passes.
	req := httptest.NewRequest(http.MethodPost, "http://panel.example.com/api/v1/login", nil)
	req.Host = "panel.example.com"
	req.Header.Set("Origin", "https://panel.example.com")
	if isSameOrigin(req, false) {
		t.Fatalf("expected cross-scheme HTTPS Origin on plain HTTP to be rejected without trustedProxyHeaders")
	}
	req.Header.Set("X-Forwarded-Proto", "https")
	if !isSameOrigin(req, true) {
		t.Fatalf("expected HTTPS Origin on same host to pass with trusted X-Forwarded-Proto: https")
	}

	// Default HTTPS port 443 should normalize identically against bare Host when request is secure.
	req.Header.Set("Origin", "https://panel.example.com:443")
	if !isSameOrigin(req, true) {
		t.Fatalf("expected HTTPS :443 Origin to match bare Host with trusted X-Forwarded-Proto: https")
	}
	if isSameOrigin(req, false) {
		t.Fatalf("expected HTTPS :443 Origin on plain HTTP to be rejected without trustedProxyHeaders")
	}

	// Non-default port mismatch (e.g. :80 vs https default :443) must still fail.
	reqPortMismatch := httptest.NewRequest(http.MethodPost, "http://panel.example.com:80/api/v1/login", nil)
	reqPortMismatch.Host = "panel.example.com:80"
	reqPortMismatch.Header.Set("X-Forwarded-Proto", "https")
	reqPortMismatch.Header.Set("Origin", "https://panel.example.com")
	if isSameOrigin(reqPortMismatch, true) {
		t.Fatalf("expected port mismatch (:80 vs https) to be rejected")
	}

	// 2. Multi-hop X-Forwarded-Proto: first non-empty token governs requestIsSecure.
	multiHopHTTPS := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:25012/api/v1/login", nil)
	multiHopHTTPS.Host = "panel.example.com"
	multiHopHTTPS.Header.Set("X-Forwarded-Proto", "https, http")
	if !requestIsSecure(multiHopHTTPS, true) {
		t.Fatalf("expected multi-hop X-Forwarded-Proto 'https, http' to be treated as secure")
	}
	if requestIsSecure(multiHopHTTPS, false) {
		t.Fatalf("expected X-Forwarded-Proto ignored when trustedProxyHeaders=false")
	}

	multiHopLeadingComma := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:25012/api/v1/login", nil)
	multiHopLeadingComma.Header.Set("X-Forwarded-Proto", " , https , http ")
	if !requestIsSecure(multiHopLeadingComma, true) {
		t.Fatalf("expected first non-empty token 'https' to be treated as secure")
	}

	multiHopHTTP := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:25012/api/v1/login", nil)
	multiHopHTTP.Header.Set("X-Forwarded-Proto", "http, https")
	if requestIsSecure(multiHopHTTP, true) {
		t.Fatalf("expected multi-hop X-Forwarded-Proto 'http, https' to be non-secure")
	}

	// 3. Scheme downgrade (https -> http) must always be rejected (both via X-Forwarded-Proto and direct TLS).
	downgradeProxy := httptest.NewRequest(http.MethodPost, "http://panel.example.com/api/v1/login", nil)
	downgradeProxy.Host = "panel.example.com"
	downgradeProxy.Header.Set("X-Forwarded-Proto", "https, http")
	downgradeProxy.Header.Set("Origin", "http://panel.example.com")
	if isSameOrigin(downgradeProxy, true) {
		t.Fatalf("expected https -> http downgrade via proxy to be rejected")
	}

	downgradeTLS := httptest.NewRequest(http.MethodPost, "https://panel.example.com/api/v1/login", nil)
	downgradeTLS.Host = "panel.example.com"
	downgradeTLS.TLS = &tls.ConnectionState{}
	downgradeTLS.Header.Set("Origin", "http://panel.example.com")
	if isSameOrigin(downgradeTLS, false) {
		t.Fatalf("expected https -> http downgrade on direct TLS to be rejected")
	}
}

func TestWSAuthMixedPublicFallbackAndExplicitBearerOrigin(t *testing.T) {
	store := newTestStore(t)
	now := time.Now()
	store.nodes["public-node"] = NodeState{
		Stats:    metrics.NodeStats{NodeID: "public-node", Hostname: "pub"},
		LastSeen: now,
	}
	store.nodes["hidden-node"] = NodeState{
		Stats:    metrics.NodeStats{NodeID: "hidden-node", Hostname: "secret"},
		LastSeen: now,
	}
	store.profiles["hidden-node"] = &NodeProfile{
		HideFromDisplay: true,
		HideFromAll:     true,
		HideFromCR:      true,
	}

	webRoot, err := fs.Sub(webFS, "web")
	if err != nil {
		t.Fatalf("fs.Sub failed: %v", err)
	}
	cfg := Config{JWTSecret: "test-jwt-secret"}
	creds := store.Credentials()
	adminToken, _, err := generateToken(cfg.JWTSecret, creds.AdminUser, creds.TokenSalt)
	if err != nil {
		t.Fatalf("generateToken failed: %v", err)
	}

	// Non-split mode -> /ws uses wsAuthMixed.
	mixedHub := &Hub{clients: make(map[*websocket.Conn]*hubClient)}
	publicMux, _, err := newRouteMuxes(routeDeps{
		cfg:     cfg,
		store:   store,
		hub:     mixedHub,
		webRoot: webRoot,
	})
	if err != nil {
		t.Fatalf("newRouteMuxes (mixed) failed: %v", err)
	}
	mixedSrv := httptest.NewServer(publicMux)
	defer mixedSrv.Close()
	mixedWSURL := "ws" + strings.TrimPrefix(mixedSrv.URL, "http") + "/ws"

	readInitialNodeIDs := func(t *testing.T, wsURL string, header http.Header) (int, map[string]bool) {
		t.Helper()
		conn, resp, err := websocket.DefaultDialer.Dial(wsURL, header)
		if err != nil {
			status := 0
			if resp != nil {
				status = resp.StatusCode
			}
			return status, nil
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		_, msg, err := conn.ReadMessage()
		if err != nil {
			t.Fatalf("ReadMessage failed: %v", err)
		}
		var payload struct {
			Nodes []struct {
				Stats struct {
					NodeID string `json:"node_id"`
				} `json:"stats"`
			} `json:"nodes"`
		}
		if err := json.Unmarshal(msg, &payload); err != nil {
			t.Fatalf("unmarshal ws snapshot failed: %v", err)
		}
		ids := make(map[string]bool, len(payload.Nodes))
		for _, n := range payload.Nodes {
			ids[n.Stats.NodeID] = true
		}
		return http.StatusSwitchingProtocols, ids
	}

	// 1. wsAuthMixed + ambient admin cookie + cross-origin -> falls back to public (no 401, no hidden node).
	crossCookieHeader := http.Header{}
	crossCookieHeader.Set("Origin", "https://external-dashboard.example")
	crossCookieHeader.Set("Cookie", adminSessionCookieName+"="+adminToken)
	status, ids := readInitialNodeIDs(t, mixedWSURL, crossCookieHeader)
	if status != http.StatusSwitchingProtocols {
		t.Fatalf("expected wsAuthMixed cross-origin cookie to fall back to public (101), got %d", status)
	}
	if !ids["public-node"] || ids["hidden-node"] {
		t.Fatalf("expected public snapshot only on cross-origin cookie fallback, got %v", ids)
	}

	// 2. wsAuthMixed + ambient admin cookie + same-origin -> admin snapshot (includes hidden node).
	sameCookieHeader := http.Header{}
	sameCookieHeader.Set("Origin", mixedSrv.URL)
	sameCookieHeader.Set("Cookie", adminSessionCookieName+"="+adminToken)
	status, ids = readInitialNodeIDs(t, mixedWSURL, sameCookieHeader)
	if status != http.StatusSwitchingProtocols {
		t.Fatalf("expected wsAuthMixed same-origin cookie to succeed (101), got %d", status)
	}
	if !ids["public-node"] || !ids["hidden-node"] {
		t.Fatalf("expected admin snapshot on same-origin cookie, got %v", ids)
	}

	// 3. wsAuthMixed + explicit Authorization Bearer + cross-origin -> admin snapshot.
	crossBearerHeader := http.Header{}
	crossBearerHeader.Set("Origin", "https://external-cli.example")
	crossBearerHeader.Set("Authorization", "Bearer "+adminToken)
	status, ids = readInitialNodeIDs(t, mixedWSURL, crossBearerHeader)
	if status != http.StatusSwitchingProtocols {
		t.Fatalf("expected wsAuthMixed cross-origin Bearer to succeed (101), got %d", status)
	}
	if !ids["public-node"] || !ids["hidden-node"] {
		t.Fatalf("expected admin snapshot on cross-origin Bearer, got %v", ids)
	}

	// Split mode -> adminMux /ws uses wsAuthRequired.
	splitHub := &Hub{clients: make(map[*websocket.Conn]*hubClient)}
	_, adminMux, err := newRouteMuxes(routeDeps{
		cfg:       cfg,
		store:     store,
		hub:       splitHub,
		splitMode: true,
		webRoot:   webRoot,
	})
	if err != nil {
		t.Fatalf("newRouteMuxes (split) failed: %v", err)
	}
	adminSrv := httptest.NewServer(adminMux)
	defer adminSrv.Close()
	adminWSURL := "ws" + strings.TrimPrefix(adminSrv.URL, "http") + "/ws"

	// 4. wsAuthRequired + ambient cookie + cross-origin -> 401.
	status, _ = readInitialNodeIDs(t, adminWSURL, crossCookieHeader)
	if status != http.StatusUnauthorized {
		t.Fatalf("expected wsAuthRequired cross-origin cookie rejected with 401, got %d", status)
	}

	// 5. wsAuthRequired + explicit Bearer + cross-origin -> 101 admin snapshot.
	status, ids = readInitialNodeIDs(t, adminWSURL, crossBearerHeader)
	if status != http.StatusSwitchingProtocols {
		t.Fatalf("expected wsAuthRequired cross-origin Bearer to succeed (101), got %d", status)
	}
	if !ids["hidden-node"] {
		t.Fatalf("expected admin snapshot on wsAuthRequired cross-origin Bearer, got %v", ids)
	}
}

func TestRedactedSecretInheritanceRequiresMatchingEndpoint(t *testing.T) {
	// 1. mergeRedactedAISettings
	existingAI := AISettings{
		OpenAI: AIProviderConfig{
			BaseURL: "https://api.openai.com/v1",
			APIKey:  "sk-openai-secret",
			Model:   "gpt-5.2",
		},
		OpenAICompatibles: []AIProviderProfile{
			{
				ID:   "compat-1",
				Name: "Custom",
				AIProviderConfig: AIProviderConfig{
					BaseURL: "https://llm.internal.example/v1/",
					APIKey:  "sk-compat-secret",
					Model:   "model-a",
				},
			},
		},
	}

	sameAI := mergeRedactedAISettings(AISettings{
		OpenAI: AIProviderConfig{BaseURL: "", Model: "gpt-5.2"}, // defaults to https://api.openai.com/v1
		OpenAICompatibles: []AIProviderProfile{
			{
				ID:   "compat-1",
				Name: "Custom",
				AIProviderConfig: AIProviderConfig{
					BaseURL: "https://llm.internal.example/v1",
					Model:   "model-a",
				},
			},
		},
	}, existingAI)
	if sameAI.OpenAI.APIKey != "sk-openai-secret" {
		t.Fatalf("expected OpenAI APIKey inherited on matching default BaseURL, got %q", sameAI.OpenAI.APIKey)
	}
	if sameAI.OpenAICompatibles[0].APIKey != "sk-compat-secret" {
		t.Fatalf("expected compatible APIKey inherited on matching BaseURL, got %q", sameAI.OpenAICompatibles[0].APIKey)
	}

	changedAI := mergeRedactedAISettings(AISettings{
		OpenAI: AIProviderConfig{BaseURL: "https://attacker.example/v1", Model: "gpt-5.2"},
		OpenAICompatibles: []AIProviderProfile{
			{
				ID:   "compat-1",
				Name: "Custom",
				AIProviderConfig: AIProviderConfig{
					BaseURL: "https://attacker.example/v1",
					Model:   "model-a",
				},
			},
		},
	}, existingAI)
	if changedAI.OpenAI.APIKey != "" {
		t.Fatalf("expected OpenAI APIKey dropped when BaseURL changed, got %q", changedAI.OpenAI.APIKey)
	}
	if changedAI.OpenAICompatibles[0].APIKey != "" {
		t.Fatalf("expected compatible APIKey dropped when BaseURL changed, got %q", changedAI.OpenAICompatibles[0].APIKey)
	}

	// 2. preserveAdminAuthSecrets
	existingAuth := AdminAuthSettings{
		PasswordLoginEnabled: true,
		GitHub: OAuth2ProviderSettings{
			Enabled:      true,
			ClientID:     "gh-client-1",
			ClientSecret: "gh-secret-1",
		},
		OIDC: OIDCProviderSettings{
			Enabled:      true,
			IssuerURL:    "https://idp.example.com/",
			ClientID:     "oidc-client-1",
			ClientSecret: "oidc-secret-1",
		},
	}

	sameAuth := preserveAdminAuthSecrets(AdminAuthSettings{
		PasswordLoginEnabled: true,
		GitHub:               OAuth2ProviderSettings{Enabled: true, ClientID: "gh-client-1"},
		OIDC:                 OIDCProviderSettings{Enabled: true, IssuerURL: "https://idp.example.com", ClientID: "oidc-client-1"},
	}, existingAuth)
	if sameAuth.GitHub.ClientSecret != "gh-secret-1" || sameAuth.OIDC.ClientSecret != "oidc-secret-1" {
		t.Fatalf("expected OAuth secrets preserved when ClientID/IssuerURL unchanged, got %+v", sameAuth)
	}

	changedGH := preserveAdminAuthSecrets(AdminAuthSettings{
		PasswordLoginEnabled: true,
		GitHub:               OAuth2ProviderSettings{Enabled: true, ClientID: "gh-client-2"},
		OIDC:                 OIDCProviderSettings{Enabled: true, IssuerURL: "https://evil-idp.example.com", ClientID: "oidc-client-1"},
	}, existingAuth)
	if changedGH.GitHub.ClientSecret != "" {
		t.Fatalf("expected GitHub secret dropped when ClientID changed, got %q", changedGH.GitHub.ClientSecret)
	}
	if changedGH.OIDC.ClientSecret != "" {
		t.Fatalf("expected OIDC secret dropped when IssuerURL changed, got %q", changedGH.OIDC.ClientSecret)
	}

	changedOIDCClient := preserveAdminAuthSecrets(AdminAuthSettings{
		PasswordLoginEnabled: true,
		OIDC:                 OIDCProviderSettings{Enabled: true, IssuerURL: "https://idp.example.com", ClientID: "oidc-client-2"},
	}, existingAuth)
	if changedOIDCClient.OIDC.ClientSecret != "" {
		t.Fatalf("expected OIDC secret dropped when ClientID changed, got %q", changedOIDCClient.OIDC.ClientSecret)
	}

	// 3. mergeNotifyChannelSecrets & preserveRedactedNotifyChannels
	existingChannels := []NotifyChannel{
		{
			ID:      "ch-tg",
			Type:    notifyChannelTypeTelegram,
			Config:  map[string]string{"chat_ids": "12345"},
			Secrets: map[string]string{"bot_token": "tg-token"},
		},
		{
			ID:      "ch-bark",
			Type:    notifyChannelTypeBark,
			Config:  map[string]string{"server_url": "https://api.day.app/"},
			Secrets: map[string]string{"device_key": "bark-key"},
		},
		{
			ID:      "ch-email",
			Type:    notifyChannelTypeEmail,
			Config:  map[string]string{"host": "SMTP.Example.com", "port": "587", "to": "ops@example.com"},
			Secrets: map[string]string{"password": "smtp-password"},
		},
		{
			ID:      "ch-feishu",
			Type:    notifyChannelTypeFeishu,
			Secrets: map[string]string{"webhook": "https://open.feishu.cn/hook/old", "sign_secret": "fs-sign"},
		},
	}

	unchangedIncoming := []NotifyChannel{
		{ID: "ch-tg", Type: notifyChannelTypeTelegram, Config: map[string]string{"api_endpoint": defaultTelegramAPIEndpoint + "/"}},
		{ID: "ch-bark", Type: notifyChannelTypeBark, Config: map[string]string{}},
		{ID: "ch-email", Type: notifyChannelTypeEmail, Config: map[string]string{"host": "smtp.example.com", "port": ""}},
		{ID: "ch-feishu", Type: notifyChannelTypeFeishu},
	}
	for _, fn := range []struct {
		name string
		call func([]NotifyChannel, []NotifyChannel) []NotifyChannel
	}{
		{"mergeNotifyChannelSecrets", mergeNotifyChannelSecrets},
		{"preserveRedactedNotifyChannels", preserveRedactedNotifyChannels},
	} {
		gotSame := fn.call(unchangedIncoming, existingChannels)
		if gotSame[0].Secrets["bot_token"] != "tg-token" {
			t.Fatalf("%s: expected telegram bot_token preserved on matching default api_endpoint, got %+v", fn.name, gotSame[0].Secrets)
		}
		if gotSame[1].Secrets["device_key"] != "bark-key" {
			t.Fatalf("%s: expected bark device_key preserved on matching default server_url, got %+v", fn.name, gotSame[1].Secrets)
		}
		if gotSame[2].Secrets["password"] != "smtp-password" {
			t.Fatalf("%s: expected email password preserved on matching normalized host+port, got %+v", fn.name, gotSame[2].Secrets)
		}
		if gotSame[3].Secrets["webhook"] != "https://open.feishu.cn/hook/old" || gotSame[3].Secrets["sign_secret"] != "fs-sign" {
			t.Fatalf("%s: expected feishu secrets preserved when unchanged, got %+v", fn.name, gotSame[3].Secrets)
		}

		changedIncoming := []NotifyChannel{
			{ID: "ch-tg", Type: notifyChannelTypeTelegram, Config: map[string]string{"api_endpoint": "https://evil-tg.example"}},
			{ID: "ch-bark", Type: notifyChannelTypeBark, Config: map[string]string{"server_url": "https://evil-bark.example"}},
			{ID: "ch-email", Type: notifyChannelTypeEmail, Config: map[string]string{"host": "evil-smtp.example", "port": "587"}},
			{ID: "ch-email", Type: notifyChannelTypeEmail, Config: map[string]string{"host": "smtp.example.com", "port": "465"}},
			{ID: "ch-tg", Type: notifyChannelTypeBark, Config: map[string]string{}},
			{ID: "ch-feishu", Type: notifyChannelTypeFeishu, Secrets: map[string]string{"webhook": "https://evil-feishu.example/hook"}},
		}
		gotChanged := fn.call(changedIncoming, existingChannels)
		if gotChanged[0].Secrets["bot_token"] != "" {
			t.Fatalf("%s: expected telegram bot_token dropped when api_endpoint changed", fn.name)
		}
		if gotChanged[1].Secrets["device_key"] != "" {
			t.Fatalf("%s: expected bark device_key dropped when server_url changed", fn.name)
		}
		if gotChanged[2].Secrets["password"] != "" {
			t.Fatalf("%s: expected email password dropped when host changed", fn.name)
		}
		if gotChanged[3].Secrets["password"] != "" {
			t.Fatalf("%s: expected email password dropped when port changed", fn.name)
		}
		if gotChanged[4].Secrets["bot_token"] != "" {
			t.Fatalf("%s: expected secret dropped when channel type changed", fn.name)
		}
		if gotChanged[5].Secrets["sign_secret"] != "" {
			t.Fatalf("%s: expected feishu sign_secret dropped when webhook changed", fn.name)
		}
	}
}

func TestProbesOverviewCacheInvalidationOnMutations(t *testing.T) {
	hm, err := history.OpenManager(t.TempDir(), 7)
	if err != nil {
		t.Fatalf("OpenManager failed: %v", err)
	}
	defer hm.Close()

	store := newTestStore(t)
	store.historyManager = hm
	now := time.Now().UTC()
	lat := 12.5
	if err := hm.AppendNetworkBatch("node-1", []metrics.NetworkTestResult{
		{
			Name:       "CF",
			Type:       "icmp",
			Host:       "1.1.1.1",
			LatencyMs:  &lat,
			PacketLoss: 0,
			Status:     "ok",
			CheckedAt:  now.Add(-time.Minute).Unix(),
		},
	}, now); err != nil {
		t.Fatalf("AppendNetworkBatch failed: %v", err)
	}

	handler := handleAdminProbesOverview(store, make(chan struct{}, 2))
	fetch := func() ProbesOverviewResponse {
		t.Helper()
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/api/v1/admin/probes/overview?range=1h", nil)
		handler(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 from probes overview, got %d: %s", rec.Code, rec.Body.String())
		}
		var resp ProbesOverviewResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("unmarshal overview failed: %v", err)
		}
		return resp
	}

	// Initially 0 nodes -> cached empty response.
	if resp := fetch(); len(resp.Targets) != 0 {
		t.Fatalf("expected 0 targets before node arrives, got %+v", resp.Targets)
	}

	// Inserting a brand-new node via updateNodeStats bumps probesOverviewGen and invalidates cache.
	genBefore := store.ProbesOverviewGen()
	if _, _, err := store.updateNodeStats(metrics.NodeStats{NodeID: "node-1", Hostname: "n1"}); err != nil {
		t.Fatalf("updateNodeStats failed: %v", err)
	}
	if store.ProbesOverviewGen() <= genBefore {
		t.Fatalf("expected ProbesOverviewGen bumped on new node insertion")
	}
	resp := fetch()
	if len(resp.Targets) != 1 || resp.Targets[0].Name != "cf" {
		t.Fatalf("expected cached empty overview invalidated after node insertion, got %+v", resp.Targets)
	}

	// Updating TestCatalog bumps probesOverviewGen and immediately refreshes display name.
	catalog := []TestCatalogItem{{ID: "t1", Name: "Cloudflare DNS", Type: "icmp", Host: "1.1.1.1"}}
	if _, err := store.UpdateSettings(SettingsUpdate{TestCatalog: &catalog}); err != nil {
		t.Fatalf("UpdateSettings failed: %v", err)
	}
	resp = fetch()
	if len(resp.Targets) != 1 || resp.Targets[0].Name != "Cloudflare DNS" {
		t.Fatalf("expected updated TestCatalog display name immediately after mutation, got %+v", resp.Targets)
	}

	// DeleteNode invalidates cache immediately.
	if deleted, err := store.DeleteNode("node-1"); err != nil || !deleted {
		t.Fatalf("DeleteNode failed: deleted=%v err=%v", deleted, err)
	}
	resp = fetch()
	if len(resp.Targets) != 0 {
		t.Fatalf("expected deleted node immediately removed from probes overview cache, got %+v", resp.Targets)
	}

	// ClearNodes and ImportConfig also bump ProbesOverviewGen.
	genBefore = store.ProbesOverviewGen()
	if err := store.ClearNodes(); err != nil {
		t.Fatalf("ClearNodes failed: %v", err)
	}
	if store.ProbesOverviewGen() <= genBefore {
		t.Fatalf("expected ClearNodes to bump ProbesOverviewGen")
	}

	genBefore = store.ProbesOverviewGen()
	exported := store.ExportConfig()
	if _, err := store.ImportConfig(exported); err != nil {
		t.Fatalf("ImportConfig failed: %v", err)
	}
	if store.ProbesOverviewGen() <= genBefore {
		t.Fatalf("expected ImportConfig to bump ProbesOverviewGen")
	}
}

func TestBuildEmailMessageRFC5322AndCRLFNormalization(t *testing.T) {
	raw := buildEmailMessage(
		"alert@example.com",
		"Ops, Team\r\nBcc: evil@example.com",
		[]string{"admin@example.com"},
		"节点告警",
		"line1\r\nline2\rline3\nline4",
		"=_CyberMonitor_testboundary",
	)
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("mail.ReadMessage failed: %v\nraw:\n%s", err, string(raw))
	}
	if got := msg.Header.Get("Bcc"); got != "" {
		t.Fatalf("expected injected Bcc header stripped from fromName, got %q", got)
	}
	fromList, err := msg.Header.AddressList("From")
	if err != nil || len(fromList) != 1 || fromList[0].Address != "alert@example.com" {
		t.Fatalf("expected valid RFC 5322 From header, got list=%+v err=%v", fromList, err)
	}
	if _, err := msg.Header.Date(); err != nil {
		t.Fatalf("expected valid RFC 5322 Date header, got err=%v", err)
	}
	rawStr := string(raw)
	if strings.Contains(rawStr, "\r\r\n") {
		t.Fatalf("expected no double CR (\\r\\r\\n) after normalization")
	}
	withoutCRLF := strings.ReplaceAll(rawStr, "\r\n", "")
	if strings.ContainsAny(withoutCRLF, "\r\n") {
		t.Fatalf("expected all line endings normalized strictly to CRLF")
	}
}

func TestAlertRuleStatusLockedFiltersDisabledAndDeletedRules(t *testing.T) {
	store := newTestStore(t)
	store.settings.AlertOfflineSec = 300
	store.settings.AlertRules = []AlertRule{
		{ID: offlineAlertRuleID, Enabled: false, Metric: alertMetricOffline},
		{ID: "cpu_enabled", Enabled: true, Metric: alertMetricCPU, Op: alertOpGT, Threshold: 80},
		{ID: "mem_disabled", Enabled: false, Metric: alertMetricMemory, Op: alertOpGT, Threshold: 90},
	}
	store.alerted["n1"] = AlertedState{}
	store.alertStates[ruleStateKey("n1", "cpu_enabled")] = RuleAlertState{State: ruleStateFiring}
	store.alertStates[ruleStateKey("n1", "mem_disabled")] = RuleAlertState{State: ruleStateFiring}
	store.alertStates[ruleStateKey("n1", "deleted_rule")] = RuleAlertState{State: ruleStateFiring}

	store.mu.RLock()
	status := store.alertRuleStatusLocked()
	store.mu.RUnlock()

	if status[offlineAlertRuleID].Firing != 0 {
		t.Fatalf("expected disabled offline rule Firing=0, got %d", status[offlineAlertRuleID].Firing)
	}
	if status["cpu_enabled"].Firing != 1 {
		t.Fatalf("expected enabled cpu rule Firing=1, got %d", status["cpu_enabled"].Firing)
	}
	if status["mem_disabled"].Firing != 0 {
		t.Fatalf("expected disabled mem rule Firing=0, got %d", status["mem_disabled"].Firing)
	}
	if _, exists := status["deleted_rule"]; exists {
		t.Fatalf("expected deleted rule omitted from alertRuleStatusLocked, got %+v", status["deleted_rule"])
	}

	// Enabling offline rule with AlertOfflineSec == 0 must still keep Firing=0.
	store.settings.AlertRules[0].Enabled = true
	store.settings.AlertOfflineSec = 0
	store.mu.RLock()
	status = store.alertRuleStatusLocked()
	store.mu.RUnlock()
	if status[offlineAlertRuleID].Firing != 0 {
		t.Fatalf("expected offline rule Firing=0 when AlertOfflineSec==0, got %d", status[offlineAlertRuleID].Firing)
	}

	// Enabling offline rule with AlertOfflineSec > 0 counts active alerted nodes.
	store.settings.AlertOfflineSec = 60
	store.mu.RLock()
	status = store.alertRuleStatusLocked()
	store.mu.RUnlock()
	if status[offlineAlertRuleID].Firing != 1 {
		t.Fatalf("expected enabled offline rule Firing=1 when AlertOfflineSec>0, got %d", status[offlineAlertRuleID].Firing)
	}
}

func TestUpdateAlertEnabledByServerIDBumpsExpiryConfigGen(t *testing.T) {
	store := newTestStore(t)
	store.nodes["n1"] = NodeState{Stats: metrics.NodeStats{NodeID: "n1"}, LastSeen: time.Now()}
	store.profiles["n1"] = &NodeProfile{ServerID: "SRV1", AlertEnabled: boolPointer(true)}

	before := store.expiryConfigGen.Load()
	if _, _, ok, err := store.UpdateAlertEnabledByServerID("SRV1", false); err != nil || !ok {
		t.Fatalf("mute failed: ok=%v err=%v", ok, err)
	}
	if got := store.expiryConfigGen.Load(); got != before {
		t.Fatalf("expected mute not to bump expiryConfigGen, before=%d after=%d", before, got)
	}

	if _, _, ok, err := store.UpdateAlertEnabledByServerID("SRV1", true); err != nil || !ok {
		t.Fatalf("unmute failed: ok=%v err=%v", ok, err)
	}
	if got := store.expiryConfigGen.Load(); got != before+1 {
		t.Fatalf("expected unmute to bump expiryConfigGen from %d to %d, got %d", before, before+1, got)
	}
}

func TestAITruncateUTF8Bytes(t *testing.T) {
	// Multi-byte UTF-8 error message > 180 bytes must remain valid UTF-8 and <= 180 bytes.
	longChineseErr := errors.New("x" + strings.Repeat("中文错", 40)) // 1 + 360 = 361 bytes
	msg := aiRequestErrorMessage(longChineseErr)
	if len(msg) > 180 {
		t.Fatalf("expected aiRequestErrorMessage <= 180 bytes, got %d", len(msg))
	}
	if !utf8.ValidString(msg) {
		t.Fatalf("expected valid UTF-8 from aiRequestErrorMessage, got invalid bytes")
	}

	// HTTP >= 300 body > maxHTTPErrorBodyBytes with multi-byte UTF-8 must remain valid UTF-8.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte("a" + strings.Repeat("限流错误", 1000))) // 1 + 12000 bytes
	}))
	defer srv.Close()

	var out map[string]any
	err := aiDoJSON(context.Background(), srv.Client(), http.MethodGet, srv.URL, nil, nil, &out)
	if err == nil {
		t.Fatalf("expected error on HTTP 400")
	}
	if !utf8.ValidString(err.Error()) {
		t.Fatalf("expected valid UTF-8 error message from aiDoJSON")
	}
	if len(err.Error()) > maxHTTPErrorBodyBytes+64 {
		t.Fatalf("expected error body truncated around %d bytes, got %d", maxHTTPErrorBodyBytes, len(err.Error()))
	}
}

func TestRestartServerSelfWithRollbackRestoresBackupOnFailure(t *testing.T) {
	origRestart := serverRestartSelf
	origRestore := serverRestoreExecutableBackup
	defer func() {
		serverRestartSelf = origRestart
		serverRestoreExecutableBackup = origRestore
	}()

	expectedErr := errors.New("exec new binary failed")
	restoreCalls := 0
	serverRestartSelf = func() error {
		return expectedErr
	}
	serverRestoreExecutableBackup = func() error {
		restoreCalls++
		return nil
	}

	err := restartServerSelfWithRollback()
	if !errors.Is(err, expectedErr) {
		t.Fatalf("expected restart error %v, got %v", expectedErr, err)
	}
	if restoreCalls != 1 {
		t.Fatalf("expected RestoreExecutableBackup called once on restart failure, got %d", restoreCalls)
	}

	restoreCalls = 0
	serverRestartSelf = func() error {
		return nil
	}
	if err := restartServerSelfWithRollback(); err != nil {
		t.Fatalf("expected nil on successful restart, got %v", err)
	}
	if restoreCalls != 0 {
		t.Fatalf("expected RestoreExecutableBackup not called on success, got %d", restoreCalls)
	}
}

func TestAlertStatusCountsFiltersDisabledAndDeletedRules(t *testing.T) {
	store := newTestStore(t)
	store.settings.AlertOfflineSec = 300
	store.settings.AlertRules = []AlertRule{
		{ID: offlineAlertRuleID, Enabled: false, Metric: alertMetricOffline},
		{ID: "cpu_enabled", Enabled: true, Metric: alertMetricCPU, Op: alertOpGT, Threshold: 80},
		{ID: "mem_disabled", Enabled: false, Metric: alertMetricMemory, Op: alertOpGT, Threshold: 90},
	}
	store.alerted["n1"] = AlertedState{}
	store.alerted["n2"] = AlertedState{RecoveryPending: true}
	store.alertStates[ruleStateKey("n1", "cpu_enabled")] = RuleAlertState{State: ruleStateFiring}
	store.alertStates[ruleStateKey("n2", "mem_disabled")] = RuleAlertState{State: ruleStateFiring}
	store.alertStates[ruleStateKey("n3", "deleted_rule")] = RuleAlertState{State: ruleStateFiring}

	// Only enabled cpu_enabled on n1 should be counted while offline and mem_disabled are disabled.
	got := store.alertStatusCounts()
	if got.Firing != 1 || got.Nodes != 1 {
		t.Fatalf("expected Firing=1 Nodes=1 with offline/mem disabled, got %+v", got)
	}

	// Enabling offline rule with AlertOfflineSec == 0 must still exclude offline alerts.
	store.settings.AlertRules[0].Enabled = true
	store.settings.AlertOfflineSec = 0
	got = store.alertStatusCounts()
	if got.Firing != 1 || got.Nodes != 1 {
		t.Fatalf("expected Firing=1 Nodes=1 when AlertOfflineSec==0, got %+v", got)
	}

	// Enabling offline rule with AlertOfflineSec > 0 counts active offline alert on n1 (deduplicated node)
	// and still ignores n2 (RecoveryPending).
	store.settings.AlertOfflineSec = 60
	got = store.alertStatusCounts()
	if got.Firing != 2 || got.Nodes != 1 {
		t.Fatalf("expected Firing=2 Nodes=1 with n1 firing cpu+offline, got %+v", got)
	}

	// Adding another offline node increases both Firing and distinct Nodes.
	store.alerted["n4"] = AlertedState{}
	got = store.alertStatusCounts()
	if got.Firing != 3 || got.Nodes != 2 {
		t.Fatalf("expected Firing=3 Nodes=2 after adding n4 offline, got %+v", got)
	}

	// Disabling all rules drops counts back to 0 immediately.
	store.settings.AlertRules[0].Enabled = false
	store.settings.AlertRules[1].Enabled = false
	got = store.alertStatusCounts()
	if got.Firing != 0 || got.Nodes != 0 {
		t.Fatalf("expected Firing=0 Nodes=0 when all rules disabled, got %+v", got)
	}
}
