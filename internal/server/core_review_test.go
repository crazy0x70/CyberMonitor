package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"cyber_monitor/internal/metrics"
	"cyber_monitor/internal/server/history"
	"cyber_monitor/internal/updater"

	"github.com/gorilla/websocket"
)

func TestCoreAdminAuthLockoutExportAndResetPassword(t *testing.T) {
	store := newTestStore(t)

	// 1. Disabling password login without any configured OAuth/OIDC provider must fail with validation error.
	noProvider := AdminAuthSettings{PasswordLoginEnabled: false}
	if _, err := store.UpdateSettings(SettingsUpdate{AdminAuth: &noProvider}); err == nil {
		t.Fatalf("expected disabling password login without OAuth provider to be rejected")
	}

	// 2. Enabled GitHub provider WITHOUT allowlist is NOT ready -> disabling password login must still fail.
	ghNoAllowlist := AdminAuthSettings{
		PasswordLoginEnabled: false,
		GitHub: OAuth2ProviderSettings{
			Enabled:      true,
			ClientID:     "gh-client-id",
			ClientSecret: "gh-secret-value",
		},
	}
	if _, err := store.UpdateSettings(SettingsUpdate{AdminAuth: &ghNoAllowlist}); err == nil {
		t.Fatalf("expected disabling password login with GitHub missing allowlist to be rejected")
	}

	// 3. Enabled OIDC provider with invalid issuer URL (http://) must fail.
	oidcBadIssuer := AdminAuthSettings{
		PasswordLoginEnabled: false,
		OIDC: OIDCProviderSettings{
			Enabled:         true,
			IssuerURL:       "http://insecure.example.com",
			ClientID:        "oidc-id",
			ClientSecret:    "oidc-secret",
			AllowedSubjects: []string{"sub-1"},
		},
	}
	if _, err := store.UpdateSettings(SettingsUpdate{AdminAuth: &oidcBadIssuer}); err == nil {
		t.Fatalf("expected disabling password login with non-HTTPS OIDC issuer to be rejected")
	}

	// 4. Valid GitHub provider with allowlist allows disabling password login.
	ghValid := AdminAuthSettings{
		PasswordLoginEnabled: false,
		GitHub: OAuth2ProviderSettings{
			Enabled:       true,
			ClientID:      "gh-client-id",
			ClientSecret:  "gh-secret-value",
			AllowedLogins: []string{"admin-user"},
		},
	}
	view, err := store.UpdateSettings(SettingsUpdate{AdminAuth: &ghValid})
	if err != nil {
		t.Fatalf("expected valid GitHub OAuth to allow disabling password login, got %v", err)
	}
	if view.AdminAuth.PasswordLoginEnabled {
		t.Fatalf("expected view.AdminAuth.PasswordLoginEnabled=false")
	}

	// 5. ExportConfig double-redaction must preserve PasswordLoginEnabled=false while redacting secrets.
	exported := store.ExportConfig()
	if exported.Settings.AdminAuth.PasswordLoginEnabled {
		t.Fatalf("expected ExportConfig to preserve PasswordLoginEnabled=false across redaction")
	}
	if exported.Settings.AdminAuth.GitHub.ClientSecret != "" {
		t.Fatalf("expected exported GitHub ClientSecret redacted to empty, got %q", exported.Settings.AdminAuth.GitHub.ClientSecret)
	}

	// 6. ResetAdminPassword must re-enable PasswordLoginEnabled so CLI reset recovers from OAuth lockout.
	dataDir := t.TempDir()
	dataPath := filepath.Join(dataDir, "state.json")
	store.dataPath = dataPath
	if err := store.persist(); err != nil {
		t.Fatalf("persist failed: %v", err)
	}
	res, err := ResetAdminPassword(dataDir)
	if err != nil {
		t.Fatalf("ResetAdminPassword failed: %v", err)
	}
	if strings.TrimSpace(res.AdminPass) == "" {
		t.Fatalf("expected non-empty reset password")
	}
	loaded, ok, err := loadPersistedData(dataPath)
	if err != nil || !ok {
		t.Fatalf("loadPersistedData failed: ok=%v err=%v", ok, err)
	}
	if !loaded.Settings.AdminAuth.PasswordLoginEnabled {
		t.Fatalf("expected ResetAdminPassword to re-enable PasswordLoginEnabled")
	}
}

func TestCoreGroupMovesPruningAndConfigImportValidation(t *testing.T) {
	store := newTestStore(t)
	store.nodes["n1"] = NodeState{
		Stats:    metrics.NodeStats{NodeID: "n1", Hostname: "n1"},
		LastSeen: time.Now(),
	}
	store.profiles["n1"] = &NodeProfile{
		Alias:        "Node 1",
		Group:        "prod",
		Groups:       []string{"prod"},
		AlertEnabled: boolPointer(true),
	}
	store.settings.Groups = []string{"prod", "staging"}
	store.settings.GroupTree = []GroupNode{{Name: "prod"}, {Name: "staging"}}
	store.settings.AlertRules = []AlertRule{
		{
			ID: "r-cpu", Name: "CPU", Metric: "cpu", Op: "gt", Threshold: 80,
			DurationSec: 60, Enabled: true,
			Scope: AlertScope{Mode: "include", Groups: []string{"prod", "staging"}},
		},
	}
	store.settings.TestCatalog = []TestCatalogItem{
		{
			ID: "t1", Name: "CF", Type: "icmp", Host: "1.1.1.1",
			Scope: &AlertScope{Mode: "include", Groups: []string{"prod", "staging"}},
		},
	}

	// 1. GroupMoves migrates AlertRules[].Scope.Groups and TestCatalog[].Scope.Groups,
	//    and deleting "staging" prunes dangling group refs.
	newTree := []GroupNode{{Name: "production"}}
	moves := []GroupMove{{From: "prod", To: "production"}}
	view, err := store.UpdateSettings(SettingsUpdate{
		GroupTree:  &newTree,
		GroupMoves: &moves,
	})
	if err != nil {
		t.Fatalf("UpdateSettings with GroupMoves failed: %v", err)
	}
	if len(view.AlertRules) != 1 || len(view.AlertRules[0].Scope.Groups) != 1 || view.AlertRules[0].Scope.Groups[0] != "production" {
		t.Fatalf("expected AlertRule Scope.Groups migrated & pruned to [production], got %+v", view.AlertRules)
	}
	if len(view.TestCatalog) != 1 || view.TestCatalog[0].Scope == nil || len(view.TestCatalog[0].Scope.Groups) != 1 || view.TestCatalog[0].Scope.Groups[0] != "production" {
		t.Fatalf("expected TestCatalog Scope.Groups migrated & pruned to [production], got %+v", view.TestCatalog)
	}

	// 2. Updating Groups without GroupTree reconciles GroupTree.
	updatedGroups := []string{"production", "edge"}
	view, err = store.UpdateSettings(SettingsUpdate{Groups: &updatedGroups})
	if err != nil {
		t.Fatalf("UpdateSettings(Groups) failed: %v", err)
	}
	if len(view.GroupTree) != 2 || view.GroupTree[0].Name != "production" || view.GroupTree[1].Name != "edge" {
		t.Fatalf("expected GroupTree reconciled from Groups, got %+v", view.GroupTree)
	}

	// 3. UpdateProfile changing node's group out of scope prunes stale firing state.
	store.alertStates[ruleStateKey("n1", "r-cpu")] = RuleAlertState{State: ruleStateFiring}
	edgeSel := []string{"edge"}
	if _, ok, err := store.UpdateProfile("n1", NodeProfileUpdate{Groups: &edgeSel}); err != nil || !ok {
		t.Fatalf("UpdateProfile failed: ok=%v err=%v", ok, err)
	}
	if _, exists := store.alertStates[ruleStateKey("n1", "r-cpu")]; exists {
		t.Fatalf("expected stale firing alertState pruned after node moved out of rule scope")
	}

	// 4. ImportConfig rejects unsupported future version > configExportVersion.
	exported := store.ExportConfig()
	exported.Version = configExportVersion + 1
	if _, err := store.ImportConfig(exported); err == nil {
		t.Fatalf("expected ImportConfig to reject version > %d", configExportVersion)
	}

	// 5. ImportConfig applies new profiles BEFORE pruning stale alertStates & alerted for muted nodes.
	store.profiles["n1"].Groups = []string{"production"}
	store.alertStates[ruleStateKey("n1", "r-cpu")] = RuleAlertState{State: ruleStateFiring}
	store.alerted["n1"] = AlertedState{OfflineSince: time.Now()}
	validExport := store.ExportConfig()
	prof := validExport.Profiles["n1"]
	prof.AlertEnabled = boolPointer(false)
	validExport.Profiles["n1"] = prof
	if _, err := store.ImportConfig(validExport); err != nil {
		t.Fatalf("ImportConfig failed: %v", err)
	}
	if _, exists := store.alertStates[ruleStateKey("n1", "r-cpu")]; exists {
		t.Fatalf("expected ImportConfig to prune alertStates for muted imported profile")
	}
	if _, exists := store.alerted["n1"]; exists {
		t.Fatalf("expected ImportConfig to clear alerted state for muted imported profile")
	}
}

func TestCoreTestCatalogScopeDeepCopyRace(t *testing.T) {
	store := newTestStore(t)
	store.settings.TestCatalog = []TestCatalogItem{
		{
			ID: "t1", Name: "CF", Type: "icmp", Host: "1.1.1.1",
			Scope: &AlertScope{Mode: "include", Nodes: []string{"n1", "n2", "n3"}},
		},
	}
	for _, id := range []string{"n1", "n2", "n3"} {
		store.nodes[id] = NodeState{Stats: metrics.NodeStats{NodeID: id}, LastSeen: time.Now()}
		store.profiles[id] = &NodeProfile{Alias: id}
	}

	// Verify SettingsView deep-copies TestCatalog[].Scope.
	view := store.SettingsView()
	view.TestCatalog[0].Scope.Nodes[0] = "mutated"
	if store.settings.TestCatalog[0].Scope.Nodes[0] == "mutated" {
		t.Fatalf("SettingsView returned aliased TestCatalog[].Scope pointer")
	}

	// Hammer concurrent readers (SettingsView / ExportConfig) against DeleteNode / ClearNodes under -race.
	var wg sync.WaitGroup
	stop := make(chan struct{})
	wg.Add(2)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				v := store.SettingsView()
				for _, item := range v.TestCatalog {
					if item.Scope != nil {
						_ = len(item.Scope.Nodes)
					}
				}
				exp := store.ExportConfig()
				_ = len(exp.Settings.TestCatalog)
			}
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = store.DeleteNode("n1")
		_, _ = store.DeleteNode("n2")
		_ = store.ClearNodes()
		close(stop)
	}()
	wg.Wait()
}

func TestCoreDeleteAndClearNodesCleanupAllHistoryAndRateLimits(t *testing.T) {
	dataDir := t.TempDir()
	hm, err := history.OpenManager(dataDir, 7)
	if err != nil {
		t.Fatalf("OpenManager failed: %v", err)
	}
	defer hm.Close()

	store := newTestStore(t)
	store.dataPath = filepath.Join(dataDir, "state.json")
	store.historyManager = hm

	now := time.Now().UTC()
	lat := 12.5
	for _, id := range []string{"node-a", "node-b"} {
		store.nodes[id] = NodeState{
			Stats:    metrics.NodeStats{NodeID: id, Hostname: id},
			LastSeen: now,
		}
		store.profiles[id] = &NodeProfile{Alias: id}
		store.alerted[id] = AlertedState{OfflineSince: now}
		store.alertStates[ruleStateKey(id, "r1")] = RuleAlertState{State: ruleStateFiring}
		store.offlineSessions[id] = OfflineSessionState{StartedAt: now.Add(-time.Minute).Unix()}
		store.allowAgentRate("register:"+id, time.Minute, 10, now, false)

		if err := hm.NetworkStore().AppendMigrationSamples([]history.MigrationSample{{
			NodeID: id,
			Test: metrics.NetworkTestResult{
				Name: "CF", Type: "icmp", Host: "1.1.1.1",
				LatencyMs: &lat, PacketLoss: 0, Status: "ok", CheckedAt: now.Add(-time.Minute).Unix(),
			},
		}}); err != nil {
			t.Fatalf("AppendMigrationSamples(%s) failed: %v", id, err)
		}
		if err := hm.ResourceStore().Observe(id, metrics.NodeStats{
			CPU:    metrics.CPUInfo{UsagePercent: 25},
			Memory: metrics.MemInfo{Total: 1024, Used: 512, UsedPercent: 50},
		}, now.Add(-time.Minute)); err != nil {
			t.Fatalf("Resource.Observe(%s) failed: %v", id, err)
		}
		if err := hm.OfflineStore().AppendEvent(id, now.Add(-time.Minute), 30*time.Second); err != nil {
			t.Fatalf("Offline.AppendEvent(%s) failed: %v", id, err)
		}
	}
	if err := hm.ResourceStore().FlushExpired(now.Add(time.Minute)); err != nil {
		t.Fatalf("FlushExpired failed: %v", err)
	}

	// 1. DeleteNode("node-a") removes all in-memory state, register rate limit, and all 3 TSDB stores.
	deleted, err := store.DeleteNode("node-a")
	if err != nil || !deleted {
		t.Fatalf("DeleteNode(node-a) failed: deleted=%v err=%v", deleted, err)
	}
	store.mu.RLock()
	_, regExists := store.agentRegisterRate["register:node-a"]
	store.mu.RUnlock()
	if regExists {
		t.Fatalf("expected register:node-a rate bucket cleared on DeleteNode")
	}
	for name, fn := range map[string]func(string) (bool, error){
		"network":  hm.NetworkStore().HasNodeHistory,
		"resource": hm.ResourceStore().HasNodeHistory,
		"offline":  hm.OfflineStore().HasNodeHistory,
	} {
		hasA, err := fn("node-a")
		if err != nil || hasA {
			t.Fatalf("expected node-a removed from %s store, has=%v err=%v", name, hasA, err)
		}
		hasB, err := fn("node-b")
		if err != nil || !hasB {
			t.Fatalf("expected node-b preserved in %s store, has=%v err=%v", name, hasB, err)
		}
	}

	// 2. ClearNodes removes remaining node-b across memory and all 3 TSDB stores.
	if err := store.ClearNodes(); err != nil {
		t.Fatalf("ClearNodes failed: %v", err)
	}
	for name, fn := range map[string]func(string) (bool, error){
		"network":  hm.NetworkStore().HasNodeHistory,
		"resource": hm.ResourceStore().HasNodeHistory,
		"offline":  hm.OfflineStore().HasNodeHistory,
	} {
		hasB, err := fn("node-b")
		if err != nil || hasB {
			t.Fatalf("expected node-b removed from %s store after ClearNodes, has=%v err=%v", name, hasB, err)
		}
	}
}

func TestCoreAlertCountsAndRuleStatusFilterMutedAndOutOfScope(t *testing.T) {
	store := newTestStore(t)
	store.settings.AlertRules = []AlertRule{
		{
			ID: "r-cpu", Name: "CPU", Metric: "cpu", Op: "gt", Threshold: 80,
			DurationSec: 60, Enabled: true,
			Scope: AlertScope{Mode: "include", Groups: []string{"prod"}},
		},
		{
			ID: offlineAlertRuleID, Name: "Offline", Metric: alertMetricOffline,
			DurationSec: 60, Enabled: true,
			Scope: AlertScope{Mode: "include", Groups: []string{"prod"}},
		},
	}
	store.profiles["n-valid"] = &NodeProfile{Groups: []string{"prod"}, AlertEnabled: boolPointer(true)}
	store.profiles["n-muted"] = &NodeProfile{Groups: []string{"prod"}, AlertEnabled: boolPointer(false)}
	store.profiles["n-other"] = &NodeProfile{Groups: []string{"dev"}, AlertEnabled: boolPointer(true)}

	for _, id := range []string{"n-valid", "n-muted", "n-other"} {
		store.alertStates[ruleStateKey(id, "r-cpu")] = RuleAlertState{State: ruleStateFiring}
		store.alerted[id] = AlertedState{OfflineSince: time.Now()}
	}

	counts := store.alertStatusCounts()
	if counts.Firing != 2 || counts.Nodes != 1 {
		t.Fatalf("expected counts={Firing:2 Nodes:1} (only n-valid for r-cpu and r-off), got %+v", counts)
	}

	store.mu.RLock()
	ruleStatus := store.alertRuleStatusLocked()
	store.mu.RUnlock()
	if ruleStatus["r-cpu"].Firing != 1 {
		t.Fatalf("expected r-cpu Firing=1, got %+v", ruleStatus["r-cpu"])
	}
	if ruleStatus[offlineAlertRuleID].Firing != 1 {
		t.Fatalf("expected offline Firing=1, got %+v", ruleStatus[offlineAlertRuleID])
	}
}

func TestCoreProxyCookiesOAuthSplitPortAndGzip(t *testing.T) {
	// 1. adminCookiePath with/without trustedProxyHeaders.
	req := httptest.NewRequest(http.MethodGet, "https://panel.example.com/api/v1/login", nil)
	req.Header.Set("X-Forwarded-Prefix", "/monitor/")
	if got := adminCookiePath(req, false); got != "/" {
		t.Fatalf("expected adminCookiePath=/ when proxy untrusted, got %q", got)
	}
	if got := adminCookiePath(req, true); got != "/monitor" {
		t.Fatalf("expected adminCookiePath=/monitor when proxy trusted, got %q", got)
	}

	// 2. forwardedForClientIP picks rightmost valid IP and canonicalizes IPv4, IPv4:port, IPv6, [IPv6]:port.
	cases := []struct {
		raw  []string
		want string
	}{
		{[]string{"10.0.0.1, 203.0.113.5:54321"}, "203.0.113.5"},
		{[]string{"[2001:db8::1]:8443"}, "2001:db8::1"},
		{[]string{"2001:0db8:0000:0000::0001"}, "2001:db8::1"},
		{[]string{"198.51.100.7, invalid"}, ""},
	}
	for _, tc := range cases {
		if got := forwardedForClientIP(tc.raw); got != tc.want {
			t.Fatalf("forwardedForClientIP(%v) = %q, want %q", tc.raw, got, tc.want)
		}
	}

	// 3. acceptsGzip respects q=0 rejection and gzipMiddleware skips 204/304.
	rZero := httptest.NewRequest(http.MethodGet, "/", nil)
	rZero.Header.Set("Accept-Encoding", "gzip;q=0, br;q=1")
	if acceptsGzip(rZero) {
		t.Fatalf("expected acceptsGzip=false for gzip;q=0")
	}
	rPos := httptest.NewRequest(http.MethodGet, "/", nil)
	rPos.Header.Set("Accept-Encoding", "deflate, gzip; q=0.5")
	if !acceptsGzip(rPos) {
		t.Fatalf("expected acceptsGzip=true for gzip;q=0.5")
	}
	gzHandler := withGzip(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	rec204 := httptest.NewRecorder()
	req204 := httptest.NewRequest(http.MethodGet, "/", nil)
	req204.Header.Set("Accept-Encoding", "gzip")
	gzHandler.ServeHTTP(rec204, req204)
	if rec204.Code != http.StatusNoContent || rec204.Header().Get("Content-Encoding") != "" || rec204.Body.Len() != 0 {
		t.Fatalf("expected 204 without gzip headers/body, got code=%d enc=%q bodyLen=%d", rec204.Code, rec204.Header().Get("Content-Encoding"), rec204.Body.Len())
	}

	// 4. Split-port separation, /dashboard X-Forwarded-Prefix, /api/v1/agent/register normalization,
	//    and OAuth callback rate limiting.
	store := newTestStore(t)
	store.settings.AgentToken = "bootstrap-secret-token"
	store.settings.AdminPath = "/secret-admin"
	webRoot, err := fs.Sub(webFS, "web")
	if err != nil {
		t.Fatalf("fs.Sub failed: %v", err)
	}
	hub := &Hub{clients: make(map[*websocket.Conn]*hubClient)}
	aAPI := newAgentAPI(store, hub)
	publicMux, adminMux, err := newRouteMuxes(routeDeps{
		cfg:                 Config{JWTSecret: "test-jwt-secret"},
		store:               store,
		hub:                 hub,
		agentAPI:            aAPI,
		splitMode:           true,
		trustedProxyHeaders: true,
		webRoot:             webRoot,
	})
	if err != nil {
		t.Fatalf("newRouteMuxes failed: %v", err)
	}

	// Public mux must NOT expose admin login or admin settings in split mode.
	for _, path := range []string{"/api/v1/login", "/api/v1/admin/settings"} {
		rec := httptest.NewRecorder()
		publicMux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusNotFound {
			t.Fatalf("expected publicMux %s -> 404 in split mode, got %d", path, rec.Code)
		}
	}

	// Admin path redirect on adminMux respects X-Forwarded-Prefix.
	recAdmin := httptest.NewRecorder()
	reqAdmin := httptest.NewRequest(http.MethodGet, "/secret-admin", nil)
	reqAdmin.Header.Set("X-Forwarded-Prefix", "/cm")
	adminMux.ServeHTTP(recAdmin, reqAdmin)
	if recAdmin.Code != http.StatusFound || recAdmin.Header().Get("Location") != "/cm/secret-admin/" {
		t.Fatalf("expected /secret-admin redirect to /cm/secret-admin/, got %d loc=%q", recAdmin.Code, recAdmin.Header().Get("Location"))
	}

	// Non-split /dashboard redirect respects X-Forwarded-Prefix.
	nonSplitMux, _, err := newRouteMuxes(routeDeps{
		cfg:                 Config{JWTSecret: "test-jwt-secret"},
		store:               store,
		hub:                 hub,
		agentAPI:            aAPI,
		splitMode:           false,
		trustedProxyHeaders: true,
		webRoot:             webRoot,
	})
	if err != nil {
		t.Fatalf("newRouteMuxes(non-split) failed: %v", err)
	}
	recDash := httptest.NewRecorder()
	reqDash := httptest.NewRequest(http.MethodGet, "/dashboard", nil)
	reqDash.Header.Set("X-Forwarded-Prefix", "/cm")
	nonSplitMux.ServeHTTP(recDash, reqDash)
	if recDash.Code != http.StatusFound || recDash.Header().Get("Location") != "/cm/" {
		t.Fatalf("expected /dashboard redirect to /cm/, got %d loc=%q", recDash.Code, recDash.Header().Get("Location"))
	}

	// /api/v1/agent/register normalizes node_id before returning.
	recReg := httptest.NewRecorder()
	reqReg := httptest.NewRequest(http.MethodPost, "/api/v1/agent/register?node_id=%20node-norm%20", nil)
	reqReg.Header.Set("X-AGENT-TOKEN", "bootstrap-secret-token")
	publicMux.ServeHTTP(recReg, reqReg)
	if recReg.Code != http.StatusOK {
		t.Fatalf("expected register 200, got %d body=%s", recReg.Code, recReg.Body.String())
	}
	var regResp map[string]string
	if err := json.Unmarshal(recReg.Body.Bytes(), &regResp); err != nil {
		t.Fatalf("unmarshal register response failed: %v", err)
	}
	if regResp["node_id"] != "node-norm" || strings.TrimSpace(regResp["agent_token"]) == "" {
		t.Fatalf("expected normalized node_id='node-norm' and non-empty token, got %+v", regResp)
	}

	// OAuth callback enforces per-IP rate limit (429 after adminOAuthStartRateLimit calls).
	hit429 := false
	for i := 0; i < adminOAuthStartRateLimit+5; i++ {
		recCB := httptest.NewRecorder()
		reqCB := httptest.NewRequest(http.MethodGet, "/api/v1/login/oauth/callback?state=bad&code=bad", nil)
		reqCB.RemoteAddr = "198.51.100.42:12345"
		adminMux.ServeHTTP(recCB, reqCB)
		if recCB.Code == http.StatusTooManyRequests {
			hit429 = true
			break
		}
	}
	if !hit429 {
		t.Fatalf("expected OAuth callback to rate-limit with 429 after %d requests", adminOAuthStartRateLimit)
	}
}

func TestCoreWebSocketHubCloseAllQuotaAndNoRedirectWebhook(t *testing.T) {
	// 1. Hub.AddWithOnClose invokes onClose synchronously and rejects clients after CloseAll.
	hub := &Hub{clients: make(map[*websocket.Conn]*hubClient)}
	var closedCount atomic.Int32
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	srvConnCh := make(chan *websocket.Conn, 1)
	wsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := upgrader.Upgrade(w, r, nil)
		if err == nil {
			srvConnCh <- c
		}
	}))
	defer wsSrv.Close()

	wsURL := "ws" + strings.TrimPrefix(wsSrv.URL, "http")
	clientConn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("ws dial failed: %v", err)
	}
	defer clientConn.Close()
	srvConn := <-srvConnCh

	if _, err := hub.AddWithOnClose(srvConn, publicVariantBalanced, "", time.Time{}, nil, func() { closedCount.Add(1) }); err != nil {
		t.Fatalf("expected AddWithOnClose to succeed before CloseAll, got %v", err)
	}
	hub.Remove(srvConn)
	if closedCount.Load() != 1 {
		t.Fatalf("expected onClose invoked once on Remove, got %d", closedCount.Load())
	}
	hub.CloseAll()
	if _, err := hub.AddWithOnClose(srvConn, publicVariantBalanced, "", time.Time{}, nil, func() { closedCount.Add(1) }); err == nil {
		t.Fatalf("expected AddWithOnClose to return error after CloseAll")
	}

	// 2. Live notify HTTP clients return http.ErrUseLastResponse (do NOT follow redirects), and restricted client rejects loopback.
	var targetHits atomic.Int32
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer targetSrv.Close()
	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, targetSrv.URL, http.StatusTemporaryRedirect)
	}))
	defer redirSrv.Close()

	resp, err := sfNotifyClientAllowPrivate().Get(redirSrv.URL)
	if err != nil {
		t.Fatalf("expected 307 response without transport error, got %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusTemporaryRedirect || targetHits.Load() != 0 {
		t.Fatalf("expected 307 without following redirect, got status=%d targetHits=%d", resp.StatusCode, targetHits.Load())
	}
	if err := sfNotifyClient().CheckRedirect(nil, nil); !errors.Is(err, http.ErrUseLastResponse) {
		t.Fatalf("expected sfNotifyClient CheckRedirect=ErrUseLastResponse, got %v", err)
	}
	if _, err := sfNotifyClient().Get(redirSrv.URL); err == nil {
		t.Fatalf("expected sfNotifyClient to reject loopback target")
	}
}

func TestCoreProbesOverviewPartialFailureAndCancellation(t *testing.T) {
	// 1. Partial/full failure in probes overview (closed network store) is NOT cached.
	dataDir := t.TempDir()
	hm, err := history.OpenManager(dataDir, 7)
	if err != nil {
		t.Fatalf("OpenManager failed: %v", err)
	}
	store := newTestStore(t)
	store.historyManager = hm
	store.nodes["n1"] = NodeState{Stats: metrics.NodeStats{NodeID: "n1"}, LastSeen: time.Now()}
	store.profiles["n1"] = &NodeProfile{Alias: "n1"}

	// Close network store to force a query error on n1.
	_ = hm.Close()

	sem := make(chan struct{}, 2)
	handler := handleAdminProbesOverview(store, sem)

	rec1 := httptest.NewRecorder()
	handler.ServeHTTP(rec1, httptest.NewRequest(http.MethodGet, "/api/v1/admin/probes/overview?range=1h", nil))
	if rec1.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 when all node queries fail, got %d", rec1.Code)
	}

	// Re-open healthy history store and verify the failed result was NOT cached.
	hm2, err := history.OpenManager(t.TempDir(), 7)
	if err != nil {
		t.Fatalf("OpenManager 2 failed: %v", err)
	}
	defer hm2.Close()
	store.historyManager = hm2

	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/api/v1/admin/probes/overview?range=1h", nil))
	if rec2.Code != http.StatusOK {
		t.Fatalf("expected 200 after recovering history store (failed call must not be cached), got %d", rec2.Code)
	}

	// 2. Singleflight cancels in-flight query cleanly when all callers cancel while blocked on sem.
	blockedSem := make(chan struct{}, 1)
	blockedSem <- struct{}{}
	handler2 := handleAdminProbesOverview(store, blockedSem)
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(30 * time.Millisecond)
		cancel()
	}()
	recCancel := httptest.NewRecorder()
	handler2.ServeHTTP(recCancel, httptest.NewRequest(http.MethodGet, "/api/v1/admin/probes/overview?range=1h", nil).WithContext(ctx))
	if recCancel.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on cancelled overview request, got %d", recCancel.Code)
	}
	<-blockedSem
}

func TestCoreLoggingSanitizationRotationAndSystemUpdateRecovery(t *testing.T) {
	// 1. sanitizeLogSecrets & sanitizingLogWriter redact secrets and satisfy io.MultiWriter contract.
	rawLine := "err https://api.telegram.org/bot123456:ABCDEF_secretToken99/sendMessage " +
		"https://open.feishu.cn/open-apis/bot/v2/hook/feishu-secret-abc " +
		"https://hooks.slack.com/services/T123/B456/slacksecret " +
		"https://api.day.app/barkSecretKey/title " +
		"https://example.com?access_token=tok123&api_key=k999 " +
		"Authorization: Bearer jwt-secret-val Cookie: cm_admin_session=sess-secret " +
		"初始管理员密码: MyPlainPass123\n"

	var buf bytes.Buffer
	mw := io.MultiWriter(sanitizingLogWriter{dst: &buf})
	n, err := mw.Write([]byte(rawLine))
	if err != nil || n != len(rawLine) {
		t.Fatalf("sanitizingLogWriter MultiWriter failed: n=%d want=%d err=%v", n, len(rawLine), err)
	}
	out := buf.String()
	for _, secret := range []string{"123456:ABCDEF_secretToken99", "feishu-secret-abc", "slacksecret", "barkSecretKey", "tok123", "k999", "jwt-secret-val", "sess-secret", "MyPlainPass123"} {
		if strings.Contains(out, secret) {
			t.Fatalf("expected secret %q redacted from log output, got: %s", secret, out)
		}
	}

	// 2. adminLogBuffer.SeedFile ring buffer retains last max lines & clamps query limit in JSON.
	logPath := filepath.Join(t.TempDir(), "server.log")
	var lines strings.Builder
	for i := 1; i <= 15; i++ {
		lines.WriteString("2026/05/01 12:00:00 line-entry-")
		lines.WriteString(strings.Repeat("x", 4))
		lines.WriteByte('\n')
	}
	if err := os.WriteFile(logPath, []byte(lines.String()), 0o644); err != nil {
		t.Fatalf("WriteFile failed: %v", err)
	}
	ring := &adminLogBuffer{max: 5}
	ring.SeedFile(logPath, "server")
	snap := ring.Snapshot(adminLogLevelAll, 9999)
	if len(snap) != 5 {
		t.Fatalf("expected SeedFile ring buffer to retain 5 entries, got %d", len(snap))
	}
	if got := normalizeAdminLogLimit(0); got != defaultAdminLogLimit {
		t.Fatalf("expected normalizeAdminLogLimit(0)=%d, got %d", defaultAdminLogLimit, got)
	}
	if got := normalizeAdminLogLimit(5000); got != maxAdminLogLimit {
		t.Fatalf("expected normalizeAdminLogLimit(5000)=%d, got %d", maxAdminLogLimit, got)
	}

	// 3. rotateLogFile removes oldest backup cleanly before renaming (Windows-safe).
	rotPath := filepath.Join(t.TempDir(), "app.log")
	_ = os.WriteFile(rotPath+".2", []byte("oldest"), 0o644)
	_ = os.WriteFile(rotPath+".1", []byte("prev"), 0o644)
	_ = os.WriteFile(rotPath, []byte("current"), 0o644)
	if err := rotateLogFile(rotPath, 2); err != nil {
		t.Fatalf("rotateLogFile failed: %v", err)
	}
	b2, err := os.ReadFile(rotPath + ".2")
	if err != nil || string(b2) != "prev" {
		t.Fatalf("expected .2 to hold 'prev', got %q err=%v", string(b2), err)
	}
	b1, err := os.ReadFile(rotPath + ".1")
	if err != nil || string(b1) != "current" {
		t.Fatalf("expected .1 to hold 'current', got %q err=%v", string(b1), err)
	}

	// 4. systemUpdateManager.refresh recovers from panic without deadlocking subsequent calls,
	//    and ReserveStart / Cancel are race-free.
	mgr := &systemUpdateManager{
		client: updater.NewClient(updater.DefaultRepo, updater.KindServer, "v1.0.0"),
	}
	mgr.client.HTTPClient = &http.Client{
		Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			panic("simulated transport panic")
		}),
	}
	if _, err := mgr.refresh(context.Background(), true); err == nil {
		t.Fatalf("expected error from recovered panic in refresh")
	}
	mgr.mu.Lock()
	stillRefreshing := mgr.refreshing
	mgr.mu.Unlock()
	if stillRefreshing {
		t.Fatalf("expected mgr.refreshing cleared after panic recovery")
	}

	resv, err := mgr.ReserveStart()
	if err != nil {
		t.Fatalf("ReserveStart failed: %v", err)
	}
	var cancelWG sync.WaitGroup
	for i := 0; i < 4; i++ {
		cancelWG.Add(1)
		go func() {
			defer cancelWG.Done()
			resv.Cancel()
		}()
	}
	cancelWG.Wait()
	resv2, err := mgr.ReserveStart()
	if err != nil {
		t.Fatalf("expected second ReserveStart to succeed after Cancel, got %v", err)
	}
	resv2.Cancel()

	// 5. resolveAlertDisplay handles nil profile without panicking.
	if got := resolveAlertDisplay(nil, metrics.NodeStats{}, "node-fallback"); got != "node-fallback" {
		t.Fatalf("expected resolveAlertDisplay(nil)='node-fallback', got %q", got)
	}

	// 6. reconcileProfiles expires stale pending agent update.
	store := newTestStore(t)
	staleTime := time.Now().Add(-agentUpdateDispatchTimeout - time.Minute)
	store.profiles["n-upd"] = &NodeProfile{
		AgentUpdate: &AgentUpdateInstruction{
			ID:          "upd-1",
			Version:     "v2.0.0",
			RequestedAt: staleTime.Unix(),
		},
		AgentUpdateState: agentUpdateStatePending,
	}
	store.reconcileProfiles(time.Now())
	if got := store.profiles["n-upd"].AgentUpdateState; got != agentUpdateStateFailed {
		t.Fatalf("expected reconcileProfiles to expire stale pending agent update to failed, got %q", got)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestCoreLoginConfigTurnstileAndOAuth(t *testing.T) {
	store := newTestStore(t)
	webRoot, err := fs.Sub(webFS, "web")
	if err != nil {
		t.Fatalf("fs.Sub failed: %v", err)
	}
	hub := &Hub{clients: make(map[*websocket.Conn]*hubClient)}
	_, adminMux, err := newRouteMuxes(routeDeps{
		cfg:       Config{JWTSecret: "test-jwt-secret"},
		store:     store,
		hub:       hub,
		agentAPI:  newAgentAPI(store, hub),
		splitMode: true,
		webRoot:   webRoot,
	})
	if err != nil {
		t.Fatalf("newRouteMuxes failed: %v", err)
	}

	getConfig := func() map[string]any {
		t.Helper()
		rec := httptest.NewRecorder()
		adminMux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/login/config", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
		}
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("unmarshal login config failed: %v", err)
		}
		return out
	}

	// 1. Default: turnstile disabled, site key omitted, password login enabled.
	cfg1 := getConfig()
	if cfg1["turnstile_enabled"] != false {
		t.Fatalf("expected turnstile_enabled=false, got %#v", cfg1)
	}
	if _, hasKey := cfg1["turnstile_site_key"]; hasKey {
		t.Fatalf("expected turnstile_site_key omitted when disabled, got %#v", cfg1)
	}
	if cfg1["password_login_enabled"] != true {
		t.Fatalf("expected password_login_enabled=true, got %#v", cfg1)
	}

	// 2. Configured Turnstile with surrounding whitespace + GitHub OAuth ready.
	store.mu.Lock()
	store.settings.TurnstileSiteKey = "  0x4AAA_SITE_KEY  "
	store.settings.TurnstileSecretKey = "  0x4BBB_SECRET  "
	store.settings.AdminAuth = AdminAuthSettings{
		PasswordLoginEnabled: true,
		GitHub: OAuth2ProviderSettings{
			Enabled:       true,
			DisplayName:   "Corp GitHub",
			ClientID:      "cid",
			ClientSecret:  "csec",
			AllowedLogins: []string{"alice"},
		},
	}
	store.mu.Unlock()

	cfg2 := getConfig()
	if cfg2["turnstile_enabled"] != true || cfg2["turnstile_site_key"] != "0x4AAA_SITE_KEY" {
		t.Fatalf("expected trimmed turnstile_site_key and enabled=true, got %#v", cfg2)
	}
	provs, _ := cfg2["oauth_providers"].([]any)
	if len(provs) != 1 {
		t.Fatalf("expected 1 oauth provider, got %#v", cfg2["oauth_providers"])
	}
}

func BenchmarkAdminLoginConfig(b *testing.B) {
	store := sfBenchStore(b)
	store.settings.TurnstileSiteKey = " 0x4AAA_BENCH_SITE "
	store.settings.TurnstileSecretKey = " 0x4BBB_BENCH_SECRET "
	for i := range 10 {
		store.settings.NotifyChannels = append(store.settings.NotifyChannels, NotifyChannel{
			ID:      fmt.Sprintf("ch-%d", i),
			Name:    fmt.Sprintf("Channel %d", i),
			Type:    notifyChannelTypeFeishu,
			Enabled: true,
			Secrets: map[string]string{"webhook_url": "https://open.feishu.cn/open-apis/bot/v2/hook/abc"},
		})
		store.settings.AlertRules = append(store.settings.AlertRules, AlertRule{
			ID:         fmt.Sprintf("rule-%d", i),
			Name:       fmt.Sprintf("Rule %d", i),
			Metric:     "cpu",
			Op:         alertOpGT,
			Threshold:  80,
			Enabled:    true,
			ChannelIDs: []string{fmt.Sprintf("ch-%d", i)},
		})
	}
	for i := range 25 {
		store.settings.TestCatalog = append(store.settings.TestCatalog, TestCatalogItem{
			ID:   fmt.Sprintf("probe-%d", i),
			Name: fmt.Sprintf("Target-%d", i),
			Type: "icmp",
			Host: fmt.Sprintf("198.51.100.%d", i+1),
		})
	}
	webRoot, err := fs.Sub(webFS, "web")
	if err != nil {
		b.Fatalf("fs.Sub failed: %v", err)
	}
	hub := &Hub{clients: make(map[*websocket.Conn]*hubClient)}
	_, adminMux, err := newRouteMuxes(routeDeps{
		cfg:       Config{JWTSecret: "bench-jwt-secret"},
		store:     store,
		hub:       hub,
		agentAPI:  newAgentAPI(store, hub),
		splitMode: true,
		webRoot:   webRoot,
	})
	if err != nil {
		b.Fatalf("newRouteMuxes failed: %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/login/config", nil)
	w := &sfDiscardResponseWriter{hdr: make(http.Header, 4)}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		w.status, w.bytes = 0, 0
		adminMux.ServeHTTP(w, req)
		if w.status != http.StatusOK || w.bytes == 0 {
			b.Fatalf("unexpected response: status=%d bytes=%d", w.status, w.bytes)
		}
	}
}
