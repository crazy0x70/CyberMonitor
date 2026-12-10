package server

import (
	"context"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func TestSecurityInvariant_I1_4_OIDCSSRF(t *testing.T) {
	t.Run("sfValidateOIDCIssuerURL rejects private loopback metadata userinfo and ambiguous hosts", func(t *testing.T) {
		badIssuers := []string{
			"https://127.0.0.1:8443",
			"https://169.254.169.254",
			"https://100.100.100.200",
			"https://[::1]:8443",
			"https://[::ffff:127.0.0.1]",
			"https://[fd00:ec2::254]",
			"https://localhost",
			"https://idp.localhost",
			"https://:@127.0.0.1",
			"https://user:pass@idp.example.com",
			"https://0177.0.0.1",
			"https://2130706433",
			"https://10.0.0.1",
			"https://192.168.1.1",
			"https://172.16.0.1",
			"http://idp.example.com",
			"https://idp.example.com?foo=bar",
			"https://idp.example.com#frag",
		}
		for _, raw := range badIssuers {
			if err := sfValidateOIDCIssuerURL(raw); err == nil {
				t.Fatalf("expected sfValidateOIDCIssuerURL(%q) to fail, got nil", raw)
			}
			auth := AdminAuthSettings{
				PasswordLoginEnabled: true,
				OIDC: OIDCProviderSettings{
					Enabled:         true,
					IssuerURL:       raw,
					ClientID:        "cid",
					ClientSecret:    "csecret",
					AllowedSubjects: []string{"sub-1"},
				},
			}
			if err := validateAdminAuthSettings(auth); err == nil {
				t.Fatalf("expected validateAdminAuthSettings to reject OIDC issuer %q", raw)
			}
		}

		for _, good := range []string{
			"https://idp.example.com",
			"https://auth.example.com/realms/main",
		} {
			if err := sfValidateOIDCIssuerURL(good); err != nil {
				t.Fatalf("expected sfValidateOIDCIssuerURL(%q) to succeed, got %v", good, err)
			}
		}
	})

	t.Run("default adminOAuthHTTPClientFactory blocks loopback SSRF", func(t *testing.T) {
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"issuer":"http://127.0.0.1"}`))
		}))
		defer srv.Close()

		client := adminOAuthHTTPClientFactory()
		resp, err := client.Get(srv.URL)
		if resp != nil {
			_ = resp.Body.Close()
		}
		if err == nil {
			t.Fatalf("expected default adminOAuthHTTPClientFactory to reject loopback request to %s", srv.URL)
		}
		if got := hits.Load(); got != 0 {
			t.Fatalf("expected loopback server to receive 0 requests, got %d", got)
		}
	})
}

func TestSecurityInvariant_I1_7_CookieCSRF(t *testing.T) {
	t.Run("isSameOrigin rejects cross-scheme and Sec-Fetch-Site cross-site", func(t *testing.T) {
		// Plain HTTP request with https:// Origin must be rejected when trusted=false.
		reqPlain := httptest.NewRequest(http.MethodPost, "http://example.com/api/v1/admin/settings", nil)
		reqPlain.Host = "example.com"
		reqPlain.Header.Set("Origin", "https://example.com")
		if isSameOrigin(reqPlain, false) {
			t.Fatalf("expected cross-scheme Origin https://example.com on plain http://example.com to be rejected")
		}

		// Plain HTTP request on :443 with https:// Origin must also be rejected.
		reqPlain443 := httptest.NewRequest(http.MethodPost, "http://example.com:443/api/v1/admin/settings", nil)
		reqPlain443.Host = "example.com:443"
		reqPlain443.Header.Set("Origin", "https://example.com")
		if isSameOrigin(reqPlain443, false) {
			t.Fatalf("expected cross-scheme Origin https://example.com on http://example.com:443 to be rejected")
		}

		// Trusted reverse proxy with X-Forwarded-Proto: https preserves HTTPS Origin acceptance.
		reqProxy := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:25012/api/v1/admin/settings", nil)
		reqProxy.Host = "127.0.0.1:25012"
		reqProxy.Header.Set("X-Forwarded-Proto", "https")
		reqProxy.Header.Set("X-Forwarded-Host", "example.com")
		reqProxy.Header.Set("Origin", "https://example.com")
		if !isSameOrigin(reqProxy, true) {
			t.Fatalf("expected trusted reverse-proxy HTTPS Origin to be accepted")
		}

		// Sec-Fetch-Site: cross-site must be rejected immediately even without Origin/Referer or with matching Origin.
		reqCrossSiteNoOrigin := httptest.NewRequest(http.MethodPost, "http://example.com/api/v1/admin/settings", nil)
		reqCrossSiteNoOrigin.Host = "example.com"
		reqCrossSiteNoOrigin.Header.Set("Sec-Fetch-Site", "cross-site")
		if isSameOrigin(reqCrossSiteNoOrigin, false) {
			t.Fatalf("expected Sec-Fetch-Site: cross-site without Origin to be rejected")
		}
		reqCrossSiteWithOrigin := httptest.NewRequest(http.MethodPost, "http://example.com/api/v1/admin/settings", nil)
		reqCrossSiteWithOrigin.Host = "example.com"
		reqCrossSiteWithOrigin.Header.Set("Origin", "http://example.com")
		reqCrossSiteWithOrigin.Header.Set("Sec-Fetch-Site", "cross-site")
		if isSameOrigin(reqCrossSiteWithOrigin, false) {
			t.Fatalf("expected Sec-Fetch-Site: cross-site with Origin to be rejected")
		}
		reqSameSite := httptest.NewRequest(http.MethodPost, "http://example.com/api/v1/admin/settings", nil)
		reqSameSite.Host = "example.com"
		reqSameSite.Header.Set("Sec-Fetch-Site", "same-site")
		if isSameOrigin(reqSameSite, false) {
			t.Fatalf("expected Sec-Fetch-Site: same-site to be rejected")
		}
	})

	t.Run("cookie-authenticated mutations fail closed without Origin/Referer/Sec-Fetch-Site while Bearer remains unaffected", func(t *testing.T) {
		store := newTestStore(t)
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
		hub := &Hub{clients: make(map[*websocket.Conn]*hubClient)}
		defer hub.CloseAll()
		_, adminMux, err := newRouteMuxes(routeDeps{
			cfg:     cfg,
			store:   store,
			hub:     hub,
			webRoot: webRoot,
		})
		if err != nil {
			t.Fatalf("newRouteMuxes failed: %v", err)
		}

		// 1. Cookie-authed PUT /api/v1/admin/settings with NO Origin, NO Referer, NO Sec-Fetch-Site -> 403.
		reqNoHeaders := httptest.NewRequest(http.MethodPut, "http://example.com/api/v1/admin/settings", strings.NewReader(`{"site_title":"CSRF"}`))
		reqNoHeaders.Host = "example.com"
		reqNoHeaders.Header.Set("Content-Type", "application/json")
		reqNoHeaders.AddCookie(&http.Cookie{Name: adminSessionCookieName, Value: adminToken})
		recNoHeaders := httptest.NewRecorder()
		adminMux.ServeHTTP(recNoHeaders, reqNoHeaders)
		if recNoHeaders.Code != http.StatusForbidden {
			t.Fatalf("expected cookie-authed PUT without Origin/Referer/Sec-Fetch-Site to return 403, got %d body=%s", recNoHeaders.Code, recNoHeaders.Body.String())
		}

		// 2. Cookie-authed PUT with cross-scheme Origin https://example.com on plain http://example.com -> 403.
		reqCrossScheme := httptest.NewRequest(http.MethodPut, "http://example.com/api/v1/admin/settings", strings.NewReader(`{"site_title":"CSRF"}`))
		reqCrossScheme.Host = "example.com"
		reqCrossScheme.Header.Set("Content-Type", "application/json")
		reqCrossScheme.Header.Set("Origin", "https://example.com")
		reqCrossScheme.AddCookie(&http.Cookie{Name: adminSessionCookieName, Value: adminToken})
		recCrossScheme := httptest.NewRecorder()
		adminMux.ServeHTTP(recCrossScheme, reqCrossScheme)
		if recCrossScheme.Code != http.StatusForbidden {
			t.Fatalf("expected cookie-authed PUT with cross-scheme Origin to return 403, got %d", recCrossScheme.Code)
		}

		// 3. Cookie-authed POST /api/v1/logout with NO Origin/Referer/Sec-Fetch-Site -> 403 and salt preserved.
		saltBefore := store.Credentials().TokenSalt
		reqLogoutNoHeaders := httptest.NewRequest(http.MethodPost, "http://example.com/api/v1/logout", nil)
		reqLogoutNoHeaders.Host = "example.com"
		reqLogoutNoHeaders.AddCookie(&http.Cookie{Name: adminSessionCookieName, Value: adminToken})
		recLogoutNoHeaders := httptest.NewRecorder()
		adminMux.ServeHTTP(recLogoutNoHeaders, reqLogoutNoHeaders)
		if recLogoutNoHeaders.Code != http.StatusForbidden {
			t.Fatalf("expected cookie-authed logout without Origin/Referer/Sec-Fetch-Site to return 403, got %d", recLogoutNoHeaders.Code)
		}
		if store.Credentials().TokenSalt != saltBefore {
			t.Fatalf("expected TokenSalt unchanged after rejected CSRF logout")
		}

		// 4. Cookie-authed PUT with Sec-Fetch-Site: same-origin (no Origin/Referer) -> 200.
		reqSameOriginSFS := httptest.NewRequest(http.MethodPut, "http://example.com/api/v1/admin/settings", strings.NewReader(`{"site_title":"OK-SFS"}`))
		reqSameOriginSFS.Host = "example.com"
		reqSameOriginSFS.Header.Set("Content-Type", "application/json")
		reqSameOriginSFS.Header.Set("Sec-Fetch-Site", "same-origin")
		reqSameOriginSFS.AddCookie(&http.Cookie{Name: adminSessionCookieName, Value: adminToken})
		recSameOriginSFS := httptest.NewRecorder()
		adminMux.ServeHTTP(recSameOriginSFS, reqSameOriginSFS)
		if recSameOriginSFS.Code != http.StatusOK {
			t.Fatalf("expected cookie-authed PUT with Sec-Fetch-Site: same-origin to return 200, got %d body=%s", recSameOriginSFS.Code, recSameOriginSFS.Body.String())
		}

		// 5. Cookie-authed PUT with matching Origin -> 200.
		reqSameOrigin := httptest.NewRequest(http.MethodPut, "http://example.com/api/v1/admin/settings", strings.NewReader(`{"site_title":"OK-Origin"}`))
		reqSameOrigin.Host = "example.com"
		reqSameOrigin.Header.Set("Content-Type", "application/json")
		reqSameOrigin.Header.Set("Origin", "http://example.com")
		reqSameOrigin.AddCookie(&http.Cookie{Name: adminSessionCookieName, Value: adminToken})
		recSameOrigin := httptest.NewRecorder()
		adminMux.ServeHTTP(recSameOrigin, reqSameOrigin)
		if recSameOrigin.Code != http.StatusOK {
			t.Fatalf("expected cookie-authed PUT with matching Origin to return 200, got %d body=%s", recSameOrigin.Code, recSameOrigin.Body.String())
		}

		// 6. Bearer-authenticated PUT without Origin/Referer/Sec-Fetch-Site -> 200 (API clients unaffected).
		reqBearer := httptest.NewRequest(http.MethodPut, "http://example.com/api/v1/admin/settings", strings.NewReader(`{"site_title":"OK-Bearer"}`))
		reqBearer.Host = "example.com"
		reqBearer.Header.Set("Content-Type", "application/json")
		reqBearer.Header.Set("Authorization", "Bearer "+adminToken)
		recBearer := httptest.NewRecorder()
		adminMux.ServeHTTP(recBearer, reqBearer)
		if recBearer.Code != http.StatusOK {
			t.Fatalf("expected Bearer-authed PUT without Origin to return 200, got %d body=%s", recBearer.Code, recBearer.Body.String())
		}

		// 7. Cookie-authed /ws?scope=admin without Origin/Referer/Sec-Fetch-Site -> 401.
		srv := httptest.NewServer(adminMux)
		defer srv.Close()
		wsBase := "ws" + strings.TrimPrefix(srv.URL, "http")
		wsHeaders := http.Header{}
		wsHeaders.Set("Cookie", adminSessionCookieName+"="+adminToken)
		if _, resp, err := websocket.DefaultDialer.Dial(wsBase+"/ws?scope=admin", wsHeaders); err == nil || resp == nil || resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected cookie-authed /ws?scope=admin without Origin/Sec-Fetch-Site to fail with 401, got err=%v resp=%v", err, resp)
		}
	})
}

func TestSecurityInvariant_I1_8_AssetsDirListingAndDashboardAdminPath(t *testing.T) {
	t.Run("embedded asset directories return 404 without HTML directory listings", func(t *testing.T) {
		store := newTestStore(t)
		webRoot, err := fs.Sub(webFS, "web")
		if err != nil {
			t.Fatalf("fs.Sub failed: %v", err)
		}
		hub := &Hub{clients: make(map[*websocket.Conn]*hubClient)}
		defer hub.CloseAll()
		publicMux, _, err := newRouteMuxes(routeDeps{
			cfg:     Config{JWTSecret: "test-jwt-secret"},
			store:   store,
			hub:     hub,
			webRoot: webRoot,
		})
		if err != nil {
			t.Fatalf("newRouteMuxes failed: %v", err)
		}

		adminPath := store.AdminPath()
		for _, dirPath := range []string{"/assets/", adminPath + "/assets/", adminPath + "/assets"} {
			rec := httptest.NewRecorder()
			publicMux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, dirPath, nil))
			if rec.Code != http.StatusNotFound {
				t.Fatalf("GET %s expected 404 (no directory listing), got %d body=%q", dirPath, rec.Code, rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), "<a href=") || strings.Contains(rec.Body.String(), "<pre>") {
				t.Fatalf("GET %s leaked HTML directory listing: %q", dirPath, rec.Body.String())
			}
		}
	})

	t.Run("normalizeAdminPath reserves /dashboard", func(t *testing.T) {
		for _, bad := range []string{"/dashboard", "dashboard", "/dashboard/", "/dashboard/sub"} {
			if got, err := normalizeAdminPath(bad); err == nil {
				t.Fatalf("expected normalizeAdminPath(%q) to reject reserved /dashboard conflict, got %q", bad, got)
			}
		}
		if got, err := normalizeAdminPath("/my-dashboard"); err != nil || got != "/my-dashboard" {
			t.Fatalf("expected /my-dashboard to remain valid, got %q err=%v", got, err)
		}
	})
}

func TestSecurityInvariant_I1_9_LockoutEvictionBypass(t *testing.T) {
	now := time.Now()

	t.Run("active lockout is never evicted by unlocked IP flood", func(t *testing.T) {
		store := newTestStore(t)
		victimKey := "ip|1.2.3.4"
		store.mu.Lock()
		store.loginAttempts[victimKey] = &loginAttempt{
			failCount:   5,
			firstAt:     now.Add(-2 * time.Minute),
			lastAt:      now.Add(-1 * time.Minute),
			lockedUntil: now.Add(14 * time.Minute),
		}
		for i := 0; i < 4096; i++ {
			store.loginAttempts["ip|10.0."+strconv.Itoa(i/256)+"."+strconv.Itoa(i%256)] = &loginAttempt{
				failCount: 1,
				firstAt:   now.Add(-10 * time.Second),
				lastAt:    now.Add(-1 * time.Second),
			}
		}
		store.mu.Unlock()

		// Trigger cap pruning via a new IP attempt.
		okNew, _, finish := store.scAcquireLoginAttempt("ip|9.9.9.9", now)
		if finish != nil {
			finish(0)
		}
		if !okNew {
			t.Fatalf("expected unlocked entries to be evicted to make room for new IP")
		}

		// Victim must STILL be locked!
		if ok, retry, _ := store.scAcquireLoginAttempt(victimKey, now); ok || retry <= 0 {
			t.Fatalf("expected actively locked %s to remain locked after unlocked flood, got ok=%v retry=%v", victimKey, ok, retry)
		}
	})

	t.Run("active lockout is never evicted by 4096 other active lockouts (fail-closed)", func(t *testing.T) {
		store := newTestStore(t)
		victimKey := "ip|1.2.3.4"
		store.mu.Lock()
		store.loginAttempts[victimKey] = &loginAttempt{
			failCount:   5,
			firstAt:     now.Add(-2 * time.Minute),
			lastAt:      now.Add(-1 * time.Minute),
			lockedUntil: now.Add(15 * time.Minute),
		}
		for i := 0; i < 4096; i++ {
			store.loginAttempts["ip|198.51."+strconv.Itoa(i/256)+"."+strconv.Itoa(i%256)] = &loginAttempt{
				failCount:   5,
				firstAt:     now.Add(-1 * time.Minute),
				lastAt:      now,
				lockedUntil: now.Add(15*time.Minute + time.Second),
			}
		}
		store.mu.Unlock()

		// New unknown IP when table is full of active lockouts must fail-closed cleanly without evicting victimKey.
		okNew, retryNew, finish := store.scAcquireLoginAttempt("ip|9.9.9.9", now)
		if finish != nil {
			finish(0)
		}
		// Victim must STILL be locked (must not have been evicted by map-cap pruning)!
		if ok, retry, _ := store.scAcquireLoginAttempt(victimKey, now); ok || retry <= 0 {
			t.Fatalf("expected actively locked %s to remain locked after 4096 active-lockout flood, got ok=%v retry=%v", victimKey, ok, retry)
		}
		if okNew || retryNew <= 0 {
			t.Fatalf("expected fail-closed rejection when map is full of active lockouts, got ok=%v retry=%v", okNew, retryNew)
		}

		// Once lockouts expire, expired entries are pruned and logins succeed again.
		afterExpiry := now.Add(16 * time.Minute)
		okAfter, _, finish := store.scAcquireLoginAttempt("ip|9.9.9.9", afterExpiry)
		if finish != nil {
			finish(0)
		}
		if !okAfter {
			t.Fatalf("expected logins to recover once active lockouts expire")
		}
	})
}

func TestSecurityInvariant_I1_11_SecretRedaction(t *testing.T) {
	t.Run("sanitizeLogSecrets redacts OpenAI/Anthropic keys, non-numeric Telegram tokens, and bcrypt hashes", func(t *testing.T) {
		openAIKey := "sk-proj-OpenAISecretKey9876543210"
		anthropicKey := "sk-ant-api03-AnthropicSecretKey123456"
		tgNonNumeric := "mybot:SECRET_TOKEN_98765"
		bcryptHash := "$2a$10$N9qo8uLOickgx2ZMRZoMye.IjPeGqBQVLf1F5zq1CzU9xUvOzX8fO"
		benignWord := "disk-1234567890abcdef"

		raw := "err key=" + openAIKey +
			" anthropic=" + anthropicKey +
			" url=https://api.telegram.org/bot" + tgNonNumeric + "/sendMessage" +
			" hash=" + bcryptHash +
			" ok=" + benignWord
		out := sanitizeLogSecrets(raw)

		for _, secret := range []string{openAIKey, anthropicKey, tgNonNumeric, bcryptHash} {
			if strings.Contains(out, secret) {
				t.Fatalf("expected secret %q redacted from sanitizeLogSecrets output, got: %s", secret, out)
			}
		}
		if !strings.Contains(out, benignWord) {
			t.Fatalf("expected benign identifier %q preserved in sanitizeLogSecrets output, got: %s", benignWord, out)
		}
		sampled := sfSampleBody([]byte("err https://api.telegram.org/bot" + tgNonNumeric + "/sendMessage " + openAIKey))
		if strings.Contains(sampled, tgNonNumeric) || strings.Contains(sampled, openAIKey) {
			t.Fatalf("expected sfSampleBody to redact secrets, got: %s", sampled)
		}
	})

	t.Run("aiDoJSON redacts upstream echoed secrets in error bodies", func(t *testing.T) {
		leakedKey := "sk-proj-LeakedUpstreamKey9876543210"
		for _, tc := range []struct {
			name   string
			status int
			body   string
		}{
			{"401 json error", http.StatusUnauthorized, `{"error":{"message":"Incorrect API key provided: ` + leakedKey + `"}}`},
			{"401 raw text", http.StatusUnauthorized, "Unauthorized: invalid key " + leakedKey},
			{"200 json error", http.StatusOK, `{"error":{"message":"Bad key ` + leakedKey + `"}}`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.WriteHeader(tc.status)
					_, _ = w.Write([]byte(tc.body))
				}))
				defer srv.Close()

				var out map[string]any
				err := aiDoJSON(context.Background(), srv.Client(), http.MethodPost, srv.URL, nil, []byte(`{}`), &out)
				if err == nil {
					t.Fatalf("expected error from aiDoJSON")
				}
				if strings.Contains(err.Error(), leakedKey) {
					t.Fatalf("expected upstream key redacted from aiDoJSON error, got: %v", err)
				}
				if !strings.Contains(err.Error(), "[REDACTED]") {
					t.Fatalf("expected [REDACTED] placeholder in aiDoJSON error, got: %v", err)
				}
			})
		}
	})
}
