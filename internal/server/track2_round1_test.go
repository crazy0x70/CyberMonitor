package server

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"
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

	unverifiedOIDC := adminOAuthIdentity{Subject: "sub-1", Email: "admin@corp.example", EmailVerified: false}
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

	if !isSameOrigin(req, true) || isSameOrigin(req, false) {
		t.Fatalf("unexpected same-origin proxy behavior")
	}
	if got := adminOAuthRedirectURI(req, true); got != "https://panel.example.com/api/v1/login/oauth/callback" {
		t.Fatalf("unexpected oauth redirect uri: %q", got)
	}
	req.Header.Set("Origin", "http://panel.example.com")
	if isSameOrigin(req, true) {
		t.Fatalf("expected scheme downgrade origin rejected")
	}
	req.Header.Del("Origin")
	req.Header.Set("Referer", "https://evil.example/form")
	if isSameOrigin(req, true) {
		t.Fatalf("expected cross-origin Referer rejected")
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
