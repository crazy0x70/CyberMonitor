package server

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/github"
)

const (
	adminOAuthStateCookieName = "cm_admin_oauth_state"
	adminOAuthStartRateLimit  = 30
)

var (
	oidcProviderCache           sync.Map
	oidcDiscoveryFailureCache   sync.Map
	sfOAuthHTTPClient           = sync.OnceValue(func() *http.Client { return sfNewHTTPClient(8*time.Second, 8*time.Second, false, true, nil) })
	adminOAuthHTTPClientFactory = func() *http.Client { return sfOAuthHTTPClient() }
)

type sfCachedOIDCProvider struct {
	provider  *oidc.Provider
	expiresAt time.Time
}
type sfAdminOAuthState struct {
	Provider     string `json:"provider"`
	State        string `json:"state"`
	CodeVerifier string `json:"code_verifier"`
	Nonce        string `json:"nonce,omitempty"`
	ReturnTo     string `json:"return_to"`
	ExpiresAt    int64  `json:"expires_at"`
}
type adminOAuthIdentity struct {
	Subject, Login, Email string
	EmailVerified         bool
	VerifiedEmails        []string
}

func defaultAdminAuthSettings() AdminAuthSettings {
	return normalizeAdminAuthSettings(AdminAuthSettings{PasswordLoginEnabled: true})
}
func adminAuthSettingsEqual(a, b AdminAuthSettings) bool {
	return reflect.DeepEqual(sfNormalizeAdminAuthFields(a), sfNormalizeAdminAuthFields(b))
}
func adminAuthProviderConfigured(s AdminAuthSettings) bool {
	return sfGitHubReady(s.GitHub) || sfOIDCReady(s.OIDC)
}
func sfGitHubReady(g OAuth2ProviderSettings) bool {
	return g.Enabled && g.ClientID != "" && g.ClientSecret != "" && len(g.AllowedLogins)+len(g.AllowedEmails)+len(g.AllowedEmailDomains) > 0
}
func sfOIDCReady(o OIDCProviderSettings) bool {
	return o.Enabled && sfValidateOIDCIssuerURL(o.IssuerURL) == nil && o.ClientID != "" && o.ClientSecret != "" && len(o.AllowedSubjects)+len(o.AllowedEmails)+len(o.AllowedEmailDomains) > 0
}
func sfContainsTrimmed(values []string, target string) bool {
	target = strings.TrimSpace(target)
	return target != "" && slices.ContainsFunc(values, func(v string) bool { return strings.TrimSpace(v) == target })
}
func adminOAuthRedirectURI(r *http.Request, trusted bool) string {
	return fmt.Sprintf("%s://%s%s/api/v1/login/oauth/callback", scIf(requestIsSecure(r, trusted), "https", "http"), scDefaultedTrim(requestExternalHost(r, trusted), "127.0.0.1"), forwardedPrefix(r, trusted))
}
func mergeAdminAuthSettings(existing, fallback AdminAuthSettings) AdminAuthSettings {
	existing, fallback = normalizeAdminAuthSettings(existing), normalizeAdminAuthSettings(fallback)
	if !existing.PasswordLoginEnabled && !adminAuthProviderConfigured(existing) && fallback.PasswordLoginEnabled {
		existing.PasswordLoginEnabled = true
	}
	return existing
}
func cloneAdminAuthSettings(s AdminAuthSettings) AdminAuthSettings {
	s.GitHub.Scopes, s.GitHub.AllowedLogins, s.GitHub.AllowedEmails, s.GitHub.AllowedEmailDomains = slices.Clone(s.GitHub.Scopes), slices.Clone(s.GitHub.AllowedLogins), slices.Clone(s.GitHub.AllowedEmails), slices.Clone(s.GitHub.AllowedEmailDomains)
	s.OIDC.Scopes, s.OIDC.AllowedSubjects, s.OIDC.AllowedEmails, s.OIDC.AllowedEmailDomains = slices.Clone(s.OIDC.Scopes), slices.Clone(s.OIDC.AllowedSubjects), slices.Clone(s.OIDC.AllowedEmails), slices.Clone(s.OIDC.AllowedEmailDomains)
	return s
}
func sfNormalizeAdminAuthFields(s AdminAuthSettings) AdminAuthSettings {
	s = cloneAdminAuthSettings(s)
	s.GitHub.DisplayName, s.GitHub.ClientID, s.GitHub.ClientSecret = scDefaultedTrim(s.GitHub.DisplayName, "GitHub"), strings.TrimSpace(s.GitHub.ClientID), strings.TrimSpace(s.GitHub.ClientSecret)
	s.GitHub.Scopes, s.GitHub.AllowedLogins, s.GitHub.AllowedEmails, s.GitHub.AllowedEmailDomains = sfNormalizeList(s.GitHub.Scopes, []string{"read:user", "user:email"}, false), sfNormalizeList(s.GitHub.AllowedLogins, nil, true), sfNormalizeList(s.GitHub.AllowedEmails, nil, true), sfNormalizeDomains(s.GitHub.AllowedEmailDomains)
	s.OIDC.DisplayName, s.OIDC.IssuerURL, s.OIDC.ClientID, s.OIDC.ClientSecret = scDefaultedTrim(s.OIDC.DisplayName, "OpenID Connect"), strings.TrimRight(strings.TrimSpace(s.OIDC.IssuerURL), "/"), strings.TrimSpace(s.OIDC.ClientID), strings.TrimSpace(s.OIDC.ClientSecret)
	s.OIDC.Scopes, s.OIDC.AllowedSubjects, s.OIDC.AllowedEmails, s.OIDC.AllowedEmailDomains = sfNormalizeList(s.OIDC.Scopes, []string{"openid", "email", "profile"}, false), sfNormalizeList(s.OIDC.AllowedSubjects, nil, false), sfNormalizeList(s.OIDC.AllowedEmails, nil, true), sfNormalizeDomains(s.OIDC.AllowedEmailDomains)
	return s
}
func normalizeAdminAuthSettings(s AdminAuthSettings) AdminAuthSettings {
	s = sfNormalizeAdminAuthFields(s)
	if !s.PasswordLoginEnabled && !adminAuthProviderConfigured(s) {
		s.PasswordLoginEnabled = true
	}
	return s
}
func redactAdminAuthSettings(s AdminAuthSettings) AdminAuthSettings {
	s = sfNormalizeAdminAuthFields(s)
	s.GitHub.ClientSecret, s.OIDC.ClientSecret = "", ""
	return s
}
func preserveAdminAuthSecrets(next, existing AdminAuthSettings) AdminAuthSettings {
	next, existing = sfNormalizeAdminAuthFields(next), sfNormalizeAdminAuthFields(existing)
	if next.GitHub.ClientSecret == "" && next.GitHub.ClientID == existing.GitHub.ClientID {
		next.GitHub.ClientSecret = existing.GitHub.ClientSecret
	}
	if next.OIDC.ClientSecret == "" && next.OIDC.IssuerURL == existing.OIDC.IssuerURL && next.OIDC.ClientID == existing.OIDC.ClientID {
		next.OIDC.ClientSecret = existing.OIDC.ClientSecret
	}
	return next
}
func validateAdminAuthSettings(s AdminAuthSettings) error {
	s = sfNormalizeAdminAuthFields(s)
	if err := sfFirstErr(
		sfRuleCheck{s.GitHub.Enabled && (s.GitHub.ClientID == "" || s.GitHub.ClientSecret == ""), "github oauth client id and secret required"},
		sfRuleCheck{s.GitHub.Enabled && len(s.GitHub.AllowedLogins)+len(s.GitHub.AllowedEmails)+len(s.GitHub.AllowedEmailDomains) == 0, "github oauth allowlist required"},
	); err != nil {
		return err
	}
	if s.OIDC.Enabled {
		if err := sfValidateOIDCIssuerURL(s.OIDC.IssuerURL); err != nil {
			return err
		}
	}
	return sfFirstErr(
		sfRuleCheck{s.OIDC.Enabled && (s.OIDC.ClientID == "" || s.OIDC.ClientSecret == ""), "oidc client id and secret required"},
		sfRuleCheck{s.OIDC.Enabled && len(s.OIDC.AllowedSubjects)+len(s.OIDC.AllowedEmails)+len(s.OIDC.AllowedEmailDomains) == 0, "oidc allowlist required"},
		sfRuleCheck{!s.PasswordLoginEnabled && !adminAuthProviderConfigured(s), "password login can only be disabled after enabling an oauth or oidc provider"},
	)
}
func sfNormalizeList(values, fallback []string, lower bool) []string {
	if len(values) == 0 {
		values = fallback
	}
	seen, out := make(map[string]struct{}, len(values)), make([]string, 0, len(values))
	for _, v := range values {
		item := scIf(lower, strings.ToLower(strings.TrimSpace(v)), strings.TrimSpace(v))
		if _, ok := seen[item]; item != "" && !ok {
			seen[item] = struct{}{}
			out = append(out, item)
		}
	}
	return out
}
func sfNormalizeDomains(values []string) []string {
	out := sfNormalizeList(values, nil, true)
	for i := range out {
		out[i] = strings.TrimPrefix(out[i], "@")
	}
	return slices.DeleteFunc(out, func(v string) bool { return v == "" || strings.ContainsAny(v, " /\\") })
}
func sfValidateOIDCIssuerURL(raw string) error {
	trimmed := strings.TrimSpace(raw)
	p, err := url.Parse(trimmed)
	if err != nil || p.Scheme != "https" || p.Host == "" || p.Hostname() == "" || p.User != nil || p.RawQuery != "" || p.Fragment != "" {
		return errors.New("oidc issuer_url must be an https origin or path without query or fragment")
	}
	if err := validateHTTPCallbackURLPolicy(trimmed, false); err != nil {
		return err
	}
	return nil
}
func issueAdminSession(w http.ResponseWriter, r *http.Request, secret string, store *Store, trusted bool) (int64, error) {
	if store == nil {
		return 0, errors.New("store required")
	}
	creds := store.Credentials()
	token, exp, err := generateToken(secret, creds.AdminUser, creds.TokenSalt)
	if err == nil {
		setAdminSessionCookie(w, r, token, exp, trusted)
	}
	return exp, err
}
func buildAdminLoginConfig(store *Store) map[string]any {
	s := normalizeAdminAuthSettings(store.Credentials().AdminAuth)
	providers := make([]map[string]string, 0, 2)
	if sfGitHubReady(s.GitHub) {
		providers = append(providers, map[string]string{"id": "github", "display_name": s.GitHub.DisplayName, "type": "oauth2"})
	}
	if sfOIDCReady(s.OIDC) {
		providers = append(providers, map[string]string{"id": "oidc", "display_name": s.OIDC.DisplayName, "type": "oidc"})
	}
	return map[string]any{"password_login_enabled": s.PasswordLoginEnabled, "oauth_providers": providers}
}
func sfOAuthGate(w http.ResponseWriter, r *http.Request, store *Store, ratePrefix string, trusted bool) (string, bool) {
	if r.Method != http.MethodGet {
		scWriteErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return "", false
	}
	ip := clientIPFromRequest(r, trusted)
	if !store.allowAgentRate(ratePrefix+ip, time.Minute, adminOAuthStartRateLimit, time.Now(), true) {
		scWriteErr(w, http.StatusTooManyRequests, "请求过于频繁，请稍后再试")
		return "", false
	}
	return ip, true
}
func handleAdminOAuthStart(store *Store, jwtSecret string, trusted bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		clientIP, ok := sfOAuthGate(w, r, store, "admin-oauth-start:", trusted)
		if !ok {
			return
		}
		q := r.URL.Query()
		providerID, creds := strings.ToLower(strings.TrimSpace(q.Get("provider"))), store.Credentials()
		oauthCfg, _, nonce, err := sfOAuthConfigForProvider(r.Context(), providerID, normalizeAdminAuthSettings(creds.AdminAuth), adminOAuthRedirectURI(r, trusted))
		if err != nil {
			log.Printf("管理员 OAuth start 失败: provider=%s client=%s err=%v", providerID, clientIP, err)
			scWriteErr(w, http.StatusBadRequest, "OAuth 提供方暂不可用")
			return
		}
		state, err := randomToken(32)
		verifier, rawRet, exp := oauth2.GenerateVerifier(), q.Get("return_to"), time.Now().Add(10*time.Minute)
		if pfx := forwardedPrefix(r, trusted); pfx != "" && (rawRet == pfx || strings.HasPrefix(rawRet, pfx+"/")) {
			rawRet = strings.TrimPrefix(rawRet, pfx)
		}
		var data []byte
		if err == nil {
			data, err = json.Marshal(sfAdminOAuthState{providerID, state, verifier, nonce, sfSanitizeAdminReturnTo(rawRet, store.AdminPath()), exp.Unix()})
		}
		if err != nil {
			scWriteErr(w, http.StatusInternalServerError, "state error")
			return
		}
		body := base64.RawURLEncoding.EncodeToString(data)
		sfWriteOAuthStateCookie(w, r, body+"."+base64.RawURLEncoding.EncodeToString(sfOAuthHMAC(jwtSecret, creds.TokenSalt, body)), 600, exp, trusted)
		opts := []oauth2.AuthCodeOption{oauth2.S256ChallengeOption(verifier)}
		if nonce != "" {
			opts = append(opts, oauth2.SetAuthURLParam("nonce", nonce))
		}
		http.Redirect(w, r, oauthCfg.AuthCodeURL(state, opts...), http.StatusFound)
	}
}
func handleAdminOAuthCallback(store *Store, jwtSecret string, trusted bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		clientIP, ok := sfOAuthGate(w, r, store, "admin-oauth-callback:", trusted)
		if !ok {
			return
		}
		creds := store.Credentials()
		payload, err := sfVerifyOAuthStateCookie(r, jwtSecret, creds.TokenSalt)
		sfWriteOAuthStateCookie(w, r, "", -1, time.Unix(0, 0), trusted)
		q := r.URL.Query()
		code, errMsg, errCode := strings.TrimSpace(q.Get("code")), "", http.StatusUnauthorized
		switch {
		case err != nil:
			errMsg = "OAuth state invalid"
		case payload.State == "" || subtle.ConstantTimeCompare([]byte(payload.State), []byte(q.Get("state"))) != 1:
			errMsg = "OAuth state mismatch"
		case strings.TrimSpace(q.Get("error")) != "":
			errMsg = "OAuth provider rejected login"
		case code == "":
			errMsg, errCode = "OAuth code missing", http.StatusBadRequest
		}
		if errMsg != "" {
			http.Error(w, errMsg, errCode)
			return
		}
		fail := func(tag, msg string, err error) {
			log.Printf("管理员 OAuth 回调失败（%s）: provider=%s client=%s err=%v", tag, payload.Provider, clientIP, err)
			http.Error(w, msg, http.StatusUnauthorized)
		}
		settings := normalizeAdminAuthSettings(creds.AdminAuth)
		oauthCfg, provider, _, err := sfOAuthConfigForProvider(r.Context(), payload.Provider, settings, adminOAuthRedirectURI(r, trusted))
		if err != nil {
			fail("提供方不可用", "OAuth provider disabled", err)
			return
		}
		ctx := context.WithValue(r.Context(), oauth2.HTTPClient, adminOAuthHTTPClientFactory())
		token, err := oauthCfg.Exchange(ctx, code, oauth2.VerifierOption(payload.CodeVerifier))
		if err != nil {
			fail("令牌交换失败", "OAuth exchange failed", err)
			return
		}
		identity, allowErr := adminOAuthIdentity{}, error(nil)
		switch payload.Provider {
		case "github":
			if identity, err = sfFetchGitHubIdentity(ctx, token); err == nil && !sfContainsTrimmed(settings.GitHub.AllowedLogins, strings.ToLower(identity.Login)) {
				allowErr = matchOAuthEmail(identity, settings.GitHub.AllowedEmails, settings.GitHub.AllowedEmailDomains, settings.GitHub.RequireVerifiedEmail)
			}
		case "oidc":
			if identity, err = sfVerifyOIDCIdentity(ctx, settings.OIDC, provider, token, payload.Nonce); err == nil && !sfContainsTrimmed(settings.OIDC.AllowedSubjects, identity.Subject) {
				allowErr = matchOAuthEmail(identity, settings.OIDC.AllowedEmails, settings.OIDC.AllowedEmailDomains, settings.OIDC.RequireVerifiedEmail)
			}
		default:
			err = errors.New("unknown oauth provider")
		}
		if err != nil {
			fail("身份校验失败", "OAuth identity rejected", err)
			return
		}
		if allowErr != nil {
			log.Printf("管理员 OAuth 回调拒绝（不在白名单）: provider=%s login=%s email=%s client=%s err=%v", payload.Provider, identity.Login, identity.Email, clientIP, allowErr)
			http.Error(w, "OAuth identity not allowed", http.StatusUnauthorized)
			return
		}
		if _, err := issueAdminSession(w, r, jwtSecret, store, trusted); err != nil {
			http.Error(w, "session error", http.StatusInternalServerError)
			return
		}
		log.Printf("管理员 OAuth 登录: provider=%s login=%s email=%s client=%s", payload.Provider, identity.Login, identity.Email, clientIP)
		http.Redirect(w, r, forwardedPrefixedPath(r, payload.ReturnTo, trusted), http.StatusFound)
	}
}
func sfOAuthConfigForProvider(ctx context.Context, providerID string, s AdminAuthSettings, redirectURI string) (oauth2.Config, *oidc.Provider, string, error) {
	switch providerID {
	case "github":
		if !sfGitHubReady(s.GitHub) {
			return oauth2.Config{}, nil, "", errors.New("github oauth disabled")
		}
		return oauth2.Config{ClientID: s.GitHub.ClientID, ClientSecret: s.GitHub.ClientSecret, RedirectURL: redirectURI, Scopes: s.GitHub.Scopes, Endpoint: github.Endpoint}, nil, "", nil
	case "oidc":
		if !sfOIDCReady(s.OIDC) {
			return oauth2.Config{}, nil, "", errors.New("oidc disabled")
		}
		nonce, err := randomToken(32)
		if err != nil {
			return oauth2.Config{}, nil, "", err
		}
		now, iss, provider := time.Now(), s.OIDC.IssuerURL, (*oidc.Provider)(nil)
		if v, ok := oidcProviderCache.Load(iss); ok {
			if e, ok := v.(sfCachedOIDCProvider); ok && e.provider != nil && now.Before(e.expiresAt) {
				provider = e.provider
			} else {
				oidcProviderCache.Delete(iss)
			}
		}
		if provider == nil {
			if v, ok := oidcDiscoveryFailureCache.Load(iss); ok {
				if until, ok := v.(time.Time); ok && now.Before(until) {
					return oauth2.Config{}, nil, "", fmt.Errorf("oidc discovery failed, retry after %s", until.Format(time.RFC3339))
				}
				oidcDiscoveryFailureCache.Delete(iss)
			}
			if provider, err = oidc.NewProvider(context.WithValue(ctx, oauth2.HTTPClient, adminOAuthHTTPClientFactory()), iss); err != nil {
				oidcDiscoveryFailureCache.Store(iss, time.Now().Add(30*time.Second))
				return oauth2.Config{}, nil, "", err
			}
			oidcProviderCache.Store(iss, sfCachedOIDCProvider{provider, time.Now().Add(time.Hour)})
		}
		return oauth2.Config{ClientID: s.OIDC.ClientID, ClientSecret: s.OIDC.ClientSecret, RedirectURL: redirectURI, Scopes: s.OIDC.Scopes, Endpoint: provider.Endpoint()}, provider, nonce, nil
	default:
		return oauth2.Config{}, nil, "", errors.New("unknown oauth provider")
	}
}
func sfFetchOAuthJSON(client *http.Client, endpoint string, target any) error {
	req, err := http.NewRequest(http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	req.Header = http.Header{"Accept": {"application/json"}, "User-Agent": {"CyberMonitor"}}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= http.StatusMultipleChoices {
		return fmt.Errorf("oauth provider returned %d", resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(target)
}
func sfFetchGitHubIdentity(ctx context.Context, token *oauth2.Token) (adminOAuthIdentity, error) {
	client := oauth2.NewClient(ctx, oauth2.StaticTokenSource(token))
	var user struct {
		ID           int64
		Login, Email string
	}
	if err := sfFetchOAuthJSON(client, "https://api.github.com/user", &user); err != nil {
		return adminOAuthIdentity{}, err
	}
	id := adminOAuthIdentity{Subject: fmt.Sprintf("%d", user.ID), Login: strings.ToLower(strings.TrimSpace(user.Login)), Email: strings.ToLower(strings.TrimSpace(user.Email))}
	var emails []struct {
		Email             string
		Primary, Verified bool
	}
	if err := sfFetchOAuthJSON(client, "https://api.github.com/user/emails", &emails); err != nil {
		log.Printf("管理员 GitHub 邮箱获取失败: %v", err)
		return id, nil
	}
	var primary, verified, anyEmail string
	var primaryVerified bool
	for _, item := range emails {
		email := strings.ToLower(strings.TrimSpace(item.Email))
		if email == "" {
			continue
		}
		anyEmail = scDefaultedTrim(anyEmail, email)
		if item.Verified {
			if !slices.Contains(id.VerifiedEmails, email) {
				id.VerifiedEmails = append(id.VerifiedEmails, email)
			}
			verified = scDefaultedTrim(verified, email)
		}
		if item.Primary {
			primary, primaryVerified = email, item.Verified
		}
	}
	if best := sfFirstNonEmpty(scIf(primaryVerified, primary, ""), verified); best != "" {
		id.Email, id.EmailVerified = best, true
	} else if best = sfFirstNonEmpty(primary, id.Email, anyEmail); best != "" {
		id.Email, id.EmailVerified = best, false
	}
	return id, nil
}
func sfVerifyOIDCIdentity(ctx context.Context, s OIDCProviderSettings, provider *oidc.Provider, token *oauth2.Token, nonce string) (adminOAuthIdentity, error) {
	rawIDToken, ok := token.Extra("id_token").(string)
	if !ok || strings.TrimSpace(rawIDToken) == "" {
		return adminOAuthIdentity{}, errors.New("id_token missing")
	}
	idToken, err := provider.Verifier(&oidc.Config{ClientID: s.ClientID}).Verify(ctx, rawIDToken)
	if err != nil {
		return adminOAuthIdentity{}, err
	}
	if nonce == "" || idToken.Nonce != nonce {
		return adminOAuthIdentity{}, errors.New("oidc nonce mismatch")
	}
	var c struct {
		Subject           string `json:"sub"`
		Email             string `json:"email"`
		EmailVerified     bool   `json:"email_verified"`
		PreferredUsername string `json:"preferred_username"`
		Name              string `json:"name"`
	}
	if err := idToken.Claims(&c); err != nil {
		return adminOAuthIdentity{}, err
	}
	return adminOAuthIdentity{Subject: strings.TrimSpace(c.Subject), Login: sfFirstNonEmpty(c.PreferredUsername, c.Name), Email: strings.ToLower(strings.TrimSpace(c.Email)), EmailVerified: c.EmailVerified}, nil
}
func matchOAuthEmail(identity adminOAuthIdentity, allowedEmails, allowedDomains []string, requireVerified bool) error {
	cands := make(map[string]bool, len(identity.VerifiedEmails)+1)
	if e := strings.ToLower(strings.TrimSpace(identity.Email)); e != "" {
		cands[e] = identity.EmailVerified
	}
	for _, raw := range identity.VerifiedEmails {
		if e := strings.ToLower(strings.TrimSpace(raw)); e != "" {
			cands[e] = true
		}
	}
	if len(cands) == 0 {
		return errors.New("email missing")
	}
	anyVerified, unverifiedMatch := false, false
	for email, verified := range cands {
		anyVerified = anyVerified || verified
		at := strings.LastIndex(email, "@")
		emailHit, domainHit := sfContainsTrimmed(allowedEmails, email), at >= 0 && sfContainsTrimmed(allowedDomains, email[at+1:])
		if (emailHit && (!requireVerified || verified)) || (domainHit && verified) {
			return nil
		}
		unverifiedMatch = unverifiedMatch || emailHit || domainHit
	}
	return errors.New(scIf((requireVerified && !anyVerified) || unverifiedMatch, "email not verified", "email not allowed"))
}
func sfSanitizeAdminReturnTo(raw, adminPath string) string {
	norm, err := normalizeAdminPath(adminPath)
	adminPath = scIf(err == nil, norm, "/admin")
	v := strings.TrimSpace(raw)
	p, err := url.Parse(v)
	if v == "" || strings.Contains(v, "\\") || strings.HasPrefix(v, "//") || err != nil || p.IsAbs() || p.Host != "" {
		return adminPath
	}
	p.Path = scIf(p.Path == "", adminPath, p.Path)
	if slices.ContainsFunc(strings.Split(p.Path, "/"), func(s string) bool { return s == "." || s == ".." }) || (p.Path != adminPath && !strings.HasPrefix(p.Path, adminPath+"/")) {
		return adminPath
	}
	p.Scheme, p.Host, p.User = "", "", nil
	return p.String()
}
func sfOAuthHMAC(secret, salt, body string) []byte {
	mac := hmac.New(sha256.New, []byte(secret+"\x00"+salt))
	mac.Write([]byte(body))
	return mac.Sum(nil)
}
func sfVerifyOAuthStateCookie(r *http.Request, secret, salt string) (sfAdminOAuthState, error) {
	cookie, err := r.Cookie(adminOAuthStateCookieName)
	if err != nil {
		return sfAdminOAuthState{}, err
	}
	body, sig, ok := strings.Cut(strings.TrimSpace(cookie.Value), ".")
	if !ok || strings.Contains(sig, ".") {
		return sfAdminOAuthState{}, errors.New("state malformed")
	}
	if actual, err := base64.RawURLEncoding.DecodeString(sig); err != nil || !hmac.Equal(sfOAuthHMAC(secret, salt, body), actual) {
		return sfAdminOAuthState{}, errors.New("state signature invalid")
	}
	data, err := base64.RawURLEncoding.DecodeString(body)
	var payload sfAdminOAuthState
	if err != nil || json.Unmarshal(data, &payload) != nil {
		return sfAdminOAuthState{}, errors.New("state malformed")
	}
	if payload.ExpiresAt <= time.Now().Unix() {
		return sfAdminOAuthState{}, errors.New("state expired")
	}
	return payload, nil
}
func sfWriteOAuthStateCookie(w http.ResponseWriter, r *http.Request, value string, maxAge int, expires time.Time, trusted bool) {
	http.SetCookie(w, &http.Cookie{Name: adminOAuthStateCookieName, Value: value, Path: adminCookiePath(r, trusted), MaxAge: maxAge, Expires: expires, HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: requestIsSecure(r, trusted)})
}
