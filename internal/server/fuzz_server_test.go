package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path"
	"strings"
	"testing"
	"unicode"
)

func FuzzNotifyJSONCheck(f *testing.F) {
	seeds := [][]byte{
		[]byte(`{"code":0}`),
		[]byte(`{"StatusCode":0}`),
		[]byte(`{"code":0,"StatusCode":0}`),
		[]byte(`{"code":0,"StatusCode":19021,"StatusMessage":"bad sign"}`),
		[]byte(`{"code":200,"message":"success"}`),
		[]byte(`{"errcode":0,"errmsg":"ok"}`),
		[]byte(`{"errcode":40001,"errmsg":"invalid credential"}`),
		[]byte(`{}`),
		[]byte(`{"code":null}`),
		[]byte(`{"code":"0"}`),
		[]byte(`{"code":false}`),
		[]byte(`{"nested":{"code":0,"errcode":0,"StatusCode":0}}`),
		[]byte(`[{"code":0}]`),
		[]byte(`not json`),
		[]byte(``),
	}
	for i, s := range seeds {
		f.Add(uint8(i%3), s)
	}

	var curBody []byte
	orig := notifySendHTTPAllowPrivate
	notifySendHTTPAllowPrivate = func(req *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(bytes.NewReader(curBody)),
		}, nil
	}
	f.Cleanup(func() { notifySendHTTPAllowPrivate = orig })

	modes := []struct {
		codeField string
		okCode    int
	}{
		{"code", http.StatusOK},
		{"errcode", 0},
		{"code/StatusCode", 0},
	}

	// Independent oracle matching IT-03 required status-field contract.
	oracleOK := func(body []byte, codeField string, okCode int) bool {
		var parsed struct {
			Code       *int
			StatusCode *int
			ErrCode    *int
		}
		if json.Unmarshal(body, &parsed) != nil {
			return false
		}
		switch codeField {
		case "code/StatusCode":
			if parsed.Code == nil && parsed.StatusCode == nil {
				return false
			}
			if parsed.Code != nil && *parsed.Code != okCode {
				return false
			}
			if parsed.StatusCode != nil && *parsed.StatusCode != okCode {
				return false
			}
			return true
		case "errcode":
			return parsed.ErrCode != nil && *parsed.ErrCode == okCode
		default:
			return parsed.Code != nil && *parsed.Code == okCode
		}
	}

	f.Fuzz(func(t *testing.T, modeIdx uint8, body []byte) {
		if len(body) > 16384 {
			body = body[:16384]
		}
		m := modes[int(modeIdx)%len(modes)]
		curBody = body
		err := sfPostNotifyJSONCheck(context.Background(), "http://127.0.0.1/hook", map[string]string{"msg": "hi"}, true, "fuzz", m.codeField, m.okCode, false)
		wantOK := oracleOK(body, m.codeField, m.okCode)
		if (err == nil) != wantOK {
			t.Fatalf("mode=%s okCode=%d body=%q: got err=%v, wantOK=%v", m.codeField, m.okCode, body, err, wantOK)
		}
	})
}

func FuzzServeEmbeddedAssets(f *testing.F) {
	adminDistRoot, err := fs.Sub(webFS, "web/dist/admin")
	if err != nil {
		f.Fatalf("fs.Sub web/dist/admin: %v", err)
	}
	adminAssets := make(map[string]*scEmbeddedAsset)
	scLoadEmbeddedAssets(adminDistRoot, func(string) string { return "public, max-age=3600" }, adminAssets)
	handler := scServeEmbeddedAssets(adminAssets, adminDistRoot, http.FileServer(http.FS(adminDistRoot)))

	var sampleAsset string
	var sampleETag string
	for rel, entry := range adminAssets {
		if len(entry.gzipData) > 0 {
			sampleAsset = "/" + rel
			sampleETag = entry.etag
			break
		}
	}
	if sampleAsset == "" {
		for rel, entry := range adminAssets {
			sampleAsset = "/" + rel
			sampleETag = entry.etag
			break
		}
	}

	f.Add(sampleAsset, uint8(0), "gzip", "", "")
	f.Add(sampleAsset, uint8(0), "br, gzip;q=0.9", sampleETag, "")
	f.Add(sampleAsset, uint8(0), "gzip;q=0", "*", "")
	f.Add(sampleAsset, uint8(1), "gzip", "", "")
	f.Add(sampleAsset, uint8(2), "", "", "")
	f.Add(sampleAsset, uint8(0), "gzip", sampleETag, "bytes=0-15")
	f.Add("/", uint8(0), "", "", "")
	f.Add("/assets/", uint8(0), "", "", "")
	f.Add("/assets", uint8(0), "", "", "")
	f.Add("/../index.html", uint8(0), "", "", "")
	f.Add("/assets/does-not-exist.js", uint8(0), "gzip", "", "")

	methods := []string{http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch}
	f.Fuzz(func(t *testing.T, rawPath string, methodIdx uint8, acceptEnc, ifNoneMatch, rangeHdr string) {
		if !strings.HasPrefix(rawPath, "/") {
			rawPath = "/" + rawPath
		}
		method := methods[int(methodIdx)%len(methods)]
		req := &http.Request{
			Method: method,
			URL:    &url.URL{Scheme: "http", Host: "example.com", Path: rawPath},
			Host:   "example.com",
			Header: make(http.Header),
		}
		if acceptEnc != "" {
			req.Header.Set("Accept-Encoding", acceptEnc)
		}
		if ifNoneMatch != "" {
			req.Header.Set("If-None-Match", ifNoneMatch)
		}
		if rangeHdr != "" {
			req.Header.Set("Range", rangeHdr)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		rel := strings.TrimPrefix(path.Clean("/"+req.URL.Path), "/")
		entry, inAssets := adminAssets[rel]

		if !inAssets {
			// I1.8: directory paths MUST strictly return 404 (never HTML dir listing).
			if rel == "" {
				if rec.Code != http.StatusNotFound {
					t.Fatalf("root path %q returned %d, want 404", rawPath, rec.Code)
				}
				return
			}
			if info, statErr := fs.Stat(adminDistRoot, rel); statErr == nil && info.IsDir() {
				if rec.Code != http.StatusNotFound {
					t.Fatalf("directory path %q (rel=%q) returned %d, want 404 (no dir listing)", rawPath, rel, rec.Code)
				}
				if strings.Contains(rec.Body.String(), "<pre>") {
					t.Fatalf("directory path %q leaked HTML directory listing", rawPath)
				}
			}
			return
		}

		if method != http.MethodGet && method != http.MethodHead {
			if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != "GET, HEAD" {
				t.Fatalf("method %s on asset %q returned code=%d Allow=%q, want 405 GET, HEAD", method, rel, rec.Code, rec.Header().Get("Allow"))
			}
			return
		}
		if rec.Code == http.StatusOK || rec.Code == http.StatusNotModified || rec.Code == http.StatusPartialContent {
			if rec.Header().Get("ETag") != entry.etag {
				t.Fatalf("asset %q code=%d ETag=%q want %q", rel, rec.Code, rec.Header().Get("ETag"), entry.etag)
			}
		}
		if len(entry.gzipData) > 0 && !strings.Contains(strings.ToLower(strings.Join(rec.Header().Values("Vary"), ",")), "accept-encoding") {
			t.Fatalf("compressible asset %q missing Vary: Accept-Encoding", rel)
		}
		if rec.Code == http.StatusNotModified {
			if rec.Body.Len() != 0 {
				t.Fatalf("304 response for %q had non-empty body (%d bytes)", rel, rec.Body.Len())
			}
			return
		}
		if method == http.MethodHead {
			if rec.Code != http.StatusRequestedRangeNotSatisfiable && rec.Body.Len() != 0 {
				t.Fatalf("HEAD response for %q (code=%d) had non-empty body (%d bytes)", rel, rec.Code, rec.Body.Len())
			}
			return
		}
		if rec.Code == http.StatusOK && rangeHdr == "" {
			got := rec.Body.Bytes()
			if rec.Header().Get("Content-Encoding") == "gzip" {
				gr, gzErr := gzip.NewReader(bytes.NewReader(got))
				if gzErr != nil {
					t.Fatalf("invalid gzip body for %q: %v", rel, gzErr)
				}
				plain, readErr := io.ReadAll(gr)
				_ = gr.Close()
				if readErr != nil || !bytes.Equal(plain, entry.data) {
					t.Fatalf("gzip parity mismatch for %q: err=%v len=%d want=%d", rel, readErr, len(plain), len(entry.data))
				}
			} else if !bytes.Equal(got, entry.data) {
				t.Fatalf("raw body mismatch for %q: len=%d want=%d", rel, len(got), len(entry.data))
			}
		}
	})
}

func FuzzNormalizeAdminPath(f *testing.F) {
	seeds := []string{
		"/admin",
		"/admin/",
		"manage/panel",
		"/dashboard",
		"/dashboard/sub",
		"/api",
		"/api/v1",
		"/assets",
		"/assets/js",
		"/ws",
		"/ws/live",
		"//evil.com",
		"/admin/../secret",
		"/admin/%2e%2e/secret",
		"/admin?x=1",
		"/admin#frag",
		"https://evil.com/admin",
		"/a\\b",
		"/a:b",
		"aA /",
		"/%20",
		"/api /",
		"/dashboard /",
		"/admin%20",
		"",
		"/",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		norm, err := normalizeAdminPath(raw)
		if err != nil {
			if norm != "" {
				t.Fatalf("non-empty path %q returned alongside error %v", norm, err)
			}
			return
		}
		if !strings.HasPrefix(norm, "/") || norm == "/" || strings.HasSuffix(norm, "/") {
			t.Fatalf("normalized admin path malformed: %q (from %q)", norm, raw)
		}
		if strings.Contains(norm, "//") || strings.ContainsAny(norm, "?#:\\\r\n\x00") || strings.IndexFunc(norm, unicode.IsSpace) >= 0 {
			t.Fatalf("normalized admin path contains forbidden chars: %q (from %q)", norm, raw)
		}
		for _, reserved := range []string{"/api", "/assets", "/ws", "/dashboard"} {
			if norm == reserved || strings.HasPrefix(norm, reserved+"/") {
				t.Fatalf("reserved prefix %s escaped normalizeAdminPath(%q) -> %q", reserved, raw, norm)
			}
		}
		for _, seg := range strings.Split(norm[1:], "/") {
			if seg == "" || seg == "." || seg == ".." {
				t.Fatalf("invalid segment %q in normalized path %q (from %q)", seg, norm, raw)
			}
		}
		// Idempotence invariant.
		norm2, err2 := normalizeAdminPath(norm)
		if err2 != nil || norm2 != norm {
			t.Fatalf("normalizeAdminPath not idempotent: %q -> (%q, %v)", norm, norm2, err2)
		}
	})
}

func FuzzSanitizeLogSecrets(f *testing.F) {
	seeds := []string{
		"openai error: sk-proj-AbCdEf1234567890xyz",
		"https://api.telegram.org/botmybot:SECRET_TOKEN_98765/sendMessage",
		"https://api.telegram.org/bot123456:AAH_SecretToken_123456/getMe",
		"hash=$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy",
		"Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload.sig",
		"Cookie: cm_admin_session=top_secret_cookie_val; Path=/",
		"https://open.feishu.cn/open-apis/bot/v2/hook/secret-hook-id-1234",
		"https://hooks.slack.com/services/T12345678/B87654321/secretSlackToken999",
		"https://api.day.app/MyBarkSecretKey123/push",
		"https://example.com/cb?api_key=my_secret_key&token=tok12345",
		"初始管理员密码：MyInitPass12345",
		"",
	}
	for _, s := range seeds {
		f.Add(s, "prefix ", " suffix")
	}
	f.Fuzz(func(t *testing.T, raw, prefix, suffix string) {
		out1 := sanitizeLogSecrets(raw)
		out2 := sanitizeLogSecrets(out1)
		if out1 != out2 {
			t.Fatalf("sanitizeLogSecrets not idempotent:\nfirst:  %q\nsecond: %q", out1, out2)
		}

		// Inject concrete representative secrets surrounded by arbitrary fuzzed text (cleaned of whitespace/delims).
		cleanP := strings.ReplaceAll(prefix, "\x00", "")
		cleanS := strings.ReplaceAll(suffix, "\x00", "")
		secrets := []struct {
			payload string
			needle  string
		}{
			{"sk-liveSecretKey9876543210", "sk-liveSecretKey9876543210"},
			{"/botcustom_bot:SuperSecretTok99/sendMessage", "SuperSecretTok99"},
			{"$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy", "N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"},
			{"Bearer secretBearerToken12345", "secretBearerToken12345"},
			{"cm_admin_session=secretSessionVal99", "secretSessionVal99"},
			{"?api_key=secretQueryVal99", "secretQueryVal99"},
			{"/open-apis/bot/v2/hook/feishuSecret99", "feishuSecret99"},
			{"/services/T11111111/B22222222/slackSecret99", "slackSecret99"},
			{"https://api.day.app/barkSecret99/push", "barkSecret99"},
		}
		for _, tc := range secrets {
			combined := cleanP + " " + tc.payload + " " + cleanS
			redacted := sanitizeLogSecrets(combined)
			if strings.Contains(redacted, tc.needle) {
				t.Fatalf("secret %q leaked in sanitized output %q", tc.needle, redacted)
			}
		}
	})
}
