package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNotifyJSONResponseValidation(t *testing.T) {
	type responseCase struct {
		name         string
		body         string
		wantErr      bool
		wantContains []string
	}

	providers := []struct {
		name     string
		build    func(serverURL string) (Notifier, error)
		cases    []responseCase
	}{
		{
			name: "feishu",
			build: func(serverURL string) (Notifier, error) {
				return sfNewFeishuNotifier(NotifyChannel{
					Type:    notifyChannelTypeFeishu,
					Enabled: true,
					Config:  map[string]string{"allow_private": "true"},
					Secrets: map[string]string{"webhook": serverURL + "/hook"},
				})
			},
			cases: []responseCase{
				{name: "v2_ok", body: `{"code":0,"msg":"success","data":{}}`, wantErr: false},
				{name: "v1_ok", body: `{"StatusCode":0,"StatusMessage":"success"}`, wantErr: false},
				{name: "v1_v2_both_ok", body: `{"StatusCode":0,"StatusMessage":"success","code":0,"msg":"success"}`, wantErr: false},
				{name: "v2_error", body: `{"code":19021,"msg":"sign match fail"}`, wantErr: true, wantContains: []string{"code=19021", "sign match fail"}},
				{name: "v1_error", body: `{"StatusCode":19024,"StatusMessage":"Key Words Not Found"}`, wantErr: true, wantContains: []string{"StatusCode=19024", "Key Words Not Found"}},
				{name: "mixed_v2_ok_v1_error", body: `{"code":0,"StatusCode":19024,"StatusMessage":"Key Words Not Found"}`, wantErr: true, wantContains: []string{"StatusCode=19024", "Key Words Not Found"}},
				{name: "mixed_v1_ok_v2_error", body: `{"StatusCode":0,"code":19021,"msg":"bad sign"}`, wantErr: true, wantContains: []string{"code=19021", "bad sign"}},
				{name: "missing_field_empty_obj", body: `{}`, wantErr: true, wantContains: []string{"缺少"}},
				{name: "proxy_error_json", body: `{"ok":false,"error":"bad gateway"}`, wantErr: true, wantContains: []string{"缺少"}},
				{name: "wrong_field_errcode", body: `{"errcode":0,"errmsg":"ok"}`, wantErr: true, wantContains: []string{"缺少"}},
				{name: "explicit_null_code", body: `{"code":null}`, wantErr: true, wantContains: []string{"缺少"}},
				{name: "json_null", body: `null`, wantErr: true, wantContains: []string{"缺少"}},
				{name: "non_json_html", body: `<html>502 Bad Gateway</html>`, wantErr: true, wantContains: []string{"非 JSON"}},
				{name: "empty_body", body: ``, wantErr: true, wantContains: []string{"非 JSON"}},
				{name: "json_array", body: `[]`, wantErr: true, wantContains: []string{"非 JSON"}},
			},
		},
		{
			name: "dingtalk",
			build: func(serverURL string) (Notifier, error) {
				return sfNewDingtalkNotifier(NotifyChannel{
					Type:    notifyChannelTypeDingtalk,
					Enabled: true,
					Config:  map[string]string{"allow_private": "true"},
					Secrets: map[string]string{"webhook": serverURL + "/robot/send"},
				})
			},
			cases: []responseCase{
				{name: "ok", body: `{"errcode":0,"errmsg":"ok"}`, wantErr: false},
				{name: "error", body: `{"errcode":310000,"errmsg":"keywords not in content"}`, wantErr: true, wantContains: []string{"errcode=310000", "keywords not in content"}},
				{name: "missing_field_empty_obj", body: `{}`, wantErr: true, wantContains: []string{"缺少 errcode"}},
				{name: "proxy_error_json", body: `{"ok":false}`, wantErr: true, wantContains: []string{"缺少 errcode"}},
				{name: "wrong_field_code", body: `{"code":0,"msg":"ok"}`, wantErr: true, wantContains: []string{"缺少 errcode"}},
				{name: "wrong_field_statuscode", body: `{"StatusCode":0}`, wantErr: true, wantContains: []string{"缺少 errcode"}},
				{name: "explicit_null_errcode", body: `{"errcode":null}`, wantErr: true, wantContains: []string{"缺少 errcode"}},
				{name: "json_null", body: `null`, wantErr: true, wantContains: []string{"缺少 errcode"}},
				{name: "non_json", body: `not-json`, wantErr: true, wantContains: []string{"非 JSON"}},
				{name: "empty_body", body: ``, wantErr: true, wantContains: []string{"非 JSON"}},
			},
		},
		{
			name: "wecom",
			build: func(serverURL string) (Notifier, error) {
				return sfNewWecomNotifier(NotifyChannel{
					Type:    notifyChannelTypeWecom,
					Enabled: true,
					Config:  map[string]string{"allow_private": "true"},
					Secrets: map[string]string{"webhook": serverURL + "/cgi-bin/webhook/send"},
				})
			},
			cases: []responseCase{
				{name: "ok", body: `{"errcode":0,"errmsg":"ok"}`, wantErr: false},
				{name: "error", body: `{"errcode":93000,"errmsg":"invalid webhook url"}`, wantErr: true, wantContains: []string{"errcode=93000", "invalid webhook url"}},
				{name: "missing_field_empty_obj", body: `{}`, wantErr: true, wantContains: []string{"缺少 errcode"}},
				{name: "proxy_error_json", body: `{"ok":false}`, wantErr: true, wantContains: []string{"缺少 errcode"}},
				{name: "wrong_field_code", body: `{"code":0}`, wantErr: true, wantContains: []string{"缺少 errcode"}},
				{name: "explicit_null_errcode", body: `{"errcode":null}`, wantErr: true, wantContains: []string{"缺少 errcode"}},
				{name: "json_null", body: `null`, wantErr: true, wantContains: []string{"缺少 errcode"}},
				{name: "non_json", body: `<html>err</html>`, wantErr: true, wantContains: []string{"非 JSON"}},
			},
		},
		{
			name: "bark",
			build: func(serverURL string) (Notifier, error) {
				return newBarkNotifier(NotifyChannel{
					Type:    notifyChannelTypeBark,
					Enabled: true,
					Config:  map[string]string{"server_url": serverURL, "allow_private": "true"},
					Secrets: map[string]string{"device_key": "test-device-key"},
				})
			},
			cases: []responseCase{
				{name: "ok", body: `{"code":200,"message":"success","timestamp":1700000000}`, wantErr: false},
				{name: "error", body: `{"code":400,"message":"failed to get device token"}`, wantErr: true, wantContains: []string{"code=400", "failed to get device token"}},
				{name: "missing_field_empty_obj", body: `{}`, wantErr: true, wantContains: []string{"缺少 code"}},
				{name: "proxy_error_json", body: `{"ok":true}`, wantErr: true, wantContains: []string{"缺少 code"}},
				{name: "wrong_field_statuscode", body: `{"StatusCode":200}`, wantErr: true, wantContains: []string{"缺少 code"}},
				{name: "explicit_null_code", body: `{"code":null}`, wantErr: true, wantContains: []string{"缺少 code"}},
				{name: "json_null", body: `null`, wantErr: true, wantContains: []string{"缺少 code"}},
				{name: "non_json", body: `plain error`, wantErr: true, wantContains: []string{"非 JSON"}},
			},
		},
	}

	for _, p := range providers {
		t.Run(p.name, func(t *testing.T) {
			var respBody string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(respBody))
			}))
			defer srv.Close()

			notifier, err := p.build(srv.URL)
			if err != nil {
				t.Fatalf("build %s notifier failed: %v", p.name, err)
			}

			for _, tc := range p.cases {
				t.Run(tc.name, func(t *testing.T) {
					respBody = tc.body
					err := notifier.Send(context.Background(), NotifyMessage{Text: "Alert Title\nAlert Body"})
					if tc.wantErr {
						if err == nil {
							t.Fatalf("%s body=%q: expected error, got nil (silent false-positive)", p.name, tc.body)
						}
						for _, sub := range tc.wantContains {
							if !strings.Contains(err.Error(), sub) {
								t.Fatalf("%s body=%q: expected error containing %q, got %q", p.name, tc.body, sub, err.Error())
							}
						}
						return
					}
					if err != nil {
						t.Fatalf("%s body=%q: expected success, got error %v", p.name, tc.body, err)
					}
				})
			}
		})
	}
}
