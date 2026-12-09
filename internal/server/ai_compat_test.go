package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCallOpenAICompatiblePayloadParams(t *testing.T) {
	cases := []struct {
		name             string
		model            string
		wantTokenField   string
		forbidTokenField string
		wantTokenLimit   float64
		wantTemperature  bool
	}{
		{
			name:             "openai_default_gpt52",
			model:            defaultAISettings().OpenAI.Model,
			wantTokenField:   "max_completion_tokens",
			forbidTokenField: "max_tokens",
			wantTokenLimit:   2048,
			wantTemperature:  false,
		},
		{
			name:             "gpt5_base",
			model:            "gpt-5",
			wantTokenField:   "max_completion_tokens",
			forbidTokenField: "max_tokens",
			wantTokenLimit:   2048,
			wantTemperature:  false,
		},
		{
			name:             "gpt5_mini",
			model:            "gpt-5-mini",
			wantTokenField:   "max_completion_tokens",
			forbidTokenField: "max_tokens",
			wantTokenLimit:   2048,
			wantTemperature:  false,
		},
		{
			name:             "org_prefixed_gpt52",
			model:            "openai/gpt-5.2",
			wantTokenField:   "max_completion_tokens",
			forbidTokenField: "max_tokens",
			wantTokenLimit:   2048,
			wantTemperature:  false,
		},
		{
			name:             "gpt5_chat_latest_non_reasoning",
			model:            "gpt-5-chat-latest",
			wantTokenField:   "max_completion_tokens",
			forbidTokenField: "max_tokens",
			wantTokenLimit:   512,
			wantTemperature:  true,
		},
		{
			name:             "gpt52_chat_latest_with_prefix",
			model:            "openai/gpt-5.2-chat-latest",
			wantTokenField:   "max_completion_tokens",
			forbidTokenField: "max_tokens",
			wantTokenLimit:   512,
			wantTemperature:  true,
		},
		{
			name:             "o1_reasoning",
			model:            "o1",
			wantTokenField:   "max_completion_tokens",
			forbidTokenField: "max_tokens",
			wantTokenLimit:   2048,
			wantTemperature:  false,
		},
		{
			name:             "o3_mini_reasoning",
			model:            "o3-mini",
			wantTokenField:   "max_completion_tokens",
			forbidTokenField: "max_tokens",
			wantTokenLimit:   2048,
			wantTemperature:  false,
		},
		{
			name:             "org_prefixed_o4_mini",
			model:            "OpenAI/O4-Mini",
			wantTokenField:   "max_completion_tokens",
			forbidTokenField: "max_tokens",
			wantTokenLimit:   2048,
			wantTemperature:  false,
		},
		{
			name:             "legacy_gpt4o",
			model:            "gpt-4o",
			wantTokenField:   "max_tokens",
			forbidTokenField: "max_completion_tokens",
			wantTokenLimit:   512,
			wantTemperature:  true,
		},
		{
			name:             "third_party_deepseek_chat",
			model:            "deepseek-chat",
			wantTokenField:   "max_tokens",
			forbidTokenField: "max_completion_tokens",
			wantTokenLimit:   512,
			wantTemperature:  true,
		},
		{
			name:             "third_party_qwen_plus",
			model:            "qwen-plus",
			wantTokenField:   "max_tokens",
			forbidTokenField: "max_completion_tokens",
			wantTokenLimit:   512,
			wantTemperature:  true,
		},
		{
			name:             "third_party_ollama_llama",
			model:            "llama3.2",
			wantTokenField:   "max_tokens",
			forbidTokenField: "max_completion_tokens",
			wantTokenLimit:   512,
			wantTemperature:  true,
		},
		{
			name:             "non_o_series_prefix_no_false_match",
			model:            "o365-assistant",
			wantTokenField:   "max_tokens",
			forbidTokenField: "max_completion_tokens",
			wantTokenLimit:   512,
			wantTemperature:  true,
		},
	}

	var gotPayload map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		gotPayload = nil
		_ = json.Unmarshal(body, &gotPayload)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"finish_reason":"stop","message":{"content":"ok"}}]}`))
	}))
	defer srv.Close()

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			answer, err := callOpenAICompatible(context.Background(), AIProviderConfig{
				APIKey:              "sk-test",
				BaseURL:             srv.URL,
				Model:               tc.model,
				AllowPrivateBaseURL: true,
			}, "sys", "ping")
			if err != nil {
				t.Fatalf("callOpenAICompatible(%s) failed: %v", tc.model, err)
			}
			if answer != "ok" {
				t.Fatalf("expected ok, got %q", answer)
			}
			if _, forbidden := gotPayload[tc.forbidTokenField]; forbidden {
				t.Fatalf("model=%s must NOT send %s, got payload=%v", tc.model, tc.forbidTokenField, gotPayload)
			}
			gotLimit, ok := gotPayload[tc.wantTokenField].(float64)
			if !ok || gotLimit != tc.wantTokenLimit {
				t.Fatalf("model=%s expected %s=%v, got %v (payload=%v)", tc.model, tc.wantTokenField, tc.wantTokenLimit, gotPayload[tc.wantTokenField], gotPayload)
			}
			gotTemp, hasTemp := gotPayload["temperature"]
			if tc.wantTemperature {
				if !hasTemp || gotTemp != 0.2 {
					t.Fatalf("model=%s expected temperature=0.2, got %v (present=%v)", tc.model, gotTemp, hasTemp)
				}
			} else if hasTemp {
				t.Fatalf("model=%s must omit temperature, got %v", tc.model, gotTemp)
			}
		})
	}
}

func TestOpenAIStrictGPT5AndOSeriesRejectLegacyParams(t *testing.T) {
	strictSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req map[string]any
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		if _, has := req["max_tokens"]; has {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":{"message":"Unsupported parameter: 'max_tokens' is not supported with this model. Use 'max_completion_tokens' instead."}}`))
			return
		}
		if _, has := req["temperature"]; has {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":{"message":"Unsupported value: 'temperature' does not support 0.2 with this model."}}`))
			return
		}
		_, _ = w.Write([]byte(`{"choices":[{"finish_reason":"stop","message":{"content":"ok"}}]}`))
	}))
	defer strictSrv.Close()

	for _, model := range []string{"gpt-5.2", "o3-mini"} {
		cfg := AIProviderConfig{
			APIKey:              "sk-test",
			BaseURL:             strictSrv.URL,
			Model:               model,
			AllowPrivateBaseURL: true,
		}
		if err := testAIProvider(context.Background(), aiProviderOpenAI, cfg); err != nil {
			t.Fatalf("testAIProvider(openai, %s) failed against strict server: %v", model, err)
		}
	}
}

func TestCallOpenAICompatibleEmptyContentDiagnostics(t *testing.T) {
	cases := []struct {
		name         string
		model        string
		respBody     string
		wantExact    string
		wantContains []string
	}{
		{
			name:         "reasoning_content_exhausted_gpt52",
			model:        "gpt-5.2",
			respBody:     `{"choices":[{"finish_reason":"length","message":{"content":"","reasoning_content":"thinking..."}}]}`,
			wantContains: []string{"推理", "max_completion_tokens=2048"},
		},
		{
			name:         "reasoning_content_exhausted_legacy_compat",
			model:        "deepseek-reasoner",
			respBody:     `{"choices":[{"finish_reason":"length","message":{"content":"","reasoning_content":"thinking..."}}]}`,
			wantContains: []string{"推理", "max_tokens=512"},
		},
		{
			name:         "hidden_reasoning_finish_reason_length_gpt52",
			model:        "gpt-5.2",
			respBody:     `{"choices":[{"finish_reason":"length","message":{"content":""}}]}`,
			wantContains: []string{"上限", "max_completion_tokens=2048"},
		},
		{
			name:      "empty_content_normal_stop",
			model:     "gpt-4o",
			respBody:  `{"choices":[{"finish_reason":"stop","message":{"content":""}}]}`,
			wantExact: "AI 未返回有效内容",
		},
	}

	var respBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(respBody))
	}))
	defer srv.Close()

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			respBody = tc.respBody
			_, err := callOpenAICompatible(context.Background(), AIProviderConfig{
				APIKey:              "sk-test",
				BaseURL:             srv.URL,
				Model:               tc.model,
				AllowPrivateBaseURL: true,
			}, "sys", "question")
			if err == nil {
				t.Fatalf("expected error for empty content response")
			}
			if tc.wantExact != "" && err.Error() != tc.wantExact {
				t.Fatalf("expected exact error %q, got %q", tc.wantExact, err.Error())
			}
			for _, sub := range tc.wantContains {
				if !strings.Contains(err.Error(), sub) {
					t.Fatalf("expected error containing %q, got %q", sub, err.Error())
				}
			}
		})
	}
}
