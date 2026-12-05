package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"cyber_monitor/internal/agentrpc"
	"cyber_monitor/internal/metrics"
)

const (
	DailyDiskCheckIntervalSec   = 86400
	WeeklyDiskCheckIntervalSec  = 604800
	MonthlyDiskCheckIntervalSec = 2592000
	DefaultDiskCheckIntervalSec = WeeklyDiskCheckIntervalSec
)

func normalizeDiskCheckIntervalSec(sec int) int {
	switch sec {
	case DailyDiskCheckIntervalSec, WeeklyDiskCheckIntervalSec, MonthlyDiskCheckIntervalSec:
		return sec
	default:
		return DefaultDiskCheckIntervalSec
	}
}

type RemoteConfig struct {
	Alias                string                      `json:"alias"`
	Group                string                      `json:"group"`
	AgentToken           string                      `json:"agent_token,omitempty"`
	Tests                []metrics.NetworkTestConfig `json:"tests"`
	TestIntervalSec      int                         `json:"test_interval_sec"`
	DiskCheckIntervalSec int                         `json:"disk_check_interval_sec,omitempty"`
	Update               *RemoteUpdateInstruction    `json:"update,omitempty"`
}

type RemoteUpdateInstruction struct {
	ID          string `json:"id"`
	Version     string `json:"version"`
	DownloadURL string `json:"download_url"`
	ChecksumURL string `json:"checksum_url,omitempty"`
	RequestedAt int64  `json:"requested_at,omitempty"`
}

const maxAgentAPIErrorBodyBytes = 4096

type agentAPIStatusError struct {
	statusCode int
	operation  string
	message    string
}

func (e *agentAPIStatusError) Error() string {
	if e == nil {
		return ""
	}
	statusText := fmt.Sprintf("status %d", e.statusCode)
	operation := strings.TrimSpace(e.operation)
	message := strings.TrimSpace(e.message)
	if message == "" || message == statusText {
		if operation == "" {
			return statusText
		}
		return operation + " " + statusText
	}
	if operation == "" {
		return statusText + ": " + message
	}
	return operation + " " + statusText + ": " + message
}

type runtimeConfig struct {
	mu                      sync.RWMutex
	alias                   string
	group                   string
	remoteAliasSet          bool
	remoteGroupSet          bool
	localSeeded             bool
	tests                   []metrics.NetworkTestConfig
	localTests              []metrics.NetworkTestConfig
	interval                time.Duration
	diskCheckInterval       time.Duration
	allowPrivateRemoteTests bool
}

func newRuntimeConfig(cfg Config) *runtimeConfig {
	interval := cfg.TestInterval
	if interval <= 0 {
		interval = DefaultTestInterval
	}
	localTests := slices.Clone(cfg.NetTests)
	return &runtimeConfig{
		alias:                   cfg.NodeAlias,
		group:                   cfg.NodeGroup,
		tests:                   slices.Clone(localTests),
		localTests:              localTests,
		interval:                interval,
		diskCheckInterval:       time.Duration(DefaultDiskCheckIntervalSec) * time.Second,
		allowPrivateRemoteTests: cfg.AllowPrivateRemoteTests,
	}
}

func (r *runtimeConfig) MarkLocalSeeded() {
	r.mu.Lock()
	r.localSeeded = true
	r.mu.Unlock()
}

func (r *runtimeConfig) Update(remote RemoteConfig) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if remote.Alias != "" {
		r.alias = remote.Alias
		r.remoteAliasSet = true
	} else if r.remoteAliasSet || r.localSeeded {
		r.alias = ""
	}
	if remote.Group != "" {
		r.group = remote.Group
		r.remoteGroupSet = true
	} else if r.remoteGroupSet || r.localSeeded {
		r.group = ""
	}
	if remote.TestIntervalSec > 0 {
		r.interval = time.Duration(remote.TestIntervalSec) * time.Second
	}
	r.diskCheckInterval = time.Duration(normalizeDiskCheckIntervalSec(remote.DiskCheckIntervalSec)) * time.Second
	// The remote config is authoritative for every successful fetch. An empty
	// remote test set (nil or zero-length; the wire cannot distinguish them)
	// means the administrator cleared this node's tests, so fall back to the
	// local -net-tests targets. Local tests are trusted and never marked
	// PublicOnly.
	if len(remote.Tests) > 0 {
		r.tests = markRemoteNetworkTests(remote.Tests, !r.allowPrivateRemoteTests)
	} else {
		r.tests = slices.Clone(r.localTests)
	}
}

func (r *runtimeConfig) Snapshot() (string, string, []metrics.NetworkTestConfig, time.Duration) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	copyTests := make([]metrics.NetworkTestConfig, len(r.tests))
	copy(copyTests, r.tests)
	return r.alias, r.group, copyTests, r.interval
}

func (r *runtimeConfig) DiskCheckInterval() time.Duration {
	r.mu.RLock()
	defer r.mu.RUnlock()

	if r.diskCheckInterval <= 0 {
		return time.Duration(DefaultDiskCheckIntervalSec) * time.Second
	}
	return r.diskCheckInterval
}

func markRemoteNetworkTests(tests []metrics.NetworkTestConfig, forcePublicOnly bool) []metrics.NetworkTestConfig {
	if len(tests) == 0 {
		return tests
	}
	marked := make([]metrics.NetworkTestConfig, len(tests))
	copy(marked, tests)
	for i := range marked {
		if forcePublicOnly {
			marked[i].PublicOnly = true
		}
	}
	return marked
}

func remoteUpdateCapableForConfig(cfg Config) bool {
	return !cfg.DisableUpdate && canCurrentDeployUpdate()
}

func agentCapabilitiesForConfig(cfg Config) []string {
	capabilities := []string{agentrpc.AgentCapabilityDedicatedToken}
	if remoteUpdateCapableForConfig(cfg) {
		capabilities = append(capabilities, agentrpc.AgentCapabilityRemoteUpdate)
	}
	return capabilities
}

func agentCapabilitiesHeader(capabilities []string) string {
	normalized := make([]string, 0, len(capabilities))
	for _, capability := range capabilities {
		capability = strings.TrimSpace(capability)
		if capability != "" {
			normalized = append(normalized, capability)
		}
	}
	return strings.Join(normalized, ",")
}

func fetchRemoteConfig(ctx context.Context, client *http.Client, endpoint, nodeID, token string, capabilities []string) (RemoteConfig, error) {
	if nodeID == "" {
		return RemoteConfig{}, fmt.Errorf("node id required")
	}
	urlValue, err := url.Parse(endpoint)
	if err != nil {
		return RemoteConfig{}, err
	}
	q := urlValue.Query()
	q.Set("node_id", nodeID)
	urlValue.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, urlValue.String(), nil)
	if err != nil {
		return RemoteConfig{}, err
	}
	if token != "" {
		req.Header.Set("X-AGENT-TOKEN", token)
	}
	if header := agentCapabilitiesHeader(capabilities); header != "" {
		req.Header.Set(agentrpc.AgentCapabilitiesHeader, header)
	}

	var payload RemoteConfig
	if err := performAgentRequest(client, req, "config", func(body io.Reader) error {
		return decodeAgentResponseJSON(body, &payload, "config response has trailing data")
	}); err != nil {
		return RemoteConfig{}, err
	}
	return payload, nil
}

func performAgentRequest(
	client *http.Client,
	req *http.Request,
	statusLabel string,
	decode func(io.Reader) error,
) error {
	if client == nil {
		return fmt.Errorf("http client required")
	}
	if req == nil {
		return fmt.Errorf("http request required")
	}
	requestClient := *client
	requestClient.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	resp, err := requestClient.Do(req)
	if err != nil {
		return err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxAgentAPIErrorBodyBytes))
		_ = resp.Body.Close()
	}()
	if resp.StatusCode >= 300 {
		return readAgentAPIStatusError(resp, statusLabel)
	}
	if decode == nil {
		return nil
	}
	return decode(resp.Body)
}

func newAgentJSONRequest(
	ctx context.Context,
	method string,
	endpoint string,
	payload any,
	token string,
) (*http.Request, error) {
	var body io.Reader
	if payload != nil {
		encoded, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		body = bytes.NewReader(encoded)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, body)
	if err != nil {
		return nil, err
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("X-AGENT-TOKEN", token)
	}
	return req, nil
}

func readAgentAPIErrorMessage(resp *http.Response, fallback string) string {
	message := strings.TrimSpace(fallback)
	if resp == nil {
		if message != "" {
			return message
		}
		return "request failed"
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxAgentAPIErrorBodyBytes))
	if text := strings.TrimSpace(string(body)); text != "" {
		var payload struct {
			Error string `json:"error"`
		}
		if err := json.Unmarshal([]byte(text), &payload); err == nil {
			if message := strings.TrimSpace(payload.Error); message != "" {
				return message
			}
		}
		return text
	}
	if message != "" {
		return message
	}
	return fmt.Sprintf("status %d", resp.StatusCode)
}

func readAgentAPIStatusError(resp *http.Response, operation string) error {
	operation = strings.TrimSpace(operation)
	if resp == nil {
		if operation == "" {
			return fmt.Errorf("request failed")
		}
		return fmt.Errorf("%s request failed", operation)
	}
	statusText := fmt.Sprintf("status %d", resp.StatusCode)
	return &agentAPIStatusError{
		statusCode: resp.StatusCode,
		operation:  operation,
		message:    readAgentAPIErrorMessage(resp, statusText),
	}
}

func decodeAgentResponseJSON(body io.Reader, target any, trailingMessage string) error {
	decoder := json.NewDecoder(body)
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		if err == nil {
			return errors.New(strings.TrimSpace(trailingMessage))
		}
		return err
	}
	return nil
}
