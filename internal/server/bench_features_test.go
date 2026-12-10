package server

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"cyber_monitor/internal/metrics"
	"cyber_monitor/internal/server/history"
)

type sfDiscardResponseWriter struct {
	hdr    http.Header
	status int
	bytes  int
}

func (w *sfDiscardResponseWriter) Header() http.Header        { return w.hdr }
func (w *sfDiscardResponseWriter) WriteHeader(statusCode int) { w.status = statusCode }
func (w *sfDiscardResponseWriter) Write(p []byte) (int, error) {
	w.bytes += len(p)
	return len(p), nil
}

func sfBenchStore(b *testing.B) *Store {
	b.Helper()
	settings, err := initSettings(Config{JWTSecret: "bench-jwt-secret"})
	if err != nil {
		b.Fatalf("initSettings failed: %v", err)
	}
	return &Store{
		nodes:           make(map[string]NodeState),
		profiles:        make(map[string]*NodeProfile),
		settings:        settings,
		alerted:         make(map[string]AlertedState),
		offlineSessions: make(map[string]OfflineSessionState),
		alertStates:     make(map[string]RuleAlertState),
		ruleSamples:     make(map[ruleSampleKey][]ruleSample),
		loginAttempts:   make(map[string]*loginAttempt),
		configRefresh:   make(map[string]struct{}),
		startedAt:       time.Now().Add(-2 * time.Hour),
	}
}

func BenchmarkCollectRuleEventsDefault200Nodes(b *testing.B) {
	store := sfBenchStore(b)
	now := time.Now().UTC()
	for i := 0; i < 200; i++ {
		id := fmt.Sprintf("node-%03d", i)
		store.nodes[id] = NodeState{
			Stats: metrics.NodeStats{
				NodeID:   id,
				NodeName: id,
				CPU:      metrics.CPUInfo{UsagePercent: 25.5},
				Memory:   metrics.MemInfo{Total: 16 << 30, UsedPercent: 42.0},
			},
			LastSeen: now.Add(-5 * time.Second),
		}
		store.profiles[id] = &NodeProfile{Alias: id, Group: "prod", Tags: []string{"web"}}
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if batches := store.CollectRuleEvents(now, RuleEvalCadence{}); len(batches) != 0 {
			b.Fatalf("expected 0 batches, got %d", len(batches))
		}
	}
}

func BenchmarkAdminProbesOverview100Nodes(b *testing.B) {
	hm, err := history.OpenManager(b.TempDir(), 7)
	if err != nil {
		b.Fatalf("OpenManager failed: %v", err)
	}
	defer hm.Close()

	store := sfBenchStore(b)
	store.historyManager = hm
	now := time.Now().UTC()

	const numTargets = 25
	catalog := make([]TestCatalogItem, numTargets)
	for j := 0; j < numTargets; j++ {
		catalog[j] = TestCatalogItem{
			ID:   fmt.Sprintf("probe-%02d", j),
			Name: fmt.Sprintf("Target-%02d", j),
			Type: "icmp",
			Host: fmt.Sprintf("198.51.100.%d", j+1),
		}
	}
	store.settings.TestCatalog = catalog

	results := make([]metrics.NetworkTestResult, numTargets)
	for j := 0; j < numTargets; j++ {
		lat := 12.5 + float64(j)
		results[j] = metrics.NetworkTestResult{
			Name:       catalog[j].Name,
			Type:       catalog[j].Type,
			Host:       catalog[j].Host,
			LatencyMs:  &lat,
			PacketLoss: 0,
			Status:     "ok",
			CheckedAt:  now.Add(-time.Minute).Unix(),
		}
	}
	for i := 0; i < 100; i++ {
		id := fmt.Sprintf("node-%03d", i)
		store.nodes[id] = NodeState{
			Stats:    metrics.NodeStats{NodeID: id, NodeName: id},
			LastSeen: now.Add(-5 * time.Second),
		}
		store.profiles[id] = &NodeProfile{Alias: id}
		if err := hm.AppendNetworkBatch(id, results, now); err != nil {
			b.Fatalf("AppendNetworkBatch failed: %v", err)
		}
	}

	handler := handleAdminProbesOverview(store, make(chan struct{}, probesOverviewConcurrency))
	req := httptest.NewRequest(http.MethodGet, "/api/v1/admin/probes/overview?range=1h", nil)

	rec := httptest.NewRecorder()
	handler(rec, req)
	if rec.Code != http.StatusOK || rec.Body.Len() == 0 {
		b.Fatalf("warmup failed: status=%d len=%d", rec.Code, rec.Body.Len())
	}

	w := &sfDiscardResponseWriter{hdr: make(http.Header, 2)}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		w.status, w.bytes = 0, 0
		handler(w, req)
		if w.status != http.StatusOK || w.bytes == 0 {
			b.Fatalf("unexpected response: status=%d bytes=%d", w.status, w.bytes)
		}
	}
}
