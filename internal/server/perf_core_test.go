package server

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func TestPreGzippedSnapshotCacheParityAndConcurrency(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	store, hub := newBenchFleetStore(now, 30)
	webRoot, err := fs.Sub(webFS, "web")
	if err != nil {
		t.Fatalf("fs.Sub failed: %v", err)
	}
	cfg := Config{AdminUser: "admin", AdminPath: "/admin", JWTSecret: "test-jwt-secret"}
	pubMux, adminMux, err := newRouteMuxes(routeDeps{cfg: cfg, store: store, hub: hub, webRoot: webRoot})
	if err != nil {
		t.Fatalf("newRouteMuxes failed: %v", err)
	}
	pubHandler := withGzip(pubMux)
	adminHandler := withGzip(adminMux)
	tok, _, err := generateToken(cfg.JWTSecret, cfg.AdminUser, store.settings.TokenSalt)
	if err != nil {
		t.Fatalf("generateToken failed: %v", err)
	}

	checkParity := func(label string, h http.Handler, path, auth string) []byte {
		t.Helper()
		reqRaw := httptest.NewRequest(http.MethodGet, path, nil)
		if auth != "" {
			reqRaw.Header.Set("Authorization", auth)
		}
		recRaw := httptest.NewRecorder()
		h.ServeHTTP(recRaw, reqRaw)
		if recRaw.Code != http.StatusOK || recRaw.Header().Get("Content-Encoding") != "" {
			t.Fatalf("%s raw failed: code=%d enc=%q", label, recRaw.Code, recRaw.Header().Get("Content-Encoding"))
		}
		if gotCL := recRaw.Header().Get("Content-Length"); gotCL != strconv.Itoa(recRaw.Body.Len()) {
			t.Fatalf("%s raw Content-Length=%q want %d", label, gotCL, recRaw.Body.Len())
		}

		reqGz := httptest.NewRequest(http.MethodGet, path, nil)
		reqGz.Header.Set("Accept-Encoding", "br, gzip;q=0.9")
		if auth != "" {
			reqGz.Header.Set("Authorization", auth)
		}
		recGz := httptest.NewRecorder()
		h.ServeHTTP(recGz, reqGz)
		if recGz.Code != http.StatusOK || recGz.Header().Get("Content-Encoding") != "gzip" {
			t.Fatalf("%s gzip failed: code=%d enc=%q", label, recGz.Code, recGz.Header().Get("Content-Encoding"))
		}
		assertSingleVaryAcceptEncoding(t, label, recGz.Header())
		if gotCL := recGz.Header().Get("Content-Length"); gotCL != strconv.Itoa(recGz.Body.Len()) {
			t.Fatalf("%s gzip Content-Length=%q want %d", label, gotCL, recGz.Body.Len())
		}
		// Single gunzip proves zero double-compression and byte-exact parity with raw JSON.
		decoded := gunzipBytes(t, recGz.Body.Bytes())
		if !bytes.Equal(decoded, recRaw.Body.Bytes()) {
			t.Fatalf("%s decoded gzip payload differs from raw JSON (decoded=%d raw=%d)", label, len(decoded), recRaw.Body.Len())
		}
		var snap Snapshot
		if err := json.Unmarshal(decoded, &snap); err != nil || len(snap.Nodes) != 30 {
			t.Fatalf("%s invalid snapshot json: err=%v nodes=%d", label, err, len(snap.Nodes))
		}
		return decoded
	}

	// 1. FullBuf parity on both public & admin endpoints.
	beforePub := checkParity("public-full", pubHandler, "/api/v1/public/snapshot", "")
	checkParity("admin-full", adminHandler, "/api/v1/admin/nodes", "Bearer "+tok)

	// 2. PatchBuf parity after a single-node update.
	store.mu.Lock()
	n := store.nodes["node-005"]
	n.Stats.CPU.UsagePercent = 88.8
	n.Stats.Timestamp = now.Unix() + 1
	store.nodes["node-005"] = n
	store.mu.Unlock()

	afterPub := checkParity("public-patch", pubHandler, "/api/v1/public/snapshot", "")
	if bytes.Equal(beforePub, afterPub) {
		t.Fatalf("expected updated snapshot after node CPU mutation")
	}
	checkParity("admin-patch", adminHandler, "/api/v1/admin/nodes", "Bearer "+tok)

	// 3. gzip;q=0 must NOT receive gzip.
	reqQ0 := httptest.NewRequest(http.MethodGet, "/api/v1/public/snapshot", nil)
	reqQ0.Header.Set("Accept-Encoding", "gzip;q=0")
	recQ0 := httptest.NewRecorder()
	pubHandler.ServeHTTP(recQ0, reqQ0)
	if recQ0.Code != http.StatusOK || recQ0.Header().Get("Content-Encoding") != "" {
		t.Fatalf("expected uncompressed response for gzip;q=0, got code=%d enc=%q", recQ0.Code, recQ0.Header().Get("Content-Encoding"))
	}

	// 4. HEAD returns 200 with Content-Length and empty body.
	reqHead := httptest.NewRequest(http.MethodHead, "/api/v1/public/snapshot", nil)
	reqHead.Header.Set("Accept-Encoding", "gzip")
	recHead := httptest.NewRecorder()
	pubHandler.ServeHTTP(recHead, reqHead)
	if recHead.Code != http.StatusOK || recHead.Body.Len() != 0 || recHead.Header().Get("Content-Length") == "" {
		t.Fatalf("unexpected HEAD response: code=%d bodyLen=%d cl=%q", recHead.Code, recHead.Body.Len(), recHead.Header().Get("Content-Length"))
	}

	// 5. Small snapshot (< 1024 bytes) must NOT be gzipped.
	smallStore := newTestStore(t)
	smallPub, _, err := newRouteMuxes(routeDeps{cfg: cfg, store: smallStore, hub: hub, webRoot: webRoot})
	if err != nil {
		t.Fatalf("newRouteMuxes small failed: %v", err)
	}
	reqSmall := httptest.NewRequest(http.MethodGet, "/api/v1/public/snapshot", nil)
	reqSmall.Header.Set("Accept-Encoding", "gzip")
	recSmall := httptest.NewRecorder()
	withGzip(smallPub).ServeHTTP(recSmall, reqSmall)
	if recSmall.Code != http.StatusOK || recSmall.Header().Get("Content-Encoding") != "" {
		t.Fatalf("expected small snapshot uncompressed, got code=%d enc=%q len=%d", recSmall.Code, recSmall.Header().Get("Content-Encoding"), recSmall.Body.Len())
	}

	// 6. Concurrent readers + live node updates under -race.
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(gid int) {
			defer wg.Done()
			for iter := 0; iter < 25; iter++ {
				req := httptest.NewRequest(http.MethodGet, "/api/v1/public/snapshot", nil)
				if (gid+iter)%2 == 0 {
					req.Header.Set("Accept-Encoding", "gzip")
				}
				rec := httptest.NewRecorder()
				pubHandler.ServeHTTP(rec, req)
				if rec.Code != http.StatusOK {
					t.Errorf("concurrent status=%d", rec.Code)
					return
				}
				body := rec.Body.Bytes()
				if rec.Header().Get("Content-Encoding") == "gzip" {
					body = gunzipBytes(t, body)
				}
				var snap Snapshot
				if err := json.Unmarshal(body, &snap); err != nil || len(snap.Nodes) != 30 {
					t.Errorf("concurrent invalid json: err=%v nodes=%d", err, len(snap.Nodes))
					return
				}
			}
		}(g)
	}
	for iter := 0; iter < 20; iter++ {
		store.mu.Lock()
		ns := store.nodes["node-005"]
		ns.Stats.CPU.UsagePercent = float64(20 + iter)
		ns.Stats.Timestamp = now.Unix() + int64(iter+2)
		store.nodes["node-005"] = ns
		store.mu.Unlock()
		time.Sleep(time.Millisecond)
	}
	wg.Wait()
}

func TestAlertRuleCacheInvalidationAndScopedCorrectness(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	store, _ := newBenchFleetStore(now, 10)
	store.settings.NotifyChannels = []NotifyChannel{{ID: "ch1", Name: "Test", Type: "webhook", Enabled: true}}
	rules := []AlertRule{
		{
			ID: offlineAlertRuleID, Name: "节点离线", Enabled: true, Metric: alertMetricOffline,
			DurationSec: 60, Threshold: 60, Ratio: 0.7,
			Scope: AlertScope{Mode: alertScopeInclude, Groups: []string{"asia"}, Exclude: []string{"node-001"}},
			NotifyRecover: true, Repeat: alertRepeatOnce,
		},
		{
			ID: "r_cpu_asia", Name: "Asia CPU", Enabled: true, Metric: alertMetricCPU,
			Op: alertOpGT, Threshold: 80, DurationSec: 10, Ratio: 0.7,
			Scope: AlertScope{Mode: alertScopeInclude, Groups: []string{"asia"}},
			NotifyRecover: true, Repeat: alertRepeatOnce,
		},
	}
	if _, err := store.UpdateSettings(SettingsUpdate{AlertRules: &rules}); err != nil {
		t.Fatalf("UpdateSettings failed: %v", err)
	}

	// Spike CPU on node-001 (group=asia:hk) and node-002 (group=europe:de) -> only node-001 should fire!
	store.mu.Lock()
	for _, id := range []string{"node-001", "node-002"} {
		n := store.nodes[id]
		n.Stats.CPU.UsagePercent = 95
		store.nodes[id] = n
	}
	store.mu.Unlock()

	t0 := now
	for sec := 0; sec <= 10; sec++ {
		ts := t0.Add(time.Duration(sec) * time.Second)
		batches := store.CollectRuleEvents(ts, RuleEvalCadence{})
		if sec < 10 && len(batches) != 0 {
			t.Fatalf("sec=%d expected no firing before window ready, got %d", sec, len(batches))
		}
		if sec == 10 {
			if len(batches) != 1 || len(batches[0].Events) != 1 || batches[0].Events[0].NodeID != "node-001" {
				t.Fatalf("expected only node-001 firing in asia scope, got %+v", batches)
			}
			store.RecordRuleDelivery(batches[0], map[string]bool{"ch1": true})
		}
	}

	// Move node-002 into asia:hk via UpdateProfile -> must invalidate cached scope and start firing after window!
	newGroups := []string{"asia:hk"}
	if _, ok, err := store.UpdateProfile("node-002", NodeProfileUpdate{Groups: &newGroups}); err != nil || !ok {
		t.Fatalf("UpdateProfile failed: ok=%v err=%v", ok, err)
	}
	firedNode2 := false
	for sec := 11; sec <= 22; sec++ {
		ts := t0.Add(time.Duration(sec) * time.Second)
		for _, b := range store.CollectRuleEvents(ts, RuleEvalCadence{}) {
			for _, ev := range b.Events {
				if ev.NodeID == "node-002" {
					firedNode2 = true
				}
			}
		}
	}
	if !firedNode2 {
		t.Fatalf("expected node-002 to fire after UpdateProfile moved it into asia scope")
	}

	// Move node-001 OUT of asia -> must prune stale ruleSamples & alertStates cleanly!
	outGroups := []string{"america:us"}
	if _, ok, err := store.UpdateProfile("node-001", NodeProfileUpdate{Groups: &outGroups}); err != nil || !ok {
		t.Fatalf("UpdateProfile out failed: ok=%v err=%v", ok, err)
	}
	store.CollectRuleEvents(t0.Add(23*time.Second), RuleEvalCadence{})
	store.mu.RLock()
	_, hasSample1 := store.ruleSamples[ruleSampleKey{"node-001", "r_cpu_asia"}]
	_, hasState1 := store.alertStates[ruleStateKey("node-001", "r_cpu_asia")]
	store.mu.RUnlock()
	if hasSample1 || hasState1 {
		t.Fatalf("expected node-001 sample/state pruned after leaving scope, sample=%v state=%v", hasSample1, hasState1)
	}

	// Direct white-box bogus sample injection must be swept by pigeonhole mismatch!
	store.mu.Lock()
	store.ruleSamples[ruleSampleKey{"ghost-node", "r_cpu_asia"}] = []ruleSample{{startAt: t0, endAt: t0}}
	store.mu.Unlock()
	store.CollectRuleEvents(t0.Add(24*time.Second), RuleEvalCadence{})
	store.mu.RLock()
	_, hasGhost := store.ruleSamples[ruleSampleKey{"ghost-node", "r_cpu_asia"}]
	store.mu.RUnlock()
	if hasGhost {
		t.Fatalf("expected bogus ruleSamples entry pruned")
	}

	// CollectAlertEvents scoped offline check: node-001 excluded, node-002 now in asia, node-003 in america.
	offTime := now.Add(5 * time.Minute)
	targets, offEv, recEv, _ := store.CollectAlertEvents(offTime)
	if len(targets.Channels) != 1 || targets.Channels[0].ID != "ch1" {
		t.Fatalf("expected AlertTargets ch1 populated on offline event, got %+v", targets)
	}
	gotIDs := make([]string, 0, len(offEv))
	for _, ev := range offEv {
		gotIDs = append(gotIDs, ev.NodeID)
	}
	slices.Sort(gotIDs)
	if slices.Contains(gotIDs, "node-001") || slices.Contains(gotIDs, "node-003") || !slices.Contains(gotIDs, "node-002") || len(recEv) != 0 {
		t.Fatalf("unexpected scoped offline events: got=%v rec=%d", gotIDs, len(recEv))
	}
}

func TestHubBroadcastPatchBufPreparedMessageParity(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	store, _ := newBenchFleetStore(now, 20)
	fullBuf, _ := store.scSnapshotBuf(now, false)
	defer fullBuf.release()

	store.mu.Lock()
	n := store.nodes["node-007"]
	n.Stats.CPU.UsagePercent = 91.25
	n.Stats.Timestamp = now.Unix() + 1
	store.nodes["node-007"] = n
	store.mu.Unlock()

	patchBuf, _ := store.scSnapshotBuf(now.Add(time.Second), false)
	if patchBuf.base == nil {
		patchBuf.release()
		t.Fatalf("expected PatchBuf (base != nil)")
	}
	var expected bytes.Buffer
	if err := patchBuf.writeTo(&expected); err != nil {
		patchBuf.release()
		t.Fatalf("patchBuf.writeTo failed: %v", err)
	}
	if patchBuf.byteLen() != expected.Len() {
		patchBuf.release()
		t.Fatalf("patchBuf.byteLen()=%d want %d", patchBuf.byteLen(), expected.Len())
	}

	hub := &Hub{clients: make(map[*websocket.Conn]*hubClient)}
	defer hub.CloseAll()

	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		c, err := hub.Add(conn, publicVariantBalanced, "", time.Time{}, []byte(`{"type":"init"}`))
		if err != nil {
			_ = conn.Close()
			return
		}
		go writeLoop(c, hub)
	}))
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	const clientCount = 4
	conns := make([]*websocket.Conn, 0, clientCount)
	for i := 0; i < clientCount; i++ {
		conn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
		if err != nil {
			t.Fatalf("dial %d failed: %v", i, err)
		}
		defer conn.Close()
		// Consume initial message.
		if _, _, err := conn.ReadMessage(); err != nil {
			t.Fatalf("read init %d failed: %v", i, err)
		}
		conns = append(conns, conn)
	}

	// Broadcast PatchBuf to all 4 clients and immediately release PatchBuf (testing PreparedMessage independence under -race!).
	hub.scBroadcastBufSeq(patchBuf.data, patchBuf, 1, publicVariantBalanced, "")
	patchBuf.release()

	for i, conn := range conns {
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		mt, msg, err := conn.ReadMessage()
		if err != nil {
			t.Fatalf("client %d read failed: %v", i, err)
		}
		if mt != websocket.TextMessage || !bytes.Equal(msg, expected.Bytes()) {
			t.Fatalf("client %d received mismatched PatchBuf payload (type=%d len=%d want=%d)", i, mt, len(msg), expected.Len())
		}
	}
}

func BenchmarkWithGzip200NodeSnapshot(b *testing.B) {
	now := time.Now().Truncate(time.Second)
	store, hub := newBenchFleetStore(now, 200)
	webRoot, err := fs.Sub(webFS, "web")
	if err != nil {
		b.Fatalf("fs.Sub failed: %v", err)
	}
	cfg := Config{
		AdminUser: "admin",
		AdminPath: "/admin",
		JWTSecret: "bench-jwt-secret",
	}
	pubMux, adminMux, err := newRouteMuxes(routeDeps{
		cfg:     cfg,
		store:   store,
		hub:     hub,
		webRoot: webRoot,
	})
	if err != nil {
		b.Fatalf("newRouteMuxes failed: %v", err)
	}
	pubHandler := withGzip(pubMux)
	adminHandler := withGzip(adminMux)

	tok, _, err := generateToken(cfg.JWTSecret, cfg.AdminUser, store.settings.TokenSalt)
	if err != nil {
		b.Fatalf("generateToken failed: %v", err)
	}

	b.Run("PreGzippedBufOnly", func(b *testing.B) {
		buf, _ := store.scSnapshotBuf(now, false)
		defer buf.release()
		if gz, _ := buf.gzipBytes(); len(gz) == 0 {
			b.Fatalf("expected non-empty pre-gzipped snapshot")
		}
		w := &sfDiscardResponseWriter{hdr: make(http.Header, 8)}
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			w.bytes = 0
			gz, _ := buf.gzipBytes()
			_, _ = w.Write(gz)
			if w.bytes == 0 {
				b.Fatalf("unexpected empty write")
			}
		}
	})

	b.Run("CachedBufWriteThroughWithGzip", func(b *testing.B) {
		buf, _ := store.scSnapshotBuf(now, false)
		defer buf.release()
		h := withGzip(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			scWriteSnapshotBuf(w, r, buf)
		}))
		req := httptest.NewRequest(http.MethodGet, "/api/v1/public/snapshot", nil)
		req.Header.Set("Accept-Encoding", "gzip")

		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || rec.Header().Get("Content-Encoding") != "gzip" || rec.Body.Len() == 0 {
			b.Fatalf("warmup failed: code=%d enc=%q len=%d", rec.Code, rec.Header().Get("Content-Encoding"), rec.Body.Len())
		}

		w := &sfDiscardResponseWriter{hdr: make(http.Header, 8)}
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			clear(w.hdr)
			w.status, w.bytes = 0, 0
			h.ServeHTTP(w, req)
			if w.status != http.StatusOK || w.bytes == 0 {
				b.Fatalf("unexpected response: status=%d bytes=%d", w.status, w.bytes)
			}
		}
	})

	b.Run("PublicSnapshot", func(b *testing.B) {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/public/snapshot", nil)
		req.Header.Set("Accept-Encoding", "gzip")

		rec := httptest.NewRecorder()
		pubHandler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || rec.Header().Get("Content-Encoding") != "gzip" || rec.Body.Len() == 0 {
			b.Fatalf("warmup failed: code=%d enc=%q len=%d", rec.Code, rec.Header().Get("Content-Encoding"), rec.Body.Len())
		}

		w := &sfDiscardResponseWriter{hdr: make(http.Header, 8)}
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			clear(w.hdr)
			w.status, w.bytes = 0, 0
			pubHandler.ServeHTTP(w, req)
			if w.status != http.StatusOK || w.bytes == 0 {
				b.Fatalf("unexpected response: status=%d bytes=%d", w.status, w.bytes)
			}
		}
	})

	b.Run("AdminNodes", func(b *testing.B) {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/admin/nodes", nil)
		req.Header.Set("Accept-Encoding", "gzip")
		req.Header.Set("Authorization", "Bearer "+tok)

		rec := httptest.NewRecorder()
		adminHandler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || rec.Header().Get("Content-Encoding") != "gzip" || rec.Body.Len() == 0 {
			b.Fatalf("warmup failed: code=%d enc=%q len=%d", rec.Code, rec.Header().Get("Content-Encoding"), rec.Body.Len())
		}

		w := &sfDiscardResponseWriter{hdr: make(http.Header, 8)}
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			clear(w.hdr)
			w.status, w.bytes = 0, 0
			adminHandler.ServeHTTP(w, req)
			if w.status != http.StatusOK || w.bytes == 0 {
				b.Fatalf("unexpected response: status=%d bytes=%d", w.status, w.bytes)
			}
		}
	})
}

func BenchmarkCollectRuleEvents_500Nodes_10Rules(b *testing.B) {
	now := time.Now().Truncate(time.Second)
	store, _ := newBenchFleetStore(now, 500)
	store.settings.AlertOfflineSec = 100_000_000
	store.settings.AlertRules = []AlertRule{
		builtinOfflineAlertRule(store.settings.AlertOfflineSec),
		{ID: "r_cpu", Name: "CPU High", Enabled: true, Metric: "cpu", Op: alertOpGT, Threshold: 95, DurationSec: 60, Ratio: 0.7, Scope: AlertScope{Mode: alertScopeAll}, NotifyRecover: true, Repeat: alertRepeatOnce},
		{ID: "r_mem", Name: "Mem High", Enabled: true, Metric: "memory", Op: alertOpGT, Threshold: 95, DurationSec: 60, Ratio: 0.7, Scope: AlertScope{Mode: alertScopeAll, Exclude: []string{"node-001", "node-002"}}, NotifyRecover: true, Repeat: alertRepeatOnce},
		{ID: "r_disk", Name: "Disk High", Enabled: true, Metric: "disk", Op: alertOpGT, Threshold: 95, DurationSec: 120, Ratio: 0.8, Scope: AlertScope{Mode: alertScopeInclude, Groups: []string{"asia", "europe"}}, NotifyRecover: true, Repeat: alertRepeatOnce},
		{ID: "r_load1", Name: "Load1 High", Enabled: true, Metric: "load1", Op: alertOpGT, Threshold: 16, DurationSec: 60, Ratio: 0.7, Scope: AlertScope{Mode: alertScopeInclude, Groups: []string{"asia:hk", "america"}}, NotifyRecover: true, Repeat: alertRepeatOnce},
		{ID: "r_net_in", Name: "NetIn High", Enabled: true, Metric: "net_in", Op: alertOpGT, Threshold: 1e9, DurationSec: 60, Ratio: 0.7, Scope: AlertScope{Mode: alertScopeAll}, NotifyRecover: true, Repeat: alertRepeatOnce},
		{ID: "r_net_out", Name: "NetOut High", Enabled: true, Metric: "net_out", Op: alertOpGT, Threshold: 1e9, DurationSec: 60, Ratio: 0.7, Scope: AlertScope{Mode: alertScopeInclude, Groups: []string{"edge:cdn", "europe:de"}}, NotifyRecover: true, Repeat: alertRepeatOnce},
		{ID: "r_tcp", Name: "TCP High", Enabled: true, Metric: "tcp_conn", Op: alertOpGT, Threshold: 5000, DurationSec: 60, Ratio: 0.7, Scope: AlertScope{Mode: alertScopeAll}, NotifyRecover: true, Repeat: alertRepeatOnce},
		{ID: "r_proc", Name: "Proc High", Enabled: true, Metric: "process_count", Op: alertOpGT, Threshold: 5000, DurationSec: 60, Ratio: 0.7, Scope: AlertScope{Mode: alertScopeInclude, Nodes: []string{"node-010", "node-020"}, Groups: []string{"asia:jp"}}, NotifyRecover: true, Repeat: alertRepeatOnce},
		{ID: "r_gpu", Name: "GPU High", Enabled: true, Metric: "gpu", Op: alertOpGT, Threshold: 99, DurationSec: 60, Ratio: 0.7, Scope: AlertScope{Mode: alertScopeAll}, NotifyRecover: true, Repeat: alertRepeatOnce},
		{ID: "r_probe", Name: "Probe Lat", Enabled: true, Metric: "probe_latency", ProbeName: "CF-TCP", Op: alertOpGT, Threshold: 500, DurationSec: 60, Ratio: 0.7, Scope: AlertScope{Mode: alertScopeInclude, Groups: []string{"asia", "europe", "america"}}, NotifyRecover: true, Repeat: alertRepeatOnce},
	}

	// Warm up initial sample slices (tick 0 -> tick 1).
	store.CollectRuleEvents(now, RuleEvalCadence{})
	t := now.Add(time.Second)
	store.CollectRuleEvents(t, RuleEvalCadence{})

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		t = t.Add(time.Second)
		if batches := store.CollectRuleEvents(t, RuleEvalCadence{}); len(batches) != 0 {
			b.Fatalf("expected 0 batches in steady state, got %d", len(batches))
		}
	}
}

func BenchmarkCollectAlertEvents_200Nodes_Scoped(b *testing.B) {
	now := time.Now().Truncate(time.Second)
	store, _ := newBenchFleetStore(now, 200)
	store.settings.AlertRules = []AlertRule{
		{
			ID:            offlineAlertRuleID,
			Name:          "节点离线",
			Enabled:       true,
			Metric:        alertMetricOffline,
			DurationSec:   defaultAlertOfflineSec,
			Threshold:     float64(defaultAlertOfflineSec),
			Ratio:         0.7,
			Scope:         AlertScope{Mode: alertScopeInclude, Groups: []string{"asia", "europe:de"}, Exclude: []string{"node-001", "node-005"}},
			NotifyRecover: true,
			Repeat:        alertRepeatOnce,
		},
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, off, rec, skip := store.CollectAlertEvents(now)
		if len(off) != 0 || len(rec) != 0 || len(skip) != 0 {
			b.Fatalf("expected no alert events, got off=%d rec=%d skip=%d", len(off), len(rec), len(skip))
		}
	}
}

func newBenchHub100Clients() *Hub {
	h := &Hub{clients: make(map[*websocket.Conn]*hubClient, 100)}
	for i := 0; i < 100; i++ {
		h.clients[new(websocket.Conn)] = &hubClient{
			variant: publicVariantBalanced,
			send:    make(chan hubMessage, wsSendQueueSize),
			done:    make(chan struct{}),
		}
	}
	return h
}

func drainBenchHub(h *Hub) {
	for _, c := range h.clients {
		c.drainSend()
	}
}

func BenchmarkHubBroadcast100Clients(b *testing.B) {
	now := time.Now().Truncate(time.Second)
	store, _ := newBenchFleetStore(now, 200)

	// Build a FullBuf (base payload).
	fullBuf, _ := store.scSnapshotBuf(now, false)
	defer fullBuf.release()
	if fullBuf.base != nil {
		b.Fatalf("expected fullBuf.base == nil")
	}

	// Trigger single-node update to get a PatchBuf (buf.base != nil).
	store.mu.Lock()
	n := store.nodes["node-042"]
	n.Stats.CPU.UsagePercent = 77.7
	n.Stats.Timestamp = now.Unix() + 1
	store.nodes["node-042"] = n
	store.mu.Unlock()

	patchBuf, _ := store.scSnapshotBuf(now.Add(time.Second), false)
	defer patchBuf.release()
	if patchBuf.base == nil {
		b.Fatalf("expected patchBuf.base != nil for single-node patch")
	}

	b.Run("FullBuf", func(b *testing.B) {
		hub := newBenchHub100Clients()
		defer drainBenchHub(hub)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			hub.scBroadcastBufSeq(fullBuf.data, fullBuf, uint64(i+1), publicVariantBalanced, "")
		}
	})

	b.Run("PatchBuf", func(b *testing.B) {
		hub := newBenchHub100Clients()
		defer drainBenchHub(hub)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			hub.scBroadcastBufSeq(patchBuf.data, patchBuf, uint64(i+1), publicVariantBalanced, "")
		}
	})

	b.Run("PatchBuf_Fresh", func(b *testing.B) {
		hub := newBenchHub100Clients()
		defer drainBenchHub(hub)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			b.StopTimer()
			fresh := scAcquireSnapBuf(len(patchBuf.patch), true)
			fresh.hdrBuf, fresh.hdrLen = patchBuf.hdrBuf, patchBuf.hdrLen
			fresh.base = patchBuf.base.retain()
			fresh.baseOff, fresh.patchOff, fresh.patchEnd = patchBuf.baseOff, patchBuf.patchOff, patchBuf.patchEnd
			fresh.patch = append(fresh.patch[:0], patchBuf.patch...)
			b.StartTimer()
			hub.scBroadcastBufSeq(fresh.data, fresh, uint64(i+1), publicVariantBalanced, "")
			b.StopTimer()
			fresh.release()
			b.StartTimer()
		}
	})
}
