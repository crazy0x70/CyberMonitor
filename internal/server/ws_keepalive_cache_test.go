package server

import (
	"encoding/json"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"cyber_monitor/internal/metrics"

	"github.com/gorilla/websocket"
)

func TestWSKeepaliveConstants(t *testing.T) {
	if wsPongWait != 60*time.Second {
		t.Fatalf("expected wsPongWait=60s, got %s", wsPongWait)
	}
	if wsPingPeriod != 20*time.Second {
		t.Fatalf("expected wsPingPeriod=20s, got %s", wsPingPeriod)
	}
	if wsAppHeartbeatInterval != 15*time.Second {
		t.Fatalf("expected wsAppHeartbeatInterval=15s, got %s", wsAppHeartbeatInterval)
	}
	if wsPingPeriod >= wsPongWait {
		t.Fatalf("wsPingPeriod (%s) must be strictly less than wsPongWait (%s)", wsPingPeriod, wsPongWait)
	}
}

func TestTickRunnerWSIdleHeartbeatPublicAndAdmin(t *testing.T) {
	store := newTestStore(t)
	now := time.Now().Truncate(time.Second)
	cycleStart := trafficCycleStartFor(now, 1).Unix()
	store.settings.TestCatalog = []TestCatalogItem{
		{
			ID:    "probe-scoped-1",
			Name:  "Scoped Probe",
			Type:  "tcp",
			Host:  "1.1.1.1",
			Port:  443,
			Scope: &AlertScope{Mode: alertScopeAll},
		},
	}
	store.nodes["pub-1"] = NodeState{
		Stats: metrics.NodeStats{
			NodeID:       "pub-1",
			Hostname:     "pub-host",
			PublicIPv4:   "203.0.113.10",
			PublicIPv6:   "2001:db8::10",
			DeployMode:   "systemd",
			AgentVersion: "v1.2.3",
			CPU:          metrics.CPUInfo{UsagePercent: 12.5},
		},
		LastSeen: now,
	}
	store.profiles["pub-1"] = &NodeProfile{
		ServerID:          "srv-secret-1",
		Alias:             "Public Node",
		TrafficLimitBytes: 1024 * 1024,
		TrafficCounter: &TrafficCounter{
			CycleStart: cycleStart,
			AccSent:    120_000,
			AccRecv:    80_000,
		},
	}
	store.nodes["pub-2"] = NodeState{
		Stats: metrics.NodeStats{
			NodeID:       "pub-2",
			Hostname:     "pub-host-2",
			PublicIPv4:   "203.0.113.20",
			PublicIPv6:   "2001:db8::20",
			DeployMode:   "docker",
			AgentVersion: "v1.2.3",
			CPU:          metrics.CPUInfo{UsagePercent: 8.0},
		},
		LastSeen: now,
	}
	store.profiles["pub-2"] = &NodeProfile{
		ServerID:          "srv-secret-2",
		Alias:             "Public No Quota",
		TrafficLimitBytes: 0,
		TrafficLimitType:  "max",
		TrafficResetDay:   15,
		TrafficCounter: &TrafficCounter{
			CycleStart: cycleStart,
			AccSent:    50_000,
			AccRecv:    90_000,
		},
	}
	store.nodes["hidden-1"] = NodeState{
		Stats: metrics.NodeStats{
			NodeID:   "hidden-1",
			Hostname: "hidden-host",
		},
		LastSeen: now,
	}
	store.profiles["hidden-1"] = &NodeProfile{
		HideFromDisplay: true,
		HideFromCR:      true,
		HideFromAll:     true,
	}

	webRoot, err := fs.Sub(webFS, "web")
	if err != nil {
		t.Fatalf("fs.Sub failed: %v", err)
	}
	cfg := Config{JWTSecret: "ws-heartbeat-jwt-secret"}
	creds := store.Credentials()
	adminToken, _, err := generateToken(cfg.JWTSecret, creds.AdminUser, creds.TokenSalt)
	if err != nil {
		t.Fatalf("generateToken failed: %v", err)
	}

	hub := &Hub{clients: make(map[*websocket.Conn]*hubClient)}
	defer hub.CloseAll()
	publicMux, _, err := newRouteMuxes(routeDeps{
		cfg:     cfg,
		store:   store,
		hub:     hub,
		webRoot: webRoot,
	})
	if err != nil {
		t.Fatalf("newRouteMuxes failed: %v", err)
	}
	srv := httptest.NewServer(publicMux)
	defer srv.Close()
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/ws"

	pubConn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("public ws dial failed: %v", err)
	}
	defer pubConn.Close()

	adminHeader := http.Header{}
	adminHeader.Set("Authorization", "Bearer "+adminToken)
	adminConn, _, err := websocket.DefaultDialer.Dial(wsURL, adminHeader)
	if err != nil {
		t.Fatalf("admin ws dial failed: %v", err)
	}
	defer adminConn.Close()

	type wsReader struct {
		msgs chan map[string]any
		done chan struct{}
	}
	startReader := func(conn *websocket.Conn) *wsReader {
		r := &wsReader{
			msgs: make(chan map[string]any, 16),
			done: make(chan struct{}),
		}
		go func() {
			defer close(r.done)
			for {
				_, raw, err := conn.ReadMessage()
				if err != nil {
					return
				}
				var out map[string]any
				if err := json.Unmarshal(raw, &out); err != nil {
					continue
				}
				r.msgs <- out
			}
		}()
		return r
	}
	readNext := func(r *wsReader, timeout time.Duration) (map[string]any, bool) {
		select {
		case msg := <-r.msgs:
			return msg, true
		case <-r.done:
			return nil, false
		case <-time.After(timeout):
			return nil, false
		}
	}
	expectClosed := func(r *wsReader, timeout time.Duration) bool {
		select {
		case <-r.done:
			return true
		case <-time.After(timeout):
			return false
		}
	}

	pubReader := startReader(pubConn)
	adminReader := startReader(adminConn)

	assertPublicRedlines := func(msg map[string]any) {
		t.Helper()
		nodes, _ := msg["nodes"].([]any)
		if len(nodes) != 2 {
			t.Fatalf("expected exactly 2 public nodes, got %d (%v)", len(nodes), msg)
		}
		seen := make(map[string]bool, len(nodes))
		for _, item := range nodes {
			nodeMap, _ := item.(map[string]any)
			if _, leaked := nodeMap["server_id"]; leaked {
				t.Fatalf("public WS snapshot leaked server_id: %v", nodeMap)
			}
			if _, leaked := nodeMap["scoped_test_ids"]; leaked {
				t.Fatalf("public WS snapshot leaked scoped_test_ids: %v", nodeMap)
			}
			if enabled, _ := nodeMap["alert_enabled"].(bool); enabled {
				t.Fatalf("public WS snapshot leaked alert_enabled=true: %v", nodeMap)
			}
			statsMap, _ := nodeMap["stats"].(map[string]any)
			for _, secretKey := range []string{"public_ipv4", "public_ipv6", "agent_version", "deploy_mode"} {
				if _, leaked := statsMap[secretKey]; leaked {
					t.Fatalf("public WS snapshot leaked stats.%s: %v", secretKey, statsMap)
				}
			}
			nodeID, _ := statsMap["node_id"].(string)
			seen[nodeID] = true
			switch nodeID {
			case "pub-1":
				if got, _ := nodeMap["traffic_limit_bytes"].(float64); got != float64(1024*1024) {
					t.Fatalf("expected pub-1 traffic_limit_bytes=%d, got %v", 1024*1024, nodeMap["traffic_limit_bytes"])
				}
				if got, _ := nodeMap["traffic_limit_type"].(string); got != "sum" {
					t.Fatalf("expected pub-1 normalized traffic_limit_type=sum, got %v", nodeMap["traffic_limit_type"])
				}
				if got, _ := nodeMap["traffic_reset_day"].(float64); got != 1 {
					t.Fatalf("expected pub-1 normalized traffic_reset_day=1, got %v", nodeMap["traffic_reset_day"])
				}
				if got, _ := nodeMap["traffic_used_bytes"].(float64); got != 200_000 {
					t.Fatalf("expected pub-1 traffic_used_bytes=200000, got %v", nodeMap["traffic_used_bytes"])
				}
				if got, _ := nodeMap["traffic_cycle_start"].(float64); int64(got) != cycleStart {
					t.Fatalf("expected pub-1 traffic_cycle_start=%d, got %v", cycleStart, nodeMap["traffic_cycle_start"])
				}
			case "pub-2":
				for _, key := range []string{"traffic_limit_bytes", "traffic_limit_type", "traffic_reset_day", "traffic_used_bytes", "traffic_cycle_start"} {
					if _, present := nodeMap[key]; present {
						t.Fatalf("expected pub-2 (no quota) to omit %s, got %v", key, nodeMap)
					}
				}
			default:
				t.Fatalf("unexpected public node_id %q in snapshot: %v", nodeID, nodeMap)
			}
		}
		if !seen["pub-1"] || !seen["pub-2"] {
			t.Fatalf("expected both pub-1 and pub-2 in public snapshot, got %v", seen)
		}
	}

	// 1. Initial snapshots on connect.
	pubInit, ok := readNext(pubReader, 2*time.Second)
	if !ok || pubInit["type"] != "snapshot" {
		t.Fatalf("expected initial public snapshot, got msg=%v ok=%v", pubInit, ok)
	}
	assertPublicRedlines(pubInit)

	adminInit, ok := readNext(adminReader, 2*time.Second)
	if !ok || adminInit["type"] != "snapshot" {
		t.Fatalf("expected initial admin snapshot, got msg=%v ok=%v", adminInit, ok)
	}
	adminNodes, _ := adminInit["nodes"].([]any)
	if len(adminNodes) != 3 {
		t.Fatalf("expected 3 nodes in admin snapshot, got %d", len(adminNodes))
	}
	for _, item := range adminNodes {
		nodeMap, _ := item.(map[string]any)
		statsMap, _ := nodeMap["stats"].(map[string]any)
		if statsMap["node_id"] == "pub-1" {
			if nodeMap["server_id"] != "srv-secret-1" {
				t.Fatalf("expected admin snapshot to preserve server_id, got %v", nodeMap["server_id"])
			}
			if enabled, _ := nodeMap["alert_enabled"].(bool); !enabled {
				t.Fatalf("expected admin snapshot to preserve alert_enabled=true, got %v", nodeMap["alert_enabled"])
			}
			if scoped, _ := nodeMap["scoped_test_ids"].([]any); len(scoped) != 1 || scoped[0] != "probe-scoped-1" {
				t.Fatalf("expected admin snapshot to include scoped_test_ids, got %v", nodeMap["scoped_test_ids"])
			}
		}
		if statsMap["node_id"] == "pub-2" {
			if got, _ := nodeMap["traffic_used_bytes"].(float64); got != 90_000 {
				t.Fatalf("expected admin snapshot to retain pub-2 traffic_used_bytes=90000, got %v", nodeMap["traffic_used_bytes"])
			}
		}
	}

	// 2. First tick establishes digest and broadcasts snapshot.
	runner := &tickRunner{}
	t0 := now.Add(time.Second)
	runner.runOnce(store, hub, t0)

	for name, r := range map[string]*wsReader{"public": pubReader, "admin": adminReader} {
		msg, ok := readNext(r, 2*time.Second)
		if !ok || msg["type"] != "snapshot" {
			t.Fatalf("%s expected first-tick snapshot, got msg=%v ok=%v", name, msg, ok)
		}
	}

	// 3. Idle tick at +14s (< wsAppHeartbeatInterval) sends nothing.
	runner.runOnce(store, hub, t0.Add(14*time.Second))
	for name, r := range map[string]*wsReader{"public": pubReader, "admin": adminReader} {
		if msg, ok := readNext(r, 80*time.Millisecond); ok {
			t.Fatalf("%s expected no message at +14s, got %v", name, msg)
		}
	}

	// 4. Idle tick at +15s broadcasts {"type":"heartbeat","ts":<unix>} to both variants.
	t15 := t0.Add(wsAppHeartbeatInterval)
	runner.runOnce(store, hub, t15)
	for name, r := range map[string]*wsReader{"public": pubReader, "admin": adminReader} {
		msg, ok := readNext(r, 2*time.Second)
		if !ok {
			t.Fatalf("%s expected heartbeat at +15s, timed out", name)
		}
		if msg["type"] != "heartbeat" {
			t.Fatalf("%s expected type=heartbeat, got %v", name, msg)
		}
		if ts, ok := msg["ts"].(float64); !ok || int64(ts) != t15.Unix() {
			t.Fatalf("%s expected ts=%d, got %v", name, t15.Unix(), msg["ts"])
		}
	}

	// 5. Idle tick at +29s sends nothing; +30s sends a second heartbeat.
	runner.runOnce(store, hub, t15.Add(14*time.Second))
	if msg, ok := readNext(pubReader, 80*time.Millisecond); ok {
		t.Fatalf("public expected no message 14s after heartbeat, got %v", msg)
	}
	t30 := t15.Add(wsAppHeartbeatInterval)
	runner.runOnce(store, hub, t30)
	for name, r := range map[string]*wsReader{"public": pubReader, "admin": adminReader} {
		msg, ok := readNext(r, 2*time.Second)
		if !ok || msg["type"] != "heartbeat" || int64(msg["ts"].(float64)) != t30.Unix() {
			t.Fatalf("%s expected second heartbeat ts=%d, got msg=%v ok=%v", name, t30.Unix(), msg, ok)
		}
	}

	// 6. Snapshot change resets heartbeat interval and preserves public redlines.
	store.mu.Lock()
	n := store.nodes["pub-1"]
	n.Stats.CPU.UsagePercent = 42.0
	store.nodes["pub-1"] = n
	store.mu.Unlock()

	t35 := t30.Add(5 * time.Second)
	runner.runOnce(store, hub, t35)
	pubSnap, ok := readNext(pubReader, 2*time.Second)
	if !ok || pubSnap["type"] != "snapshot" {
		t.Fatalf("expected updated public snapshot, got msg=%v ok=%v", pubSnap, ok)
	}
	assertPublicRedlines(pubSnap)
	adminSnap, ok := readNext(adminReader, 2*time.Second)
	if !ok || adminSnap["type"] != "snapshot" {
		t.Fatalf("expected updated admin snapshot, got msg=%v ok=%v", adminSnap, ok)
	}

	// 14s after snapshot: silent. 15s after snapshot: heartbeat resumes.
	runner.runOnce(store, hub, t35.Add(14*time.Second))
	if msg, ok := readNext(pubReader, 80*time.Millisecond); ok {
		t.Fatalf("expected silence 14s after snapshot broadcast, got %v", msg)
	}
	t50 := t35.Add(wsAppHeartbeatInterval)
	runner.runOnce(store, hub, t50)
	for name, r := range map[string]*wsReader{"public": pubReader, "admin": adminReader} {
		msg, ok := readNext(r, 2*time.Second)
		if !ok || msg["type"] != "heartbeat" || int64(msg["ts"].(float64)) != t50.Unix() {
			t.Fatalf("%s expected heartbeat after snapshot reset, got msg=%v ok=%v", name, msg, ok)
		}
	}

	// 7. Rotating admin token salt evicts stale admin WS on the next idle heartbeat while keeping public WS alive.
	store.mu.Lock()
	store.settings.TokenSalt = "rotated-salt-after-logout"
	store.mu.Unlock()

	t65 := t50.Add(wsAppHeartbeatInterval)
	runner.runOnce(store, hub, t65)
	pubHB, ok := readNext(pubReader, 2*time.Second)
	if !ok || pubHB["type"] != "heartbeat" {
		t.Fatalf("public WS should continue receiving heartbeat after admin salt rotation, got msg=%v ok=%v", pubHB, ok)
	}
	if !expectClosed(adminReader, 2*time.Second) {
		t.Fatalf("expected stale admin WS to be closed on salt mismatch during heartbeat")
	}
}

func TestWSClientPingPongAndReadDeadlineRenewal(t *testing.T) {
	store := newTestStore(t)
	webRoot, err := fs.Sub(webFS, "web")
	if err != nil {
		t.Fatalf("fs.Sub failed: %v", err)
	}
	hub := &Hub{clients: make(map[*websocket.Conn]*hubClient)}
	defer hub.CloseAll()
	publicMux, _, err := newRouteMuxes(routeDeps{
		cfg:     Config{JWTSecret: "ping-pong-secret"},
		store:   store,
		hub:     hub,
		webRoot: webRoot,
	})
	if err != nil {
		t.Fatalf("newRouteMuxes failed: %v", err)
	}
	srv := httptest.NewServer(publicMux)
	defer srv.Close()
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/ws"

	conn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("dial failed: %v", err)
	}
	defer conn.Close()

	// Drain initial snapshot.
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, _, err := conn.ReadMessage(); err != nil {
		t.Fatalf("initial snapshot read failed: %v", err)
	}

	// Send {"type":"ping"} -> expect {"type":"pong","ts":...}.
	before := time.Now().Unix()
	if err := conn.WriteMessage(websocket.TextMessage, []byte(`{"type":"ping"}`)); err != nil {
		t.Fatalf("write ping failed: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, raw, err := conn.ReadMessage()
	if err != nil {
		t.Fatalf("read pong failed: %v", err)
	}
	var pong wsControlMessage
	if err := json.Unmarshal(raw, &pong); err != nil {
		t.Fatalf("unmarshal pong failed: %v (raw=%q)", err, string(raw))
	}
	if pong.Type != "pong" || pong.TS < before || pong.TS > time.Now().Unix()+2 {
		t.Fatalf("unexpected pong payload: %+v (before=%d)", pong, before)
	}

	// Non-ping and invalid text messages are safely ignored without closing the socket.
	if err := conn.WriteMessage(websocket.TextMessage, []byte(`{"type":"noop"}`)); err != nil {
		t.Fatalf("write noop failed: %v", err)
	}
	if err := conn.WriteMessage(websocket.TextMessage, []byte(`not-json`)); err != nil {
		t.Fatalf("write non-json failed: %v", err)
	}
	if err := conn.WriteMessage(websocket.TextMessage, []byte(`{"type":"ping"}`)); err != nil {
		t.Fatalf("write second ping failed: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, raw2, err := conn.ReadMessage()
	if err != nil {
		t.Fatalf("read second pong failed: %v", err)
	}
	var pong2 wsControlMessage
	if err := json.Unmarshal(raw2, &pong2); err != nil || pong2.Type != "pong" {
		t.Fatalf("expected second pong after ignored messages, got %q err=%v", string(raw2), err)
	}

	// Verify readLoop renews conn ReadDeadline after every successful ReadMessage.
	t.Run("readLoop renews ReadDeadline on incoming message", func(t *testing.T) {
		upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
		srvConnCh := make(chan *websocket.Conn, 1)
		pairSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			c, err := upgrader.Upgrade(w, r, nil)
			if err == nil {
				srvConnCh <- c
			}
		}))
		defer pairSrv.Close()

		cConn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(pairSrv.URL, "http"), nil)
		if err != nil {
			t.Fatalf("dial pair server failed: %v", err)
		}
		defer cConn.Close()
		sConn := <-srvConnCh

		pairHub := &Hub{clients: make(map[*websocket.Conn]*hubClient)}
		defer pairHub.CloseAll()

		// Set an aggressively short initial read deadline (90ms).
		sConn.SetReadLimit(wsMaxClientMessageBytes)
		_ = sConn.SetReadDeadline(time.Now().Add(90 * time.Millisecond))

		client, err := pairHub.Add(sConn, publicVariantBalanced, "", time.Time{}, []byte(`{"type":"snapshot","generated_at":1,"nodes":[]}`))
		if err != nil {
			t.Fatalf("pairHub.Add failed: %v", err)
		}
		go writeLoop(client, pairHub)
		go readLoop(client, pairHub)

		// Drain initial snapshot.
		_ = cConn.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, _, err := cConn.ReadMessage(); err != nil {
			t.Fatalf("drain initial snapshot failed: %v", err)
		}

		// Send first ping before 90ms deadline expires -> readLoop renews deadline to wsPongWait (60s).
		if err := cConn.WriteMessage(websocket.TextMessage, []byte(`{"type":"ping"}`)); err != nil {
			t.Fatalf("first ping write failed: %v", err)
		}
		_ = cConn.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, _, err := cConn.ReadMessage(); err != nil {
			t.Fatalf("first pong read failed: %v", err)
		}

		// Sleep well past the original 90ms deadline; connection must stay open.
		time.Sleep(150 * time.Millisecond)

		if err := cConn.WriteMessage(websocket.TextMessage, []byte(`{"type":"ping"}`)); err != nil {
			t.Fatalf("second ping write after original deadline failed: %v", err)
		}
		_ = cConn.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, rawPong, err := cConn.ReadMessage()
		if err != nil {
			t.Fatalf("expected connection alive after ReadDeadline renewal, got err=%v", err)
		}
		var second wsControlMessage
		if err := json.Unmarshal(rawPong, &second); err != nil || second.Type != "pong" {
			t.Fatalf("expected pong after ReadDeadline renewal, got %q err=%v", string(rawPong), err)
		}
	})

	// Verify enqueueNonBlocking never blocks and never evicts queued snapshots when full.
	t.Run("enqueueNonBlocking drops pong without evicting snapshots when send queue is full", func(t *testing.T) {
		c := &hubClient{
			send: make(chan hubMessage, wsSendQueueSize),
			done: make(chan struct{}),
		}
		for i := 0; i < wsSendQueueSize; i++ {
			c.send <- hubMessage{payload: []byte(`{"type":"snapshot"}`)}
		}
		if ok := c.enqueueNonBlocking([]byte(`{"type":"pong","ts":1}`)); ok {
			t.Fatalf("expected enqueueNonBlocking to return false when send queue is full")
		}
		if len(c.send) != wsSendQueueSize {
			t.Fatalf("expected send queue length preserved at %d, got %d", wsSendQueueSize, len(c.send))
		}
		first := <-c.send
		if string(first.payload) != `{"type":"snapshot"}` {
			t.Fatalf("expected queued snapshot preserved, got %q", string(first.payload))
		}
	})
}

func TestEmbeddedStaticAssetCachingAndRevalidation(t *testing.T) {
	store := newTestStore(t)
	store.settings.AdminPath = "/admin"
	webRoot, err := fs.Sub(webFS, "web")
	if err != nil {
		t.Fatalf("fs.Sub failed: %v", err)
	}
	hub := &Hub{clients: make(map[*websocket.Conn]*hubClient)}
	publicMux, _, err := newRouteMuxes(routeDeps{
		cfg:     Config{JWTSecret: "cache-test-secret"},
		store:   store,
		hub:     hub,
		webRoot: webRoot,
	})
	if err != nil {
		t.Fatalf("newRouteMuxes failed: %v", err)
	}
	handler := withGzip(publicMux)

	// Find an actual content-hashed Vite JS asset in embedded dist/admin/assets.
	adminAssets, err := fs.ReadDir(webRoot, "dist/admin/assets")
	if err != nil {
		t.Fatalf("read dist/admin/assets failed: %v", err)
	}
	hashedJS := ""
	for _, entry := range adminAssets {
		if !entry.IsDir() && strings.HasPrefix(entry.Name(), "index-") && strings.HasSuffix(entry.Name(), ".js") {
			hashedJS = entry.Name()
			break
		}
	}
	if hashedJS == "" {
		t.Fatalf("expected content-hashed index-*.js in dist/admin/assets")
	}

	// 1. Dynamic HTML allows BFCache with private revalidation; public API endpoints stay strictly no-store.
	for _, path := range []string{"/", "/admin/"} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s expected 200, got %d", path, rec.Code)
		}
		if cc := rec.Header().Get("Cache-Control"); cc != "private, no-cache" {
			t.Fatalf("GET %s expected Cache-Control='private, no-cache', got %q", path, cc)
		}
	}
	{
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/api/v1/public/snapshot", nil)
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /api/v1/public/snapshot expected 200, got %d", rec.Code)
		}
		if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
			t.Fatalf("GET /api/v1/public/snapshot expected Cache-Control=no-store, got %q", cc)
		}
	}

	// 2. Public unhashed JS/CSS: public, max-age=0, must-revalidate + weak ETag -> 304 Not Modified on If-None-Match (even with gzip).
	for _, assetPath := range []string{"/assets/monitor.js", "/assets/styles.css", "/assets/theme.js"} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, assetPath, nil)
		req.Header.Set("Accept-Encoding", "gzip")
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s expected 200, got %d", assetPath, rec.Code)
		}
		if cc := rec.Header().Get("Cache-Control"); cc != "public, max-age=0, must-revalidate" {
			t.Fatalf("GET %s expected Cache-Control='public, max-age=0, must-revalidate', got %q", assetPath, cc)
		}
		etag := rec.Header().Get("ETag")
		if !strings.HasPrefix(etag, `W/"`) {
			t.Fatalf("GET %s expected weak ETag, got %q", assetPath, etag)
		}

		rec304 := httptest.NewRecorder()
		req304 := httptest.NewRequest(http.MethodGet, assetPath, nil)
		req304.Header.Set("Accept-Encoding", "gzip")
		req304.Header.Set("If-None-Match", etag)
		handler.ServeHTTP(rec304, req304)
		if rec304.Code != http.StatusNotModified {
			t.Fatalf("conditional GET %s expected 304, got %d", assetPath, rec304.Code)
		}
		if rec304.Body.Len() != 0 {
			t.Fatalf("304 response for %s must have empty body, got %d bytes", assetPath, rec304.Body.Len())
		}
		if enc := rec304.Header().Get("Content-Encoding"); enc != "" {
			t.Fatalf("304 response for %s must not set Content-Encoding, got %q", assetPath, enc)
		}

		// Mismatched ETag returns 200 with full content.
		recMiss := httptest.NewRecorder()
		reqMiss := httptest.NewRequest(http.MethodGet, assetPath, nil)
		reqMiss.Header.Set("If-None-Match", `W/"0000000000000000"`)
		handler.ServeHTTP(recMiss, reqMiss)
		if recMiss.Code != http.StatusOK || recMiss.Body.Len() == 0 {
			t.Fatalf("mismatched ETag GET %s expected 200 with body, got code=%d len=%d", assetPath, recMiss.Code, recMiss.Body.Len())
		}
	}

	// 3. Public woff2 font: public, max-age=31536000, immutable + ETag -> 304.
	recFont := httptest.NewRecorder()
	handler.ServeHTTP(recFont, httptest.NewRequest(http.MethodGet, "/assets/inter-latin.woff2", nil))
	if recFont.Code != http.StatusOK {
		t.Fatalf("GET font expected 200, got %d", recFont.Code)
	}
	if cc := recFont.Header().Get("Cache-Control"); cc != "public, max-age=31536000, immutable" {
		t.Fatalf("GET font expected Cache-Control='public, max-age=31536000, immutable', got %q", cc)
	}
	if ct := recFont.Header().Get("Content-Type"); ct != "font/woff2" {
		t.Fatalf("GET font expected Content-Type='font/woff2', got %q", ct)
	}
	if etag := recFont.Header().Get("ETag"); !strings.HasPrefix(etag, `W/"`) {
		t.Fatalf("GET font expected weak ETag, got %q", etag)
	} else {
		recFont304 := httptest.NewRecorder()
		reqFont304 := httptest.NewRequest(http.MethodHead, "/assets/inter-latin.woff2", nil)
		reqFont304.Header.Set("If-None-Match", etag)
		handler.ServeHTTP(recFont304, reqFont304)
		if recFont304.Code != http.StatusNotModified {
			t.Fatalf("HEAD font with matching ETag expected 304, got %d", recFont304.Code)
		}
	}

	// 4. Admin content-hashed Vite asset: public, max-age=31536000, immutable + ETag -> 304.
	adminAssetURL := "/admin/assets/" + hashedJS
	recAdminAsset := httptest.NewRecorder()
	reqAdminAsset := httptest.NewRequest(http.MethodGet, adminAssetURL, nil)
	reqAdminAsset.Header.Set("Accept-Encoding", "gzip")
	handler.ServeHTTP(recAdminAsset, reqAdminAsset)
	if recAdminAsset.Code != http.StatusOK {
		t.Fatalf("GET %s expected 200, got %d", adminAssetURL, recAdminAsset.Code)
	}
	if cc := recAdminAsset.Header().Get("Cache-Control"); cc != "public, max-age=31536000, immutable" {
		t.Fatalf("GET %s expected immutable cache header, got %q", adminAssetURL, cc)
	}
	if etag := recAdminAsset.Header().Get("ETag"); !strings.HasPrefix(etag, `W/"`) {
		t.Fatalf("GET %s expected weak ETag, got %q", adminAssetURL, etag)
	} else {
		recAdmin304 := httptest.NewRecorder()
		reqAdmin304 := httptest.NewRequest(http.MethodGet, adminAssetURL, nil)
		reqAdmin304.Header.Set("If-None-Match", strings.TrimPrefix(etag, "W/"))
		handler.ServeHTTP(recAdmin304, reqAdmin304)
		if recAdmin304.Code != http.StatusNotModified {
			t.Fatalf("weak comparison ETag match on %s expected 304, got %d", adminAssetURL, recAdmin304.Code)
		}
	}

	// 5. Admin non-hashed text file stays public revalidated + ETag; /admin/index.html stays no-store; 404 stays no-store without ETag.
	recLicense := httptest.NewRecorder()
	handler.ServeHTTP(recLicense, httptest.NewRequest(http.MethodGet, "/admin/geist-OFL.txt", nil))
	if recLicense.Code != http.StatusOK || recLicense.Header().Get("Cache-Control") != "public, max-age=0, must-revalidate" {
		t.Fatalf("GET /admin/geist-OFL.txt expected 200 public revalidated, got %d cc=%q", recLicense.Code, recLicense.Header().Get("Cache-Control"))
	}

	recAdminIndex := httptest.NewRecorder()
	handler.ServeHTTP(recAdminIndex, httptest.NewRequest(http.MethodGet, "/admin/index.html", nil))
	if recAdminIndex.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("GET /admin/index.html expected Cache-Control=no-store, got %q", recAdminIndex.Header().Get("Cache-Control"))
	}

	for _, missing := range []string{"/assets/not-found.js", "/admin/assets/not-found.js"} {
		rec404 := httptest.NewRecorder()
		handler.ServeHTTP(rec404, httptest.NewRequest(http.MethodGet, missing, nil))
		if rec404.Code != http.StatusNotFound {
			t.Fatalf("GET %s expected 404, got %d", missing, rec404.Code)
		}
		if rec404.Header().Get("Cache-Control") != "no-store" || rec404.Header().Get("ETag") != "" {
			t.Fatalf("404 %s must be no-store with no ETag, got cc=%q etag=%q", missing, rec404.Header().Get("Cache-Control"), rec404.Header().Get("ETag"))
		}
	}
}

func TestStoreReconcileFastPathsMutateWhenDue(t *testing.T) {
	store := newTestStore(t)
	now := time.Now().Truncate(time.Second)

	// 1. Steady-state reconcileProfiles returns false without mutating.
	store.nodes["n1"] = NodeState{
		Stats:    metrics.NodeStats{NodeID: "n1"},
		LastSeen: now,
	}
	store.profiles["n1"] = &NodeProfile{
		Alias:            "Node 1",
		AutoRenew:        true,
		ExpireAt:         now.Add(24 * time.Hour).Unix(),
		RenewIntervalSec: 30 * 86400,
	}
	if store.reconcileProfiles(now) {
		t.Fatalf("expected steady-state reconcileProfiles to return false")
	}

	// 2. Due auto-renew triggers write path and advances ExpireAt.
	if !store.reconcileProfiles(now.Add(25 * time.Hour)) {
		t.Fatalf("expected reconcileProfiles to renew expired profile")
	}
	if store.profiles["n1"].ExpireAt <= now.Add(25*time.Hour).Unix() {
		t.Fatalf("expected ExpireAt advanced past now+25h, got %d", store.profiles["n1"].ExpireAt)
	}

	// 3. Stale agent update expires via reconcileProfiles.
	store.profiles["n1"].AgentUpdate = &AgentUpdateInstruction{
		ID:          "upd-1",
		Version:     "v9.9.9",
		RequestedAt: now.Add(-2 * time.Hour).Unix(),
	}
	store.profiles["n1"].AgentUpdateState = agentUpdateStatePending
	if !store.reconcileProfiles(now) {
		t.Fatalf("expected reconcileProfiles to expire stale agent update")
	}
	if store.profiles["n1"].AgentUpdate != nil || store.profiles["n1"].AgentUpdateState != agentUpdateStateFailed {
		t.Fatalf("expected stale update closed as failed, got state=%q inst=%v", store.profiles["n1"].AgentUpdateState, store.profiles["n1"].AgentUpdate)
	}

	// 4. ReconcileOfflineTracker fast path skips online nodes, records offline session when threshold exceeded.
	store.ReconcileOfflineTracker(now)
	if len(store.offlineSessions) != 0 {
		t.Fatalf("expected 0 offline sessions when node is online, got %d", len(store.offlineSessions))
	}
	offlineAt := now.Add(store.offlineAlertThreshold() + time.Second)
	store.ReconcileOfflineTracker(offlineAt)
	if _, ok := store.offlineSessions["n1"]; !ok {
		t.Fatalf("expected offline session recorded once threshold exceeded")
	}
}

func TestWSPublicScopeIgnoresAmbientAdminCookieAndLogout(t *testing.T) {
	store := newTestStore(t)
	now := time.Now().Truncate(time.Second)
	store.nodes["pub-1"] = NodeState{
		Stats:    metrics.NodeStats{NodeID: "pub-1", Hostname: "pub-host"},
		LastSeen: now,
	}
	store.nodes["hidden-1"] = NodeState{
		Stats:    metrics.NodeStats{NodeID: "hidden-1", Hostname: "hidden-host"},
		LastSeen: now,
	}
	store.profiles["hidden-1"] = &NodeProfile{
		HideFromDisplay: true,
		HideFromCR:      true,
		HideFromAll:     true,
	}

	webRoot, err := fs.Sub(webFS, "web")
	if err != nil {
		t.Fatalf("fs.Sub failed: %v", err)
	}
	cfg := Config{JWTSecret: "ws-public-scope-secret"}
	creds := store.Credentials()
	adminToken, _, err := generateToken(cfg.JWTSecret, creds.AdminUser, creds.TokenSalt)
	if err != nil {
		t.Fatalf("generateToken failed: %v", err)
	}

	hub := &Hub{clients: make(map[*websocket.Conn]*hubClient)}
	defer hub.CloseAll()
	publicMux, _, err := newRouteMuxes(routeDeps{
		cfg:     cfg,
		store:   store,
		hub:     hub,
		webRoot: webRoot,
	})
	if err != nil {
		t.Fatalf("newRouteMuxes failed: %v", err)
	}
	srv := httptest.NewServer(publicMux)
	defer srv.Close()

	headers := http.Header{}
	headers.Set("Origin", srv.URL)
	headers.Set("Cookie", adminSessionCookieName+"="+adminToken)

	// 1. Public page explicitly requests /ws?scope=public despite ambient admin cookie.
	pubWSURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/ws?scope=public"
	pubConn, _, err := websocket.DefaultDialer.Dial(pubWSURL, headers)
	if err != nil {
		t.Fatalf("dial /ws?scope=public failed: %v", err)
	}
	defer pubConn.Close()

	// 2. Admin page dials bare /ws with the same cookie.
	adminWSURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/ws"
	adminConn, _, err := websocket.DefaultDialer.Dial(adminWSURL, headers)
	if err != nil {
		t.Fatalf("dial /ws (admin) failed: %v", err)
	}
	defer adminConn.Close()

	readNodeIDs := func(conn *websocket.Conn) map[string]bool {
		t.Helper()
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		_, raw, err := conn.ReadMessage()
		if err != nil {
			t.Fatalf("ReadMessage failed: %v", err)
		}
		var snap struct {
			Nodes []struct {
				Stats struct {
					NodeID string `json:"node_id"`
				} `json:"stats"`
			} `json:"nodes"`
		}
		if err := json.Unmarshal(raw, &snap); err != nil {
			t.Fatalf("unmarshal snapshot failed: %v", err)
		}
		ids := make(map[string]bool, len(snap.Nodes))
		for _, n := range snap.Nodes {
			ids[n.Stats.NodeID] = true
		}
		return ids
	}

	pubIDs := readNodeIDs(pubConn)
	if !pubIDs["pub-1"] || pubIDs["hidden-1"] {
		t.Fatalf("/ws?scope=public must receive public snapshot only, got %v", pubIDs)
	}
	adminIDs := readNodeIDs(adminConn)
	if !adminIDs["pub-1"] || !adminIDs["hidden-1"] {
		t.Fatalf("bare /ws with admin cookie must receive admin snapshot, got %v", adminIDs)
	}

	// 3. Admin logout / CloseAdminClients must close adminConn but keep /ws?scope=public alive.
	hub.CloseAdminClients()
	_ = adminConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, _, err := adminConn.ReadMessage(); err == nil {
		t.Fatalf("expected adminConn to be closed by CloseAdminClients")
	}

	// 4. Public connection continues receiving pings/pongs and broadcasts uninterrupted.
	if err := pubConn.WriteMessage(websocket.TextMessage, []byte(`{"type":"ping"}`)); err != nil {
		t.Fatalf("write ping on public ws failed: %v", err)
	}
	_ = pubConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, pongRaw, err := pubConn.ReadMessage()
	if err != nil {
		t.Fatalf("expected /ws?scope=public to remain open after CloseAdminClients, got err: %v", err)
	}
	var ctrl wsControlMessage
	if err := json.Unmarshal(pongRaw, &ctrl); err != nil || ctrl.Type != "pong" {
		t.Fatalf("expected pong message on public ws, got %q (err=%v)", string(pongRaw), err)
	}
}

func TestWSPauseResumeVisibilityLifecycle(t *testing.T) {
	store := newTestStore(t)
	now := time.Now().Truncate(time.Second)
	store.nodes["pub-1"] = NodeState{
		Stats: metrics.NodeStats{
			NodeID:       "pub-1",
			Hostname:     "pub-host",
			PublicIPv4:   "203.0.113.10",
			AgentVersion: "v1.2.3",
			CPU:          metrics.CPUInfo{UsagePercent: 10.0},
		},
		LastSeen: now,
	}
	store.profiles["pub-1"] = &NodeProfile{
		ServerID: "srv-secret-1",
		Alias:    "Public Node",
	}
	store.nodes["hidden-1"] = NodeState{
		Stats: metrics.NodeStats{
			NodeID:   "hidden-1",
			Hostname: "hidden-host",
			CPU:      metrics.CPUInfo{UsagePercent: 20.0},
		},
		LastSeen: now,
	}
	store.profiles["hidden-1"] = &NodeProfile{
		HideFromDisplay: true,
		HideFromCR:      true,
		HideFromAll:     true,
	}

	webRoot, err := fs.Sub(webFS, "web")
	if err != nil {
		t.Fatalf("fs.Sub failed: %v", err)
	}
	cfg := Config{JWTSecret: "ws-pause-resume-secret"}
	creds := store.Credentials()
	adminToken, _, err := generateToken(cfg.JWTSecret, creds.AdminUser, creds.TokenSalt)
	if err != nil {
		t.Fatalf("generateToken failed: %v", err)
	}

	hub := &Hub{clients: make(map[*websocket.Conn]*hubClient)}
	defer hub.CloseAll()
	publicMux, _, err := newRouteMuxes(routeDeps{
		cfg:     cfg,
		store:   store,
		hub:     hub,
		webRoot: webRoot,
	})
	if err != nil {
		t.Fatalf("newRouteMuxes failed: %v", err)
	}
	srv := httptest.NewServer(publicMux)
	defer srv.Close()

	pubWSURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/ws?scope=public"
	visibleConn, _, err := websocket.DefaultDialer.Dial(pubWSURL, nil)
	if err != nil {
		t.Fatalf("dial visible public ws failed: %v", err)
	}
	defer visibleConn.Close()

	hiddenConn, _, err := websocket.DefaultDialer.Dial(pubWSURL, nil)
	if err != nil {
		t.Fatalf("dial hidden public ws failed: %v", err)
	}
	defer hiddenConn.Close()

	adminHeader := http.Header{}
	adminHeader.Set("Authorization", "Bearer "+adminToken)
	adminWSURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/ws"
	hiddenAdminConn, _, err := websocket.DefaultDialer.Dial(adminWSURL, adminHeader)
	if err != nil {
		t.Fatalf("dial hidden admin ws failed: %v", err)
	}
	defer hiddenAdminConn.Close()

	type wsReader struct {
		msgs chan map[string]any
		done chan struct{}
	}
	startReader := func(conn *websocket.Conn) *wsReader {
		r := &wsReader{
			msgs: make(chan map[string]any, 16),
			done: make(chan struct{}),
		}
		go func() {
			defer close(r.done)
			for {
				_, raw, err := conn.ReadMessage()
				if err != nil {
					return
				}
				var out map[string]any
				if err := json.Unmarshal(raw, &out); err != nil {
					continue
				}
				r.msgs <- out
			}
		}()
		return r
	}
	readNext := func(r *wsReader, timeout time.Duration) (map[string]any, bool) {
		select {
		case msg := <-r.msgs:
			return msg, true
		case <-r.done:
			return nil, false
		case <-time.After(timeout):
			return nil, false
		}
	}
	expectClosed := func(r *wsReader, timeout time.Duration) bool {
		select {
		case <-r.done:
			return true
		case <-time.After(timeout):
			return false
		}
	}

	visibleReader := startReader(visibleConn)
	hiddenReader := startReader(hiddenConn)
	hiddenAdminReader := startReader(hiddenAdminConn)

	// 1. Drain initial snapshots.
	for name, r := range map[string]*wsReader{
		"visible":     visibleReader,
		"hidden":      hiddenReader,
		"hiddenAdmin": hiddenAdminReader,
	} {
		msg, ok := readNext(r, 2*time.Second)
		if !ok || msg["type"] != "snapshot" {
			t.Fatalf("%s expected initial snapshot, got msg=%v ok=%v", name, msg, ok)
		}
	}

	// 2. Pause hidden public and admin clients; verify they are silenced on tick updates & heartbeats.
	if err := hiddenConn.WriteMessage(websocket.TextMessage, []byte(`{"type":"pause"}`)); err != nil {
		t.Fatalf("write pause on hiddenConn failed: %v", err)
	}
	if err := hiddenAdminConn.WriteMessage(websocket.TextMessage, []byte(`{"type":"visibility","hidden":true}`)); err != nil {
		t.Fatalf("write visibility hidden=true on hiddenAdminConn failed: %v", err)
	}
	// Wait until server readLoop processes the pause frames (verified via ping/pong round-trip).
	for name, pair := range map[string]struct {
		conn   *websocket.Conn
		reader *wsReader
	}{
		"hidden":      {hiddenConn, hiddenReader},
		"hiddenAdmin": {hiddenAdminConn, hiddenAdminReader},
	} {
		if err := pair.conn.WriteMessage(websocket.TextMessage, []byte(`{"type":"ping"}`)); err != nil {
			t.Fatalf("write ping on %s failed: %v", name, err)
		}
		pong, ok := readNext(pair.reader, 2*time.Second)
		if !ok || pong["type"] != "pong" {
			t.Fatalf("%s expected pong barrier after pause, got msg=%v ok=%v", name, pong, ok)
		}
	}

	store.mu.Lock()
	n := store.nodes["pub-1"]
	n.Stats.CPU.UsagePercent = 77.5
	store.nodes["pub-1"] = n
	store.mu.Unlock()

	runner := &tickRunner{}
	t1 := now.Add(time.Second)
	runner.runOnce(store, hub, t1)

	visSnap, ok := readNext(visibleReader, 2*time.Second)
	if !ok || visSnap["type"] != "snapshot" {
		t.Fatalf("visible public client expected updated snapshot, got msg=%v ok=%v", visSnap, ok)
	}
	if msg, ok := readNext(hiddenReader, 120*time.Millisecond); ok {
		t.Fatalf("paused public client must not receive snapshot broadcast, got %v", msg)
	}
	if msg, ok := readNext(hiddenAdminReader, 120*time.Millisecond); ok {
		t.Fatalf("paused admin client must not receive snapshot broadcast, got %v", msg)
	}

	// Idle heartbeat tick at +15s reaches visible client only.
	t16 := t1.Add(wsAppHeartbeatInterval)
	runner.runOnce(store, hub, t16)
	visHB, ok := readNext(visibleReader, 2*time.Second)
	if !ok || visHB["type"] != "heartbeat" {
		t.Fatalf("visible public client expected heartbeat at +15s, got msg=%v ok=%v", visHB, ok)
	}
	if msg, ok := readNext(hiddenReader, 120*time.Millisecond); ok {
		t.Fatalf("paused public client must not receive heartbeat broadcast, got %v", msg)
	}
	if msg, ok := readNext(hiddenAdminReader, 120*time.Millisecond); ok {
		t.Fatalf("paused admin client must not receive heartbeat broadcast, got %v", msg)
	}

	// 3. Resume both clients -> immediate authoritative snapshot pushed without waiting for tickRunner.
	if err := hiddenConn.WriteMessage(websocket.TextMessage, []byte(`{"type":"resume"}`)); err != nil {
		t.Fatalf("write resume on hiddenConn failed: %v", err)
	}
	if err := hiddenAdminConn.WriteMessage(websocket.TextMessage, []byte(`{"type":"visibility","hidden":false}`)); err != nil {
		t.Fatalf("write visibility hidden=false on hiddenAdminConn failed: %v", err)
	}

	resumedPub, ok := readNext(hiddenReader, 2*time.Second)
	if !ok || resumedPub["type"] != "snapshot" {
		t.Fatalf("resumed public client expected immediate snapshot, got msg=%v ok=%v", resumedPub, ok)
	}
	pubNodes, _ := resumedPub["nodes"].([]any)
	if len(pubNodes) != 1 {
		t.Fatalf("resumed public snapshot expected 1 public node, got %d (%v)", len(pubNodes), resumedPub)
	}
	pubNodeMap, _ := pubNodes[0].(map[string]any)
	if _, leaked := pubNodeMap["server_id"]; leaked {
		t.Fatalf("resumed public snapshot leaked server_id: %v", pubNodeMap)
	}
	pubStats, _ := pubNodeMap["stats"].(map[string]any)
	if _, leaked := pubStats["public_ipv4"]; leaked {
		t.Fatalf("resumed public snapshot leaked stats.public_ipv4: %v", pubStats)
	}
	pubCPU, _ := pubStats["cpu"].(map[string]any)
	if got, _ := pubCPU["usage_percent"].(float64); got != 77.5 {
		t.Fatalf("resumed public snapshot expected latest cpu=77.5, got %v", pubCPU["usage_percent"])
	}

	resumedAdmin, ok := readNext(hiddenAdminReader, 2*time.Second)
	if !ok || resumedAdmin["type"] != "snapshot" {
		t.Fatalf("resumed admin client expected immediate snapshot, got msg=%v ok=%v", resumedAdmin, ok)
	}
	adminNodes, _ := resumedAdmin["nodes"].([]any)
	if len(adminNodes) != 2 {
		t.Fatalf("resumed admin snapshot expected 2 nodes (incl. hidden), got %d", len(adminNodes))
	}
	sawSecretServerID := false
	for _, item := range adminNodes {
		nodeMap, _ := item.(map[string]any)
		if nodeMap["server_id"] == "srv-secret-1" {
			sawSecretServerID = true
		}
	}
	if !sawSecretServerID {
		t.Fatalf("resumed admin snapshot expected server_id=srv-secret-1, got %v", adminNodes)
	}

	// 4. Subsequent tick updates flow to resumed clients normally.
	store.mu.Lock()
	n2 := store.nodes["pub-1"]
	n2.Stats.CPU.UsagePercent = 88.0
	store.nodes["pub-1"] = n2
	store.mu.Unlock()
	t17 := t16.Add(time.Second)
	runner.runOnce(store, hub, t17)
	for name, r := range map[string]*wsReader{
		"visible":     visibleReader,
		"hidden":      hiddenReader,
		"hiddenAdmin": hiddenAdminReader,
	} {
		msg, ok := readNext(r, 2*time.Second)
		if !ok || msg["type"] != "snapshot" {
			t.Fatalf("%s expected resumed tick snapshot, got msg=%v ok=%v", name, msg, ok)
		}
	}

	// 5. Security redline: paused admin client is still evicted on TokenSalt rotation without leaking a snapshot on resume.
	if err := hiddenAdminConn.WriteMessage(websocket.TextMessage, []byte(`{"type":"pause"}`)); err != nil {
		t.Fatalf("write second pause on hiddenAdminConn failed: %v", err)
	}
	if err := hiddenAdminConn.WriteMessage(websocket.TextMessage, []byte(`{"type":"ping"}`)); err != nil {
		t.Fatalf("write ping barrier on hiddenAdminConn failed: %v", err)
	}
	if pong, ok := readNext(hiddenAdminReader, 2*time.Second); !ok || pong["type"] != "pong" {
		t.Fatalf("expected pong barrier before salt rotation, got msg=%v ok=%v", pong, ok)
	}

	store.mu.Lock()
	store.settings.TokenSalt = "rotated-salt-while-paused"
	store.mu.Unlock()

	if err := hiddenAdminConn.WriteMessage(websocket.TextMessage, []byte(`{"type":"resume"}`)); err != nil {
		t.Fatalf("write resume after salt rotation failed: %v", err)
	}
	if !expectClosed(hiddenAdminReader, 2*time.Second) {
		t.Fatalf("expected stale admin WS to be closed on resume after TokenSalt rotation")
	}
	select {
	case leaked := <-hiddenAdminReader.msgs:
		t.Fatalf("stale admin WS must not receive any snapshot after TokenSalt rotation, got %v", leaked)
	default:
	}
}

func TestServerHardeningRound1Fixes(t *testing.T) {
	t.Run("ws scope=admin requires auth on single-port and rejects public-only port", func(t *testing.T) {
		store := newTestStore(t)
		now := time.Now().Truncate(time.Second)
		store.nodes["pub-1"] = NodeState{Stats: metrics.NodeStats{NodeID: "pub-1", Hostname: "pub-host"}, LastSeen: now}
		store.nodes["hidden-1"] = NodeState{Stats: metrics.NodeStats{NodeID: "hidden-1", Hostname: "hidden-host"}, LastSeen: now}
		store.profiles["hidden-1"] = &NodeProfile{HideFromDisplay: true, HideFromCR: true, HideFromAll: true}

		webRoot, err := fs.Sub(webFS, "web")
		if err != nil {
			t.Fatalf("fs.Sub failed: %v", err)
		}
		cfg := Config{JWTSecret: "ws-scope-admin-secret"}
		creds := store.Credentials()
		adminToken, _, err := generateToken(cfg.JWTSecret, creds.AdminUser, creds.TokenSalt)
		if err != nil {
			t.Fatalf("generateToken failed: %v", err)
		}

		// Single-port (mode == 2)
		hub := &Hub{clients: make(map[*websocket.Conn]*hubClient)}
		defer hub.CloseAll()
		singleMux, _, err := newRouteMuxes(routeDeps{cfg: cfg, store: store, hub: hub, webRoot: webRoot})
		if err != nil {
			t.Fatalf("newRouteMuxes failed: %v", err)
		}
		srv := httptest.NewServer(singleMux)
		defer srv.Close()
		wsBase := "ws" + strings.TrimPrefix(srv.URL, "http")

		// Unauthenticated /ws?scope=admin -> 401
		if _, resp, err := websocket.DefaultDialer.Dial(wsBase+"/ws?scope=admin", nil); err == nil || resp == nil || resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected unauthenticated /ws?scope=admin -> 401, got err=%v resp=%v", err, resp)
		}
		// Revoked/invalid cookie on /ws?scope=admin -> 401 (no silent downgrade to public!)
		badHeaders := http.Header{}
		badHeaders.Set("Origin", srv.URL)
		badHeaders.Set("Cookie", adminSessionCookieName+"=not-a-valid-jwt")
		if _, resp, err := websocket.DefaultDialer.Dial(wsBase+"/ws?scope=admin", badHeaders); err == nil || resp == nil || resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected invalid-cookie /ws?scope=admin -> 401, got err=%v resp=%v", err, resp)
		}
		// Valid cookie on /ws?scope=admin -> 101 + admin snapshot (includes hidden-1)
		okHeaders := http.Header{}
		okHeaders.Set("Origin", srv.URL)
		okHeaders.Set("Cookie", adminSessionCookieName+"="+adminToken)
		adminConn, _, err := websocket.DefaultDialer.Dial(wsBase+"/ws?scope=admin", okHeaders)
		if err != nil {
			t.Fatalf("authenticated /ws?scope=admin dial failed: %v", err)
		}
		defer adminConn.Close()
		_ = adminConn.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, rawAdmin, err := adminConn.ReadMessage()
		if err != nil || !strings.Contains(string(rawAdmin), "hidden-1") {
			t.Fatalf("expected admin snapshot containing hidden-1, got err=%v raw=%q", err, string(rawAdmin))
		}
		// Bare /ws without auth still falls back to public snapshot
		pubConn, _, err := websocket.DefaultDialer.Dial(wsBase+"/ws", nil)
		if err != nil {
			t.Fatalf("unauthenticated bare /ws fallback failed: %v", err)
		}
		defer pubConn.Close()
		_ = pubConn.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, rawPub, err := pubConn.ReadMessage()
		if err != nil || strings.Contains(string(rawPub), "hidden-1") {
			t.Fatalf("expected public snapshot excluding hidden-1, got err=%v raw=%q", err, string(rawPub))
		}

		// Unpaused client sending {"type":"resume"} gets lightweight pong instead of snapshot flood
		if err := pubConn.WriteMessage(websocket.TextMessage, []byte(`{"type":"resume"}`)); err != nil {
			t.Fatalf("write resume on unpaused client failed: %v", err)
		}
		_ = pubConn.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, rawResp, err := pubConn.ReadMessage()
		if err != nil {
			t.Fatalf("read response to unpaused resume failed: %v", err)
		}
		var ctrl wsControlMessage
		if err := json.Unmarshal(rawResp, &ctrl); err != nil || ctrl.Type != "pong" {
			t.Fatalf("expected pong for unpaused resume, got %q (err=%v)", string(rawResp), err)
		}

		// Split-mode public port (mode == 0) rejects /ws?scope=admin even with valid admin token
		splitHub := &Hub{clients: make(map[*websocket.Conn]*hubClient)}
		defer splitHub.CloseAll()
		pubMux, _, err := newRouteMuxes(routeDeps{cfg: cfg, store: store, hub: splitHub, splitMode: true, webRoot: webRoot})
		if err != nil {
			t.Fatalf("newRouteMuxes(split) failed: %v", err)
		}
		pubSrv := httptest.NewServer(pubMux)
		defer pubSrv.Close()
		splitHeaders := http.Header{}
		splitHeaders.Set("Authorization", "Bearer "+adminToken)
		if _, resp, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(pubSrv.URL, "http")+"/ws?scope=admin", splitHeaders); err == nil || resp == nil || resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected split public port /ws?scope=admin -> 401, got err=%v resp=%v", err, resp)
		}
	})

	t.Run("node id percent-encoding decoded once including behind X-Forwarded-Prefix", func(t *testing.T) {
		store := newTestStore(t)
		now := time.Now().Truncate(time.Second)
		for _, id := range []string{"node%20a", "node%1"} {
			store.nodes[id] = NodeState{Stats: metrics.NodeStats{NodeID: id, Hostname: id}, LastSeen: now}
			store.profiles[id] = &NodeProfile{Alias: id}
		}
		webRoot, err := fs.Sub(webFS, "web")
		if err != nil {
			t.Fatalf("fs.Sub failed: %v", err)
		}
		cfg := Config{JWTSecret: "node-escape-secret"}
		creds := store.Credentials()
		adminToken, _, err := generateToken(cfg.JWTSecret, creds.AdminUser, creds.TokenSalt)
		if err != nil {
			t.Fatalf("generateToken failed: %v", err)
		}
		hub := &Hub{clients: make(map[*websocket.Conn]*hubClient)}
		mux, _, err := newRouteMuxes(routeDeps{cfg: cfg, store: store, hub: hub, trustedProxyHeaders: true, webRoot: webRoot})
		if err != nil {
			t.Fatalf("newRouteMuxes failed: %v", err)
		}
		handler := stripForwardedPrefixPath(mux, true)

		for _, tc := range []struct {
			wireID string
			wantID string
		}{
			{wireID: "node%2520a", wantID: "node%20a"},
			{wireID: "node%251", wantID: "node%1"},
		} {
			// Public history route behind X-Forwarded-Prefix: /cm
			reqPub := httptest.NewRequest(http.MethodGet, "/cm/api/v1/public/nodes/"+tc.wireID+"/history?range=1h", nil)
			reqPub.Header.Set("X-Forwarded-Prefix", "/cm")
			recPub := httptest.NewRecorder()
			handler.ServeHTTP(recPub, reqPub)
			if recPub.Code != http.StatusOK {
				t.Fatalf("public history for %s expected 200, got %d body=%s", tc.wantID, recPub.Code, recPub.Body.String())
			}
			var pubResp PublicNodeHistoryResponse
			if err := json.Unmarshal(recPub.Body.Bytes(), &pubResp); err != nil || pubResp.NodeID != tc.wantID {
				t.Fatalf("public history expected node_id=%q, got %+v err=%v", tc.wantID, pubResp, err)
			}

			// Admin profile update route behind X-Forwarded-Prefix: /cm
			reqAdm := httptest.NewRequest(http.MethodPatch, "/cm/api/v1/admin/nodes/"+tc.wireID, strings.NewReader(`{"alias":"Updated"}`))
			reqAdm.Header.Set("X-Forwarded-Prefix", "/cm")
			reqAdm.Header.Set("Authorization", "Bearer "+adminToken)
			reqAdm.Header.Set("Content-Type", "application/json")
			recAdm := httptest.NewRecorder()
			handler.ServeHTTP(recAdm, reqAdm)
			if recAdm.Code != http.StatusOK {
				t.Fatalf("admin patch for %s expected 200, got %d body=%s", tc.wantID, recAdm.Code, recAdm.Body.String())
			}
		}
	})

	t.Run("requestExternalHost brackets bare IPv6 literals", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://localhost/", nil)
		req.Header.Set("X-Forwarded-Host", "2001:db8::1")
		if got := requestExternalHost(req, true); got != "[2001:db8::1]" {
			t.Fatalf("expected bracketed IPv6 [2001:db8::1], got %q", got)
		}
	})

	t.Run("registerAgentAuthToken fails closed when AgentToken is empty", func(t *testing.T) {
		store := newTestStore(t)
		store.settings.AgentToken = "   "
		if tok, apiErr := store.registerAgentAuthToken("node-empty-token", "", time.Now()); apiErr == nil || apiErr.statusCode != http.StatusUnauthorized || tok != "" {
			t.Fatalf("expected 401 when AgentToken is empty, got tok=%q err=%v", tok, apiErr)
		}
	})

	t.Run("hubClient close releases queued scSharedBuf references", func(t *testing.T) {
		buf := &scSharedBuf{data: []byte(`{"type":"snapshot"}`)}
		buf.refs.Store(1)
		c := &hubClient{
			send: make(chan hubMessage, wsSendQueueSize),
			done: make(chan struct{}),
		}
		if !c.scEnqueue(buf.data, buf, nil, true) {
			t.Fatalf("expected initial scEnqueue to succeed")
		}
		if got := buf.refs.Load(); got != 2 {
			t.Fatalf("expected refcount=2 after enqueue, got %d", got)
		}
		_ = c.close()
		if got := buf.refs.Load(); got != 1 {
			t.Fatalf("expected queued buffer released on close (refs=1), got %d", got)
		}
		if c.scEnqueue(buf.data, buf, nil, true) {
			t.Fatalf("expected scEnqueue after close to return false")
		}
		if got := buf.refs.Load(); got != 1 {
			t.Fatalf("expected refcount unchanged at 1 after closed enqueue, got %d", got)
		}
		buf.release()
		if got := buf.refs.Load(); got != 0 {
			t.Fatalf("expected refcount=0 after owner release, got %d", got)
		}
	})
}
