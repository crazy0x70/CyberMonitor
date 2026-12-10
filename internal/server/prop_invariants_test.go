package server

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/quick"
	"time"

	"cyber_monitor/internal/metrics"
	"cyber_monitor/internal/server/history"

	"github.com/gorilla/websocket"
)

var propBaseSettingsOnce = sync.OnceValues(func() (Settings, error) {
	return initSettings(Config{JWTSecret: "prop-test-jwt-secret", AdminUser: "admin", AdminPath: "/admin"})
})

func newPropStore(t *testing.T, withDisk bool) *Store {
	t.Helper()
	base, err := propBaseSettingsOnce()
	if err != nil {
		t.Fatalf("initSettings: %v", err)
	}
	raw, err := json.Marshal(base)
	if err != nil {
		t.Fatalf("marshal base settings: %v", err)
	}
	var settings Settings
	if err := json.Unmarshal(raw, &settings); err != nil {
		t.Fatalf("unmarshal base settings: %v", err)
	}
	s := &Store{
		nodes:             make(map[string]NodeState),
		profiles:          make(map[string]*NodeProfile),
		settings:          settings,
		alerted:           make(map[string]AlertedState),
		offlineSessions:   make(map[string]OfflineSessionState),
		alertStates:       make(map[string]RuleAlertState),
		ruleSamples:       make(map[ruleSampleKey][]ruleSample),
		loginAttempts:     make(map[string]*loginAttempt),
		configRefresh:     make(map[string]struct{}),
		agentIngestRate:   make(map[string]agentRateWindow),
		agentRegisterRate: make(map[string]agentRateWindow),
		startedAt:         time.Now().Add(-2 * time.Hour),
	}
	if withDisk {
		s.dataPath = filepath.Join(t.TempDir(), "state.json")
		s.persistInterval = 15 * time.Millisecond
		t.Cleanup(func() { _ = s.Close() })
	}
	return s
}

func propGunzip(t *testing.T, data []byte) []byte {
	t.Helper()
	gr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("gzip.NewReader: %v", err)
	}
	defer gr.Close()
	out, err := io.ReadAll(gr)
	if err != nil {
		t.Fatalf("gzip read: %v", err)
	}
	return out
}

// ---------------------------------------------------------------------------
// 1. IT-01 / I3.6: GroupSeeded preservation & Export -> Import idempotency
// ---------------------------------------------------------------------------

func TestPropGroupSeededAndExportImportIdempotency(t *testing.T) {
	rng := rand.New(rand.NewPCG(0x17010001, 0x20261210))
	groupSeeds := []string{"Prod:SG", "Prod:JP", "Staging:EU", "Edge", "DB:Primary", "Prod/Legacy"}

	for iter := range 10 {
		store := newPropStore(t, iter < 3) // Mix disk-backed and in-memory stores for speed + durability.
		// Configure secrets to verify masked export -> import never wipes secrets.
		apiKey := fmt.Sprintf("sk-prop-secret-%d", iter)
		hookURL := fmt.Sprintf("https://open.feishu.cn/open-apis/bot/v2/hook/secret-%d", iter)
		_, err := store.UpdateSettings(SettingsUpdate{
			SiteTitle: scPtr(fmt.Sprintf("Site-%d", iter)),
			AISettings: &AISettings{
				CommandProvider: aiProviderOpenAI,
				OpenAI:          AIProviderConfig{APIKey: apiKey, BaseURL: "https://api.openai.com/v1", Model: "gpt-5.2"},
			},
			NotifyChannels: &[]NotifyChannel{{
				ID: "ch-feishu", Type: notifyChannelTypeFeishu, Name: "Feishu", Enabled: true,
				Secrets: map[string]string{"webhook": hookURL},
			}},
		})
		if err != nil {
			t.Fatalf("iter %d UpdateSettings: %v", iter, err)
		}

		// Optionally set empty GroupTree to verify empty-tree round-trip stability.
		if iter%3 == 0 {
			emptyTree := []GroupNode{}
			if _, err := store.UpdateSettings(SettingsUpdate{GroupTree: &emptyTree}); err != nil {
				t.Fatalf("iter %d empty GroupTree: %v", iter, err)
			}
		}

		// Ingest N nodes with initial NodeGroup -> must seed group and set GroupSeeded=true.
		nNodes := 2 + rng.IntN(4)
		for i := range nNodes {
			nid := fmt.Sprintf("node-%d-%d", iter, i)
			seed := groupSeeds[rng.IntN(len(groupSeeds))]
			if _, _, err := store.updateNodeStats(metrics.NodeStats{
				NodeID: nid, NodeName: nid, NodeGroup: seed, Timestamp: time.Now().Unix(),
			}); err != nil {
				t.Fatalf("iter %d first ingest %s: %v", iter, nid, err)
			}
			// Admin clears node's Groups to [] on half of the nodes.
			if i%2 == 0 {
				empty := []string{}
				if _, found, err := store.UpdateProfile(nid, NodeProfileUpdate{Groups: &empty}); err != nil || !found {
					t.Fatalf("iter %d clear groups %s: found=%v err=%v", iter, nid, found, err)
				}
			}
		}

		// Export -> Import -> Export must be idempotent over the JSON transfer contract.
		exp1 := store.ExportConfig()
		if _, err := store.ImportConfig(exp1); err != nil {
			t.Fatalf("iter %d first ImportConfig: %v", iter, err)
		}
		exp2 := store.ExportConfig()
		if _, err := store.ImportConfig(exp2); err != nil {
			t.Fatalf("iter %d second ImportConfig: %v", iter, err)
		}
		exp3 := store.ExportConfig()
		exp1.ExportedAt, exp2.ExportedAt, exp3.ExportedAt = 0, 0, 0
		j1, _ := json.Marshal(exp1)
		j2, _ := json.Marshal(exp2)
		j3, _ := json.Marshal(exp3)
		if !bytes.Equal(j1, j2) || !bytes.Equal(j2, j3) {
			t.Fatalf("iter %d Export->Import not idempotent:\nexp1=%s\nexp2=%s\nexp3=%s", iter, j1, j2, j3)
		}

		// Verify secrets survived masked Export -> Import.
		creds := store.Credentials()
		if creds.AISettings.OpenAI.APIKey != apiKey {
			t.Fatalf("iter %d AI API key lost on masked export->import", iter)
		}
		if len(creds.NotifyChannels) != 1 || creds.NotifyChannels[0].Secrets["webhook"] != hookURL {
			t.Fatalf("iter %d notify webhook secret lost on masked export->import", iter)
		}

		// Re-ingest cleared nodes with their original NodeGroup -> GroupSeeded MUST prevent re-seeding.
		for i := 0; i < nNodes; i += 2 {
			nid := fmt.Sprintf("node-%d-%d", iter, i)
			if _, _, err := store.updateNodeStats(metrics.NodeStats{
				NodeID: nid, NodeName: nid, NodeGroup: "Prod:SG", Timestamp: time.Now().Unix() + 1,
			}); err != nil {
				t.Fatalf("iter %d re-ingest %s: %v", iter, nid, err)
			}
			for _, nv := range store.AdminSnapshot() {
				if nv.Stats.NodeID == nid && len(nv.Groups) != 0 {
					t.Fatalf("iter %d node %s re-seeded deleted group after Export->Import: %v", iter, nid, nv.Groups)
				}
			}
		}
	}

	// Legacy state.json with slash groups (I3.6) must preserve profile.Groups as canonical colon form.
	t.Run("legacy_slash_groups_preserved_on_load", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "state.json")
		legacy := PersistedData{
			Settings: Settings{
				AdminPath: "/admin",
				AdminUser: "admin",
				AdminPass: "dummy",
				Groups:    []string{"Prod/tag1", "Prod/tag2", "Edge/hk"},
			},
			Profiles: map[string]*NodeProfile{
				"node-legacy": {
					ServerID:    "srv-1",
					Groups:      []string{"Prod:tag1", "Edge:hk"},
					GroupSeeded: true,
				},
			},
		}
		if err := savePersistedData(p, legacy); err != nil {
			t.Fatalf("savePersistedData: %v", err)
		}
		loaded, ok, err := loadPersistedData(p)
		if err != nil || !ok {
			t.Fatalf("loadPersistedData: ok=%v err=%v", ok, err)
		}
		prof := loaded.Profiles["node-legacy"]
		if prof == nil || !reflect.DeepEqual(prof.Groups, []string{"Prod:tag1", "Edge:hk"}) || !prof.GroupSeeded {
			t.Fatalf("legacy slash groups wiped on load: %+v", prof)
		}
	})
}

// ---------------------------------------------------------------------------
// 2. IT-03: Notify JSON status checker property test
// ---------------------------------------------------------------------------

func TestPropNotifyJSONCheckContract(t *testing.T) {
	var currentBody []byte
	orig := notifySendHTTPAllowPrivate
	notifySendHTTPAllowPrivate = func(req *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(bytes.NewReader(currentBody)),
		}, nil
	}
	t.Cleanup(func() { notifySendHTTPAllowPrivate = orig })

	rng := rand.New(rand.NewPCG(0x17030001, 0x20261210))
	for iter := range 150 {
		// Feishu mode: code/StatusCode, okCode=0
		codeState := rng.IntN(5) // 0=absent, 1=0, 2=non-zero, 3=string, 4=false
		scState := rng.IntN(5)
		obj := map[string]any{"msg": "info"}
		applyVal := func(dst map[string]any, k string, st int) {
			switch st {
			case 1:
				dst[k] = 0
			case 2:
				dst[k] = 1 + rng.IntN(50000)
			case 3:
				dst[k] = "0"
			case 4:
				dst[k] = false
			}
		}
		applyVal(obj, "code", codeState)
		applyVal(obj, "StatusCode", scState)
		// Nested decoy must never fool top-level status check.
		obj["data"] = map[string]any{"code": 0, "StatusCode": 0, "errcode": 0}
		raw, _ := json.Marshal(obj)
		currentBody = raw

		err := sfPostNotifyJSONCheck(context.Background(), "http://127.0.0.1/feishu", map[string]string{"a": "b"}, true, "feishu", "code/StatusCode", 0, false)
		wantOK := (codeState == 1 || scState == 1) && (codeState == 0 || codeState == 1) && (scState == 0 || scState == 1)
		if (err == nil) != wantOK {
			t.Fatalf("iter %d feishu body=%s: got err=%v wantOK=%v", iter, raw, err, wantOK)
		}

		// Dingtalk/Wecom mode: errcode, okCode=0
		errState := rng.IntN(5)
		obj2 := map[string]any{"nested": map[string]any{"errcode": 0}}
		applyVal(obj2, "errcode", errState)
		raw2, _ := json.Marshal(obj2)
		currentBody = raw2
		err2 := sfPostNotifyJSONCheck(context.Background(), "http://127.0.0.1/ding", map[string]string{"a": "b"}, true, "ding", "errcode", 0, false)
		if (err2 == nil) != (errState == 1) {
			t.Fatalf("iter %d errcode body=%s: got err=%v wantOK=%v", iter, raw2, err2, errState == 1)
		}
	}
}

// ---------------------------------------------------------------------------
// 3. IT-05: AI request payload builder property (GPT-5 / o-series vs standard)
// ---------------------------------------------------------------------------

func TestPropAIPayloadBuilder(t *testing.T) {
	var mu sync.Mutex
	var capturedBody []byte
	var respMode string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		capturedBody = body
		mode := respMode
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch mode {
		case "length_empty":
			_, _ = w.Write([]byte(`{"choices":[{"finish_reason":"length","message":{"content":""}}]}`))
		case "reasoning_only":
			_, _ = w.Write([]byte(`{"choices":[{"finish_reason":"length","message":{"content":"","reasoning_content":"thinking..."}}]}`))
		default:
			_, _ = w.Write([]byte(`{"choices":[{"finish_reason":"stop","message":{"content":"ok"}}]}`))
		}
	}))
	defer srv.Close()

	rng := rand.New(rand.NewPCG(0x17050001, 0x20261210))
	prefixes := []string{"", "openai/", "azure/", "openrouter/openai/", "  "}
	reasoningModels := []string{"gpt-5", "gpt-5-mini", "gpt-5.2", "gpt-5-nano", "o1", "o1-preview", "o3", "o3-mini", "o4", "o4-mini"}
	gpt5ChatModels := []string{"gpt-5-chat", "gpt-5-chat-latest", "gpt-5.2-chat"}
	standardModels := []string{"gpt-4o", "gpt-4.1-mini", "claude-3-7-sonnet", "deepseek-chat", "qwen-plus", "o2-custom", "my-gpt-500"}

	type modelCase struct {
		name           string
		wantTokenKey   string
		wantTokenLimit float64
		wantTemp       bool
	}
	var cases []modelCase
	for range 60 {
		pfx := prefixes[rng.IntN(len(prefixes))]
		switch rng.IntN(3) {
		case 0:
			m := pfx + reasoningModels[rng.IntN(len(reasoningModels))]
			if rng.IntN(2) == 0 {
				m = strings.ToUpper(m)
			}
			cases = append(cases, modelCase{m, "max_completion_tokens", 2048, false})
		case 1:
			m := pfx + gpt5ChatModels[rng.IntN(len(gpt5ChatModels))]
			cases = append(cases, modelCase{m, "max_completion_tokens", 512, true})
		default:
			m := pfx + standardModels[rng.IntN(len(standardModels))]
			cases = append(cases, modelCase{m, "max_tokens", 512, true})
		}
	}

	for i, tc := range cases {
		mu.Lock()
		respMode = "ok"
		mu.Unlock()
		cfg := AIProviderConfig{
			APIKey:              "sk-test-1234567890abcdef",
			BaseURL:             srv.URL,
			Model:               tc.name,
			AllowPrivateBaseURL: true,
		}
		ans, err := callOpenAICompatible(context.Background(), cfg, "sys-prompt", "user-prompt")
		if err != nil || ans != "ok" {
			t.Fatalf("case %d (%q) callOpenAICompatible failed: ans=%q err=%v", i, tc.name, ans, err)
		}
		mu.Lock()
		raw := append([]byte(nil), capturedBody...)
		mu.Unlock()

		var reqMap map[string]any
		if err := json.Unmarshal(raw, &reqMap); err != nil {
			t.Fatalf("case %d (%q) invalid JSON body: %v", i, tc.name, err)
		}
		if got, ok := reqMap[tc.wantTokenKey].(float64); !ok || got != tc.wantTokenLimit {
			t.Fatalf("case %d (%q): %s=%v want %v (body=%s)", i, tc.name, tc.wantTokenKey, reqMap[tc.wantTokenKey], tc.wantTokenLimit, raw)
		}
		otherKey := scIf(tc.wantTokenKey == "max_tokens", "max_completion_tokens", "max_tokens")
		if _, exists := reqMap[otherKey]; exists {
			t.Fatalf("case %d (%q): unexpected conflicting key %s in %s", i, tc.name, otherKey, raw)
		}
		_, hasTemp := reqMap["temperature"]
		if hasTemp != tc.wantTemp {
			t.Fatalf("case %d (%q): hasTemp=%v want %v (body=%s)", i, tc.name, hasTemp, tc.wantTemp, raw)
		}
	}

	// Length/reasoning-budget exhaustion must return descriptive budget error, not silent empty answer.
	for _, mode := range []string{"length_empty", "reasoning_only"} {
		mu.Lock()
		respMode = mode
		mu.Unlock()
		_, err := callOpenAICompatible(context.Background(), AIProviderConfig{
			APIKey: "sk-test-1234567890abcdef", BaseURL: srv.URL, Model: "gpt-5", AllowPrivateBaseURL: true,
		}, "sys", "user")
		if err == nil || !strings.Contains(err.Error(), "max_completion_tokens=2048") {
			t.Fatalf("mode %s expected budget error mentioning max_completion_tokens=2048, got %v", mode, err)
		}
	}
}

// ---------------------------------------------------------------------------
// 4. IT-07 / I1.4: SSRF egress guard (OIDC, webhooks, redirects, private IPs)
// ---------------------------------------------------------------------------

func TestPropSSRFEgressGuard(t *testing.T) {
	rng := rand.New(rand.NewPCG(0x17070001, 0x20261210))

	// Generate randomized private/reserved/loopback/metadata/IPv6-mapped URLs.
	privateHosts := func() []string {
		hosts := []string{
			"127.0.0.1", "localhost", "idp.localhost", "169.254.169.254", "100.100.100.200",
			"[::1]", "[::ffff:127.0.0.1]", "[::ffff:169.254.169.254]", "[fd00:ec2::254]", "[fe80::1]",
			"0177.0.0.1", "2130706433", "127.1", "0.0.0.0", "224.0.0.1",
		}
		for range 40 {
			switch rng.IntN(4) {
			case 0:
				hosts = append(hosts, fmt.Sprintf("10.%d.%d.%d", rng.IntN(256), rng.IntN(256), 1+rng.IntN(254)))
			case 1:
				hosts = append(hosts, fmt.Sprintf("172.%d.%d.%d", 16+rng.IntN(16), rng.IntN(256), 1+rng.IntN(254)))
			case 2:
				hosts = append(hosts, fmt.Sprintf("192.168.%d.%d", rng.IntN(256), 1+rng.IntN(254)))
			default:
				hosts = append(hosts, fmt.Sprintf("100.%d.%d.%d", 64+rng.IntN(64), rng.IntN(256), 1+rng.IntN(254)))
			}
		}
		return hosts
	}()

	for _, h := range privateHosts {
		issuer := "https://" + h
		if err := sfValidateOIDCIssuerURL(issuer); err == nil {
			t.Fatalf("sfValidateOIDCIssuerURL unexpectedly accepted private/reserved host %q", issuer)
		}
		auth := AdminAuthSettings{
			PasswordLoginEnabled: true,
			OIDC: OIDCProviderSettings{
				Enabled: true, IssuerURL: issuer, ClientID: "c", ClientSecret: "s", AllowedSubjects: []string{"u"},
			},
		}
		if err := validateAdminAuthSettings(auth); err == nil {
			t.Fatalf("validateAdminAuthSettings unexpectedly accepted OIDC issuer %q", issuer)
		}
		for _, scheme := range []string{"http://", "https://"} {
			hookURL := scheme + h + "/hook"
			if err := validateWebhookURL(hookURL); err == nil {
				t.Fatalf("validateWebhookURL unexpectedly accepted %q", hookURL)
			}
			ch := NotifyChannel{
				ID: "c1", Type: notifyChannelTypeFeishu, Enabled: true,
				Secrets: map[string]string{"webhook": hookURL},
			}
			if _, err := newNotifier(ch); err == nil {
				t.Fatalf("newNotifier(allow_private=false) unexpectedly accepted %q", hookURL)
			}
		}
	}

	// Verify live HTTP clients (both OIDC & notify with allowPrivate=false) block loopback dials and never follow redirects.
	var loopbackHits atomic.Int32
	loopbackSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		loopbackHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer loopbackSrv.Close()

	for name, cli := range map[string]*http.Client{
		"oauth":  adminOAuthHTTPClientFactory(),
		"notify": sfNewHTTPClient(3*time.Second, 2*time.Second, false, false, nil),
	} {
		resp, err := cli.Get(loopbackSrv.URL + "/.well-known/openid-configuration")
		if resp != nil {
			_ = resp.Body.Close()
		}
		if err == nil {
			t.Fatalf("%s HTTP client unexpectedly reached loopback server %s", name, loopbackSrv.URL)
		}
	}
	if loopbackHits.Load() != 0 {
		t.Fatalf("loopback server received %d hits, want 0", loopbackHits.Load())
	}

	// Redirect chain guard: even with allowPrivate=true, CheckRedirect MUST refuse to follow 302 hops.
	var secondHopHits atomic.Int32
	secondHop := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		secondHopHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer secondHop.Close()
	firstHop := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, secondHop.URL+"/ssrf", http.StatusFound)
	}))
	defer firstHop.Close()

	privClient := sfNewHTTPClient(3*time.Second, 2*time.Second, true, false, nil)
	resp, err := privClient.Get(firstHop.URL)
	if err != nil {
		t.Fatalf("firstHop request failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusFound || secondHopHits.Load() != 0 {
		t.Fatalf("redirect chain was followed: status=%d secondHopHits=%d", resp.StatusCode, secondHopHits.Load())
	}
}

// ---------------------------------------------------------------------------
// 5. IT-09: SMTP transport mode property (none / starttls / tls)
// ---------------------------------------------------------------------------

func TestPropSMTPTransportModes(t *testing.T) {
	// Spawn a mock plaintext SMTP server that does NOT advertise STARTTLS.
	startPlainSMTP := func(t *testing.T) (addr string, sawAuth *atomic.Bool, sawData *atomic.Bool, closeFn func()) {
		t.Helper()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("net.Listen: %v", err)
		}
		authFlag := &atomic.Bool{}
		dataFlag := &atomic.Bool{}
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				go func(c net.Conn) {
					defer c.Close()
					_ = c.SetDeadline(time.Now().Add(3 * time.Second))
					rw := bufio.NewReadWriter(bufio.NewReader(c), bufio.NewWriter(c))
					writeLine := func(s string) {
						_, _ = rw.WriteString(s + "\r\n")
						_ = rw.Flush()
					}
					writeLine("220 mock.smtp ESMTP")
					for {
						line, err := rw.ReadString('\n')
						if err != nil {
							return
						}
						up := strings.ToUpper(strings.TrimSpace(line))
						switch {
						case strings.HasPrefix(up, "EHLO"), strings.HasPrefix(up, "HELO"):
							writeLine("250-mock.smtp")
							writeLine("250 AUTH PLAIN")
						case strings.HasPrefix(up, "AUTH PLAIN"):
							authFlag.Store(true)
							writeLine("235 2.7.0 Authentication successful")
						case strings.HasPrefix(up, "MAIL FROM"), strings.HasPrefix(up, "RCPT TO"):
							writeLine("250 OK")
						case up == "DATA":
							writeLine("354 End data with <CR><LF>.<CR><LF>")
							for {
								dl, err := rw.ReadString('\n')
								if err != nil {
									return
								}
								if strings.TrimRight(dl, "\r\n") == "." {
									dataFlag.Store(true)
									writeLine("250 Queued")
									break
								}
							}
						case up == "QUIT":
							writeLine("221 Bye")
							return
						default:
							writeLine("502 Command not implemented")
						}
					}
				}(conn)
			}
		}()
		return ln.Addr().String(), authFlag, dataFlag, func() {
			_ = ln.Close()
			wg.Wait()
		}
	}

	addr, sawAuth, sawData, stop := startPlainSMTP(t)
	defer stop()
	host, portStr, _ := net.SplitHostPort(addr)

	rng := rand.New(rand.NewPCG(0x17090001, 0x20261210))
	for iter := range 12 {
		user := fmt.Sprintf("user%d", iter)
		pass := fmt.Sprintf("pass-%d", rng.Uint32())
		mkChan := func(sec string, allowPriv bool) NotifyChannel {
			cfg := map[string]string{
				"host":     host,
				"port":     portStr,
				"security": sec,
				"username": user,
				"from":     "alerts@example.com",
				"to":       "ops@example.com",
			}
			if allowPriv {
				cfg["allow_private"] = "true"
			}
			return NotifyChannel{ID: "mail", Type: notifyChannelTypeEmail, Enabled: true, Config: cfg, Secrets: map[string]string{"password": pass}}
		}

		// 1. security=none with credentials MUST allow plaintext PLAIN auth and deliver.
		sawAuth.Store(false)
		sawData.Store(false)
		nNone, err := newEmailNotifier(mkChan("none", true))
		if err != nil {
			t.Fatalf("iter %d newEmailNotifier(none): %v", iter, err)
		}
		if err := nNone.Send(context.Background(), NotifyMessage{Text: "Alert Title\nAlert Body"}); err != nil {
			t.Fatalf("iter %d Send(none) failed: %v", iter, err)
		}
		if !sawAuth.Load() || !sawData.Load() {
			t.Fatalf("iter %d Send(none) did not complete AUTH+DATA (auth=%v data=%v)", iter, sawAuth.Load(), sawData.Load())
		}

		// 2. security=starttls MUST refuse plaintext server without STARTTLS before sending AUTH.
		sawAuth.Store(false)
		nStartTLS, err := newEmailNotifier(mkChan("starttls", true))
		if err != nil {
			t.Fatalf("iter %d newEmailNotifier(starttls): %v", iter, err)
		}
		if err := nStartTLS.Send(context.Background(), NotifyMessage{Text: "Alert\nBody"}); err == nil {
			t.Fatalf("iter %d Send(starttls) succeeded against non-STARTTLS server", iter)
		}
		if sawAuth.Load() {
			t.Fatalf("iter %d Send(starttls) leaked AUTH credentials before TLS!", iter)
		}

		// 3. security=tls MUST fail TLS handshake against plaintext server before sending AUTH.
		sawAuth.Store(false)
		nTLS, err := newEmailNotifier(mkChan("tls", true))
		if err != nil {
			t.Fatalf("iter %d newEmailNotifier(tls): %v", iter, err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		err = nTLS.Send(ctx, NotifyMessage{Text: "Alert\nBody"})
		cancel()
		if err == nil || sawAuth.Load() {
			t.Fatalf("iter %d Send(tls) failed safety check: err=%v sawAuth=%v", iter, err, sawAuth.Load())
		}

		// 4. Private host without allow_private MUST be rejected at construction.
		if _, err := newEmailNotifier(mkChan("none", false)); err == nil {
			t.Fatalf("iter %d newEmailNotifier accepted private host when allow_private=false", iter)
		}
	}

	// Reject invalid security modes, ports, and CRLF header injection.
	badConfigs := []map[string]string{
		{"host": "smtp.example.com", "port": "587", "security": "ssl2", "from": "a@example.com", "to": "b@example.com"},
		{"host": "smtp.example.com", "port": "0", "security": "starttls", "from": "a@example.com", "to": "b@example.com"},
		{"host": "smtp.example.com", "port": "70000", "security": "starttls", "from": "a@example.com", "to": "b@example.com"},
		{"host": "smtp.example.com", "port": "587", "security": "starttls", "from": "a@example.com\r\nBcc:evil@example.com", "to": "b@example.com"},
		{"host": "smtp.example.com", "port": "587", "security": "starttls", "from": "a@example.com", "to": "b@example.com\nX-Inject:1"},
	}
	for i, cfg := range badConfigs {
		if _, err := newEmailNotifier(NotifyChannel{Type: notifyChannelTypeEmail, Config: cfg}); err == nil {
			t.Fatalf("bad SMTP config #%d unexpectedly accepted: %+v", i, cfg)
		}
	}
}

// ---------------------------------------------------------------------------
// 6. IT-11 / I3.1: Cached snapshot (Public & Admin, raw & gzip) vs uncached oracle
// ---------------------------------------------------------------------------

func TestPropSnapshotCacheAndPreGzipEquivalence(t *testing.T) {
	store := newPropStore(t, false)
	hub := &Hub{clients: map[*websocket.Conn]*hubClient{}}
	webRoot, err := fs.Sub(webFS, "web")
	if err != nil {
		t.Fatalf("fs.Sub web: %v", err)
	}
	cfg := Config{AdminUser: "admin", AdminPath: "/admin", JWTSecret: "prop-test-jwt-secret"}
	pubMux, adminMux, err := newRouteMuxes(routeDeps{cfg: cfg, store: store, hub: hub, webRoot: webRoot})
	if err != nil {
		t.Fatalf("newRouteMuxes: %v", err)
	}
	pubH := withGzip(pubMux)
	adminH := withGzip(adminMux)
	tok, _, err := generateToken(cfg.JWTSecret, cfg.AdminUser, store.Credentials().TokenSalt)
	if err != nil {
		t.Fatalf("generateToken: %v", err)
	}

	// Configure a group tree with tags.
	tree := []GroupNode{
		{Name: "Prod", Children: []GroupNode{{Name: "Tag1"}, {Name: "Tag2"}}},
		{Name: "Edge", Children: []GroupNode{{Name: "HK"}}},
	}
	if _, err := store.UpdateSettings(SettingsUpdate{GroupTree: &tree}); err != nil {
		t.Fatalf("UpdateSettings GroupTree: %v", err)
	}

	rng := rand.New(rand.NewPCG(0x17110001, 0x20261210))
	baseNow := time.Now().Truncate(time.Second)

	// Seed 14 nodes so snapshot JSON comfortably exceeds the 1024-byte gzip threshold.
	for i := range 14 {
		nid := fmt.Sprintf("node-%02d", i)
		store.mu.Lock()
		store.nodes[nid] = NodeState{
			Stats: metrics.NodeStats{
				NodeID: nid, NodeName: nid, Hostname: nid + ".example.com", OS: "Ubuntu 24.04", Arch: "amd64",
				PublicIPv4: "203.0.113." + strconv.Itoa(i+1),
				CPU:        metrics.CPUInfo{UsagePercent: float64(10 + i), Cores: 4},
				Memory:     metrics.MemInfo{Total: 8 << 30, Used: 4 << 30, UsedPercent: 50},
				Timestamp:  baseNow.Unix(),
			},
			LastSeen:  baseNow,
			FirstSeen: baseNow.Add(-time.Hour),
		}
		p := &NodeProfile{
			ServerID:          fmt.Sprintf("srv-%02d", i),
			Alias:             fmt.Sprintf("Server %d", i),
			Groups:            []string{"Prod:Tag1"},
			TrafficLimitBytes: uint64(100 << 30),
			TrafficLimitType:  "sum",
			TrafficResetDay:   1 + (i % 28),
		}
		if i == 0 {
			// Counterexample from I3.1: untrimmed whitespace in p.Groups!
			p.Groups = []string{" Prod:Tag1 "}
		}
		if i == 1 {
			// Counterexample from I3.1: TrafficCounter != nil with CycleStart == 0 && TrafficLimitBytes > 0!
			p.TrafficCounter = &TrafficCounter{CycleStart: 0, AccSent: 12345, AccRecv: 67890}
		}
		if i == 2 {
			p.HideFromDisplay = true
		}
		store.profiles[nid] = p
		store.mu.Unlock()
	}

	assertParity := func(t *testing.T, label string, at time.Time) {
		t.Helper()
		// 1. Compare scSnapshotBuf(at, admin) against uncached snapshotLocked/publicSnapshotLocked at the same time.
		for _, isAdmin := range []bool{false, true} {
			buf, _ := store.scSnapshotBuf(at, isAdmin)
			if buf == nil {
				t.Fatalf("%s admin=%v nil snapshot buf", label, isAdmin)
			}
			var cachedBytes bytes.Buffer
			_ = buf.writeTo(&cachedBytes)
			buf.release()

			var cachedSnap Snapshot
			if err := json.Unmarshal(cachedBytes.Bytes(), &cachedSnap); err != nil {
				t.Fatalf("%s admin=%v unmarshal cached: %v", label, isAdmin, err)
			}
			// Build uncached oracle at exact timestamp `at` without touching s.scSnap.
			oracleNodes := func() []NodeView {
				store.mu.RLock()
				defer store.mu.RUnlock()
				var views []NodeView
				gn, tk, tm := groupSelectionSets(store.settings)
				for _, node := range store.nodes {
					if v, ok := store.nodeViewLocked(node.Stats.NodeID, at); ok {
						if isAdmin {
							if p := store.profiles[node.Stats.NodeID]; p != nil {
								v.TrafficUsedBytes, v.TrafficCycleStart = effectiveTrafficView(p, at)
								store.applyAdminScopedTestsView(&v, node.Stats.NodeID, p)
							}
							views = append(views, v)
						} else if nodePublicVisibleSetsLocked(gn, tk, tm, v.HiddenFromDisplay, v.HiddenFromCR, v.HiddenFromAll, v.Groups) {
							views = append(views, scPublicNodeView(v, false))
						}
					}
				}
				slices.SortFunc(views, func(l, r NodeView) int {
					return cmpStrNodeView(l, r)
				})
				return views
			}()
			gotJSON, _ := json.Marshal(cachedSnap.Nodes)
			wantJSON, _ := json.Marshal(oracleNodes)
			if !bytes.Equal(gotJSON, wantJSON) {
				t.Fatalf("%s admin=%v cached vs uncached divergence!\ncached=%s\noracle=%s", label, isAdmin, gotJSON, wantJSON)
			}
		}

		// 2. Verify HTTP raw vs pre-gzipped byte-for-byte parity on both public & admin endpoints.
		for _, ep := range []struct {
			h    http.Handler
			path string
			auth string
		}{
			{pubH, "/api/v1/public/snapshot", ""},
			{adminH, "/api/v1/admin/nodes", "Bearer " + tok},
		} {
			reqRaw := httptest.NewRequest(http.MethodGet, ep.path, nil)
			reqGz := httptest.NewRequest(http.MethodGet, ep.path, nil)
			reqGz.Header.Set("Accept-Encoding", "gzip")
			if ep.auth != "" {
				reqRaw.Header.Set("Authorization", ep.auth)
				reqGz.Header.Set("Authorization", ep.auth)
			}
			recRaw, recGz := httptest.NewRecorder(), httptest.NewRecorder()
			ep.h.ServeHTTP(recRaw, reqRaw)
			ep.h.ServeHTTP(recGz, reqGz)
			if recRaw.Code != http.StatusOK || recGz.Code != http.StatusOK {
				t.Fatalf("%s %s status raw=%d gz=%d", label, ep.path, recRaw.Code, recGz.Code)
			}
			if recGz.Header().Get("Content-Encoding") != "gzip" {
				t.Fatalf("%s %s expected gzip Content-Encoding", label, ep.path)
			}
			decoded := propGunzip(t, recGz.Body.Bytes())
			var rawSnap, gzSnap Snapshot
			if err := json.Unmarshal(recRaw.Body.Bytes(), &rawSnap); err != nil {
				t.Fatalf("%s %s invalid raw json: %v", label, ep.path, err)
			}
			if err := json.Unmarshal(decoded, &gzSnap); err != nil {
				t.Fatalf("%s %s invalid gz json: %v", label, ep.path, err)
			}
			rawSnap.GeneratedAt, gzSnap.GeneratedAt = 0, 0
			if !reflect.DeepEqual(rawSnap, gzSnap) {
				t.Fatalf("%s %s raw vs gzipped snapshot mismatch", label, ep.path)
			}
		}
	}

	assertParity(t, "initial-with-whitespace-and-zero-cyclestart", baseNow)

	// Random mutations + time jump across monthly quota rollover boundary (I3.1).
	for step := range 12 {
		nid := fmt.Sprintf("node-%02d", rng.IntN(14))
		store.mu.Lock()
		switch step % 4 {
		case 0:
			// Heartbeat CPU/mem mutation (hits PatchBuf fast path).
			n := store.nodes[nid]
			n.Stats.CPU.UsagePercent = math.Round(rng.Float64()*1000) / 10
			n.Stats.Timestamp++
			store.nodes[nid] = n
		case 1:
			// Untrimmed whitespace group mutation.
			store.profiles[nid].Groups = []string{"  Edge:HK  "}
		case 2:
			// Visibility toggle.
			store.profiles[nid].HideFromDisplay = !store.profiles[nid].HideFromDisplay
		case 3:
			// Traffic counter update.
			store.profiles[nid].TrafficCounter = &TrafficCounter{
				CycleStart: scIf(step == 3, int64(0), baseNow.AddDate(0, -1, 0).Unix()),
				AccSent:    uint64(rng.IntN(100000)),
				AccRecv:    uint64(rng.IntN(100000)),
			}
		}
		store.mu.Unlock()
		assertParity(t, fmt.Sprintf("mutation-%d", step), baseNow)
	}

	// Cross-month rollover timestamp check (40 days later: guarantees crossing any reset day 1..31).
	assertParity(t, "rollover-next-month", baseNow.AddDate(0, 1, 10))
}

func cmpStrNodeView(l, r NodeView) int {
	if c := strings.Compare(l.Group, r.Group); c != 0 {
		return c
	}
	if c := scNatCmp(scNatKey(l.Alias), scNatKey(r.Alias)); c != 0 {
		return c
	}
	if c := strings.Compare(l.Alias, r.Alias); c != 0 {
		return c
	}
	return strings.Compare(l.Stats.NodeID, r.Stats.NodeID)
}

// ---------------------------------------------------------------------------
// 7. IT-16 / I3.2: Probe overview conservation + histogram quantile bounds
// ---------------------------------------------------------------------------

func TestPropProbeOverviewConservationAndHistogramQuantiles(t *testing.T) {
	t.Run("overview_conservation_via_http_handler", func(t *testing.T) {
		dir := t.TempDir()
		hm, err := history.OpenManager(dir, 7)
		if err != nil {
			t.Fatalf("OpenManager: %v", err)
		}
		defer func() { _ = hm.Close() }()

		store := newPropStore(t, false)
		store.historyManager = hm
		rng := rand.New(rand.NewPCG(0x17160001, 0x20261210))
		now := time.Now().UTC().Truncate(time.Second)

		nNodes := 6
		targets := []struct {
			name, typ, host string
			port            int
		}{
			{"CF", "icmp", "1.1.1.1", 0},
			{"Google", "tcp", "8.8.8.8", 443},
			{"Quad9", "tcp", "9.9.9.9", 53},
			{"Custom", "icmp", "93.184.216.34", 0},
		}

		for ni := range nNodes {
			nid := fmt.Sprintf("probe-node-%d", ni)
			store.mu.Lock()
			store.nodes[nid] = NodeState{Stats: metrics.NodeStats{NodeID: nid, NodeName: nid}, LastSeen: now, FirstSeen: now}
			store.profiles[nid] = &NodeProfile{ServerID: fmt.Sprintf("srv-%d", ni)}
			store.mu.Unlock()

			// Each node probes a random subset of targets for random counts of samples.
			for ti, tg := range targets {
				if rng.IntN(3) == 0 {
					continue
				}
				nSamples := 2 + rng.IntN(10)
				var batch []metrics.NetworkTestResult
				for si := range nSamples {
					ts := now.Add(-30 * time.Minute).Add(time.Duration(si*20+ti) * time.Second).Unix()
					lat := 1.0 + rng.Float64()*250.0
					loss := float64(rng.IntN(2) * 10)
					status := "ok"
					var latPtr *float64 = &lat
					if rng.IntN(7) == 0 {
						status = "timeout"
						loss = 100
						latPtr = nil
					}
					batch = append(batch, metrics.NetworkTestResult{
						Name: tg.name, Type: tg.typ, Host: tg.host, Port: tg.port,
						LatencyMs: latPtr, PacketLoss: loss, Status: status, CheckedAt: ts,
					})
				}
				if err := hm.NetworkStore().AppendBatch(nid, batch, now); err != nil {
					t.Fatalf("AppendBatch(%s): %v", nid, err)
				}
			}
		}

		h := handleAdminProbesOverview(store, make(chan struct{}, 4))
		req := httptest.NewRequest(http.MethodGet, "/api/v1/admin/probes/overview?range=1h", nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("probes overview status=%d body=%s", rec.Code, rec.Body.String())
		}
		var resp ProbesOverviewResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("unmarshal overview: %v", err)
		}

		var sumTargetNodes, sumNodeTargets, sumTargetSamples, sumNodeSamples int
		for _, tg := range resp.Targets {
			sumTargetNodes += tg.Nodes
			sumTargetSamples += tg.Samples
			if tg.AvailabilityPct < 0 || tg.AvailabilityPct > 100 || math.IsNaN(tg.AvailabilityPct) {
				t.Fatalf("invalid target availability: %+v", tg)
			}
			if tg.P95LatencyMs != nil && (*tg.P95LatencyMs < 0 || math.IsNaN(*tg.P95LatencyMs)) {
				t.Fatalf("invalid target p95: %+v", tg)
			}
		}
		for _, nd := range resp.Nodes {
			sumNodeTargets += nd.Targets
			sumNodeSamples += nd.Samples
			if nd.AvailabilityPct < 0 || nd.AvailabilityPct > 100 || math.IsNaN(nd.AvailabilityPct) {
				t.Fatalf("invalid node availability: %+v", nd)
			}
		}
		if sumTargetNodes != sumNodeTargets {
			t.Fatalf("conservation violated: Σ targets.Nodes (%d) != Σ nodes.Targets (%d)", sumTargetNodes, sumNodeTargets)
		}
		if sumTargetSamples != sumNodeSamples {
			t.Fatalf("conservation violated: Σ targets.Samples (%d) != Σ nodes.Samples (%d)", sumTargetSamples, sumNodeSamples)
		}
		if sumTargetSamples == 0 {
			t.Fatalf("expected non-zero probe overview samples")
		}
	})

	t.Run("histogram_quantile_accuracy_and_merge_invariants", func(t *testing.T) {
		rng := rand.New(rand.NewPCG(0x17160002, 0x20261210))
		exactQuantile := func(sorted []float64, q float64) float64 {
			idx := int(math.Ceil(q*float64(len(sorted))-1e-9)) - 1
			idx = max(0, min(idx, len(sorted)-1))
			return sorted[idx]
		}

		for dist := range 40 {
			n := 50 + rng.IntN(400)
			vals := make([]float64, n)
			for i := range vals {
				switch dist % 5 {
				case 0: // Uniform [0.1, 500] ms
					vals[i] = 0.1 + rng.Float64()*500
				case 1: // Log-uniform across full octave span [0.02, 30000] ms
					vals[i] = math.Exp(math.Log(0.02) + rng.Float64()*(math.Log(30000)-math.Log(0.02)))
				case 2: // Bimodal (fast local + slow cross-ocean spikes)
					if rng.IntN(10) == 0 {
						vals[i] = 180 + rng.Float64()*120
					} else {
						vals[i] = 1.5 + rng.Float64()*8
					}
				case 3: // Constant exact value
					vals[i] = 17.25
				case 4: // Edge mix including 0.0 and tiny positive values
					switch rng.IntN(4) {
					case 0:
						vals[i] = 0
					case 1:
						vals[i] = 0.001 + rng.Float64()*0.005
					default:
						vals[i] = 0.5 + rng.Float64()*50
					}
				}
			}

			var full, shardA, shardB sfLatencyHistogram
			full.addWeighted(vals, len(vals))
			mid := len(vals) / 2
			shardA.addWeighted(vals[:mid], mid)
			shardB.addWeighted(vals[mid:], len(vals)-mid)
			shardA.mergeFrom(&shardB)

			sorted := slices.Clone(vals)
			sort.Float64s(sorted)
			minV, maxV := sorted[0], sorted[len(sorted)-1]

			var prevQ float64
			for _, q := range []float64{0.50, 0.90, 0.95, 0.99} {
				est, ok := full.quantile(q)
				estMerged, okM := shardA.quantile(q)
				if !ok || !okM {
					t.Fatalf("dist %d q=%.2f returned ok=%v/%v", dist, q, ok, okM)
				}
				if math.Abs(est-estMerged) > 1e-12 {
					t.Fatalf("dist %d q=%.2f merge associativity mismatch: full=%v merged=%v", dist, q, est, estMerged)
				}
				if est < minV-1e-12 || est > maxV+1e-12 {
					t.Fatalf("dist %d q=%.2f est=%v outside [%v, %v]", dist, q, est, minV, maxV)
				}
				if est < prevQ-1e-12 {
					t.Fatalf("dist %d non-monotonic quantiles: %.2f -> %v < %v", dist, q, est, prevQ)
				}
				prevQ = est

				exact := exactQuantile(sorted, q)
				if dist%5 == 3 {
					if est != exact {
						t.Fatalf("constant dist expected exact %v, got %v", exact, est)
					}
				} else if exact >= latHistMinVal && exact < latHistMaxVal {
					relErr := math.Abs(est-exact) / exact
					// Log-linear 32-sub-bin octave worst-case midpoint relative error is 1/64 = 1.5625%.
					if relErr > 0.017 {
						t.Fatalf("dist %d q=%.2f relative error %.4f exceeds 1.7%% (est=%v exact=%v)", dist, q, relErr, est, exact)
					}
				}
			}
		}

		// Exercise uint16 -> uint64 bin promotion above 65,535 samples in a single bin.
		var big sfLatencyHistogram
		big.addWeighted([]float64{25.0}, 70000)
		big.addWeighted([]float64{100.0}, 4000)
		q95, ok := big.quantile(0.95)
		if !ok || big.total != 74000 || math.Abs(q95-100.0)/100.0 > 0.017 {
			t.Fatalf("promoted histogram p95=%v ok=%v total=%d", q95, ok, big.total)
		}
	})
}

// ---------------------------------------------------------------------------
// 8. IT-19 / I2.2: Periodic persist generation monotonicity + Close() durability
// ---------------------------------------------------------------------------

func TestPropPeriodicPersistMonotonicityAndCloseFlush(t *testing.T) {
	beforeGoroutines := runtime.NumGoroutine()
	store := newPropStore(t, true)
	store.persistInterval = 2 * time.Millisecond

	var failMode atomic.Bool
	var writes atomic.Int64

	store.persistSaveHook = func(path string, data PersistedData) error {
		writes.Add(1)
		if failMode.Load() {
			return errors.New("injected transient disk error")
		}
		return savePersistedData(path, data)
	}

	var wg sync.WaitGroup
	// Concurrent ingest + settings updates + transient persist fault injection.
	for g := range 4 {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := range 25 {
				nid := fmt.Sprintf("persist-node-%d", worker)
				_, _, _ = store.updateNodeStats(metrics.NodeStats{
					NodeID:    nid,
					NodeName:  nid,
					CPU:       metrics.CPUInfo{UsagePercent: float64(i)},
					Timestamp: time.Now().Unix() + int64(i),
				})
				store.mu.RLock()
				if store.persistedGen > store.persistDirtyGen {
					store.mu.RUnlock()
					t.Errorf("generation monotonicity violated: persistedGen=%d > persistDirtyGen=%d", store.persistedGen, store.persistDirtyGen)
					return
				}
				store.mu.RUnlock()
				if i%7 == 0 {
					failMode.Store(i%14 == 0)
				}
			}
		}(g)
	}
	wg.Wait()

	// Disable fault injection and apply one final state mutation right before Close().
	failMode.Store(false)
	finalTitle := "Final-Durable-Title"
	if _, err := store.UpdateSettings(SettingsUpdate{SiteTitle: &finalTitle}); err != nil {
		t.Fatalf("final UpdateSettings: %v", err)
	}
	// Mark one more ingest mutation (periodic persist path, not immediate persist) right before Close().
	if _, _, err := store.updateNodeStats(metrics.NodeStats{
		NodeID: "final-close-node", NodeName: "final-close-node", CPU: metrics.CPUInfo{UsagePercent: 77.5}, Timestamp: time.Now().Unix() + 99,
	}); err != nil {
		t.Fatalf("final updateNodeStats: %v", err)
	}

	if err := store.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	store.mu.RLock()
	pGen, dGen, pending := store.persistedGen, store.persistDirtyGen, store.persistPending
	store.mu.RUnlock()
	if pGen != dGen || pending {
		t.Fatalf("after Close(): persistedGen=%d persistDirtyGen=%d pending=%v", pGen, dGen, pending)
	}

	loaded, ok, err := loadPersistedData(store.dataPath)
	if err != nil || !ok {
		t.Fatalf("loadPersistedData after Close: ok=%v err=%v", ok, err)
	}
	if loaded.Settings.SiteTitle != finalTitle {
		t.Fatalf("persisted SiteTitle=%q want %q", loaded.Settings.SiteTitle, finalTitle)
	}
	if _, exists := loaded.Nodes["final-close-node"]; !exists {
		t.Fatalf("final ingest node before Close() was NOT durably persisted")
	}
	if writes.Load() == 0 {
		t.Fatalf("expected persistSaveHook to be invoked at least once")
	}

	// Verify periodic persist worker exited cleanly (no goroutine leak).
	for range 20 {
		if runtime.NumGoroutine() <= beforeGoroutines+2 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if after := runtime.NumGoroutine(); after > beforeGoroutines+4 {
		t.Fatalf("possible goroutine leak after Close(): before=%d after=%d", beforeGoroutines, after)
	}
}

// ---------------------------------------------------------------------------
// 9. I1.7: Cookie-authenticated CSRF protection property
// ---------------------------------------------------------------------------

func TestPropCookieCSRFEnforcement(t *testing.T) {
	store := newPropStore(t, false)
	hub := &Hub{clients: map[*websocket.Conn]*hubClient{}}
	webRoot, err := fs.Sub(webFS, "web")
	if err != nil {
		t.Fatalf("fs.Sub: %v", err)
	}
	cfg := Config{AdminUser: "admin", AdminPath: "/admin", JWTSecret: "prop-test-jwt-secret"}
	_, adminMux, err := newRouteMuxes(routeDeps{cfg: cfg, store: store, hub: hub, webRoot: webRoot})
	if err != nil {
		t.Fatalf("newRouteMuxes: %v", err)
	}
	tok, _, err := generateToken(cfg.JWTSecret, cfg.AdminUser, store.Credentials().TokenSalt)
	if err != nil {
		t.Fatalf("generateToken: %v", err)
	}

	doReq := func(method, path string, secure bool, host, origin, referer, secFetchSite string, useCookie bool) int {
		var body io.Reader
		if method == http.MethodPut {
			body = strings.NewReader(`{"site_title":"CSRF-Test"}`)
		}
		req := httptest.NewRequest(method, "http://"+host+path, body)
		req.Host = host
		if secure {
			req.TLS = &tls.ConnectionState{}
		}
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		if referer != "" {
			req.Header.Set("Referer", referer)
		}
		if secFetchSite != "" {
			req.Header.Set("Sec-Fetch-Site", secFetchSite)
		}
		if useCookie {
			req.AddCookie(&http.Cookie{Name: adminSessionCookieName, Value: tok})
		} else {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		rec := httptest.NewRecorder()
		adminMux.ServeHTTP(rec, req)
		return rec.Code
	}

	hosts := []string{"panel.example.com", "panel.example.com:8443", "127.0.0.1:25012"}
	for _, host := range hosts {
		for _, secure := range []bool{false, true} {
			scheme := scIf(secure, "https", "http")
			otherScheme := scIf(secure, "http", "https")

			// Cross-origin, cross-scheme, cross-site Sec-Fetch-Site, and missing evidence MUST all be 403 for cookie auth.
			rejectedCases := []struct {
				desc, origin, referer, sfs string
			}{
				{"cross-origin", scheme + "://evil.example.com", "", ""},
				{"cross-scheme", otherScheme + "://" + host, "", ""},
				{"cross-site-sfs", scheme + "://" + host, "", "cross-site"},
				{"same-site-sfs", scheme + "://" + host, "", "same-site"},
				{"missing-all-evidence", "", "", ""},
				{"missing-origin-and-referer-none-sfs", "", "", "none"},
			}
			for _, tc := range rejectedCases {
				for _, ep := range []struct{ m, p string }{{http.MethodPut, "/api/v1/admin/settings"}, {http.MethodPost, "/api/v1/logout"}} {
					code := doReq(ep.m, ep.p, secure, host, tc.origin, tc.referer, tc.sfs, true)
					if code != http.StatusForbidden {
						t.Fatalf("cookie CSRF %s %s host=%s secure=%v (%s): got %d, want 403", ep.m, ep.p, host, secure, tc.desc, code)
					}
				}
			}

			// Valid same-origin cookie mutation succeeds.
			if code := doReq(http.MethodPut, "/api/v1/admin/settings", secure, host, scheme+"://"+host, "", "same-origin", true); code != http.StatusOK {
				t.Fatalf("same-origin cookie PUT failed: host=%s secure=%v code=%d", host, secure, code)
			}
			// Valid Referer-only same-origin cookie mutation succeeds.
			if code := doReq(http.MethodPut, "/api/v1/admin/settings", secure, host, "", scheme+"://"+host+"/admin/", "", true); code != http.StatusOK {
				t.Fatalf("same-origin Referer cookie PUT failed: host=%s secure=%v code=%d", host, secure, code)
			}
			// Bearer JWT mutation succeeds even cross-origin / without Origin+Referer.
			if code := doReq(http.MethodPut, "/api/v1/admin/settings", secure, host, "https://evil.example.com", "", "cross-site", false); code != http.StatusOK {
				t.Fatalf("Bearer JWT PUT unexpectedly blocked: host=%s secure=%v code=%d", host, secure, code)
			}
			// Safe GET with cookie auth succeeds even cross-origin.
			if code := doReq(http.MethodGet, "/api/v1/admin/settings", secure, host, "https://evil.example.com", "", "cross-site", true); code != http.StatusOK {
				t.Fatalf("safe cookie GET unexpectedly blocked: host=%s secure=%v code=%d", host, secure, code)
			}
		}
	}
}

// ---------------------------------------------------------------------------
// 10. I1.9: Brute-force login limiter preserves active lockouts under >4096 flood
// ---------------------------------------------------------------------------

func TestPropLoginLockoutRetentionUnderFlood(t *testing.T) {
	store := newPropStore(t, false)
	limit, win, lock := 3, int64(300), int64(900)
	if _, err := store.UpdateSettings(SettingsUpdate{
		LoginFailLimit:     &limit,
		LoginFailWindowSec: &win,
		LoginLockSec:       &lock,
	}); err != nil {
		t.Fatalf("UpdateSettings: %v", err)
	}

	now := time.Now().UTC().Truncate(time.Second)
	targetKeys := []string{"ip|198.51.100.1", "ip|198.51.100.2", "ip|198.51.100.3"}

	// Lock the target keys cleanly through scAcquireLoginAttempt.
	for _, k := range targetKeys {
		for attempt := range limit {
			allowed, _, done := store.scAcquireLoginAttempt(k, now)
			if !allowed {
				t.Fatalf("expected target %s attempt %d allowed", k, attempt)
			}
			locked, _ := done(1) // outcome=1 records login failure
			if attempt == limit-1 && !locked {
				t.Fatalf("expected target %s to lock on attempt %d", k, attempt)
			}
		}
	}

	// Flood >4096 distinct attacker keys (both unlocked single failures and locked entries with later timestamps).
	for i := range 4500 {
		attacker := fmt.Sprintf("ip|203.0.%d.%d", i/250, i%250)
		tAt := now.Add(time.Duration(i) * time.Millisecond)
		allowed, _, done := store.scAcquireLoginAttempt(attacker, tAt)
		if allowed && done != nil {
			done(1)
		}
	}

	// All originally locked targets MUST STILL be locked prior to lockout expiry.
	checkAt := now.Add(30 * time.Second)
	for _, k := range targetKeys {
		allowed, retry, _ := store.scAcquireLoginAttempt(k, checkAt)
		if allowed || retry <= 0 {
			t.Fatalf("active lockout for %s was evicted early under >4096 key flood! allowed=%v retry=%v", k, allowed, retry)
		}
	}

	// Once time advances past lockout duration, targets cleanly unlock.
	afterLock := now.Add(time.Duration(lock+5) * time.Second)
	for _, k := range targetKeys {
		allowed, _, done := store.scAcquireLoginAttempt(k, afterLock)
		if !allowed || done == nil {
			t.Fatalf("expected %s to unlock after lockout window", k)
		}
		done(2) // outcome=2 records login success
	}
}

// ---------------------------------------------------------------------------
// 11. I1.11: Secret redaction across logs, AI errors, and notify bodies
// ---------------------------------------------------------------------------

func TestPropSecretRedaction(t *testing.T) {
	rng := rand.New(rand.NewPCG(0x11110001, 0x20261210))
	randAlpha := func(n int) string {
		const chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
		b := make([]byte, n)
		for i := range b {
			b[i] = chars[rng.IntN(len(chars))]
		}
		return string(b)
	}

	for iter := range 50 {
		sk := "sk-" + randAlpha(24)
		tgTok := randAlpha(18)
		bcryptHash := "$2a$10$" + randAlpha(53)
		feishuTok := randAlpha(24)
		slackTok := randAlpha(20)
		barkKey := randAlpha(20)
		bearerTok := randAlpha(32)

		samples := []struct {
			input  string
			secret string
		}{
			{"upstream 401 invalid key " + sk, sk},
			{"POST https://api.telegram.org/botmy_bot:" + tgTok + "/sendMessage", tgTok},
			{"POST https://api.telegram.org/bot998877:" + tgTok + "/getMe", tgTok},
			{"password hash=" + bcryptHash, bcryptHash},
			{"hook https://open.feishu.cn/open-apis/bot/v2/hook/" + feishuTok, feishuTok},
			{"hook https://hooks.slack.com/services/T123ABC45/B678DEF90/" + slackTok, slackTok},
			{"push https://api.day.app/" + barkKey + "/push", barkKey},
			{"Authorization: Bearer " + bearerTok, bearerTok},
		}
		for _, tc := range samples {
			out := sanitizeLogSecrets(tc.input)
			if strings.Contains(out, tc.secret) {
				t.Fatalf("iter %d sanitizeLogSecrets leaked %q in %q", iter, tc.secret, out)
			}
			if sample := sfSampleBody([]byte(tc.input)); strings.Contains(sample, tc.secret) {
				t.Fatalf("iter %d sfSampleBody leaked %q in %q", iter, tc.secret, sample)
			}
		}
	}

	// Verify upstream AI HTTP 401 echoing sk-* never leaks the raw API key in the returned error.
	leakedKey := "sk-proj-SensitiveUpstreamEcho987654321"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = fmt.Fprintf(w, `{"error":{"message":"Incorrect API key provided: %s"}}`, leakedKey)
	}))
	defer srv.Close()
	err := aiDoJSON(context.Background(), srv.Client(), http.MethodGet, srv.URL+"/models", nil, nil, &struct{}{})
	if err == nil || strings.Contains(err.Error(), leakedKey) {
		t.Fatalf("aiDoJSON leaked upstream API key in error: %v", err)
	}
}

// ---------------------------------------------------------------------------
// 12. I2.3: Alert rule state machine & zero-alloc scoped cache equivalence
// ---------------------------------------------------------------------------

func TestPropAlertRuleStateMachineAndScopedEquivalence(t *testing.T) {
	t.Run("zero_channel_no_retry_storm_and_recovery_gating", func(t *testing.T) {
		store := newPropStore(t, false)
		now := time.Now().UTC().Truncate(time.Second)

		// Rule A: references a disabled channel -> resolves to 0 enabled channels (must NEVER retry-storm).
		// Rule B: 1 enabled channel (tracks FiringDelivered so 0 delivered fires => 0 recoveries).
		ch := NotifyChannel{
			ID: "ch-1", Type: notifyChannelTypeFeishu, Name: "F1", Enabled: true,
			Secrets: map[string]string{"webhook": "https://open.feishu.cn/open-apis/bot/v2/hook/test"},
		}
		chDisabled := NotifyChannel{
			ID: "ch-off", Type: notifyChannelTypeFeishu, Name: "FOff", Enabled: false,
			Secrets: map[string]string{"webhook": "https://open.feishu.cn/open-apis/bot/v2/hook/disabled"},
		}
		rules := []AlertRule{
			{
				ID: "rule-zero-ch", Name: "CPU Zero Ch", Enabled: true, Metric: "cpu", Op: alertOpGT, Threshold: 80,
				DurationSec: 0, Repeat: alertRepeatOnce, NotifyRecover: true,
				Scope: AlertScope{Mode: alertScopeAll}, ChannelIDs: []string{"ch-off"},
			},
			{
				ID: "rule-gated-rec", Name: "CPU Gated", Enabled: true, Metric: "cpu", Op: alertOpGT, Threshold: 80,
				DurationSec: 0, Repeat: alertRepeatBackoff, NotifyRecover: true,
				Scope: AlertScope{Mode: alertScopeAll}, ChannelIDs: []string{"ch-1"},
			},
			{
				ID: "rule-probe-unknown", Name: "Probe Lat", Enabled: true, Metric: "probe_latency", ProbeName: "CF",
				Op: alertOpGT, Threshold: 50, DurationSec: 0, Repeat: alertRepeatBackoff, NotifyRecover: true,
				Scope: AlertScope{Mode: alertScopeAll}, ChannelIDs: []string{"ch-1"},
			},
		}
		if _, err := store.UpdateSettings(SettingsUpdate{NotifyChannels: &[]NotifyChannel{ch, chDisabled}, AlertRules: &rules}); err != nil {
			t.Fatalf("UpdateSettings: %v", err)
		}

		latHigh := 120.0
		store.mu.Lock()
		store.nodes["n1"] = NodeState{
			Stats: metrics.NodeStats{
				NodeID: "n1", NodeName: "n1",
				CPU:          metrics.CPUInfo{UsagePercent: 95},
				NetworkTests: []metrics.NetworkTestResult{{Name: "CF", Type: "icmp", Host: "1.1.1.1", LatencyMs: &latHigh, Status: "ok"}},
			},
			LastSeen: now, FirstSeen: now,
		}
		store.profiles["n1"] = &NodeProfile{ServerID: "s1", AlertEnabled: boolPointer(true)}
		store.mu.Unlock()

		// Step 1: Fire all 3 rules.
		batches := store.CollectRuleEvents(now, RuleEvalCadence{})
		if len(batches) != 3 {
			t.Fatalf("expected 3 firing batches, got %d", len(batches))
		}
		for _, b := range batches {
			if b.Rule.ID == "rule-zero-ch" {
				// Deliver with 0 channels via real production deliverRuleBatches!
				deliverRuleBatches(store, []RuleNoticeBatch{b})
			} else if b.Rule.ID == "rule-gated-rec" {
				// Simulate failed firing delivery (0 delivered).
				store.RecordRuleDelivery(b, map[string]bool{"ch-1": false})
			} else {
				// Simulate successful firing delivery for probe_latency rule.
				store.RecordRuleDelivery(b, map[string]bool{"ch-1": true})
			}
		}

		// Step 2: Advance time across backoff intervals while probe_latency becomes unknown (LatencyMs == nil).
		store.mu.Lock()
		n := store.nodes["n1"]
		n.Stats.NetworkTests = []metrics.NetworkTestResult{{Name: "CF", Type: "icmp", Host: "1.1.1.1", LatencyMs: nil, PacketLoss: 100, Status: "timeout"}}
		n.LastSeen = now.Add(20 * time.Minute)
		store.nodes["n1"] = n
		store.mu.Unlock()

		for step := 1; step <= 4; step++ {
			tNext := now.Add(time.Duration(step*20) * time.Minute)
			store.mu.Lock()
			n := store.nodes["n1"]
			n.LastSeen = tNext
			store.nodes["n1"] = n
			store.mu.Unlock()

			nextBatches := store.CollectRuleEvents(tNext, RuleEvalCadence{})
			for _, b := range nextBatches {
				if b.Rule.ID == "rule-zero-ch" {
					t.Fatalf("step %d: zero-channel rule entered retry storm!", step)
				}
				if b.Rule.ID == "rule-probe-unknown" {
					t.Fatalf("step %d: unknown-metric FIRING rule emitted spurious backoff repeat!", step)
				}
				if b.Rule.ID == "rule-gated-rec" {
					// Fail every retry/repeat so FiringDelivered remains false!
					store.RecordRuleDelivery(b, map[string]bool{"ch-1": false})
				}
			}
		}

		// Step 3: CPU recovers below threshold -> rule-gated-rec had 0 delivered fires => MUST NOT emit recovery!
		// rule-zero-ch recovers -> deliverRuleBatches clears OK state cleanly with 0 retries.
		recTime := now.Add(2 * time.Hour)
		store.mu.Lock()
		n = store.nodes["n1"]
		n.Stats.CPU.UsagePercent = 10
		n.LastSeen = recTime
		store.nodes["n1"] = n
		store.mu.Unlock()

		recBatches := store.CollectRuleEvents(recTime, RuleEvalCadence{})
		for _, b := range recBatches {
			if b.Rule.ID == "rule-gated-rec" && b.Kind == ruleNoticeRecovery {
				t.Fatalf("spurious recovery emitted after 0 delivered firing alerts!")
			}
			if b.Rule.ID == "rule-zero-ch" {
				deliverRuleBatches(store, []RuleNoticeBatch{b})
			}
		}
		// Subsequent tick must emit zero retries for rule-zero-ch.
		for _, b := range store.CollectRuleEvents(recTime.Add(10*time.Minute), RuleEvalCadence{}) {
			if b.Rule.ID == "rule-zero-ch" {
				t.Fatalf("zero-channel rule lingered after recovery!")
			}
		}
	})

	t.Run("warm_rule_eval_cache_matches_cold_store_across_mutations", func(t *testing.T) {
		rng := rand.New(rand.NewPCG(0x12030002, 0x20261210))
		warm := newPropStore(t, false)
		now := time.Now().UTC().Truncate(time.Second)

		tree := []GroupNode{
			{Name: "Prod", Children: []GroupNode{{Name: "SG"}, {Name: "JP"}}},
			{Name: "Dev", Children: []GroupNode{{Name: "US"}}},
		}
		rules := []AlertRule{
			{ID: "r-all", Name: "All", Enabled: true, Metric: "cpu", Op: alertOpGT, Threshold: 50, Scope: AlertScope{Mode: alertScopeAll}},
			{ID: "r-grp", Name: "Prod", Enabled: true, Metric: "cpu", Op: alertOpGT, Threshold: 50, Scope: AlertScope{Mode: alertScopeInclude, Groups: []string{"Prod:SG"}}},
			{ID: "r-nodes", Name: "Nodes", Enabled: true, Metric: "memory", Op: alertOpGT, Threshold: 60, Scope: AlertScope{Mode: alertScopeInclude, Nodes: []string{"sn-0", "sn-2", "sn-4"}}},
			{ID: "r-excl", Name: "Excl", Enabled: true, Metric: "cpu", Op: alertOpGT, Threshold: 50, Scope: AlertScope{Mode: alertScopeAll, Exclude: []string{"sn-1", "sn-3"}}},
		}
		if _, err := warm.UpdateSettings(SettingsUpdate{GroupTree: &tree, AlertRules: &rules}); err != nil {
			t.Fatalf("UpdateSettings: %v", err)
		}

		allGroups := [][]string{{"Prod:SG"}, {"Prod:JP"}, {"Dev:US"}, nil}
		for i := range 8 {
			nid := fmt.Sprintf("sn-%d", i)
			warm.mu.Lock()
			warm.nodes[nid] = NodeState{
				Stats: metrics.NodeStats{
					NodeID: nid, NodeName: nid,
					CPU:    metrics.CPUInfo{UsagePercent: float64(20 + rng.IntN(80))},
					Memory: metrics.MemInfo{UsedPercent: float64(20 + rng.IntN(80))},
				},
				LastSeen: now, FirstSeen: now,
			}
			warm.profiles[nid] = &NodeProfile{
				ServerID:     fmt.Sprintf("srv-%d", i),
				AlertEnabled: boolPointer(rng.IntN(4) != 0),
				Groups:       slices.Clone(allGroups[rng.IntN(len(allGroups))]),
			}
			warm.mu.Unlock()
		}

		// Warm up the cache, then perform randomized profile/settings mutations and verify exact parity with a cold clone.
		_ = warm.CollectRuleEvents(now, RuleEvalCadence{})
		for step := 1; step <= 10; step++ {
			tNow := now.Add(time.Duration(step) * time.Second)
			nid := fmt.Sprintf("sn-%d", rng.IntN(8))
			newGrp := slices.Clone(allGroups[rng.IntN(len(allGroups))])
			en := rng.IntN(3) != 0
			if _, _, err := warm.UpdateProfile(nid, NodeProfileUpdate{Groups: &newGrp, AlertEnabled: &en}); err != nil {
				t.Fatalf("step %d UpdateProfile: %v", step, err)
			}
			warm.mu.Lock()
			for id, st := range warm.nodes {
				st.LastSeen = tNow
				st.Stats.CPU.UsagePercent = float64(20 + rng.IntN(80))
				st.Stats.Memory.UsedPercent = float64(20 + rng.IntN(80))
				warm.nodes[id] = st
			}
			// Clear alertStates & ruleSamples on both warm and cold before comparing single-tick evaluation.
			warm.alertStates = make(map[string]RuleAlertState)
			warm.ruleSamples = make(map[ruleSampleKey][]ruleSample)
			// Build cold store with identical state and empty ruleEvalCache.
			cold := newPropStore(t, false)
			cold.settings = warm.settings
			for id, st := range warm.nodes {
				cold.nodes[id] = st
			}
			for id, p := range warm.profiles {
				cp := *p
				cp.Groups = slices.Clone(p.Groups)
				cp.Tags = slices.Clone(p.Tags)
				if p.AlertEnabled != nil {
					cp.AlertEnabled = boolPointer(*p.AlertEnabled)
				}
				cold.profiles[id] = &cp
			}
			warm.mu.Unlock()

			gotWarm := warm.CollectRuleEvents(tNow, RuleEvalCadence{})
			gotCold := cold.CollectRuleEvents(tNow, RuleEvalCadence{})

			sig := func(bs []RuleNoticeBatch) []string {
				var out []string
				for _, b := range bs {
					for _, ev := range b.Events {
						out = append(out, fmt.Sprintf("%s|%s|%s", b.Rule.ID, b.Kind, ev.NodeID))
					}
				}
				slices.Sort(out)
				return out
			}
			if !reflect.DeepEqual(sig(gotWarm), sig(gotCold)) {
				t.Fatalf("step %d warm cache vs cold store mismatch:\nwarm=%v\ncold=%v", step, sig(gotWarm), sig(gotCold))
			}
		}
	})
}

// ---------------------------------------------------------------------------
// 13. I3.4 / I3.3: Group tree normalization & scNatCmp strict weak ordering
// ---------------------------------------------------------------------------

func TestPropGroupTreeNormalizationAndNatCmp(t *testing.T) {
	t.Run("group_tree_reserved_separators_and_idempotence", func(t *testing.T) {
		// Case-insensitive reserved names MUST always be rejected.
		for _, res := range []string{"ALL", "all", "All", "  aLl  ", "C&R", "c&r", "C&r", "全部", " 全部 "} {
			if !isReservedGroupName(res) {
				t.Fatalf("isReservedGroupName(%q) = false, want true", res)
			}
			if got := normalizeGroupName(res); got != "" {
				t.Fatalf("normalizeGroupName(%q) = %q, want empty", res, got)
			}
			if g, tag := parseGroupSelection(res); g != "" || tag != "" {
				t.Fatalf("parseGroupSelection(%q) = (%q,%q), want empty", res, g, tag)
			}
			if g, tag := parseGroupSelection("Prod:" + res); g != "" || tag != "" {
				t.Fatalf("parseGroupSelection(Prod:%q) = (%q,%q), want empty", res, g, tag)
			}
		}

		// Separator injection in selections or child tags MUST be rejected.
		badSelections := []string{"Prod/tag:sub", "Prod:tag/sub", "a:b:c", "a/b/c", ":tag", "/tag"}
		for _, bad := range badSelections {
			if g, tag := parseGroupSelection(bad); g != "" || tag != "" {
				t.Fatalf("parseGroupSelection(%q) = (%q,%q), want rejected", bad, g, tag)
			}
		}

		// Randomized GroupTree normalization invariants:
		// no duplicate roots, no duplicate tags per root, no reserved names, no ':' or '/' anywhere, idempotent.
		rng := rand.New(rand.NewPCG(0x13040001, 0x20261210))
		vocab := []string{"Prod", "Edge", "DB", "all", "ALL", "c&r", "全部", "us:east", "eu/west", "  SG  ", "JP", "", "  "}
		for iter := range 200 {
			n := rng.IntN(8)
			raw := make([]GroupNode, n)
			for i := range raw {
				m := rng.IntN(5)
				ch := make([]GroupNode, m)
				for j := range ch {
					ch[j] = GroupNode{Name: vocab[rng.IntN(len(vocab))]}
				}
				raw[i] = GroupNode{Name: vocab[rng.IntN(len(vocab))], Children: ch}
			}
			norm1 := normalizeGroupTree(raw)
			norm2 := normalizeGroupTree(norm1)
			if !reflect.DeepEqual(norm1, norm2) {
				t.Fatalf("iter %d normalizeGroupTree not idempotent", iter)
			}
			seenRoot := map[string]struct{}{}
			for _, root := range norm1 {
				if root.Name == "" || isReservedGroupName(root.Name) || strings.ContainsAny(root.Name, ":/") {
					t.Fatalf("iter %d invalid root name %q", iter, root.Name)
				}
				if _, dup := seenRoot[root.Name]; dup {
					t.Fatalf("iter %d duplicate root %q", iter, root.Name)
				}
				seenRoot[root.Name] = struct{}{}
				seenTag := map[string]struct{}{}
				for _, child := range root.Children {
					if child.Name == "" || isReservedGroupName(child.Name) || strings.ContainsAny(child.Name, ":/") {
						t.Fatalf("iter %d invalid child tag %q under %q", iter, child.Name, root.Name)
					}
					if _, dup := seenTag[child.Name]; dup {
						t.Fatalf("iter %d duplicate child tag %q under %q", iter, child.Name, root.Name)
					}
					seenTag[child.Name] = struct{}{}
				}
			}

			// buildGroupTree must handle colon & slash identically and merge duplicate roots without dropping tags.
			flatSels := []string{"Prod:a", "Prod:b", "Prod/c", "Edge:hk", "all:x", "Prod/bad:mix"}
			built := buildGroupTree(flatSels)
			if len(built) != 2 || built[0].Name != "Prod" || len(built[0].Children) != 3 {
				t.Fatalf("iter %d buildGroupTree merged unexpectedly: %+v", iter, built)
			}
		}
	})

	t.Run("scNatCmp_strict_weak_ordering", func(t *testing.T) {
		rng := rand.New(rand.NewPCG(0x13030001, 0x20261210))
		tokens := []string{"", "node", "Node", "NODE", "-", "_", ".", " ", "0", "00", "01", "1", "2", "10", "99", "00012345678901234567890", "123456789012345678901", "a", "Z", "服务器"}
		mkStr := func() string {
			k := 1 + rng.IntN(4)
			var b strings.Builder
			for range k {
				b.WriteString(tokens[rng.IntN(len(tokens))])
			}
			return b.String()
		}
		sign := func(v int) int {
			switch {
			case v < 0:
				return -1
			case v > 0:
				return 1
			default:
				return 0
			}
		}
		for range 5000 {
			a, b, c := scNatKey(mkStr()), scNatKey(mkStr()), scNatKey(mkStr())
			// Irreflexivity / reflexivity of equivalence.
			if scNatCmp(a, a) != 0 || scNatCmp(b, b) != 0 || scNatCmp(c, c) != 0 {
				t.Fatalf("scNatCmp failed reflexivity")
			}
			ab, ba := sign(scNatCmp(a, b)), sign(scNatCmp(b, a))
			bc, cb := sign(scNatCmp(b, c)), sign(scNatCmp(c, b))
			ac, ca := sign(scNatCmp(a, c)), sign(scNatCmp(c, a))
			// Antisymmetry.
			if ab != -ba || bc != -cb || ac != -ca {
				t.Fatalf("scNatCmp failed antisymmetry: ab=%d ba=%d bc=%d cb=%d ac=%d ca=%d", ab, ba, bc, cb, ac, ca)
			}
			// Transitivity of <= and <.
			if ab <= 0 && bc <= 0 {
				if ac > 0 || ((ab < 0 || bc < 0) && ac >= 0) {
					t.Fatalf("scNatCmp failed transitivity: ab=%d bc=%d ac=%d", ab, bc, ac)
				}
			}
		}
	})
}

// ---------------------------------------------------------------------------
// 14. I3.7: Traffic quota accumulation & rollover monotonicity
// ---------------------------------------------------------------------------

func TestPropTrafficQuotaRolloverAndMonotonicity(t *testing.T) {
	store := newPropStore(t, false)
	prop := func(resetDaySeed uint8, deltaSent1, deltaRecv1, deltaSent2, deltaRecv2 uint32, rebootWrap bool) bool {
		resetDay := 1 + int(resetDaySeed)%31
		nid := fmt.Sprintf("quota-%d-%d", resetDay, deltaSent1%1000)
		p := &NodeProfile{
			TrafficLimitBytes: 10 << 30,
			TrafficLimitType:  "sum",
			TrafficResetDay:   resetDay,
		}
		t0 := time.Date(2026, time.April, 15, 12, 0, 0, 0, time.Local)
		s1, r1 := uint64(deltaSent1)+100, uint64(deltaRecv1)+100
		s2, r2 := s1+uint64(deltaSent2), r1+uint64(deltaRecv2)

		store.mu.Lock()
		defer store.mu.Unlock()
		// Sample 1: initialize counter.
		store.applyTrafficCounterLocked(nid, p, metrics.NodeStats{
			UptimeSec: 1000, Network: metrics.NetworkIO{BytesSent: s1, BytesRecv: r1},
		}, 0, t0)
		if p.TrafficCounter == nil || p.TrafficCounter.AccSent != 0 || p.TrafficCounter.AccRecv != 0 {
			return false
		}

		// Sample 2: monotonic increase within same cycle.
		store.applyTrafficCounterLocked(nid, p, metrics.NodeStats{
			UptimeSec: 1060, Network: metrics.NetworkIO{BytesSent: s2, BytesRecv: r2},
		}, 1000, t0.Add(time.Minute))
		if p.TrafficCounter.AccSent != uint64(deltaSent2) || p.TrafficCounter.AccRecv != uint64(deltaRecv2) {
			return false
		}

		// Sample 3: counter decrease (either reboot or wrap/reset without reboot) -> never panics/underflows, non-negative delta.
		prevAccS, prevAccR := p.TrafficCounter.AccSent, p.TrafficCounter.AccRecv
		lowS, lowR := s2/2, r2/2
		uptime3 := uint64(1120)
		if rebootWrap {
			uptime3 = 30 // < prevUptimeSec (1060)
		}
		store.applyTrafficCounterLocked(nid, p, metrics.NodeStats{
			UptimeSec: uptime3, Network: metrics.NetworkIO{BytesSent: lowS, BytesRecv: lowR},
		}, 1060, t0.Add(2*time.Minute))
		if p.TrafficCounter.AccSent < prevAccS || p.TrafficCounter.AccRecv < prevAccR {
			return false
		}
		if rebootWrap && lowS < s2 && p.TrafficCounter.AccSent != prevAccS+lowS {
			return false
		}

		// Sample 4 (I3.7 counterexample): (0, 0) sample arrives AFTER billing cycle rollover (40 days later)!
		// MUST still advance CycleStart and reset AccSent/AccRecv to 0!
		tRollover := t0.AddDate(0, 1, 20)
		wantStart := trafficCycleStartFor(tRollover, resetDay).Unix()
		changed, cycleReset := store.applyTrafficCounterLocked(nid, p, metrics.NodeStats{
			UptimeSec: 2000, Network: metrics.NetworkIO{BytesSent: 0, BytesRecv: 0},
		}, uptime3, tRollover)
		if !changed || !cycleReset || p.TrafficCounter.CycleStart != wantStart || p.TrafficCounter.AccSent != 0 || p.TrafficCounter.AccRecv != 0 {
			return false
		}
		return true
	}

	if err := quick.Check(prop, &quick.Config{MaxCount: 400}); err != nil {
		t.Fatalf("traffic quota rollover & monotonicity property failed: %v", err)
	}
}
