package updater

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	dockertypes "github.com/docker/docker/api/types"
	"github.com/docker/docker/api/types/container"
	"github.com/docker/docker/api/types/image"
	"github.com/docker/docker/api/types/network"
	"github.com/docker/docker/client"
	"github.com/docker/docker/errdefs"
)

func TestApplyReleaseAssetChecksumsAndRollbackBehavioral(t *testing.T) {
	origResolve := resolveExecutablePathFn
	origTarget, origBackup := rememberedReplacedExecutablePath(), rememberedBackupExecutablePath()
	defer func() {
		resolveExecutablePathFn = origResolve
		rememberReplacedExecutable(origTarget, origBackup)
	}()

	const (
		dlURL = "https://github.com/crazy0x70/CyberMonitor/releases/download/v0.9.8/cyber-monitor-agent-linux-amd64"
		csURL = "https://github.com/crazy0x70/CyberMonitor/releases/download/v0.9.8/SHA256SUMS"
	)
	t.Setenv("CM_DEPLOY_MODE", string(DeployModeBinary))

	payload := []byte("new-agent-binary-v0.9.8")
	sumBytes := sha256.Sum256(payload)
	hexSum := hex.EncodeToString(sumBytes[:])

	newClient := func(sumsBody string) *Client {
		c := NewClient(DefaultRepo, KindAgent, "0.9.7")
		c.GOOS, c.GOARCH, c.Mirror = "linux", "amd64", "github"
		c.HTTPClient = &http.Client{
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				body := string(payload)
				if strings.HasSuffix(req.URL.Path, "/SHA256SUMS") {
					body = sumsBody
				}
				return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
			}),
		}
		return c
	}

	// Valid checksum line formats (plain, GNU binary '*' prefix, uppercase './' prefix) apply cleanly and support one-shot rollback.
	for _, tc := range []struct {
		name string
		sums string
	}{
		{"plain", hexSum + "  cyber-monitor-agent-linux-amd64\n"},
		{"binary-star", hexSum + " *cyber-monitor-agent-linux-amd64\n"},
		{"upper-dot-slash", strings.ToUpper(hexSum) + "  ./cyber-monitor-agent-linux-amd64\n"},
	} {
		t.Run("apply-and-rollback/"+tc.name, func(t *testing.T) {
			exe := filepath.Join(t.TempDir(), "cyber-monitor-agent")
			if err := os.WriteFile(exe, []byte("old-binary"), 0o755); err != nil {
				t.Fatal(err)
			}
			resolveExecutablePathFn = func() (string, error) { return exe, nil }
			if err := newClient(tc.sums).ApplyReleaseAsset(context.Background(), "0.9.8", dlURL, csURL); err != nil {
				t.Fatalf("ApplyReleaseAsset failed: %v", err)
			}
			if got, err := os.ReadFile(exe); err != nil || string(got) != string(payload) {
				t.Fatalf("expected replaced binary, got %q err=%v", got, err)
			}
			if err := RestoreExecutableBackup(); err != nil {
				t.Fatalf("RestoreExecutableBackup failed: %v", err)
			}
			if got, err := os.ReadFile(exe); err != nil || string(got) != "old-binary" {
				t.Fatalf("expected restored old-binary, got %q err=%v", got, err)
			}
			if _, err := os.Stat(exe + ".backup"); !os.IsNotExist(err) {
				t.Fatalf("expected backup removed after restore, stat err=%v", err)
			}
			if err := RestoreExecutableBackup(); err == nil {
				t.Fatalf("expected second RestoreExecutableBackup to fail once state cleared")
			}
		})
	}

	// Malformed, missing, conflicting, or mismatched checksums must fail without mutating the running executable.
	badCases := []struct {
		name string
		sums string
	}{
		{"missing-asset", hexSum + "  other-asset\n"},
		{"invalid-hex", "not-a-valid-sha256  cyber-monitor-agent-linux-amd64\n"},
		{"conflicting-duplicate", hexSum + "  cyber-monitor-agent-linux-amd64\n" + strings.Repeat("b", 64) + "  cyber-monitor-agent-linux-amd64\n"},
		{"digest-mismatch", strings.Repeat("a", 64) + "  cyber-monitor-agent-linux-amd64\n"},
	}
	for _, tc := range badCases {
		t.Run("reject/"+tc.name, func(t *testing.T) {
			exe := filepath.Join(t.TempDir(), "cyber-monitor-agent")
			if err := os.WriteFile(exe, []byte("untouched-binary"), 0o755); err != nil {
				t.Fatal(err)
			}
			resolveExecutablePathFn = func() (string, error) { return exe, nil }
			if err := newClient(tc.sums).ApplyReleaseAsset(context.Background(), "0.9.8", dlURL, csURL); err == nil {
				t.Fatalf("expected ApplyReleaseAsset to reject %s", tc.name)
			}
			if got, err := os.ReadFile(exe); err != nil || string(got) != "untouched-binary" {
				t.Fatalf("executable mutated on rejected checksum %s: got %q err=%v", tc.name, got, err)
			}
		})
	}
}

func TestWindowsExecutableRenameAsideRollbackAndStopHook(t *testing.T) {
	origTarget, origBackup := rememberedReplacedExecutablePath(), rememberedBackupExecutablePath()
	defer rememberReplacedExecutable(origTarget, origBackup)

	dir := t.TempDir()
	target := filepath.Join(dir, "cyber-monitor-agent.exe")
	next := filepath.Join(dir, "cyber-monitor-agent.next.exe")
	if err := os.WriteFile(target, []byte("old-win-bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(next, []byte("new-win-bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	backup, err := replaceExecutableForOS("windows", target, next)
	if err != nil {
		t.Fatalf("replaceExecutableForOS(windows): %v", err)
	}
	if backup != target+".backup" {
		t.Fatalf("expected backup %q, got %q", target+".backup", backup)
	}
	if got, err := os.ReadFile(target); err != nil || string(got) != "new-win-bin" {
		t.Fatalf("expected new binary at target, got %q err=%v", got, err)
	}
	if got, err := os.ReadFile(backup); err != nil || string(got) != "old-win-bin" {
		t.Fatalf("expected old binary moved to backup, got %q err=%v", got, err)
	}
	rememberReplacedExecutable(target, backup)
	if err := restoreExecutableBackupForOS("windows"); err != nil {
		t.Fatalf("restoreExecutableBackupForOS(windows): %v", err)
	}
	if got, err := os.ReadFile(target); err != nil || string(got) != "old-win-bin" {
		t.Fatalf("expected restored old binary at target, got %q err=%v", got, err)
	}

	// Failure to move missing nextPath must roll target back immediately.
	if _, err := replaceExecutableForOS("windows", target, filepath.Join(dir, "missing.exe")); err == nil {
		t.Fatalf("expected error replacing with missing nextPath")
	}
	if got, err := os.ReadFile(target); err != nil || string(got) != "old-win-bin" {
		t.Fatalf("expected automatic rollback of target after failed rename, got %q err=%v", got, err)
	}

	// StopHook fires cleanly.
	called := false
	SetStopHook(func() { called = true })
	defer SetStopHook(nil)
	if !triggerStopHook() || !called {
		t.Fatalf("expected triggerStopHook to invoke registered hook")
	}

	// Binary deploy mode supports self-update across platforms including Windows.
	t.Setenv("CM_DEPLOY_MODE", string(DeployModeBinary))
	if !CanSelfUpdate() || !CanAgentSelfUpdate() {
		t.Fatalf("expected binary deploy mode to support self-update")
	}
}

func TestDockerManagedLaunchAndRecreateHelperBehavioral(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix socket docker daemon behavioral test")
	}
	const (
		oldID     = "abcdef1234567890abcdef1234567890"
		newID     = "fedcba0987654321fedcba0987654321"
		oldImgID  = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
		newImgID  = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
		oldImgRef = "ghcr.io/crazy0x70/cyber-monitor-server:v1.0.0"
		newImgRef = "ghcr.io/crazy0x70/cyber-monitor-server:v1.1.0"
		latestRef = "ghcr.io/crazy0x70/cyber-monitor-server:latest"
	)

	startFakeDocker := func(t *testing.T, handler http.HandlerFunc) string {
		t.Helper()
		dir, err := os.MkdirTemp("/tmp", "cmu-*")
		if err != nil {
			t.Fatalf("MkdirTemp: %v", err)
		}
		sock := filepath.Join(dir, "d.sock")
		ln, err := net.Listen("unix", sock)
		if err != nil {
			_ = os.RemoveAll(dir)
			t.Fatalf("listen unix: %v", err)
		}
		srv := &http.Server{Handler: handler}
		go func() { _ = srv.Serve(ln) }()
		t.Cleanup(func() { _ = srv.Close(); _ = ln.Close(); _ = os.RemoveAll(dir) })
		return sock
	}

	writeJSON := func(w http.ResponseWriter, code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}

	t.Run("LaunchSelfContainerUpdate runs helper as root on target image", func(t *testing.T) {
		var createdCfg struct {
			Image string
			User  string
			Env   []string
		}
		var startedID string
		var pulled []string
		sock := startFakeDocker(t, func(w http.ResponseWriter, r *http.Request) {
			switch {
			case strings.HasSuffix(r.URL.Path, "/_ping"):
				w.Header().Set("API-Version", "1.45")
				w.WriteHeader(http.StatusOK)
			case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/images/create"):
				pulled = append(pulled, r.URL.Query().Get("fromImage"))
				_, _ = io.WriteString(w, "{\"status\":\"Pull complete\"}\n")
			case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/containers/create"):
				_ = json.NewDecoder(r.Body).Decode(&createdCfg)
				writeJSON(w, http.StatusCreated, map[string]any{"Id": "helper-id"})
			case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/containers/helper-id/start"):
				startedID = "helper-id"
				w.WriteHeader(http.StatusNoContent)
			default:
				http.NotFound(w, r)
			}
		})
		cli, err := newDockerClient(sock)
		if err != nil {
			t.Fatalf("newDockerClient: %v", err)
		}
		defer cli.Close()
		u := &DockerManagedUpdater{
			containerID:      oldID[:12],
			containerName:    "cm-agent",
			helperImage:      oldImgRef,
			helperEntrypoint: []string{"/app/docker-entrypoint.sh"},
			socketSource:     "/var/run/docker.sock",
			cli:              cli,
		}
		if err := u.LaunchSelfContainerUpdate(context.Background(), newImgRef, "node-1"); err != nil {
			t.Fatalf("LaunchSelfContainerUpdate failed: %v", err)
		}
		if len(pulled) != 1 || createdCfg.User != "0" || createdCfg.Image != newImgRef || !slices.Contains(createdCfg.Env, "CM_RUNTIME_USER=root") || startedID != "helper-id" {
			t.Fatalf("unexpected helper launch contract: pulled=%v cfg=%+v started=%q", pulled, createdCfg, startedID)
		}
	})

	runRecreate := func(t *testing.T, targetRef string, preCached, failStart bool) (ops []string, pulled []string, createdAliases []string, err error) {
		t.Helper()
		images := map[string]image.InspectResponse{}
		if preCached {
			images[targetRef] = image.InspectResponse{ID: newImgID}
		}
		sock := startFakeDocker(t, func(w http.ResponseWriter, r *http.Request) {
			p := r.URL.Path
			switch {
			case strings.HasSuffix(p, "/_ping"):
				w.Header().Set("API-Version", "1.45")
				w.WriteHeader(http.StatusOK)
			case r.Method == http.MethodGet && strings.HasSuffix(p, "/containers/"+oldID+"/json"):
				writeJSON(w, http.StatusOK, dockertypes.ContainerJSON{
					ContainerJSONBase: &dockertypes.ContainerJSONBase{
						ID: oldID, Name: "/cm-server", Image: oldImgID,
						HostConfig: &container.HostConfig{NetworkMode: "app-net"},
					},
					Config: &container.Config{Image: oldImgRef, Hostname: oldID[:12]},
					NetworkSettings: &dockertypes.NetworkSettings{
						Networks: map[string]*network.EndpointSettings{
							"app-net":   {Aliases: []string{"cyber-monitor", oldID[:12]}},
							"extra-net": {},
						},
					},
				})
			case r.Method == http.MethodGet && strings.HasSuffix(p, "/containers/"+newID+"/json"):
				writeJSON(w, http.StatusOK, dockertypes.ContainerJSON{
					ContainerJSONBase: &dockertypes.ContainerJSONBase{
						ID: newID, Name: "/cm-server", Image: newImgID,
						State: &dockertypes.ContainerState{Running: true, Health: &dockertypes.Health{Status: container.Healthy}},
					},
					Config: &container.Config{Image: targetRef},
				})
			case r.Method == http.MethodGet && strings.Contains(p, "/images/") && strings.HasSuffix(p, "/json"):
				ref, _ := url.PathUnescape(strings.TrimSuffix(strings.Split(p, "/images/")[1], "/json"))
				if resp, ok := images[ref]; ok {
					writeJSON(w, http.StatusOK, resp)
				} else {
					writeJSON(w, http.StatusNotFound, map[string]string{"message": "no such image"})
				}
			case r.Method == http.MethodPost && strings.HasSuffix(p, "/images/create"):
				ref := r.URL.Query().Get("fromImage")
				if tag := r.URL.Query().Get("tag"); tag != "" {
					ref += ":" + tag
				}
				pulled = append(pulled, ref)
				images[targetRef] = image.InspectResponse{ID: newImgID}
				_, _ = io.WriteString(w, "{\"status\":\"Pull complete\"}\n")
			case r.Method == http.MethodPost && strings.HasSuffix(p, "/containers/create"):
				var body struct {
					NetworkingConfig *network.NetworkingConfig
				}
				_ = json.NewDecoder(r.Body).Decode(&body)
				if body.NetworkingConfig != nil && body.NetworkingConfig.EndpointsConfig["app-net"] != nil {
					createdAliases = slices.Clone(body.NetworkingConfig.EndpointsConfig["app-net"].Aliases)
				}
				ops = append(ops, "create")
				writeJSON(w, http.StatusCreated, map[string]any{"Id": newID})
			case r.Method == http.MethodPost && strings.Contains(p, "/networks/") && strings.HasSuffix(p, "/connect"):
				netName := strings.TrimSuffix(strings.Split(p, "/networks/")[1], "/connect")
				ops = append(ops, "connect:"+netName)
				w.WriteHeader(http.StatusOK)
			case r.Method == http.MethodPost && strings.Contains(p, "/networks/") && strings.HasSuffix(p, "/disconnect"):
				netName := strings.TrimSuffix(strings.Split(p, "/networks/")[1], "/disconnect")
				ops = append(ops, "disconnect:"+netName)
				w.WriteHeader(http.StatusOK)
			case r.Method == http.MethodPost && strings.HasSuffix(p, "/stop"):
				ops = append(ops, "stop:"+strings.TrimSuffix(strings.Split(p, "/containers/")[1], "/stop"))
				w.WriteHeader(http.StatusNoContent)
			case r.Method == http.MethodPost && strings.HasSuffix(p, "/rename"):
				id := strings.TrimSuffix(strings.Split(p, "/containers/")[1], "/rename")
				ops = append(ops, "rename:"+id+"->"+r.URL.Query().Get("name"))
				w.WriteHeader(http.StatusNoContent)
			case r.Method == http.MethodPost && strings.HasSuffix(p, "/start"):
				id := strings.TrimSuffix(strings.Split(p, "/containers/")[1], "/start")
				ops = append(ops, "start:"+id)
				if failStart && id == newID {
					writeJSON(w, http.StatusInternalServerError, map[string]string{"message": "boom"})
					return
				}
				w.WriteHeader(http.StatusNoContent)
			case r.Method == http.MethodDelete && strings.Contains(p, "/containers/"):
				id := strings.Split(p, "/containers/")[1]
				ops = append(ops, "remove:"+id)
				if failStart && id == newID {
					writeJSON(w, http.StatusNotFound, map[string]string{"message": "no such container"})
					return
				}
				w.WriteHeader(http.StatusNoContent)
			default:
				w.WriteHeader(http.StatusOK)
			}
		})
		t.Setenv("CM_DOCKER_HELPER_SOCKET_TARGET", sock)
		t.Setenv("CM_DOCKER_HELPER_TARGET_CONTAINER", oldID)
		t.Setenv("CM_DOCKER_HELPER_TARGET_IMAGE", targetRef)
		t.Setenv("CM_DOCKER_HELPER_NODE_ID", "node-1")
		err = RunDockerRecreateHelper(context.Background())
		return ops, pulled, createdAliases, err
	}

	t.Run("recreate skips pull for cached immutable tag and strips stale short ID alias", func(t *testing.T) {
		_, pulled, aliases, err := runRecreate(t, newImgRef, true, false)
		if err != nil {
			t.Fatalf("RunDockerRecreateHelper failed: %v", err)
		}
		if len(pulled) != 0 {
			t.Fatalf("expected cached immutable tag to skip pull, got pulls=%v", pulled)
		}
		if !slices.Equal(aliases, []string{"cyber-monitor"}) {
			t.Fatalf("expected stale short ID stripped from aliases, got %v", aliases)
		}
	})

	t.Run("recreate pulls missing immutable tag and always pulls mutable latest tag", func(t *testing.T) {
		if _, pulled, _, err := runRecreate(t, newImgRef, false, false); err != nil || len(pulled) != 1 {
			t.Fatalf("expected missing immutable tag to pull once, got pulls=%v err=%v", pulled, err)
		}
		if _, pulled, _, err := runRecreate(t, latestRef, true, false); err != nil || len(pulled) != 1 {
			t.Fatalf("expected mutable :latest tag to always pull, got pulls=%v err=%v", pulled, err)
		}
	})

	t.Run("recreate failure ignores NotFound during rollback and renames old container before start", func(t *testing.T) {
		ops, _, _, err := runRecreate(t, newImgRef, true, true)
		if err == nil || !strings.Contains(err.Error(), "启动新容器失败") {
			t.Fatalf("expected start failure error without rollback error, got %v", err)
		}
		if strings.Contains(err.Error(), "回滚失败") {
			t.Fatalf("expected NotFound during created-container removal ignored, got %v", err)
		}
		wantTail := []string{"disconnect:extra-net", "remove:" + newID, "rename:" + oldID + "->cm-server", "start:" + oldID}
		if len(ops) < len(wantTail) || !slices.Equal(ops[len(ops)-len(wantTail):], wantTail) {
			t.Fatalf("unexpected rollback sequence: got ops=%v, want tail=%v", ops, wantTail)
		}
	})
}

func TestUpdaterClientNilHTTPClientFallbackEnforcesRedirectAllowlist(t *testing.T) {
	c := &Client{Repo: DefaultRepo, Kind: KindAgent}
	hc := c.httpClient()
	if hc == nil || hc.CheckRedirect == nil {
		t.Fatalf("expected non-nil httpClient with redirect policy")
	}
	badReq := &http.Request{URL: &url.URL{Scheme: "https", Host: "evil.example.com"}}
	if err := hc.CheckRedirect(badReq, []*http.Request{{}}); err == nil {
		t.Fatalf("expected untrusted redirect host rejected")
	}
	okReq := &http.Request{URL: &url.URL{Scheme: "https", Host: "objects.githubusercontent.com"}}
	if err := hc.CheckRedirect(okReq, []*http.Request{{}}); err != nil {
		t.Fatalf("expected githubusercontent redirect allowed, got %v", err)
	}
	okCnbRoot := &http.Request{URL: &url.URL{Scheme: "https", Host: "cnb.cool"}}
	if err := hc.CheckRedirect(okCnbRoot, []*http.Request{{}}); err != nil {
		t.Fatalf("expected cnb.cool redirect allowed, got %v", err)
	}
	okCnbSub := &http.Request{URL: &url.URL{Scheme: "https", Host: "assets.cnb.cool"}}
	if err := hc.CheckRedirect(okCnbSub, []*http.Request{{}}); err != nil {
		t.Fatalf("expected *.cnb.cool redirect allowed, got %v", err)
	}
	badCnbHTTP := &http.Request{URL: &url.URL{Scheme: "http", Host: "cnb.cool"}}
	if err := hc.CheckRedirect(badCnbHTTP, []*http.Request{{}}); err == nil {
		t.Fatalf("expected non-https cnb.cool redirect rejected")
	}
	badCnbPort := &http.Request{URL: &url.URL{Scheme: "https", Host: "cnb.cool:8443"}}
	if err := hc.CheckRedirect(badCnbPort, []*http.Request{{}}); err == nil {
		t.Fatalf("expected non-443 cnb.cool redirect rejected")
	}
	badCnbLookalike := &http.Request{URL: &url.URL{Scheme: "https", Host: "evilcnb.cool"}}
	if err := hc.CheckRedirect(badCnbLookalike, []*http.Request{{}}); err == nil {
		t.Fatalf("expected lookalike domain rejected")
	}
}

func TestResolveRuntimeVersionAndCommitPrecedence(t *testing.T) {
	for _, tc := range []struct {
		fn        func(string, string) string
		a, b, exp string
	}{
		{ResolveRuntimeVersion, "v1.2.3", "v1.0.0", "v1.2.3"},
		{ResolveRuntimeVersion, "dev", "v1.0.0", "v1.0.0"},
		{ResolveRuntimeVersion, "dev", "", "dev"},
		{ResolveRuntimeVersion, "", "v1.0.0", "v1.0.0"},
		{ResolveRuntimeCommit, "abc1234", "old9999", "abc1234"},
		{ResolveRuntimeCommit, "none", "def5678", "def5678"},
		{ResolveRuntimeCommit, "none", "", "none"},
	} {
		if got := tc.fn(tc.a, tc.b); got != tc.exp {
			t.Fatalf("resolve(%q, %q) = %q, want %q", tc.a, tc.b, got, tc.exp)
		}
	}
}

func TestCanInContainerSelfUpdateAndCleanupDockerBackup(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix in-container update test")
	}
	origResolve := resolveExecutablePathFn
	defer func() { resolveExecutablePathFn = origResolve }()

	writableDir := t.TempDir()
	fakeExe := filepath.Join(writableDir, "cyber-monitor")
	if err := os.WriteFile(fakeExe, []byte("binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	resolveExecutablePathFn = func() (string, error) { return fakeExe, nil }

	t.Setenv("CM_DEPLOY_MODE", string(DeployModeDocker))
	t.Setenv("CM_ENABLE_DOCKER_UPDATE", "0")

	if CanSelfUpdate() {
		t.Fatalf("expected CanSelfUpdate()=false in docker mode (server semantics unchanged)")
	}
	if !CanInContainerSelfUpdate() {
		t.Fatalf("expected CanInContainerSelfUpdate()=true for writable executable dir in docker mode")
	}
	if !CanAgentSelfUpdate() {
		t.Fatalf("expected CanAgentSelfUpdate()=true for writable docker agent")
	}
	if msg := DefaultAgentUnsupportedUpdateMessage(); msg != "" {
		t.Fatalf("expected empty unsupported message when in-container update is supported, got %q", msg)
	}

	// Server client must remain disallowed from binary self-update in Docker mode.
	serverClient := NewClient(DefaultRepo, KindServer, "v1.0.0")
	if err := serverClient.ApplyReleaseAsset(context.Background(), "v1.1.0", "", ""); err == nil || !strings.Contains(err.Error(), "当前平台暂不支持自更新") {
		t.Fatalf("expected server client rejected in docker mode, got %v", err)
	}
	// Agent client passes platform check and proceeds to argument validation.
	agentClient := NewClient(DefaultRepo, KindAgent, "v1.0.0")
	if err := agentClient.ApplyReleaseAsset(context.Background(), "v1.1.0", "", ""); err == nil || !strings.Contains(err.Error(), "缺少更新下载地址") {
		t.Fatalf("expected agent client allowed past platform gate in docker mode, got %v", err)
	}

	// CleanupDockerExecutableBackup deletes .backup in docker mode.
	backupPath := fakeExe + ".backup"
	if err := os.WriteFile(backupPath, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	CleanupDockerExecutableBackup()
	if _, err := os.Stat(backupPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected docker executable backup removed, stat err=%v", err)
	}

	// Unwritable path returns false and produces actionable guidance.
	blockingFile := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(blockingFile, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	resolveExecutablePathFn = func() (string, error) { return filepath.Join(blockingFile, "cyber-monitor"), nil }
	if CanInContainerSelfUpdate() {
		t.Fatalf("expected CanInContainerSelfUpdate()=false for unwritable executable path")
	}
	msg := DefaultAgentUnsupportedUpdateMessage()
	if !strings.Contains(msg, "/app") || !strings.Contains(msg, "CM_ENABLE_DOCKER_UPDATE=1") {
		t.Fatalf("expected actionable docker agent unsupported message, got %q", msg)
	}

	// Binary mode must NOT remove .backup via CleanupDockerExecutableBackup.
	t.Setenv("CM_DEPLOY_MODE", string(DeployModeBinary))
	resolveExecutablePathFn = func() (string, error) { return fakeExe, nil }
	if err := os.WriteFile(backupPath, []byte("keep-in-binary-mode"), 0o755); err != nil {
		t.Fatal(err)
	}
	CleanupDockerExecutableBackup()
	if _, err := os.Stat(backupPath); err != nil {
		t.Fatalf("expected binary mode not to remove .backup, stat err=%v", err)
	}
}

type fakeImageRemoveCall struct {
	target string
	opts   image.RemoveOptions
}

type fakeImageCleanupClient struct {
	inspectResp map[string]image.InspectResponse
	inspectErr  map[string]error
	removeErr   map[string]error
	removeCalls []fakeImageRemoveCall
	onRemove    func(target string)
}

func (f *fakeImageCleanupClient) ImageInspect(_ context.Context, imageID string, _ ...client.ImageInspectOption) (image.InspectResponse, error) {
	if err, ok := f.inspectErr[imageID]; ok {
		return image.InspectResponse{}, err
	}
	if resp, ok := f.inspectResp[imageID]; ok {
		return resp, nil
	}
	return image.InspectResponse{}, errdefs.NotFound(errors.New("no such image"))
}

func (f *fakeImageCleanupClient) ImageRemove(_ context.Context, imageID string, options image.RemoveOptions) ([]image.DeleteResponse, error) {
	f.removeCalls = append(f.removeCalls, fakeImageRemoveCall{target: imageID, opts: options})
	if f.onRemove != nil {
		f.onRemove(imageID)
	}
	if err, ok := f.removeErr[imageID]; ok {
		return nil, err
	}
	return nil, nil
}

func TestCleanupOldImageAfterReplacement(t *testing.T) {
	const (
		oldID    = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		targetID = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
		oldRef   = "ghcr.io/crazy0x70/cyber-monitor-server:v1.0.0"
		newRef   = "ghcr.io/crazy0x70/cyber-monitor-server:v1.1.0"
	)

	t.Run("removes old tag and lingering old image ID with Force=false PruneChildren=true", func(t *testing.T) {
		cli := &fakeImageCleanupClient{
			inspectResp: map[string]image.InspectResponse{
				oldRef: {ID: oldID, RepoTags: []string{oldRef, "ghcr.io/crazy0x70/cyber-monitor-server:v1.0"}},
				oldID:  {ID: oldID, RepoTags: []string{"ghcr.io/crazy0x70/cyber-monitor-server:v1.0"}},
			},
		}
		cleanupOldImageAfterReplacement(context.Background(), cli, oldID, oldRef, targetID, newRef)
		if len(cli.removeCalls) != 2 {
			t.Fatalf("expected 2 remove calls (tag + id), got %+v", cli.removeCalls)
		}
		if cli.removeCalls[0].target != oldRef || cli.removeCalls[0].opts.Force || !cli.removeCalls[0].opts.PruneChildren {
			t.Fatalf("unexpected first remove call: %+v", cli.removeCalls[0])
		}
		if cli.removeCalls[1].target != oldID || cli.removeCalls[1].opts.Force || !cli.removeCalls[1].opts.PruneChildren {
			t.Fatalf("unexpected second remove call: %+v", cli.removeCalls[1])
		}
	})

	t.Run("stops cleanly when removing old tag already pruned old image ID", func(t *testing.T) {
		cli := &fakeImageCleanupClient{
			inspectResp: map[string]image.InspectResponse{
				oldRef: {ID: oldID, RepoTags: []string{oldRef}},
				oldID:  {ID: oldID, RepoTags: []string{oldRef}},
			},
		}
		cli.onRemove = func(target string) {
			if target == oldRef {
				delete(cli.inspectResp, oldRef)
				delete(cli.inspectResp, oldID)
			}
		}
		cleanupOldImageAfterReplacement(context.Background(), cli, oldID, oldRef, targetID, newRef)
		if len(cli.removeCalls) != 1 || cli.removeCalls[0].target != oldRef {
			t.Fatalf("expected single remove call for %s, got %+v", oldRef, cli.removeCalls)
		}
	})

	t.Run("skips when oldImageID equals targetImageID or is empty", func(t *testing.T) {
		cli := &fakeImageCleanupClient{
			inspectResp: map[string]image.InspectResponse{
				oldRef: {ID: targetID},
				oldID:  {ID: targetID},
			},
		}
		cleanupOldImageAfterReplacement(context.Background(), cli, targetID, oldRef, targetID, newRef)
		cleanupOldImageAfterReplacement(context.Background(), cli, "", oldRef, targetID, newRef)
		if len(cli.removeCalls) != 0 {
			t.Fatalf("expected zero remove calls, got %+v", cli.removeCalls)
		}
	})

	t.Run("same mutable latest tag deletes only dangling old image ID without untagging latest", func(t *testing.T) {
		const latestRef = "ghcr.io/crazy0x70/cyber-monitor-server:latest"
		cli := &fakeImageCleanupClient{
			inspectResp: map[string]image.InspectResponse{
				latestRef: {ID: targetID, RepoTags: []string{latestRef}},
				oldID:     {ID: oldID, RepoTags: nil},
			},
		}
		cleanupOldImageAfterReplacement(context.Background(), cli, oldID, latestRef, targetID, latestRef)
		if len(cli.removeCalls) != 1 || cli.removeCalls[0].target != oldID || cli.removeCalls[0].opts.Force || !cli.removeCalls[0].opts.PruneChildren {
			t.Fatalf("expected single dangling ID removal, got %+v", cli.removeCalls)
		}
	})

	t.Run("preserves old image ID when tagged in another repository", func(t *testing.T) {
		cli := &fakeImageCleanupClient{
			inspectResp: map[string]image.InspectResponse{
				oldID: {ID: oldID, RepoTags: []string{"my-custom-repo/backup:keep"}},
			},
		}
		cleanupOldImageAfterReplacement(context.Background(), cli, oldID, newRef, targetID, newRef)
		if len(cli.removeCalls) != 0 {
			t.Fatalf("expected foreign-repo tagged image preserved, got %+v", cli.removeCalls)
		}
	})

	t.Run("handles Conflict and NotFound non-fatally", func(t *testing.T) {
		cliConflict := &fakeImageCleanupClient{
			inspectResp: map[string]image.InspectResponse{
				oldRef: {ID: oldID, RepoTags: []string{oldRef}},
				oldID:  {ID: oldID, RepoTags: []string{oldRef}},
			},
			removeErr: map[string]error{
				oldRef: errdefs.Conflict(errors.New("image is being used by running container")),
			},
		}
		cleanupOldImageAfterReplacement(context.Background(), cliConflict, oldID, oldRef, targetID, newRef)
		if len(cliConflict.removeCalls) != 1 || cliConflict.removeCalls[0].target != oldRef {
			t.Fatalf("expected conflict to stop cleanly after first attempt, got %+v", cliConflict.removeCalls)
		}

		cliNotFound := &fakeImageCleanupClient{
			inspectResp: map[string]image.InspectResponse{},
		}
		cleanupOldImageAfterReplacement(context.Background(), cliNotFound, oldID, oldRef, targetID, newRef)
		if len(cliNotFound.removeCalls) != 0 {
			t.Fatalf("expected no remove calls when image already absent, got %+v", cliNotFound.removeCalls)
		}

		// If oldImageRef races to NotFound during ImageRemove, still fall through and prune dangling oldImageID.
		cliRefRaceNotFound := &fakeImageCleanupClient{
			inspectResp: map[string]image.InspectResponse{
				oldRef: {ID: oldID, RepoTags: []string{oldRef}},
				oldID:  {ID: oldID, RepoTags: nil},
			},
			removeErr: map[string]error{
				oldRef: errdefs.NotFound(errors.New("tag already removed")),
			},
		}
		cleanupOldImageAfterReplacement(context.Background(), cliRefRaceNotFound, oldID, oldRef, targetID, newRef)
		if len(cliRefRaceNotFound.removeCalls) != 2 ||
			cliRefRaceNotFound.removeCalls[0].target != oldRef ||
			cliRefRaceNotFound.removeCalls[1].target != oldID ||
			cliRefRaceNotFound.removeCalls[1].opts.Force ||
			!cliRefRaceNotFound.removeCalls[1].opts.PruneChildren {
			t.Fatalf("expected fallthrough to prune dangling oldImageID after oldImageRef NotFound, got %+v", cliRefRaceNotFound.removeCalls)
		}
	})
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestValidateReleaseAssetURLsSupportsGitHubAndCNB(t *testing.T) {
	c := NewClient(DefaultRepo, KindAgent, "v0.9.7")
	c.GOOS, c.GOARCH = "linux", "amd64"

	ghDL := "https://github.com/crazy0x70/CyberMonitor/releases/download/v0.9.8/cyber-monitor-agent-linux-amd64"
	ghCS := "https://github.com/crazy0x70/CyberMonitor/releases/download/v0.9.8/SHA256SUMS"
	cnbDL := "https://cnb.cool/crazy0x70/CyberMonitor/-/releases/download/v0.9.8/cyber-monitor-agent-linux-amd64"
	cnbCS := "https://cnb.cool/crazy0x70/CyberMonitor/-/releases/download/v0.9.8/SHA256SUMS"

	if err := c.ValidateReleaseAssetURLs("0.9.8", ghDL, ghCS); err != nil {
		t.Fatalf("expected GitHub URLs valid, got %v", err)
	}
	if err := c.ValidateReleaseAssetURLs("0.9.8", cnbDL, cnbCS); err != nil {
		t.Fatalf("expected CNB URLs valid, got %v", err)
	}
	if err := c.ValidateReleaseAssetURLs("0.9.9", cnbDL, cnbCS); err == nil {
		t.Fatalf("expected version mismatch rejected")
	}
	if err := c.ValidateReleaseAssetURLs("0.9.8", "https://cnb.cool/other/CyberMonitor/-/releases/download/v0.9.8/cyber-monitor-agent-linux-amd64", cnbCS); err == nil {
		t.Fatalf("expected wrong repo rejected")
	}
	if err := c.ValidateReleaseAssetURLs("0.9.8", "https://cnb.cool/crazy0x70/CyberMonitor/releases/download/v0.9.8/cyber-monitor-agent-linux-amd64", cnbCS); err == nil {
		t.Fatalf("expected CNB URL missing /-/ segment rejected")
	}
	if err := c.ValidateReleaseAssetURLs("0.9.8", "://bad-url", cnbCS); err == nil {
		t.Fatalf("expected malformed URL rejected without panic")
	}
}

func TestCheckLatestMirrorFallbackAndCNBPreference(t *testing.T) {
	const cnbJSON = `{
		"tag_ref": "refs/tags/v0.9.8",
		"title": "v0.9.8",
		"published_at": "2026-12-08T10:00:00Z",
		"is_prerelease": false,
		"assets": [
			{"name": "cyber-monitor-agent-linux-amd64", "path": "/crazy0x70/CyberMonitor/-/releases/download/v0.9.8/cyber-monitor-agent-linux-amd64", "size_in_byte": 12345},
			{"name": "SHA256SUMS", "path": "/crazy0x70/CyberMonitor/-/releases/download/v0.9.8/SHA256SUMS", "size_in_byte": 512}
		]
	}`

	t.Run("auto falls back from failing GitHub to CNB within 8s deadline", func(t *testing.T) {
		var seen []string
		c := NewClient(DefaultRepo, KindAgent, "0.9.7")
		c.GOOS, c.GOARCH, c.Mirror = "linux", "amd64", "auto"
		c.HTTPClient = &http.Client{
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				seen = append(seen, req.URL.Host)
				if req.URL.Host == "api.github.com" {
					return nil, errors.New("dial tcp timeout")
				}
				if req.URL.Host == "cnb.cool" {
					if req.Header.Get("Accept") != "application/vnd.cnb.web+json" {
						t.Fatalf("unexpected Accept header for CNB: %q", req.Header.Get("Accept"))
					}
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     make(http.Header),
						Body:       io.NopCloser(strings.NewReader(cnbJSON)),
					}, nil
				}
				return nil, fmt.Errorf("unexpected host: %s", req.URL.Host)
			}),
		}
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		info, err := c.CheckLatest(ctx)
		if err != nil {
			t.Fatalf("expected CNB fallback to succeed, got %v", err)
		}
		if !slices.Equal(seen, []string{"api.github.com", "cnb.cool"}) {
			t.Fatalf("unexpected host sequence: %v", seen)
		}
		if info.LatestVersion != "0.9.8" || info.Tag != "v0.9.8" || !info.HasUpdate {
			t.Fatalf("unexpected release info: %+v", info)
		}
		if err := c.ValidateReleaseAssetURLs(info.LatestVersion, info.DownloadURL, info.ChecksumURL); err != nil {
			t.Fatalf("CNB release URLs failed validation: %v", err)
		}
	})

	t.Run("cnb mode queries CNB first without hitting GitHub", func(t *testing.T) {
		var seen []string
		c := NewClient(DefaultRepo, KindAgent, "0.9.7")
		c.GOOS, c.GOARCH, c.Mirror = "linux", "amd64", "cnb"
		c.HTTPClient = &http.Client{
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				seen = append(seen, req.URL.Host)
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     make(http.Header),
					Body:       io.NopCloser(strings.NewReader(cnbJSON)),
				}, nil
			}),
		}
		info, err := c.CheckLatest(context.Background())
		if err != nil {
			t.Fatalf("CheckLatest(cnb): %v", err)
		}
		if !slices.Equal(seen, []string{"cnb.cool"}) {
			t.Fatalf("expected only cnb.cool queried, got %v", seen)
		}
		if info.HTMLURL != "https://cnb.cool/crazy0x70/CyberMonitor/-/releases/tag/v0.9.8" {
			t.Fatalf("unexpected HTMLURL: %q", info.HTMLURL)
		}
	})
}

func TestApplyReleaseAssetFallsBackFromGitHubToCNB(t *testing.T) {
	origResolve := resolveExecutablePathFn
	origTarget, origBackup := rememberedReplacedExecutablePath(), rememberedBackupExecutablePath()
	defer func() {
		resolveExecutablePathFn = origResolve
		rememberReplacedExecutable(origTarget, origBackup)
	}()

	dir := t.TempDir()
	exePath := filepath.Join(dir, "cyber-monitor-agent")
	if err := os.WriteFile(exePath, []byte("old-agent-bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	resolveExecutablePathFn = func() (string, error) { return exePath, nil }
	t.Setenv("CM_DEPLOY_MODE", string(DeployModeBinary))

	payload := []byte("new-agent-v0.9.8-binary")
	sumBytes := sha256.Sum256(payload)
	sumLine := fmt.Sprintf("%s  cyber-monitor-agent-linux-amd64\n", hex.EncodeToString(sumBytes[:]))

	var seenHosts []string
	c := NewClient(DefaultRepo, KindAgent, "0.9.7")
	c.GOOS, c.GOARCH, c.Mirror = "linux", "amd64", "auto"
	c.HTTPClient = &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			seenHosts = append(seenHosts, req.URL.Host)
			if req.URL.Host == "github.com" {
				return nil, errors.New("connection reset by peer")
			}
			if req.URL.Host == "cnb.cool" {
				if strings.HasSuffix(req.URL.Path, "/SHA256SUMS") {
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     make(http.Header),
						Body:       io.NopCloser(strings.NewReader(sumLine)),
					}, nil
				}
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     make(http.Header),
					Body:       io.NopCloser(strings.NewReader(string(payload))),
				}, nil
			}
			return nil, fmt.Errorf("unexpected host %s", req.URL.Host)
		}),
	}

	ghDL := "https://github.com/crazy0x70/CyberMonitor/releases/download/v0.9.8/cyber-monitor-agent-linux-amd64"
	ghCS := "https://github.com/crazy0x70/CyberMonitor/releases/download/v0.9.8/SHA256SUMS"
	if err := c.ApplyReleaseAsset(context.Background(), "0.9.8", ghDL, ghCS); err != nil {
		t.Fatalf("expected CNB download fallback to succeed, got %v", err)
	}
	if !slices.Equal(seenHosts, []string{"github.com", "cnb.cool", "cnb.cool"}) {
		t.Fatalf("unexpected request sequence: %v", seenHosts)
	}
	got, err := os.ReadFile(exePath)
	if err != nil || string(got) != string(payload) {
		t.Fatalf("expected replaced binary %q, got %q err=%v", payload, got, err)
	}
}
