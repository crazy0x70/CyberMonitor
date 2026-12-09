package updater

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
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

func TestLookupChecksumPlainAndBinaryStarPrefix(t *testing.T) {
	sums := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  cyber-monitor-agent-linux-amd64\n" +
		"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb *cyber-monitor-agent-freebsd-amd64\n"

	got, err := lookupChecksum(sums, "cyber-monitor-agent-linux-amd64")
	if err != nil || got != "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" {
		t.Fatalf("plain checksum lookup failed: got=%q err=%v", got, err)
	}

	gotStar, err := lookupChecksum(sums, "cyber-monitor-agent-freebsd-amd64")
	if err != nil || gotStar != "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" {
		t.Fatalf("star-prefixed checksum lookup failed: got=%q err=%v", gotStar, err)
	}

	if _, err := lookupChecksum(sums, "missing-asset"); err == nil {
		t.Fatalf("expected error for missing asset")
	}
}

func TestRememberReplacedExecutablePath(t *testing.T) {
	orig := rememberedReplacedExecutablePath()
	defer rememberReplacedExecutablePath(orig)

	rememberReplacedExecutablePath("  /usr/local/bin/cyber-monitor-agent  ")
	if got := rememberedReplacedExecutablePath(); got != "/usr/local/bin/cyber-monitor-agent" {
		t.Fatalf("expected trimmed path, got %q", got)
	}
}

func TestRestoreExecutableBackup(t *testing.T) {
	orig := rememberedReplacedExecutablePath()
	defer rememberReplacedExecutablePath(orig)

	dir := t.TempDir()
	target := filepath.Join(dir, "cyber-monitor-agent")
	next := filepath.Join(dir, "cyber-monitor-agent.next")
	if err := os.WriteFile(target, []byte("old-binary"), 0o755); err != nil {
		t.Fatalf("write target: %v", err)
	}
	if err := os.WriteFile(next, []byte("new-binary"), 0o755); err != nil {
		t.Fatalf("write next: %v", err)
	}
	if err := replaceExecutable(target, next); err != nil {
		t.Fatalf("replaceExecutable: %v", err)
	}
	rememberReplacedExecutablePath(target)

	if err := RestoreExecutableBackup(); err != nil {
		t.Fatalf("RestoreExecutableBackup: %v", err)
	}
	data, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("read restored target: %v", err)
	}
	if string(data) != "old-binary" {
		t.Fatalf("expected restored content %q, got %q", "old-binary", string(data))
	}
	if _, err := os.Stat(target + ".backup"); !os.IsNotExist(err) {
		t.Fatalf("expected backup file moved back to target, stat err=%v", err)
	}
	if err := RestoreExecutableBackup(); err == nil {
		t.Fatalf("expected error on second RestoreExecutableBackup after path cleared")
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

func TestBuildDockerUpdateHelperSpecSetsRootRuntimeUser(t *testing.T) {
	u := &DockerManagedUpdater{
		containerID:      "abcdef123456",
		containerName:    "cm-agent",
		helperImage:      "ghcr.io/crazy0x70/cyber-monitor-agent:v1.0.0",
		helperEntrypoint: []string{"/app/docker-entrypoint.sh"},
		socketSource:     "/var/run/docker.sock",
	}
	_, cfg, _ := u.buildDockerUpdateHelperSpec("ghcr.io/crazy0x70/cyber-monitor-agent:v1.0.1", "node-1", time.Unix(1700000000, 0))
	if cfg.User != "0" {
		t.Fatalf("expected helper User=0, got %q", cfg.User)
	}
	if cfg.Image != "ghcr.io/crazy0x70/cyber-monitor-agent:v1.0.1" {
		t.Fatalf("expected helper Image to use targetImage so old image is unlocked, got %q", cfg.Image)
	}
	if !slices.Contains(cfg.Env, "CM_RUNTIME_USER=root") {
		t.Fatalf("expected helper Env to contain CM_RUNTIME_USER=root, got %v", cfg.Env)
	}
}

func TestLookupChecksumValidationAndPrefixHandling(t *testing.T) {
	sums := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA  ./cyber-monitor-agent-linux-amd64\n" +
		"not-a-valid-sha256  cyber-monitor-agent-bad\n"
	got, err := lookupChecksum(sums, "cyber-monitor-agent-linux-amd64")
	if err != nil || got != "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" {
		t.Fatalf("expected normalized lowercase sha256 for ./ prefixed asset, got=%q err=%v", got, err)
	}
	if _, err := lookupChecksum(sums, "cyber-monitor-agent-bad"); err == nil {
		t.Fatalf("expected invalid non-hex checksum rejected")
	}
	conflict := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  asset-a\n" +
		"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb  asset-a\n"
	if _, err := lookupChecksum(conflict, "asset-a"); err == nil {
		t.Fatalf("expected conflicting duplicate checksum entries rejected")
	}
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

type fakeRollbackClient struct {
	ops       []string
	removeErr error
}

func (f *fakeRollbackClient) ContainerRemove(_ context.Context, id string, _ container.RemoveOptions) error {
	f.ops = append(f.ops, "remove:"+id)
	return f.removeErr
}

func (f *fakeRollbackClient) ContainerRename(_ context.Context, id, name string) error {
	f.ops = append(f.ops, "rename:"+id+"->"+name)
	return nil
}

func (f *fakeRollbackClient) ContainerStart(_ context.Context, id string, _ container.StartOptions) error {
	f.ops = append(f.ops, "start:"+id)
	return nil
}

func (f *fakeRollbackClient) NetworkDisconnect(_ context.Context, netName, id string, _ bool) error {
	f.ops = append(f.ops, "disconnect:"+netName+":"+id)
	return nil
}

func TestRollbackCreatedContainerIgnoresNotFoundAndRenamesBeforeStart(t *testing.T) {
	cli := &fakeRollbackClient{removeErr: errdefs.NotFound(errors.New("no such container"))}
	err := rollbackCreatedContainer(context.Background(), cli, "new-id", "old-id", "cm-server", true, true, []string{"extra-net"})
	if err != nil {
		t.Fatalf("expected NotFound on created container removal ignored, got %v", err)
	}
	want := []string{"disconnect:extra-net:new-id", "remove:new-id", "rename:old-id->cm-server", "start:old-id"}
	if !slices.Equal(cli.ops, want) {
		t.Fatalf("unexpected rollback op order: got %v, want %v", cli.ops, want)
	}
}

func TestBuildReplacementNetworkingStripsStaleShortIDAlias(t *testing.T) {
	inspect := dockertypes.ContainerJSON{
		ContainerJSONBase: &dockertypes.ContainerJSONBase{
			ID:         "abcdef1234567890abcdef1234567890",
			HostConfig: &container.HostConfig{NetworkMode: "app-net"},
		},
		NetworkSettings: &dockertypes.NetworkSettings{
			Networks: map[string]*network.EndpointSettings{
				"app-net": {
					Aliases: []string{"cyber-monitor", "abcdef123456"},
				},
			},
		},
	}
	netCfg, _ := buildReplacementNetworking(inspect)
	if netCfg == nil || netCfg.EndpointsConfig["app-net"] == nil {
		t.Fatalf("expected app-net endpoint config")
	}
	gotAliases := netCfg.EndpointsConfig["app-net"].Aliases
	if !slices.Equal(gotAliases, []string{"cyber-monitor"}) {
		t.Fatalf("expected stale short container ID stripped from aliases, got %v", gotAliases)
	}
}

func TestResolveRuntimeVersionAndCommitPrecedence(t *testing.T) {
	if got := ResolveRuntimeVersion("v1.2.3", "v1.0.0"); got != "v1.2.3" {
		t.Fatalf("expected compiled-in version to beat stale CM_VERSION, got %q", got)
	}
	if got := ResolveRuntimeVersion("dev", "v1.0.0"); got != "v1.0.0" {
		t.Fatalf("expected dev build to fall back to CM_VERSION, got %q", got)
	}
	if got := ResolveRuntimeVersion("dev", ""); got != "dev" {
		t.Fatalf("expected dev default when CM_VERSION empty, got %q", got)
	}
	if got := ResolveRuntimeVersion("", "v1.0.0"); got != "v1.0.0" {
		t.Fatalf("expected empty compiled version to fall back to CM_VERSION, got %q", got)
	}
	if got := ResolveRuntimeCommit("abc1234", "old9999"); got != "abc1234" {
		t.Fatalf("expected compiled-in commit to beat stale CM_COMMIT, got %q", got)
	}
	if got := ResolveRuntimeCommit("none", "def5678"); got != "def5678" {
		t.Fatalf("expected none commit to fall back to CM_COMMIT, got %q", got)
	}
	if got := ResolveRuntimeCommit("none", ""); got != "none" {
		t.Fatalf("expected none default when CM_COMMIT empty, got %q", got)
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

type fakeTargetImageClient struct {
	images    map[string]image.InspectResponse
	pullCalls []string
	onPull    func(ref string)
}

func (f *fakeTargetImageClient) ImageInspect(_ context.Context, imageID string, _ ...client.ImageInspectOption) (image.InspectResponse, error) {
	if resp, ok := f.images[imageID]; ok {
		return resp, nil
	}
	return image.InspectResponse{}, errdefs.NotFound(errors.New("not found"))
}

func (f *fakeTargetImageClient) ImagePull(_ context.Context, refStr string, _ image.PullOptions) (io.ReadCloser, error) {
	f.pullCalls = append(f.pullCalls, refStr)
	if f.onPull != nil {
		f.onPull(refStr)
	}
	return io.NopCloser(strings.NewReader(`{"status":"Pull complete"}` + "\n")), nil
}

func TestEnsureDockerTargetImageReadyPullPolicy(t *testing.T) {
	const (
		imgV1     = "ghcr.io/crazy0x70/cyber-monitor-server:v1.1.0"
		imgLatest = "ghcr.io/crazy0x70/cyber-monitor-server:latest"
		idV1      = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
		idLatest  = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
	)

	// Cached immutable version tag skips pull.
	cli := &fakeTargetImageClient{
		images: map[string]image.InspectResponse{
			imgV1: {ID: idV1},
		},
	}
	gotID, err := ensureDockerTargetImageReady(context.Background(), cli, imgV1)
	if err != nil || gotID != idV1 || len(cli.pullCalls) != 0 {
		t.Fatalf("expected cached version tag without pull, got id=%q pulls=%v err=%v", gotID, cli.pullCalls, err)
	}

	// Missing version tag pulls first.
	cliMissing := &fakeTargetImageClient{images: map[string]image.InspectResponse{}}
	cliMissing.onPull = func(ref string) {
		cliMissing.images[ref] = image.InspectResponse{ID: idV1}
	}
	gotID, err = ensureDockerTargetImageReady(context.Background(), cliMissing, imgV1)
	if err != nil || gotID != idV1 || len(cliMissing.pullCalls) != 1 {
		t.Fatalf("expected missing version tag to pull once, got id=%q pulls=%v err=%v", gotID, cliMissing.pullCalls, err)
	}

	// Mutable :latest tag always pulls.
	cliLatest := &fakeTargetImageClient{
		images: map[string]image.InspectResponse{
			imgLatest: {ID: idV1},
		},
	}
	cliLatest.onPull = func(ref string) {
		cliLatest.images[ref] = image.InspectResponse{ID: idLatest}
	}
	gotID, err = ensureDockerTargetImageReady(context.Background(), cliLatest, imgLatest)
	if err != nil || gotID != idLatest || len(cliLatest.pullCalls) != 1 {
		t.Fatalf("expected mutable :latest tag to pull, got id=%q pulls=%v err=%v", gotID, cliLatest.pullCalls, err)
	}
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
