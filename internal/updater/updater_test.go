package updater

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	dockertypes "github.com/docker/docker/api/types"
	"github.com/docker/docker/api/types/container"
	"github.com/docker/docker/api/types/network"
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
