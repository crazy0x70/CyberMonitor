package updater

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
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
