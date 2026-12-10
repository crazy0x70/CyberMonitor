//go:build linux

package metrics

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCollectConnectionCountsPrefersPID1AndFallsBack(t *testing.T) {
	hostRoot := t.TempDir()
	pid1Net := filepath.Join(hostRoot, "proc", "1", "net")
	fallbackNet := filepath.Join(hostRoot, "proc", "net")
	if err := os.MkdirAll(pid1Net, 0o755); err != nil || os.MkdirAll(fallbackNet, 0o755) != nil {
		t.Fatalf("mkdir fake proc net dirs failed: %v", err)
	}
	hdr := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
	pid1TCP := hdr +
		"   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1001 1 0 100 0 0 10 0\n" +
		"   1: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1002 1 0 100 0 0 10 0\n" +
		"   2: 0100007F:0050 0100007F:C350 01 00000000:00000000 00:00000000 00000000     0        0 1003 1 0 100 0 0 10 0\n"
	fallbackUDP := hdr +
		"   0: 00000000:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 2001 2 0 0\n"
	if err := os.WriteFile(filepath.Join(pid1Net, "tcp"), []byte(pid1TCP), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fallbackNet, "udp"), []byte(fallbackUDP), 0o644); err != nil {
		t.Fatal(err)
	}

	// pid1TCP has 2 unique entries (rows 0 & 1 share local/rem/st), udp falls back to /proc/net/udp (1 entry).
	tcp, udp, ok := readConnectionCounts(hostRoot)
	if !ok || tcp != 2 || udp != 1 {
		t.Fatalf("expected (2, 1, true), got (%d, %d, %v)", tcp, udp, ok)
	}
}
