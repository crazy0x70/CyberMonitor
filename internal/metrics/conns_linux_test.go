//go:build linux

package metrics

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReadProcNetConnectionCountsPrefersPID1AndFallsBack(t *testing.T) {
	root := t.TempDir()
	pid1Net := filepath.Join(root, "1", "net")
	fallbackNet := filepath.Join(root, "net")
	if err := os.MkdirAll(pid1Net, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(fallbackNet, 0o755); err != nil {
		t.Fatal(err)
	}

	tcpHeader := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
	pid1TCP := tcpHeader +
		"   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1001 1 0 100 0 0 10 0\n" +
		"   1: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1002 1 0 100 0 0 10 0\n" +
		"   2: 0100007F:0050 0100007F:C350 01 00000000:00000000 00:00000000 00000000     0        0 1003 1 0 100 0 0 10 0\n"
	fallbackUDP := tcpHeader +
		"   0: 00000000:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 2001 2 0 0\n"

	if err := os.WriteFile(filepath.Join(pid1Net, "tcp"), []byte(pid1TCP), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fallbackNet, "udp"), []byte(fallbackUDP), 0o644); err != nil {
		t.Fatal(err)
	}

	tcp, udp := readProcNetConnectionCounts(root)
	// pid1TCP has 2 unique entries (row 0 and row 1 share local/rem/st), udp falls back to fallbackNet/udp (1 entry).
	if tcp != 2 || udp != 1 {
		t.Fatalf("expected tcp=2 udp=1, got tcp=%d udp=%d", tcp, udp)
	}
}
