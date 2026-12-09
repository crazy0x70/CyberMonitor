package metrics

import (
	"cmp"
	"os"
	"path/filepath"
	"strings"
)

func readConnectionCounts(hostRoot string) (int, int, bool) {
	root := ""
	if trimmed := strings.TrimSpace(hostRoot); trimmed != "" && isDir(filepath.Join(trimmed, "proc")) {
		root = filepath.Join(trimmed, "proc")
	}
	return readProcNetConnectionCountsWithOK(cmp.Or(root, strings.TrimSpace(os.Getenv("HOST_PROC")), "/proc"))
}
func readProcNetConnectionCounts(root string) (int, int) {
	tcp, udp, _ := readProcNetConnectionCountsWithOK(root)
	return tcp, udp
}
func readProcNetConnectionCountsWithOK(root string) (tcp, udp int, ok bool) {
	var counts [2]int
	for i, names := range [2][2]string{{"tcp", "tcp6"}, {"udp", "udp6"}} {
		for _, name := range names {
			f, err := os.Open(filepath.Join(root, "1", "net", name))
			if err != nil {
				f, err = os.Open(filepath.Join(root, "net", name))
			}
			if err == nil {
				counts[i], ok = counts[i]+countProcNetReader(f), true
				_ = f.Close()
			}
		}
	}
	return counts[0], counts[1], ok
}
