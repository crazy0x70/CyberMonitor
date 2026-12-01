package metrics

import (
	"bufio"
	"bytes"
	"os"
	"path/filepath"
	"strings"
)

// readConnectionCounts 直接统计 /proc/net/{tcp,tcp6,udp,udp6} 的条目数。
// gopsutil 的 net.Connections 为了给每条连接找到所属进程，会遍历所有进程的
// /proc/<pid>/fd，连接越多、进程越多越慢；这里只需要数量，流式读取四个文件即可。
// 容器挂载 -v /:/host:ro 时，优先读取 <root>/1/net/*（宿主机 PID 1 网络命名空间），
// 不可用时再回退到 <root>/net/*。
// 计数口径与 gopsutil 一致：同一文件内 (本地地址, 远端地址, 状态) 相同的条目只算一次。
func readConnectionCounts(hostRoot string) (int, int, bool) {
	var root string
	if trimmed := strings.TrimSpace(hostRoot); trimmed != "" {
		candidate := filepath.Join(trimmed, "proc")
		if info, err := os.Stat(candidate); err == nil && info.IsDir() {
			root = candidate
		}
	}
	if root == "" {
		root = strings.TrimSpace(os.Getenv("HOST_PROC"))
	}
	if root == "" {
		root = "/proc"
	}
	return readProcNetConnectionCountsWithOK(root)
}

func readProcNetConnectionCounts(root string) (int, int) {
	tcp, udp, _ := readProcNetConnectionCountsWithOK(root)
	return tcp, udp
}

func readProcNetConnectionCountsWithOK(root string) (int, int, bool) {
	openedAny := false
	count := func(names ...string) int {
		total := 0
		for _, name := range names {
			n, ok := countProcNetEntries(root, name)
			if ok {
				openedAny = true
			}
			total += n
		}
		return total
	}
	return count("tcp", "tcp6"), count("udp", "udp6"), openedAny
}

func openProcNetFile(root, name string) (*os.File, error) {
	pid1Path := filepath.Join(root, "1", "net", name)
	if f, err := os.Open(pid1Path); err == nil {
		return f, nil
	}
	return os.Open(filepath.Join(root, "net", name))
}

func countProcNetEntries(root, name string) (int, bool) {
	file, err := openProcNetFile(root, name)
	if err != nil {
		return 0, false
	}
	defer file.Close()

	seen := make(map[string]struct{})
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 0, 16*1024), 1024*1024)
	firstLine := true
	total := 0
	for scanner.Scan() {
		if firstLine {
			firstLine = false
			continue
		}
		fields := bytes.Fields(scanner.Bytes())
		if len(fields) < 10 {
			continue
		}
		key := string(fields[1]) + " " + string(fields[2]) + " " + string(fields[3])
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		total++
	}
	return total, true
}
