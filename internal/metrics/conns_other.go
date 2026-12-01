//go:build !linux

package metrics

import (
	"bufio"
	"context"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"cyber_monitor/internal/cmdutil"

	gnet "github.com/shirou/gopsutil/v4/net"
)

const (
	bsdNetstatTimeout       = 1500 * time.Millisecond
	windowsConnQueryTimeout = 2 * time.Second
)

var netstatPathOnce = sync.OnceValue(func() string {
	if path, err := exec.LookPath("netstat"); err == nil && path != "" {
		return path
	}
	for _, candidate := range []string{"/usr/sbin/netstat", "/usr/bin/netstat"} {
		if _, err := os.Stat(candidate); err == nil {
			return candidate
		}
	}
	return "netstat"
})

func readConnectionCounts(_ string) (int, int, bool) {
	switch runtime.GOOS {
	case "darwin", "freebsd":
		return readNetstatConnectionCounts()
	case "windows":
		ctx, cancel := context.WithTimeout(context.Background(), windowsConnQueryTimeout)
		defer cancel()
		conns, err := gnet.ConnectionsWithContext(ctx, "inet")
		if err != nil {
			return 0, 0, false
		}
		tcpConns, udpConns := 0, 0
		for _, conn := range conns {
			switch conn.Type {
			case syscall.SOCK_STREAM:
				tcpConns++
			case syscall.SOCK_DGRAM:
				udpConns++
			}
		}
		return tcpConns, udpConns, true
	default:
		ctx, cancel := context.WithTimeout(context.Background(), windowsConnQueryTimeout)
		defer cancel()
		tcpConns, udpConns := 0, 0
		ok := false
		if conns, err := gnet.ConnectionsWithContext(ctx, "tcp"); err == nil {
			tcpConns = len(conns)
			ok = true
		}
		if conns, err := gnet.ConnectionsWithContext(ctx, "udp"); err == nil {
			udpConns = len(conns)
			ok = true
		}
		return tcpConns, udpConns, ok
	}
}

func readNetstatConnectionCounts() (int, int, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), bsdNetstatTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, netstatPathOnce(), "-an")
	cmdutil.HideWindow(cmd)
	out, err := cmd.Output()
	if err != nil {
		return 0, 0, false
	}
	tcp, udp := parseNetstatConnectionCounts(string(out))
	return tcp, udp, true
}

func parseNetstatConnectionCounts(raw string) (int, int) {
	tcpConns := 0
	udpConns := 0
	scanner := bufio.NewScanner(strings.NewReader(raw))
	scanner.Buffer(make([]byte, 0, 16*1024), 1024*1024)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 5 {
			continue
		}
		proto := strings.ToLower(fields[0])
		switch proto {
		case "tcp", "tcp4", "tcp6", "tcp46":
			tcpConns++
		case "udp", "udp4", "udp6", "udp46":
			udpConns++
		}
	}
	return tcpConns, udpConns
}
