//go:build !linux

package metrics

import (
	"cmp"
	"context"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	gnet "github.com/shirou/gopsutil/v4/net"
)

var netstatPathOnce = sync.OnceValue(func() string {
	return cmp.Or(findExecutable("netstat", "/usr/sbin/netstat", "/usr/bin/netstat"), "netstat")
})

func readConnectionCounts(_ string) (tcp, udp int, ok bool) {
	if runtime.GOOS == "darwin" || runtime.GOOS == "freebsd" {
		if out, err := runCommandWithTimeout(context.Background(), 1500*time.Millisecond, netstatPathOnce(), "-an"); err == nil {
			tcp, udp = parseNetstatConnectionCounts(string(out))
			return tcp, udp, true
		}
		return 0, 0, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if runtime.GOOS == "windows" {
		conns, err := gnet.ConnectionsWithContext(ctx, "inet")
		for _, conn := range conns {
			if conn.Type == syscall.SOCK_STREAM {
				tcp++
			} else if conn.Type == syscall.SOCK_DGRAM {
				udp++
			}
		}
		return tcp, udp, err == nil
	}
	if conns, err := gnet.ConnectionsWithContext(ctx, "tcp"); err == nil {
		tcp, ok = len(conns), true
	}
	if conns, err := gnet.ConnectionsWithContext(ctx, "udp"); err == nil {
		udp, ok = len(conns), true
	}
	return tcp, udp, ok
}
func parseNetstatConnectionCounts(raw string) (tcpConns, udpConns int) {
	for line := range strings.SplitSeq(raw, "\n") {
		if fields := strings.Fields(line); len(fields) >= 5 {
			switch strings.ToLower(fields[0]) {
			case "tcp", "tcp4", "tcp6", "tcp46":
				tcpConns++
			case "udp", "udp4", "udp6", "udp46":
				udpConns++
			}
		}
	}
	return tcpConns, udpConns
}
