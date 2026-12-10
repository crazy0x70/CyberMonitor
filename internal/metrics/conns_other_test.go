//go:build !linux

package metrics

import "testing"

func TestParseNetstatConnectionCounts(t *testing.T) {
	sample := `Active Internet connections (including servers)
Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)
tcp4       0      0  10.0.0.155.50779       104.18.32.47.443       ESTABLISHED
tcp6       0      0  ::1.631                *.*                    LISTEN
tcp46      0      0  *.8080                 *.*                    LISTEN
udp4       0      0  *.5353                 *.*
udp6       0      0  *.5353                 *.*
udp46      0      0  *.123                  *.*
Active LOCAL (UNIX) domain sockets
Address          Type   Recv-Q Send-Q            Inode             Conn             Refs          Nextref Addr
a1b2c3d4         stream      0      0                0        a1b2c3d5                0                0 /var/run/syslog
`
	if tcp, udp := parseNetstatConnectionCounts(sample); tcp != 3 || udp != 3 {
		t.Fatalf("expected tcp=3 udp=3, got tcp=%d udp=%d", tcp, udp)
	}
	if tcp, udp := parseNetstatConnectionCounts("\n   \nmalformed\ntcp\n"); tcp != 0 || udp != 0 {
		t.Fatalf("expected malformed netstat ignored safely, got tcp=%d udp=%d", tcp, udp)
	}
}
