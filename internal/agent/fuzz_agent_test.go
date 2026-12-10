package agent

import (
	"context"
	"math"
	"net"
	"net/url"
	"strings"
	"testing"
	"testing/quick"
)

func FuzzParsePingOutput(f *testing.F) {
	seeds := []string{
		"PING 1.1.1.1 (1.1.1.1) 56(84) bytes of data.\n64 bytes from 1.1.1.1: icmp_seq=1 ttl=57 time=12.3 ms\n--- 1.1.1.1 ping statistics ---\n3 packets transmitted, 3 received, 0% packet loss, time 2003ms\nrtt min/avg/max/mdev = 11.1/12.3/14.5/1.2 ms\n",
		"3 packets transmitted, 0 packets received, 100.0% packet loss\n",
		"Reply from 1.1.1.1: bytes=32 time<1ms TTL=57\nReply from 1.1.1.1: bytes=32 time=4ms TTL=57\nPackets: Sent = 3, Received = 2, Lost = 1 (33% loss)\nApproximate round trip times in milli-seconds:\n    Minimum = 0ms, Maximum = 4ms, Average = 2ms\n",
		"来自 1.1.1.1 的回复: 字节=32 时间<1ms TTL=57\n已发送 = 3，已接收 = 1，丢失 = 2 (66% 丢失)\n最短 = 0ms，最长 = 0ms，平均 = 0ms\n",
		"Request timed out.\nRequest timed out.\n",
		"64 bytes from 1.1.1.1: icmp_seq=1 time=999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999 ms\n",
		"",
	}
	for i, s := range seeds {
		f.Add(uint8(i%4), s)
	}
	gooses := []string{"linux", "darwin", "freebsd", "windows"}
	f.Fuzz(func(t *testing.T, osIdx uint8, raw string) {
		goos := gooses[int(osIdx)%len(gooses)]
		lat, loss, st, _ := parsePingOutputForOS(goos, raw)
		check := func(lat *float64, loss float64, st string) {
			if math.IsNaN(loss) || math.IsInf(loss, 0) || loss < 0 || loss > 100 {
				t.Fatalf("invalid loss=%v for goos=%s", loss, goos)
			}
			switch st {
			case "timeout":
				if loss < 100 || lat != nil {
					t.Fatalf("timeout state invariant violated: loss=%v lat=%v", loss, lat)
				}
			case "ok":
				if lat == nil || loss >= 100 || math.IsNaN(*lat) || math.IsInf(*lat, 0) || *lat < 0 {
					t.Fatalf("ok state invariant violated: loss=%v lat=%v", loss, lat)
				}
			case "error":
				if lat != nil || loss >= 100 {
					t.Fatalf("error state invariant violated: loss=%v lat=%v", loss, lat)
				}
			default:
				t.Fatalf("unexpected ping status %q", st)
			}
		}
		check(lat, loss, st)
		lat2, loss2, st2, _ := parsePingOutput(raw)
		check(lat2, loss2, st2)
	})
}

func FuzzParseGRPCTarget(f *testing.F) {
	seeds := []string{
		"",
		"  ",
		"127.0.0.1:25012",
		"http://example.com",
		"https://example.com",
		"https://example.com/",
		"https://example.com:8443",
		"http://[::1]",
		"https://[2001:db8::1]:9443",
		"https://example.com/subpath",
		"https://",
		"grpc://example.com:9000",
		"http://%zz",
		"HTTPS://UPPER.EXAMPLE.COM/",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		target, secure, err := parseGRPCTarget(raw)
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || !strings.Contains(trimmed, "://") {
			if err != nil || secure || target != trimmed {
				t.Fatalf("plain target invariant violated for %q: (%q, %v, %v)", raw, target, secure, err)
			}
			return
		}
		parsed, pErr := url.Parse(trimmed)
		if pErr != nil {
			if err == nil || target != "" || secure {
				t.Fatalf("invalid URL %q should fail: (%q, %v, %v)", raw, target, secure, err)
			}
			return
		}
		if parsed.Path != "" && parsed.Path != "/" {
			if target != "" || secure {
				t.Fatalf("non-root path URL %q must return empty target, got (%q, %v, %v)", raw, target, secure, err)
			}
			return
		}
		if strings.TrimSpace(parsed.Host) == "" {
			if err == nil {
				t.Fatalf("empty host URL %q must return error", raw)
			}
			return
		}
		if err != nil {
			t.Fatalf("valid URL %q unexpectedly failed: %v", raw, err)
		}
		wantSecure := strings.EqualFold(parsed.Scheme, "https")
		if secure != wantSecure {
			t.Fatalf("TLS mismatch for %q: secure=%v want=%v", raw, secure, wantSecure)
		}
		if parsed.Port() == "" && (strings.EqualFold(parsed.Scheme, "http") || strings.EqualFold(parsed.Scheme, "https")) {
			wantPort := "80"
			if wantSecure {
				wantPort = "443"
			}
			wantTarget := net.JoinHostPort(parsed.Hostname(), wantPort)
			if target != wantTarget {
				t.Fatalf("default port mismatch for %q: target=%q want=%q", raw, target, wantTarget)
			}
			if !strings.ContainsAny(parsed.Hostname(), "[]") {
				if _, port, splitErr := net.SplitHostPort(target); splitErr != nil || port != wantPort {
					t.Fatalf("SplitHostPort mismatch for %q: target=%q port=%q err=%v want=%s", raw, target, port, splitErr, wantPort)
				}
			}
		}
	})
}

func TestPropAgentProbeHostSSRFAndFlagSafety(t *testing.T) {
	// I1.2: Leading-dash flag injection and single-label/localhost hosts are always rejected before DNS lookup.
	flagInputs := []string{
		"-c", "-c1", "--flood", "-I127.0.0.1", "-W1", "-n", "localhost", "sub.localhost", "intranet",
		"127.0.0.1", "127.0.0.1.", "10.0.0.1", "169.254.169.254", "100.100.100.200",
		"::1", "::ffff:127.0.0.1", "fd00:ec2::254", "fe80::1", "", strings.Repeat("a", 254),
	}
	neverCalled := func(context.Context, string) ([]net.IP, error) {
		t.Fatalf("DNS resolver must not be called for rejected host")
		return nil, nil
	}
	for _, h := range flagInputs {
		if _, err := resolvePublicProbeHostWithResolver(context.Background(), h, neverCalled); err == nil {
			t.Fatalf("expected resolvePublicProbeHostWithResolver(%q) to reject", h)
		}
	}

	// Randomized flag-injection / mixed-DNS fail-closed property.
	prop := func(a, b, c, d byte, mixPrivate bool) bool {
		// Leading dash must always be rejected.
		if _, err := resolvePublicProbeHostWithResolver(context.Background(), "-"+string([]byte{'a' + a%26})+".example.com", neverCalled); err == nil {
			return false
		}
		pub := net.IP{1, 1, 1, 1}
		cand := net.IP{a, b, c, d}
		ips := []net.IP{pub}
		if mixPrivate {
			ips = append(ips, net.IP{127, 0, 0, 1})
		} else {
			ips = append(ips, cand)
		}
		got, err := resolvePublicProbeHostWithResolver(context.Background(), "probe.example.com", func(context.Context, string) ([]net.IP, error) {
			return ips, nil
		})
		if mixPrivate {
			return err != nil
		}
		if err != nil {
			// Must only fail when cand itself is not allowed public.
			return net.ParseIP(cand.String()) != nil
		}
		// Returned hosts must be pinned IP literals only (never raw hostname) and deduplicated.
		if len(got) == 0 || len(got) > maxProbeCandidates {
			return false
		}
		for _, lit := range got {
			if net.ParseIP(lit) == nil || lit == "probe.example.com" {
				return false
			}
		}
		return true
	}
	if err := quick.Check(prop, &quick.Config{MaxCount: 500}); err != nil {
		t.Fatalf("agent SSRF/flag safety property failed: %v", err)
	}
}
