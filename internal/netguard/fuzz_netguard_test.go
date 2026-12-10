package netguard

import (
	"math/rand/v2"
	"net"
	"net/netip"
	"testing"
	"testing/quick"
)

// Independent RFC 6890 / IANA special-use prefix oracle matching I1.1–I1.3.
var propBlockedPrefixes = func() []netip.Prefix {
	cidrs := []string{
		// IPv4 special-use ranges
		"0.0.0.0/8",
		"10.0.0.0/8",
		"100.64.0.0/10",
		"127.0.0.0/8",
		"169.254.0.0/16",
		"172.16.0.0/12",
		"192.0.0.0/24",
		"192.0.2.0/24",
		"192.31.196.0/24",
		"192.52.193.0/24",
		"192.88.99.0/24",
		"192.168.0.0/16",
		"192.175.48.0/24",
		"198.18.0.0/15",
		"198.51.100.0/24",
		"203.0.113.0/24",
		"224.0.0.0/4",
		"240.0.0.0/4",
		// IPv6 special-use ranges
		"::/8",
		"100::/64",
		"2001::/23",
		"2001:db8::/32",
		"2002::/16",
		"3fff::/20",
		"5f00::/16",
		"fc00::/7",
		"fe80::/10",
		"fec0::/10",
		"ff00::/8",
	}
	out := make([]netip.Prefix, len(cidrs))
	for i, c := range cidrs {
		out[i] = netip.MustParsePrefix(c)
	}
	return out
}()

func propOracleAllowedPublicIP(ip net.IP) bool {
	if len(ip) != 4 && len(ip) != 16 {
		return false
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	addr = addr.Unmap()
	if !addr.IsValid() || addr.Zone() != "" {
		return false
	}
	for _, p := range propBlockedPrefixes {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}

func FuzzIsAllowedPublicIP(f *testing.F) {
	seeds := [][]byte{
		nil,
		{},
		{127, 0, 0},
		{1, 1, 1, 1},
		{8, 8, 8, 8},
		{10, 0, 0, 1},
		{100, 64, 0, 1},
		{100, 100, 100, 200},
		{127, 0, 0, 1},
		{169, 254, 169, 254},
		{172, 16, 0, 1},
		{192, 168, 1, 1},
		{224, 0, 0, 1},
		{255, 255, 255, 255},
		net.ParseIP("::ffff:127.0.0.1"),
		net.ParseIP("::ffff:169.254.169.254"),
		net.ParseIP("::ffff:1.1.1.1"),
		net.ParseIP("::1"),
		net.ParseIP("::"),
		net.ParseIP("fe80::1"),
		net.ParseIP("fc00::1"),
		net.ParseIP("fd00:ec2::254"),
		net.ParseIP("ff02::1"),
		net.ParseIP("2001:db8::1"),
		net.ParseIP("2606:4700:4700::1111"),
		make([]byte, 17),
	}
	for _, raw := range seeds {
		f.Add(raw, "")
	}
	strSeeds := []string{
		"1.1.1.1",
		"127.0.0.1",
		"169.254.169.254",
		"100.100.100.200",
		"::ffff:127.0.0.1",
		"::ffff:8.8.8.8",
		"fe80::1%eth0",
		"2606:4700:4700::1111%en0",
		"fd00:ec2::254",
		"2001:4860:4860::8888",
		"0177.0.0.1",
		"not-an-ip",
	}
	for _, s := range strSeeds {
		f.Add([]byte(nil), s)
	}

	f.Fuzz(func(t *testing.T, raw []byte, text string) {
		got := IsAllowedPublicIP(net.IP(raw))
		want := propOracleAllowedPublicIP(net.IP(raw))
		if got != want {
			t.Fatalf("IsAllowedPublicIP(%x) = %v, oracle = %v", raw, got, want)
		}
		if len(raw) != 4 && len(raw) != 16 {
			if got {
				t.Fatalf("non-4/16 byte slice len=%d unexpectedly allowed", len(raw))
			}
			if _, ok := AddrFromIP(net.IP(raw)); ok {
				t.Fatalf("AddrFromIP accepted invalid slice len=%d", len(raw))
			}
		} else {
			addr, ok := AddrFromIP(net.IP(raw))
			if !ok || addr.Is4In6() {
				t.Fatalf("AddrFromIP(%x) = (%v, %v), expected valid unmapped addr", raw, addr, ok)
			}
		}
		if len(raw) == 4 {
			mapped := make(net.IP, 16)
			mapped[10], mapped[11] = 0xff, 0xff
			copy(mapped[12:], raw)
			if IsAllowedPublicIP(mapped) != got {
				t.Fatalf("IPv4 %v vs IPv4-mapped %v mismatch: %v != %v", net.IP(raw), mapped, got, IsAllowedPublicIP(mapped))
			}
			a4, ok4 := AddrFromIP(net.IP(raw))
			a16, ok16 := AddrFromIP(mapped)
			if !ok4 || !ok16 || a4 != a16 {
				t.Fatalf("AddrFromIP unmap mismatch: (%v,%v) vs (%v,%v)", a4, ok4, a16, ok16)
			}
		}
		if ip := net.ParseIP(text); ip != nil {
			if IsAllowedPublicIP(ip) != propOracleAllowedPublicIP(ip) {
				t.Fatalf("parsed IP %q mismatch", text)
			}
		}
		// Scoped IPv6 zone strings must fail net.ParseIP and never be accepted as public.
		if addr, err := netip.ParseAddr(text); err == nil && addr.Zone() != "" {
			if net.ParseIP(text) != nil {
				t.Fatalf("unexpected net.ParseIP acceptance for zoned addr %q", text)
			}
		}
	})
}

func TestPropNetguardIPClassification(t *testing.T) {
	t.Run("ipv4_and_mapped_ipv6_oracle_parity", func(t *testing.T) {
		cfg := &quick.Config{MaxCount: 4000}
		prop := func(a, b, c, d byte) bool {
			v4 := net.IP{a, b, c, d}
			mapped := net.IP{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, a, b, c, d}
			got4 := IsAllowedPublicIP(v4)
			got16 := IsAllowedPublicIP(mapped)
			want := propOracleAllowedPublicIP(v4)
			a4, ok4 := AddrFromIP(v4)
			a16, ok16 := AddrFromIP(mapped)
			return got4 == want && got16 == want && ok4 && ok16 && a4 == a16 && a4.Is4()
		}
		if err := quick.Check(prop, cfg); err != nil {
			t.Fatalf("IPv4 classification invariant failed: %v", err)
		}
	})

	t.Run("ipv6_and_special_prefix_boundaries", func(t *testing.T) {
		rng := rand.New(rand.NewPCG(0x11a2b3c4, 0x55d6e7f8))
		// Probe boundary prefixes heavily alongside uniform random 128-bit addresses.
		interestingFirst := []byte{0x00, 0x01, 0x10, 0x20, 0x26, 0x2a, 0x3f, 0x5f, 0xfc, 0xfd, 0xfe, 0xff}
		for i := range 4000 {
			var b [16]byte
			for j := range b {
				b[j] = byte(rng.Uint32())
			}
			if i%2 == 0 {
				b[0] = interestingFirst[rng.IntN(len(interestingFirst))]
				if b[0] == 0x20 {
					b[1] = []byte{0x01, 0x02, 0x03}[rng.IntN(3)]
					if b[1] == 0x01 {
						b[2] = []byte{0x00, 0x01, 0x02, 0x0d, 0x48}[rng.IntN(5)]
						b[3] = []byte{0x00, 0xb8, 0xb9}[rng.IntN(3)]
					}
				} else if b[0] == 0x01 {
					b[1] = 0
					if rng.IntN(2) == 0 {
						clear(b[2:8])
					}
				} else if b[0] == 0x00 && rng.IntN(2) == 0 {
					clear(b[:10])
					b[10], b[11] = 0xff, 0xff
				}
			}
			ip := net.IP(b[:])
			if got, want := IsAllowedPublicIP(ip), propOracleAllowedPublicIP(ip); got != want {
				t.Fatalf("IPv6 %v: IsAllowedPublicIP=%v want=%v", ip, got, want)
			}
		}
	})

	t.Run("invalid_lengths_always_rejected", func(t *testing.T) {
		for n := 0; n <= 32; n++ {
			if n == 4 || n == 16 {
				continue
			}
			buf := make([]byte, n)
			for i := range buf {
				buf[i] = 1
			}
			if IsAllowedPublicIP(buf) {
				t.Fatalf("length %d slice unexpectedly allowed", n)
			}
			if _, ok := AddrFromIP(buf); ok {
				t.Fatalf("AddrFromIP accepted length %d slice", n)
			}
		}
	})

	t.Run("cloud_metadata_and_known_public_vectors", func(t *testing.T) {
		blocked := []string{
			"0.0.0.0", "10.255.255.254", "100.64.0.1", "100.100.100.200", "127.0.0.1",
			"169.254.169.254", "172.16.0.1", "172.31.255.254", "192.0.0.1", "192.0.2.1",
			"192.31.196.1", "192.52.193.1", "192.88.99.1", "192.168.0.1", "192.175.48.1",
			"198.18.0.1", "198.19.255.254", "198.51.100.1", "203.0.113.1", "224.0.0.1", "240.0.0.1",
			"::", "::1", "::ffff:127.0.0.1", "::ffff:169.254.169.254", "100::1",
			"2001::1", "2001:1ff::1", "2001:db8::1", "2002::1", "3fff::1", "5f00::1",
			"fc00::1", "fd00:ec2::254", "fe80::1", "fec0::1", "ff02::1",
		}
		for _, s := range blocked {
			ip := net.ParseIP(s)
			if ip == nil {
				t.Fatalf("bad test IP %q", s)
			}
			if IsAllowedPublicIP(ip) {
				t.Fatalf("expected %s to be rejected", s)
			}
		}
		allowed := []string{
			"1.1.1.1", "8.8.8.8", "93.184.216.34", "100.128.0.1", "172.32.0.1",
			"198.20.0.1", "::ffff:1.1.1.1", "2001:4860:4860::8888", "2606:4700:4700::1111",
		}
		for _, s := range allowed {
			ip := net.ParseIP(s)
			if ip == nil || !IsAllowedPublicIP(ip) {
				t.Fatalf("expected %s to be allowed", s)
			}
		}
	})
}
