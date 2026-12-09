package netguard

import (
	"net"
	"net/netip"
	"testing"
)

var benchNetguardSink bool

func TestIsAllowedPublicIPMatchesAllPrefixBoundaries(t *testing.T) {
	refCIDRs := []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
		"172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.31.196.0/24", "192.52.193.0/24",
		"192.88.99.0/24", "192.168.0.0/16", "192.175.48.0/24", "198.18.0.0/15", "198.51.100.0/24",
		"203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
		"0000::/8", "::/128", "::1/128", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64",
		"2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20", "5f00::/16",
		"fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8",
	}
	prefixes := make([]netip.Prefix, len(refCIDRs))
	for i, s := range refCIDRs {
		prefixes[i] = netip.MustParsePrefix(s)
	}
	refAllowed := func(addr netip.Addr) bool {
		addr = addr.Unmap()
		if !addr.IsGlobalUnicast() {
			return false
		}
		for _, p := range prefixes {
			if p.Contains(addr) {
				return false
			}
		}
		return true
	}
	check := func(addr netip.Addr) {
		if !addr.IsValid() {
			return
		}
		want := refAllowed(addr)
		ip := net.IP(addr.AsSlice())
		if got := IsAllowedPublicIP(ip); got != want {
			t.Errorf("IsAllowedPublicIP(%s) = %v, want %v", addr, got, want)
		}
		if addr.Is4() {
			mapped := net.ParseIP("::ffff:" + addr.String())
			if got := IsAllowedPublicIP(mapped); got != want {
				t.Errorf("IsAllowedPublicIP(::ffff:%s) = %v, want %v", addr, got, want)
			}
		}
	}
	for _, p := range prefixes {
		first := p.Masked().Addr()
		check(first.Prev())
		check(first)
		check(first.Next())
		var last netip.Addr
		if first.Is4() {
			b := first.As4()
			bits := p.Bits()
			mask := uint32(0xffffffff) >> bits
			v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3]) | mask
			last = netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
		} else {
			b := first.As16()
			bits := p.Bits()
			for bit := bits; bit < 128; bit++ {
				b[bit/8] |= 1 << (7 - bit%8)
			}
			last = netip.AddrFrom16(b)
		}
		check(last)
		check(last.Next())
	}
	for _, extra := range []string{
		"1.1.1.1", "8.8.8.8", "100.63.255.255", "100.128.0.0", "172.15.255.255", "172.32.0.0",
		"192.0.1.1", "192.0.3.1", "198.17.255.255", "198.20.0.0", "223.255.255.255", "255.255.255.255",
		"100::1:0:0:0:0", "2001:200::1", "2001:db7:ffff::1", "2001:db9::1", "2003::1",
		"3fff:1000::1", "5f01::1", "fbff::1", "fe00::1", "fe7f:ffff::1", "fe80::1", "febf::1", "fec0::1", "feff::1",
	} {
		check(netip.MustParseAddr(extra))
	}
}

func BenchmarkIsAllowedPublicIP(b *testing.B) {
	cases := []struct {
		name string
		ip   net.IP
	}{
		{"PublicIPv4", net.ParseIP("1.1.1.1")},
		{"PrivateIPv4", net.ParseIP("192.168.1.1")},
		{"SpecialIPv4", net.ParseIP("203.0.113.10")},
		{"PublicIPv6", net.ParseIP("2606:4700:4700::1111")},
		{"MappedPublicIPv4", net.ParseIP("::ffff:1.1.1.1")},
		{"SpecialIPv6", net.ParseIP("3fff::1")},
	}
	for _, tc := range cases {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			var ok bool
			for i := 0; i < b.N; i++ {
				ok = IsAllowedPublicIP(tc.ip)
			}
			benchNetguardSink = ok
		})
	}
}
