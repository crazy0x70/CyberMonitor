package netguard

import (
	"net"
	"net/netip"
)

func IsAllowedPublicIP(ip net.IP) bool {
	if len(ip) == 4 {
		return isAllowedPublicV4([4]byte(ip))
	}
	if len(ip) != 16 {
		return false
	}
	if ip[0] == 0 && ip[1]|ip[2]|ip[3]|ip[4]|ip[5]|ip[6]|ip[7]|ip[8]|ip[9] == 0 && ip[10] == 0xff && ip[11] == 0xff {
		return isAllowedPublicV4([4]byte(ip[12:16]))
	}
	return isAllowedPublicV6([16]byte(ip))
}
func IsAllowedPublicIPString(raw string) bool {
	addr, err := netip.ParseAddr(raw)
	if err != nil || addr.Zone() != "" {
		return false
	}
	if addr = addr.Unmap(); addr.Is4() {
		return isAllowedPublicV4(addr.As4())
	}
	return isAllowedPublicV6(addr.As16())
}
func AddrFromIP(ip net.IP) (netip.Addr, bool) {
	addr, ok := netip.AddrFromSlice(ip)
	return addr.Unmap(), ok
}

func isAllowedPublicV4(b [4]byte) bool {
	a, c := b[0], uint16(b[1])<<8|uint16(b[2])
	return a != 0 && a != 10 && a != 127 && a < 224 &&
		!(a == 100 && b[1]&0xc0 == 64) && !(a == 169 && b[1] == 254) && !(a == 172 && b[1]&0xf0 == 16) &&
		!(a == 192 && (b[1] == 168 || c == 0 || c == 2 || c == 31<<8|196 || c == 52<<8|193 || c == 88<<8|99 || c == 175<<8|48)) &&
		!(a == 198 && (b[1]&0xfe == 18 || (b[1] == 51 && b[2] == 100))) && !(a == 203 && b[1] == 0 && b[2] == 113)
}
func isAllowedPublicV6(b [16]byte) bool {
	a := b[0]
	return a != 0 && a != 0xfc && a != 0xfd && a != 0xff &&
		!(a == 0x01 && b[1] == 0 && b[2]|b[3]|b[4]|b[5]|b[6]|b[7] == 0) &&
		!(a == 0x20 && ((b[1] == 0x01 && (b[2]&0xfe == 0 || (b[2] == 0x0d && b[3] == 0xb8))) || b[1] == 0x02)) &&
		!(a == 0x3f && b[1] == 0xff && b[2]&0xf0 == 0) && !(a == 0x5f && b[1] == 0) && !(a == 0xfe && b[1]&0x80 != 0)
}
