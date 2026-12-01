package netguard

import (
	"net"
	"testing"
)

func TestIsAllowedPublicIPSpecialUseIPv6(t *testing.T) {
	tests := []struct {
		ip      string
		allowed bool
	}{
		{ip: "::7f00:1", allowed: false},
		{ip: "::ffff:0:127.0.0.1", allowed: false},
		{ip: "::ffff:127.0.0.1", allowed: false},
		{ip: "::ffff:10.0.0.1", allowed: false},
		{ip: "::ffff:169.254.169.254", allowed: false},
		{ip: "::ffff:1.1.1.1", allowed: true},
		{ip: "64:ff9b::127.0.0.1", allowed: false},
		{ip: "2002:7f00:0001::", allowed: false},
		{ip: "3fff::1", allowed: false},
		{ip: "3fff:fff:ffff::1", allowed: false},
		{ip: "5f00::1", allowed: false},
		{ip: "fec0::1", allowed: false},
		{ip: "fe80::1", allowed: false},
		{ip: "fc00::1", allowed: false},
		{ip: "2001:4860:4860::8888", allowed: true},
		{ip: "2606:4700:4700::1111", allowed: true},
		{ip: "1.1.1.1", allowed: true},
		{ip: "0.0.0.0", allowed: false},
		{ip: "100.64.0.1", allowed: false},
		{ip: "127.0.0.1", allowed: false},
		{ip: "169.254.169.254", allowed: false},
		{ip: "192.52.193.1", allowed: false},
		{ip: "198.18.0.1", allowed: false},
	}

	for _, tc := range tests {
		parsed := net.ParseIP(tc.ip)
		if parsed == nil {
			t.Fatalf("failed to parse IP %q", tc.ip)
		}
		if got := IsAllowedPublicIP(parsed); got != tc.allowed {
			t.Errorf("IsAllowedPublicIP(%q) = %v, want %v", tc.ip, got, tc.allowed)
		}
	}

	if IsAllowedPublicIP(nil) {
		t.Errorf("IsAllowedPublicIP(nil) = true, want false")
	}
}
