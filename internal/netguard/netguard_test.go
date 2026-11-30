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
		{ip: "3fff::1", allowed: false},
		{ip: "3fff:fff:ffff::1", allowed: false},
		{ip: "2606:4700:4700::1111", allowed: true},
		{ip: "1.1.1.1", allowed: true},
		{ip: "127.0.0.1", allowed: false},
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
}
