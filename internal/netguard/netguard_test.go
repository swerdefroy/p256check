package netguard

import (
	"errors"
	"net/netip"
	"testing"
)

func TestIsBlocked(t *testing.T) {
	blockedAddrs := []string{
		"127.0.0.1", "127.255.0.9", "10.1.2.3", "172.16.0.1", "172.31.255.255",
		"192.168.1.1", "169.254.169.254", "0.0.0.0", "::1", "::", "fd00::1", "fc00::1",
		"fe80::1", "::ffff:127.0.0.1", "::ffff:10.0.0.1",
	}
	allowed := []string{
		"8.8.8.8", "172.32.0.1", "172.15.255.255", "192.169.0.1", "1.1.1.1",
		"2001:4860:4860::8888", "100.64.0.1",
	}
	for _, s := range blockedAddrs {
		if !IsBlocked(netip.MustParseAddr(s)) {
			t.Errorf("%s should be blocked", s)
		}
	}
	for _, s := range allowed {
		if IsBlocked(netip.MustParseAddr(s)) {
			t.Errorf("%s should be allowed", s)
		}
	}
}

func TestControl(t *testing.T) {
	err := Control("tcp", "127.0.0.1:80", nil)
	var be *BlockedError
	if !errors.As(err, &be) || be.Address != "127.0.0.1:80" {
		t.Errorf("Control(127.0.0.1:80) = %v", err)
	}
	if err := Control("tcp", "[2001:db8::1]:443", nil); err != nil {
		t.Errorf("Control(public v6) = %v", err)
	}
	if err := Control("tcp", "pas-une-adresse", nil); err == nil || errors.As(err, &be) {
		t.Errorf("Control(bad) = %v", err)
	}
}
