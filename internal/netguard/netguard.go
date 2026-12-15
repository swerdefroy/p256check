// Package netguard refuses connections to local and private addresses, so
// that neither user input nor AIA URLs found in certificates can be used to
// probe the local network (SSRF).
package netguard

import (
	"fmt"
	"net"
	"net/netip"
	"syscall"
)

// blocked lists the ranges refused by default (CLAUDE.md), plus the
// unspecified "this network" range and IPv6 link-local, which are local too.
var blocked = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
}

// IsBlocked reports whether addr is local or private.
func IsBlocked(addr netip.Addr) bool {
	addr = addr.Unmap()
	for _, p := range blocked {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// BlockedError is returned when a connection to a refused address is attempted.
type BlockedError struct {
	Address string
}

func (e *BlockedError) Error() string {
	return fmt.Sprintf("address %s is local or private", e.Address)
}

// Control is a net.Dialer Control function that refuses blocked addresses.
// It runs after DNS resolution, on the IP actually dialled, which also
// defeats DNS names pointing to private addresses.
func Control(network, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("netguard: %w", err)
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("netguard: %w", err)
	}
	if IsBlocked(ip) {
		return &BlockedError{Address: address}
	}
	return nil
}
