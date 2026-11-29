// Package dialpolicy decides which resolved addresses a worker may connect
// to, so a scan cannot reach the worker's own stack or out-of-scope LANs.
package dialpolicy

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"syscall"
)

// cgnat is RFC 6598 shared address space, private in practice.
var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// Policy decides which resolved addresses the worker may connect to.
// Checking the resolved address, not the name, also stops a name that
// resolves to the worker's own stack or to loopback.
type Policy struct {
	Deny          []netip.Prefix // always refused: the worker's own networks
	AllowLoopback bool           // tests only
}

// Local denies the networks of this host's own interfaces, which in a
// container is the compose network holding Neo4j and NATS.
func Local() Policy {
	var p Policy
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			if pfx, err := netip.ParsePrefix(n.String()); err == nil && !pfx.Addr().IsLoopback() {
				p.Deny = append(p.Deny, pfx.Masked())
			}
		}
	}
	return p
}

// Check returns an error when a may not be dialled. Private addresses pass
// only inside allow; public addresses pass, their names being in scope.
func (p Policy) Check(a netip.Addr, allow []netip.Prefix) error {
	a = a.Unmap()
	switch {
	case a.IsLoopback() && p.AllowLoopback:
		return nil
	case a.IsLoopback(), a.IsUnspecified(), a.IsMulticast(),
		a.IsLinkLocalUnicast(), a.IsLinkLocalMulticast(), a.IsInterfaceLocalMulticast():
		return fmt.Errorf("dial %s refused: loopback, link-local, multicast or unspecified", a)
	}
	for _, d := range p.Deny {
		if d.Contains(a) {
			return fmt.Errorf("dial %s refused: inside the worker's own network %s", a, d)
		}
	}
	if a.IsPrivate() || cgnat.Contains(a) {
		for _, ok := range allow {
			if ok.Contains(a) {
				return nil
			}
		}
		return fmt.Errorf("dial %s refused: private address outside the scan's allowed CIDRs", a)
	}
	return nil
}

type allowKey struct{}

// ParseAllow parses a job's comma-separated allow_cidrs, skipping invalid
// entries.
func ParseAllow(csv string) []netip.Prefix {
	var allow []netip.Prefix
	for _, s := range strings.Split(csv, ",") {
		if p, err := netip.ParsePrefix(strings.TrimSpace(s)); err == nil {
			allow = append(allow, p.Masked())
		}
	}
	return allow
}

// WithAllow carries a job's allowed CIDRs to DialContext.
func WithAllow(ctx context.Context, csv string) context.Context {
	return context.WithValue(ctx, allowKey{}, ParseAllow(csv))
}

// DialContext dials with p applied to every address the name resolves to,
// using the allow list WithAllow put in the context.
func (p Policy) DialContext(d *net.Dialer) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		allow, _ := ctx.Value(allowKey{}).([]netip.Prefix)
		dd := *d
		dd.Control = func(_, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil {
				return fmt.Errorf("dial %s refused: unparsable address", address)
			}
			return p.Check(ap.Addr(), allow)
		}
		return dd.DialContext(ctx, network, addr)
	}
}
