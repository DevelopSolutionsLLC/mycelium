package main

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

// dialPolicy decides which resolved addresses the worker may connect to.
// Checking the resolved address, not the name, also stops a name that
// resolves to the worker's own stack or to loopback.
type dialPolicy struct {
	deny          []netip.Prefix // always refused: the worker's own networks
	allowLoopback bool           // tests only
}

// localPolicy denies the networks of this host's own interfaces, which in a
// container is the compose network holding Neo4j and NATS.
func localPolicy() dialPolicy {
	var p dialPolicy
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			if pfx, err := netip.ParsePrefix(n.String()); err == nil && !pfx.Addr().IsLoopback() {
				p.deny = append(p.deny, pfx.Masked())
			}
		}
	}
	return p
}

// check returns an error when a may not be dialled. Private addresses pass
// only inside allow; public addresses pass, their names being in scope.
func (p dialPolicy) check(a netip.Addr, allow []netip.Prefix) error {
	a = a.Unmap()
	switch {
	case a.IsLoopback() && p.allowLoopback:
		return nil
	case a.IsLoopback(), a.IsUnspecified(), a.IsMulticast(),
		a.IsLinkLocalUnicast(), a.IsLinkLocalMulticast(), a.IsInterfaceLocalMulticast():
		return fmt.Errorf("dial %s refused: loopback, link-local, multicast or unspecified", a)
	}
	for _, d := range p.deny {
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

// withAllow carries a job's allowed CIDRs to the dialer.
func withAllow(ctx context.Context, csv string) context.Context {
	var allow []netip.Prefix
	for _, s := range strings.Split(csv, ",") {
		if p, err := netip.ParsePrefix(strings.TrimSpace(s)); err == nil {
			allow = append(allow, p.Masked())
		}
	}
	return context.WithValue(ctx, allowKey{}, allow)
}

// dialContext dials with p applied to every address the name resolves to.
func (p dialPolicy) dialContext(d *net.Dialer) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		allow, _ := ctx.Value(allowKey{}).([]netip.Prefix)
		dd := *d
		dd.Control = func(_, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil {
				return fmt.Errorf("dial %s refused: unparsable address", address)
			}
			return p.check(ap.Addr(), allow)
		}
		return dd.DialContext(ctx, network, addr)
	}
}
