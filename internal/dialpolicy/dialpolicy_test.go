package dialpolicy

import (
	"context"
	"net/netip"
	"testing"
)

func TestDialPolicy(t *testing.T) {
	p := Policy{Deny: []netip.Prefix{netip.MustParsePrefix("172.27.0.0/16")}}
	allow := []netip.Prefix{netip.MustParsePrefix("192.168.101.0/24")}
	cases := []struct {
		addr string
		ok   bool
	}{
		{"192.168.101.10", true},
		{"::ffff:192.168.101.10", true},
		{"192.168.106.10", false}, // guest network, not allowed
		{"10.0.0.1", false},
		{"100.64.1.1", false},
		{"172.27.0.5", false}, // the worker's own compose network
		{"127.0.0.1", false},
		{"169.254.169.254", false},
		{"224.0.0.251", false},
		{"0.0.0.0", false},
		{"fe80::1", false},
		{"fd00::1", false},
		{"93.184.215.14", true},
		{"2606:4700::1", true},
	}
	for _, c := range cases {
		err := p.Check(netip.MustParseAddr(c.addr), allow)
		if (err == nil) != c.ok {
			t.Errorf("check(%s) err=%v, want ok=%v", c.addr, err, c.ok)
		}
	}
}

func TestWithAllowSkipsInvalidCIDRs(t *testing.T) {
	ctx := WithAllow(context.Background(), "192.168.101.0/24,bogus")
	allow, _ := ctx.Value(allowKey{}).([]netip.Prefix)
	if len(allow) != 1 || allow[0].String() != "192.168.101.0/24" {
		t.Errorf("allow list %v", allow)
	}
}
