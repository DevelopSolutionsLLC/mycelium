// Package scope decides which discovered nodes a scan may act on.
package scope

import (
	"fmt"
	"net/netip"
	"net/url"
	"strings"

	"github.com/DevelopSolutionsLLC/mycelium/internal/model"
)

// Scope is a set of domain suffixes and IP prefixes. The zero value
// contains no host.
type Scope struct {
	suffixes []string
	prefixes []netip.Prefix
}

// New validates domain suffixes and CIDRs and returns their Scope.
func New(domains, cidrs []string) (Scope, error) {
	var s Scope
	for _, d := range domains {
		n := normalize(d)
		if n == "" || strings.ContainsAny(n, " /:*") {
			return Scope{}, fmt.Errorf("invalid scope domain %q: want a name such as example.com", d)
		}
		s.suffixes = append(s.suffixes, n)
	}
	for _, c := range cidrs {
		p, err := netip.ParsePrefix(strings.TrimSpace(c))
		if err != nil {
			return Scope{}, fmt.Errorf("invalid scope CIDR %q: %w", c, err)
		}
		s.prefixes = append(s.prefixes, p.Masked())
	}
	return s, nil
}

// WithSeed returns s extended by a scan's seed: a Domain or Hostname seed
// adds its name as a suffix, an IP seed that single address, a Network
// seed its prefix.
func (s Scope) WithSeed(label, value string) Scope {
	out := Scope{
		suffixes: append([]string(nil), s.suffixes...),
		prefixes: append([]netip.Prefix(nil), s.prefixes...),
	}
	switch label {
	case "Domain", "Hostname":
		if n := normalize(value); n != "" {
			out.suffixes = append(out.suffixes, n)
		}
	case "IP":
		if a, err := netip.ParseAddr(value); err == nil {
			out.prefixes = append(out.prefixes, netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()))
		}
	case "Network":
		if p, err := netip.ParsePrefix(value); err == nil {
			out.prefixes = append(out.prefixes, p.Masked())
		}
	}
	return out
}

// Empty reports whether s names no domain and no prefix.
func (s Scope) Empty() bool { return len(s.suffixes) == 0 && len(s.prefixes) == 0 }

// Contains reports whether a scan may dispatch jobs for n. Host-bearing
// labels must match a suffix or prefix; other labels describe facts about
// hosts already in scope and are always contained.
func (s Scope) Contains(n model.Node) bool {
	switch n.Label {
	case "Domain", "Hostname":
		return s.containsHost(n.Value)
	case "IP":
		return s.containsHost(n.Value)
	case "Network":
		// Every address must be in scope: one scope prefix covers the whole.
		p, err := netip.ParsePrefix(n.Value)
		if err != nil {
			return false
		}
		p = p.Masked()
		for _, sp := range s.prefixes {
			if sp.Bits() <= p.Bits() && sp.Contains(p.Addr()) {
				return true
			}
		}
		return false
	case "URL":
		u, err := url.Parse(n.Value)
		if err != nil || u.Hostname() == "" {
			return false
		}
		return s.containsHost(u.Hostname())
	default:
		return true
	}
}

// CIDRs returns the prefixes in canonical form, for workers that dial.
func (s Scope) CIDRs() []string {
	out := make([]string, len(s.prefixes))
	for i, p := range s.prefixes {
		out[i] = p.String()
	}
	return out
}

func (s Scope) containsHost(h string) bool {
	if a, err := netip.ParseAddr(h); err == nil {
		a = a.Unmap()
		for _, p := range s.prefixes {
			if p.Contains(a) {
				return true
			}
		}
		return false
	}
	n := normalize(h)
	for _, suf := range s.suffixes {
		if n == suf || strings.HasSuffix(n, "."+suf) {
			return true
		}
	}
	return false
}

func normalize(name string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
}
