package scope

import (
	"testing"

	"github.com/DevelopSolutionsLLC/mycelium/internal/model"
)

func TestContains(t *testing.T) {
	s, err := New([]string{"Example.com."}, []string{"192.168.101.0/24", "2001:db8::/32"})
	if err != nil {
		t.Fatal(err)
	}
	s = s.WithSeed("IP", "198.51.100.7")
	cases := []struct {
		label, value string
		want         bool
	}{
		{"Domain", "example.com", true},
		{"Hostname", "www.EXAMPLE.com.", true},
		{"Hostname", "badexample.com", false},
		{"Hostname", "example.com.evil.net", false},
		{"Hostname", "mx.google.com", false},
		{"IP", "192.168.101.20", true},
		{"IP", "::ffff:192.168.101.20", true},
		{"IP", "192.168.106.20", false},
		{"IP", "198.51.100.7", true},
		{"IP", "198.51.100.8", false},
		{"IP", "2001:db8::1", true},
		{"URL", "https://www.example.com:8443/login", true},
		{"URL", "http://192.168.106.5/", false},
		{"URL", "not a url", false},
		{"Certificate", "sha256:ab", true},
	}
	for _, c := range cases {
		if got := s.Contains(model.Node{Label: c.label, Value: c.value}); got != c.want {
			t.Errorf("Contains(%s %q) = %v, want %v", c.label, c.value, got, c.want)
		}
	}
}

func TestZeroScopeContainsOnlySeed(t *testing.T) {
	s := Scope{}.WithSeed("Domain", "ad.example.com")
	if !s.Contains(model.Node{Label: "Hostname", Value: "dc1.ad.example.com"}) {
		t.Error("host under the seed not contained")
	}
	if s.Contains(model.Node{Label: "Hostname", Value: "example.com"}) {
		t.Error("parent of the seed contained")
	}
	if s.Contains(model.Node{Label: "IP", Value: "192.168.102.250"}) {
		t.Error("IP contained with no prefixes")
	}
}

func TestNewRejectsInvalid(t *testing.T) {
	for _, tc := range []struct{ d, c []string }{
		{[]string{"*.example.com"}, nil},
		{[]string{""}, nil},
		{nil, []string{"192.168.1.0/33"}},
		{nil, []string{"example.com"}},
	} {
		if _, err := New(tc.d, tc.c); err == nil {
			t.Errorf("New(%v, %v) accepted", tc.d, tc.c)
		}
	}
}

func TestNetworkContainment(t *testing.T) {
	s, err := New(nil, []string{"192.168.100.0/22"})
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]bool{
		"192.168.101.0/24": true,
		"192.168.100.0/22": true,
		"192.168.96.0/20":  false, // larger than the scope prefix
		"192.168.104.0/24": false,
		"garbage":          false,
	}
	for v, want := range cases {
		if got := s.Contains(model.Node{Label: "Network", Value: v}); got != want {
			t.Errorf("Contains(Network %s) = %v, want %v", v, got, want)
		}
	}
	seeded := Scope{}.WithSeed("Network", "192.168.104.0/24")
	if !seeded.Contains(model.Node{Label: "IP", Value: "192.168.104.228"}) ||
		seeded.Contains(model.Node{Label: "IP", Value: "192.168.105.1"}) {
		t.Error("a Network seed must scope exactly its prefix")
	}
}
