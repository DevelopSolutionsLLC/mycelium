package api

import (
	"net/http"
	"testing"
)

func TestCheckNetworkSeed(t *testing.T) {
	cases := []struct {
		seedType, seed string
		portScan       bool
		want           int
	}{
		{"IP", "not-checked", false, 0},
		{"Network", "192.168.101.0/24", true, 0},
		{"Network", "192.168.100.0/22", true, 0},
		{"Network", "fd00::/120", true, 0},
		{"Network", "192.168.101.0/24", false, http.StatusBadRequest},
		{"Network", "192.168.101.5/24", true, http.StatusBadRequest},
		{"Network", "192.168.0.0/21", true, http.StatusBadRequest},
		{"Network", "fd00::/64", true, http.StatusBadRequest},
		{"Network", "192.168.101.0", true, http.StatusBadRequest},
	}
	for _, c := range cases {
		if got, _ := checkNetworkSeed(c.seedType, c.seed, c.portScan); got != c.want {
			t.Errorf("checkNetworkSeed(%s %q, %v) = %d, want %d", c.seedType, c.seed, c.portScan, got, c.want)
		}
	}
}

func TestCheckPortScan(t *testing.T) {
	cases := []struct {
		portScan, scopeEmpty bool
		want                 int
	}{
		{false, true, 0},
		{true, false, 0},
		{true, true, http.StatusForbidden},
	}
	for _, c := range cases {
		if got, _ := checkPortScan(c.portScan, c.scopeEmpty); got != c.want {
			t.Errorf("checkPortScan(%v, %v) = %d, want %d", c.portScan, c.scopeEmpty, got, c.want)
		}
	}
}

func TestCheckVulnScan(t *testing.T) {
	cases := []struct {
		profile    string
		scopeEmpty bool
		want       int
	}{
		{"", true, 0},
		{"", false, 0},
		{"detect", false, 0},
		{"kev", false, 0},
		{"detect", true, http.StatusForbidden},
		{"full", false, http.StatusBadRequest},
		{"DETECT", false, http.StatusBadRequest},
	}
	for _, c := range cases {
		if got, _ := checkVulnScan(c.profile, c.scopeEmpty); got != c.want {
			t.Errorf("checkVulnScan(%q, %v) = %d, want %d", c.profile, c.scopeEmpty, got, c.want)
		}
	}
}
