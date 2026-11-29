package api

import (
	"net/http"
	"testing"
)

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
