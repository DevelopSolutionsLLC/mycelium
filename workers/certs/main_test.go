package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DevelopSolutionsLLC/mycelium/internal/model"
)

var now = time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC)

const fixture = `[
 {"id":1,"issuer_name":"C=US, O=Let's Encrypt, CN=R10","common_name":"example.com",
  "name_value":"example.com\n*.example.com\nwww.example.com","not_before":"2026-10-01T00:00:00","not_after":"2026-12-30T00:00:00","serial_number":"0a"},
 {"id":2,"issuer_name":"x","common_name":"old.example.com","name_value":"old.example.com",
  "not_before":"2025-01-01T00:00:00","not_after":"2025-04-01T00:00:00","serial_number":"0b"},
 {"id":3,"issuer_name":"x","common_name":"api.example.com","name_value":"API.Example.com.\nexample.com.evil.net\nnotexample.com",
  "not_before":"2026-10-01T00:00:00","not_after":"2027-01-01T00:00:00","serial_number":"0c"},
 {"id":1,"issuer_name":"dup","common_name":"example.com","name_value":"example.com","not_before":"","not_after":"2026-12-30T00:00:00","serial_number":"0a"}
]`

func TestFindings(t *testing.T) {
	job := model.JobMsg{TenantID: "t1", Node: model.Node{Label: "Domain", Value: "example.com", TenantID: "t1"}}
	w := newWorker()
	var entries []entry
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("q"); got != "%.example.com" {
			t.Errorf("q = %q", got)
		}
		_, _ = rw.Write([]byte(fixture))
	}))
	defer srv.Close()
	w.baseURL, w.now = srv.URL+"/", func() time.Time { return now }
	entries, err := w.query(context.Background(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	fs := findings(job, "example.com", entries, now)
	if len(fs) != 2 {
		t.Fatalf("%d findings, want 2 (expired and duplicate dropped)", len(fs))
	}
	hosts := map[string]bool{}
	for _, f := range fs {
		for _, n := range f.Nodes {
			if n.Label == "Hostname" {
				hosts[n.Value] = true
			}
		}
	}
	want := map[string]bool{"www.example.com": true, "api.example.com": true}
	if len(hosts) != len(want) {
		t.Errorf("hostnames %v, want %v", hosts, want)
	}
	for h := range want {
		if !hosts[h] {
			t.Errorf("missing %s in %v", h, hosts)
		}
	}
	if fs[0].Nodes[0].Value != "crtsh:1" || fs[0].Edges[0].From.Label != "Domain" {
		t.Errorf("first finding %+v", fs[0])
	}
}

func TestQueryRetriesOverloadAndHTML(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		switch calls.Add(1) {
		case 1:
			rw.WriteHeader(http.StatusBadGateway)
		case 2:
			_, _ = rw.Write([]byte("<html>overloaded</html>"))
		default:
			_, _ = rw.Write([]byte("[]"))
		}
	}))
	defer srv.Close()
	w := newWorker()
	var slept time.Duration
	w.baseURL = srv.URL + "/"
	w.sleep = func(_ context.Context, d time.Duration) error { slept += d; return nil }
	if _, err := w.query(context.Background(), "example.com"); err != nil {
		t.Fatalf("query after two transient failures: %v", err)
	}
	if calls.Load() != 3 || slept < 90*time.Second {
		t.Errorf("calls %d, slept %v", calls.Load(), slept)
	}
}

func TestQueryGivesUpOnClientError(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		rw.WriteHeader(http.StatusBadRequest)
	}))
	defer srv.Close()
	w := newWorker()
	w.baseURL = srv.URL + "/"
	w.sleep = func(context.Context, time.Duration) error { return nil }
	if _, err := w.query(context.Background(), "example.com"); err == nil || calls.Load() != 1 {
		t.Errorf("err %v after %d calls, want an error after 1", err, calls.Load())
	}
}

func TestRateLimitSpacesRequests(t *testing.T) {
	w := newWorker()
	clock := now
	w.now = func() time.Time { return clock }
	var waits []time.Duration
	w.sleep = func(_ context.Context, d time.Duration) error { waits = append(waits, d); return nil }
	for i := 0; i < 3; i++ {
		_ = w.wait(context.Background())
	}
	if waits[0] != 0 || waits[1] != minInterval || waits[2] != 2*minInterval {
		t.Errorf("waits %v", waits)
	}
}
