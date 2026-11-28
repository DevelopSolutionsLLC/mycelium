package main

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"testing"

	"github.com/DevelopSolutionsLLC/mycelium/internal/model"
)

func TestDialPolicy(t *testing.T) {
	p := dialPolicy{deny: []netip.Prefix{netip.MustParsePrefix("172.27.0.0/16")}}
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
		err := p.check(netip.MustParseAddr(c.addr), allow)
		if (err == nil) != c.ok {
			t.Errorf("check(%s) err=%v, want ok=%v", c.addr, err, c.ok)
		}
	}
}

func TestTargetURL(t *testing.T) {
	cases := []struct {
		scheme, host string
		port         int
		want         string
	}{
		{"https", "example.com", 443, "https://example.com/"},
		{"http", "192.168.101.5", 80, "http://192.168.101.5/"},
		{"https", "2001:db8::1", 443, "https://[2001:db8::1]/"},
		{"https", "127.0.0.1", 8443, "https://127.0.0.1:8443/"},
		{"http", "2001:db8::1", 8080, "http://[2001:db8::1]:8080/"},
	}
	for _, c := range cases {
		if got := targetURL(c.scheme, c.host, c.port); got != c.want {
			t.Errorf("targetURL(%s, %s, %d) = %q, want %q", c.scheme, c.host, c.port, got, c.want)
		}
	}
}

func TestTitle(t *testing.T) {
	cases := map[string]string{
		"<html><head><TITLE lang=en>\n  pfSense &amp; Co\n</TITLE>": "pfSense & Co",
		"<title></title>": "",
		"no title here":   "",
	}
	for in, want := range cases {
		if got := title([]byte(in)); got != want {
			t.Errorf("title(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestProcessRecordsResponseAndCertificate(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Server", "nginx")
		w.Header().Set("Location", "/login")
		w.WriteHeader(http.StatusFound)
		_, _ = w.Write([]byte("<title>Login</title>"))
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())

	w := newWorker(dialPolicy{allowLoopback: true})
	w.targets = []target{{"https", port}, {"http", 1}} // nothing listens on port 1
	host := model.Node{Label: "Hostname", Value: "127.0.0.1", TenantID: "t1"}
	fs, err := w.Process(context.Background(), model.JobMsg{TenantID: "t1", Node: host})
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 {
		t.Fatalf("%d findings, want 1 (HTTPS only)", len(fs))
	}
	f := fs[0]
	byLabel := map[string]model.Node{}
	for _, n := range f.Nodes {
		byLabel[n.Label] = n
	}
	urlNode := byLabel["URL"]
	if urlNode.Value != "https://127.0.0.1:"+u.Port()+"/" {
		t.Errorf("URL %q", urlNode.Value)
	}
	if urlNode.Properties["status"] != http.StatusFound || urlNode.Properties["title"] != "Login" ||
		urlNode.Properties["server"] != "nginx" || urlNode.Properties["location"] != "/login" {
		t.Errorf("URL properties %v", urlNode.Properties)
	}
	if urlNode.Properties["tls_valid"] != false || urlNode.Properties["tls_error"] == "" {
		t.Errorf("self-signed test cert reported valid: %v", urlNode.Properties)
	}
	cert, ok := byLabel["Certificate"]
	if !ok || len(cert.Value) != len("sha256:")+64 {
		t.Fatalf("certificate node %v", cert)
	}
	if byLabel["Hostname"].Value != "example.com" {
		t.Errorf("SAN hostname %v", byLabel["Hostname"])
	}
	types := map[string]int{}
	for _, e := range f.Edges {
		types[e.Type]++
	}
	if types["HOSTED_ON"] != 1 || types["RUNS_SERVICE"] != 1 || types["HAS_CERT"] != 2 {
		t.Errorf("edges %v", types)
	}
}

// Embedded devices such as HP printers offer only RSA key exchange.
func TestProcessNegotiatesRSAKeyExchange(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.TLS = &tls.Config{
		MaxVersion:   tls.VersionTLS12,
		CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_256_GCM_SHA384},
	}
	srv.StartTLS()
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())

	w := newWorker(dialPolicy{allowLoopback: true})
	w.targets = []target{{"https", port}}
	host := model.Node{Label: "IP", Value: "127.0.0.1", TenantID: "t1"}
	fs, _ := w.Process(context.Background(), model.JobMsg{TenantID: "t1", Node: host})
	if len(fs) != 1 {
		t.Fatalf("%d findings, want 1", len(fs))
	}
	p := fs[0].Nodes[0].Properties
	if p["tls_version"] != "TLS 1.2" || p["tls_cipher"] != "TLS_RSA_WITH_AES_256_GCM_SHA384" {
		t.Errorf("tls properties %v %v", p["tls_version"], p["tls_cipher"])
	}
}

func TestProcessRefusesLoopbackByDefault(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	w := newWorker(dialPolicy{})
	w.targets = []target{{"https", port}, {"http", port}}
	fs, _ := w.Process(context.Background(), model.JobMsg{Node: model.Node{Label: "Hostname", Value: "localhost"}})
	if len(fs) != 0 {
		t.Errorf("probed loopback: %d findings", len(fs))
	}
}

func TestWithAllowSkipsInvalidCIDRs(t *testing.T) {
	ctx := withAllow(context.Background(), "192.168.101.0/24,bogus")
	allow, _ := ctx.Value(allowKey{}).([]netip.Prefix)
	if len(allow) != 1 || allow[0].String() != "192.168.101.0/24" {
		t.Errorf("allow list %v", allow)
	}
}
