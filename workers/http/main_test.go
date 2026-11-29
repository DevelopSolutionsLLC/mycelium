package main

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"

	"github.com/DevelopSolutionsLLC/mycelium/internal/dialpolicy"
	"github.com/DevelopSolutionsLLC/mycelium/internal/model"
)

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

	w := newWorker(dialpolicy.Policy{AllowLoopback: true})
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

	w := newWorker(dialpolicy.Policy{AllowLoopback: true})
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
	w := newWorker(dialpolicy.Policy{})
	w.targets = []target{{"https", port}, {"http", port}}
	fs, _ := w.Process(context.Background(), model.JobMsg{Node: model.Node{Label: "Hostname", Value: "localhost"}})
	if len(fs) != 0 {
		t.Errorf("probed loopback: %d findings", len(fs))
	}
}

func serviceJob(value string, props map[string]any) model.JobMsg {
	return model.JobMsg{TenantID: "t1", Node: model.Node{Label: "Service", Value: value, TenantID: "t1", Properties: props}}
}

func TestProcessServiceProbesNmapWebPort(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits++
		_, _ = w.Write([]byte("<title>Panel</title>"))
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	w := newWorker(dialpolicy.Policy{AllowLoopback: true})
	fs, err := w.Process(context.Background(), serviceJob(u.Host+"/tcp", map[string]any{"nmap_name": "http-alt"}))
	if err != nil || len(fs) != 1 {
		t.Fatalf("findings %d, err %v", len(fs), err)
	}
	f := fs[0]
	if f.Nodes[0].Label != "URL" || f.Nodes[0].Value != "http://"+u.Host+"/" || f.Nodes[0].Properties["title"] != "Panel" {
		t.Errorf("url node %+v", f.Nodes[0])
	}
	for _, e := range f.Edges {
		if (e.Type == "HOSTED_ON" && e.To.Label != "IP") || (e.Type == "RUNS_SERVICE" && e.From.Label != "IP") {
			t.Errorf("edge %s %s -> %s: want the IP as owner", e.Type, e.From.Label, e.To.Label)
		}
		if e.Type == "HOSTED_ON" && e.To.Value != "127.0.0.1" {
			t.Errorf("HOSTED_ON %q", e.To.Value)
		}
	}
	if hits != 1 {
		t.Errorf("%d requests, want 1", hits)
	}
}

func TestProcessServiceTriesHTTPSFirstForSSL(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	w := newWorker(dialpolicy.Policy{AllowLoopback: true})
	fs, _ := w.Process(context.Background(), serviceJob(u.Host+"/tcp", map[string]any{"nmap_name": "http", "nmap_tunnel": "ssl"}))
	if len(fs) != 1 || fs[0].Nodes[0].Value != "https://"+u.Host+"/" {
		t.Fatalf("findings %v", fs)
	}
}

func TestProcessServiceSkips(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits++ }))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	w := newWorker(dialpolicy.Policy{AllowLoopback: true})
	cases := []model.JobMsg{
		serviceJob(u.Host+"/tcp", map[string]any{"nmap_name": "ssh"}),
		serviceJob(u.Host+"/tcp", nil), // from the http worker: no nmap_name
		serviceJob(u.Host, map[string]any{"nmap_name": "http"}),
		serviceJob("printer.local:"+u.Port()+"/tcp", map[string]any{"nmap_name": "http"}),
	}
	for _, j := range cases {
		if fs, _ := w.Process(context.Background(), j); len(fs) != 0 {
			t.Errorf("%q %v probed", j.Node.Value, j.Node.Properties)
		}
	}
	w.targets = []target{{"http", port}}
	if fs, _ := w.Process(context.Background(), serviceJob(u.Host+"/tcp", map[string]any{"nmap_name": "http"})); len(fs) != 0 {
		t.Error("default port probed twice")
	}
	if hits != 0 {
		t.Errorf("%d requests, want 0", hits)
	}
}
