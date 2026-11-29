// Embedded devices (HP printers) serve certificates with negative serials,
// which Go 1.23+ refuses to parse.
//
//go:debug x509negativeserial=1

// Command http probes in-scope hosts over HTTPS and HTTP on 443, 80, 8443
// and 8080 and records the response and the TLS certificate.
package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"flag"
	"fmt"
	"html"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/DevelopSolutionsLLC/mycelium/internal/dialpolicy"
	"github.com/DevelopSolutionsLLC/mycelium/internal/model"
	"github.com/DevelopSolutionsLLC/mycelium/internal/natsconn"
	"github.com/DevelopSolutionsLLC/mycelium/workers/base"
)

const (
	bodyLimit  = 256 << 10 // bytes read to find the title
	titleLimit = 200       // characters kept
)

var titleRE = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

type target struct {
	scheme string
	port   int
}

// defaultTargets puts the common admin ports after the standard ones.
var defaultTargets = []target{{"https", 443}, {"http", 80}, {"https", 8443}, {"http", 8080}}

type httpWorker struct {
	client  *http.Client
	targets []target
}

// probeTLS accepts every suite Go implements: Go 1.22+ drops RSA key
// exchange from its defaults, which embedded devices often still require.
func probeTLS() *tls.Config {
	var ids []uint16
	for _, cs := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
		ids = append(ids, cs.ID)
	}
	return &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // verified separately as tls_valid
		MinVersion:         tls.VersionTLS10,
		CipherSuites:       ids,
	}
}

func newWorker(p dialpolicy.Policy) *httpWorker {
	d := &net.Dialer{Timeout: 3 * time.Second}
	tr := &http.Transport{
		DialContext:           p.DialContext(d),
		TLSHandshakeTimeout:   5 * time.Second,
		TLSClientConfig:       probeTLS(),
		ResponseHeaderTimeout: 5 * time.Second,
		// A pooled connection was dialled under another job's allow list.
		DisableKeepAlives: true,
		Proxy:             nil,
	}
	return &httpWorker{
		client: &http.Client{
			Transport: tr,
			Timeout:   10 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		targets: defaultTargets,
	}
}

func (w *httpWorker) Name() string    { return "http" }
func (w *httpWorker) Subject() string { return natsconn.SubjectJobHTTP }

// Process probes each target in order. A host serving neither yields no
// findings and no error: most hosts do not run a web server.
func (w *httpWorker) Process(ctx context.Context, job model.JobMsg) ([]model.Finding, error) {
	host := strings.TrimSuffix(strings.ToLower(job.Node.Value), ".")
	ctx = dialpolicy.WithAllow(ctx, job.Config[model.ConfigAllowCIDRs])
	var findings []model.Finding
	for _, t := range w.targets {
		if f, ok := w.probe(ctx, job, host, t.scheme, t.port); ok {
			findings = append(findings, f)
		}
	}
	return findings, nil
}

func (w *httpWorker) probe(ctx context.Context, job model.JobMsg, host, scheme string, port int) (model.Finding, bool) {
	hostport := net.JoinHostPort(host, strconv.Itoa(port))
	target := targetURL(scheme, host, port)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return model.Finding{}, false
	}
	req.Header.Set("User-Agent", "mycelium-http/1")
	resp, err := w.client.Do(req)
	if err != nil {
		return model.Finding{}, false
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, bodyLimit))

	props := map[string]any{
		"status":       resp.StatusCode,
		"title":        title(body),
		"server":       resp.Header.Get("Server"),
		"powered_by":   resp.Header.Get("X-Powered-By"),
		"content_type": resp.Header.Get("Content-Type"),
		"location":     resp.Header.Get("Location"),
		"hsts":         resp.Header.Get("Strict-Transport-Security") != "",
	}
	urlNode := model.Node{Label: "URL", Value: target, TenantID: job.TenantID}
	svc := model.Node{
		Label: "Service", Value: hostport + "/tcp", TenantID: job.TenantID,
		Properties: map[string]any{"name": scheme, "product": resp.Header.Get("Server")},
	}
	f := model.Finding{
		Nodes: []model.Node{urlNode, svc},
		Edges: []model.Edge{
			{Type: "HOSTED_ON", From: urlNode, To: job.Node},
			{Type: "RUNS_SERVICE", From: job.Node, To: svc},
		},
	}
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		leaf := resp.TLS.PeerCertificates[0]
		props["tls_valid"], props["tls_error"] = verify(host, resp.TLS.PeerCertificates)
		props["tls_version"] = tls.VersionName(resp.TLS.Version)
		props["tls_cipher"] = tls.CipherSuiteName(resp.TLS.CipherSuite)
		cert := certNode(job.TenantID, leaf)
		f.Nodes = append(f.Nodes, cert)
		f.Edges = append(f.Edges, model.Edge{Type: "HAS_CERT", From: urlNode, To: cert})
		for _, san := range leaf.DNSNames {
			san = strings.TrimSuffix(strings.ToLower(san), ".")
			if san == "" || strings.HasPrefix(san, "*") || san == host {
				continue
			}
			h := model.Node{Label: "Hostname", Value: san, TenantID: job.TenantID}
			f.Nodes = append(f.Nodes, h)
			f.Edges = append(f.Edges, model.Edge{Type: "HAS_CERT", From: h, To: cert})
		}
	}
	f.Nodes[0].Properties = props
	return f, true
}

// targetURL omits the scheme's default port and brackets an IPv6 host.
func targetURL(scheme, host string, port int) string {
	if (scheme == "https" && port == 443) || (scheme == "http" && port == 80) {
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
		return scheme + "://" + host + "/"
	}
	return scheme + "://" + net.JoinHostPort(host, strconv.Itoa(port)) + "/"
}

// verify checks the chain against the system roots for host.
func verify(host string, chain []*x509.Certificate) (bool, string) {
	inter := x509.NewCertPool()
	for _, c := range chain[1:] {
		inter.AddCert(c)
	}
	_, err := chain[0].Verify(x509.VerifyOptions{DNSName: host, Intermediates: inter})
	if err != nil {
		return false, err.Error()
	}
	return true, ""
}

func certNode(tenantID string, c *x509.Certificate) model.Node {
	sum := sha256.Sum256(c.Raw)
	return model.Node{
		Label: "Certificate", Value: "sha256:" + hex.EncodeToString(sum[:]), TenantID: tenantID,
		Properties: map[string]any{
			"subject":    c.Subject.CommonName,
			"issuer":     c.Issuer.String(),
			"serial":     fmt.Sprintf("%x", c.SerialNumber),
			"not_before": c.NotBefore.Unix(),
			"not_after":  c.NotAfter.Unix(),
			"sans":       c.DNSNames,
		},
	}
}

func title(body []byte) string {
	m := titleRE.FindSubmatch(body)
	if m == nil {
		return ""
	}
	t := strings.Join(strings.Fields(html.UnescapeString(string(m[1]))), " ")
	if r := []rune(t); len(r) > titleLimit {
		t = string(r[:titleLimit])
	}
	return t
}

func main() {
	natsURL := flag.String("nats", "nats://localhost:4222", "NATS server URL")
	flag.Parse()
	if v := os.Getenv("NATS_URL"); v != "" {
		*natsURL = v
	}

	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	p := dialpolicy.Local()
	log.Info("dial policy", "deny", fmt.Sprint(p.Deny))
	if err := base.Run(ctx, *natsURL, newWorker(p), log); err != nil && ctx.Err() == nil {
		log.Error("worker error", "err", err)
		os.Exit(1)
	}
}
