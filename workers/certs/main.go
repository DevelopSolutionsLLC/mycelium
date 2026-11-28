// Command certs finds a domain's hostnames in Certificate Transparency logs
// through crt.sh and records the unexpired certificates that name them.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/DevelopSolutionsLLC/mycelium/internal/model"
	"github.com/DevelopSolutionsLLC/mycelium/internal/natsconn"
	"github.com/DevelopSolutionsLLC/mycelium/workers/base"
)

const (
	responseLimit = 20 << 20 // bytes; a large domain returns tens of MB
	// crt.sh staff have cited about 5 requests per minute per IP.
	minInterval = 15 * time.Second
	maxAttempts = 3
)

// entry is one row of crt.sh's undocumented JSON output.
type entry struct {
	ID           int64  `json:"id"`
	IssuerName   string `json:"issuer_name"`
	CommonName   string `json:"common_name"`
	NameValue    string `json:"name_value"` // newline-separated names
	NotBefore    string `json:"not_before"`
	NotAfter     string `json:"not_after"`
	SerialNumber string `json:"serial_number"`
}

type certsWorker struct {
	client  *http.Client
	baseURL string
	now     func() time.Time
	sleep   func(context.Context, time.Duration) error

	mu   sync.Mutex
	last time.Time // last request start, for the rate limit
}

func newWorker() *certsWorker {
	return &certsWorker{
		client:  &http.Client{Timeout: 60 * time.Second},
		baseURL: "https://crt.sh/",
		now:     time.Now,
		sleep:   sleepCtx,
	}
}

func (w *certsWorker) Name() string    { return "certs" }
func (w *certsWorker) Subject() string { return natsconn.SubjectJobCerts }

// AckWait covers the rate-limit wait and three attempts with backoff.
func (w *certsWorker) AckWait() time.Duration { return 5 * time.Minute }

func (w *certsWorker) Process(ctx context.Context, job model.JobMsg) ([]model.Finding, error) {
	domain := normalize(job.Node.Value)
	entries, err := w.query(ctx, domain)
	if err != nil {
		return nil, err
	}
	return findings(job, domain, entries, w.now()), nil
}

// query fetches %.domain from crt.sh, retrying on 429 and 5xx.
func (w *certsWorker) query(ctx context.Context, domain string) ([]entry, error) {
	q := url.Values{"q": {"%." + domain}, "output": {"json"}, "exclude": {"expired"}}
	target := w.baseURL + "?" + q.Encode()
	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if attempt > 0 {
			if err := w.sleep(ctx, time.Duration(attempt)*30*time.Second); err != nil {
				return nil, err
			}
		}
		if err := w.wait(ctx); err != nil {
			return nil, err
		}
		entries, retry, err := w.fetch(ctx, target)
		if err == nil {
			return entries, nil
		}
		lastErr = err
		if !retry {
			break
		}
	}
	return nil, fmt.Errorf("crt.sh query for %s: %w", domain, lastErr)
}

// wait spaces requests from this process at least minInterval apart.
func (w *certsWorker) wait(ctx context.Context) error {
	w.mu.Lock()
	next := w.last.Add(minInterval)
	now := w.now()
	if next.Before(now) {
		next = now
	}
	w.last = next
	w.mu.Unlock()
	return w.sleep(ctx, next.Sub(now))
}

func (w *certsWorker) fetch(ctx context.Context, target string) (entries []entry, retry bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("User-Agent", "mycelium-certs/1")
	resp, err := w.client.Do(req)
	if err != nil {
		return nil, true, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
		return nil, true, fmt.Errorf("status %d", resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, false, fmt.Errorf("status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, responseLimit+1))
	if err != nil {
		return nil, true, err
	}
	if len(body) > responseLimit {
		return nil, false, fmt.Errorf("response exceeds %d bytes", responseLimit)
	}
	// crt.sh answers an overloaded query with an HTML page and status 200.
	if err := json.Unmarshal(body, &entries); err != nil {
		return nil, true, fmt.Errorf("decode response: %w", err)
	}
	return entries, false, nil
}

// findings turns rows into Certificate nodes and the in-domain names they
// cover. Expired rows, wildcard labels and names outside domain are dropped.
func findings(job model.JobMsg, domain string, entries []entry, now time.Time) []model.Finding {
	seen := map[int64]bool{}
	var out []model.Finding
	for _, e := range entries {
		notAfter, err := time.Parse("2006-01-02T15:04:05", e.NotAfter)
		if err != nil || !notAfter.After(now) || seen[e.ID] {
			continue
		}
		seen[e.ID] = true
		notBefore, _ := time.Parse("2006-01-02T15:04:05", e.NotBefore)
		cert := model.Node{
			Label: "Certificate", Value: fmt.Sprintf("crtsh:%d", e.ID), TenantID: job.TenantID,
			Properties: map[string]any{
				"issuer": e.IssuerName, "subject": e.CommonName, "serial": e.SerialNumber,
				"not_before": notBefore.Unix(), "not_after": notAfter.Unix(), "source": "crt.sh",
			},
		}
		f := model.Finding{Nodes: []model.Node{cert}}
		names := map[string]bool{}
		for _, raw := range append(strings.Split(e.NameValue, "\n"), e.CommonName) {
			n := normalize(strings.TrimPrefix(strings.TrimSpace(raw), "*."))
			if n == "" || names[n] || strings.Contains(n, "*") || (n != domain && !strings.HasSuffix(n, "."+domain)) {
				continue
			}
			names[n] = true
			if n == domain {
				f.Edges = append(f.Edges, model.Edge{Type: "HAS_CERT", From: job.Node, To: cert})
				continue
			}
			h := model.Node{Label: "Hostname", Value: n, TenantID: job.TenantID}
			f.Nodes = append(f.Nodes, h)
			f.Edges = append(f.Edges,
				model.Edge{Type: "HAS_CERT", From: h, To: cert},
				model.Edge{Type: "SUBDOMAIN_OF", From: h, To: job.Node})
		}
		if len(f.Edges) > 0 {
			out = append(out, f)
		}
	}
	return out
}

func normalize(name string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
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
	if err := base.Run(ctx, *natsURL, newWorker(), log); err != nil && ctx.Err() == nil {
		log.Error("worker error", "err", err)
		os.Exit(1)
	}
}
