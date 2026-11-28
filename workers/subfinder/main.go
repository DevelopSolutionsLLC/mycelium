// Command subfinder enumerates a domain's subdomains from passive sources
// by running ProjectDiscovery's subfinder binary.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/DevelopSolutionsLLC/mycelium/internal/model"
	"github.com/DevelopSolutionsLLC/mycelium/internal/natsconn"
	"github.com/DevelopSolutionsLLC/mycelium/workers/base"
)

const outputLimit = 20 << 20 // bytes of JSONL read from one run

// domainRE admits only a plain DNS name, so the value cannot be read as a
// flag or carry anything but a name to the binary.
var domainRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)

type subfinderWorker struct {
	bin            string
	providerConfig string // optional provider-config.yaml with API keys
}

func (w *subfinderWorker) Name() string    { return "subfinder" }
func (w *subfinderWorker) Subject() string { return natsconn.SubjectJobSubfinder }

// AckWait covers subfinder's -max-time of 3 minutes plus start-up.
func (w *subfinderWorker) AckWait() time.Duration { return 6 * time.Minute }

func (w *subfinderWorker) args(domain string) []string {
	// -es crtsh: the certs worker already queries crt.sh, which rate-limits.
	a := []string{"-d", domain, "-oJ", "-silent", "-duc", "-nc", "-es", "crtsh", "-timeout", "30", "-max-time", "3"}
	if w.providerConfig != "" {
		a = append(a, "-pc", w.providerConfig)
	}
	return a
}

func (w *subfinderWorker) Process(ctx context.Context, job model.JobMsg) ([]model.Finding, error) {
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(job.Node.Value)), ".")
	if !domainRE.MatchString(domain) {
		return nil, fmt.Errorf("subfinder: %q is not a DNS name", job.Node.Value)
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, w.bin, w.args(domain)...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start subfinder: %w", err)
	}
	hosts, parseErr := parse(io.LimitReader(out, outputLimit), domain)
	_, _ = io.Copy(io.Discard, out)
	if err := cmd.Wait(); err != nil {
		return nil, fmt.Errorf("subfinder for %s: %w: %s", domain, err, tail(stderr.String(), 300))
	}
	if parseErr != nil {
		return nil, parseErr
	}
	return findings(job, hosts), nil
}

// parse reads subfinder's JSONL and returns each in-domain host with the
// sources that reported it.
func parse(r io.Reader, domain string) (map[string][]string, error) {
	hosts := map[string]map[string]bool{}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		var rec struct {
			Host   string `json:"host"`
			Source string `json:"source"`
		}
		if json.Unmarshal(sc.Bytes(), &rec) != nil {
			continue
		}
		h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(rec.Host)), ".")
		if h == domain || !strings.HasSuffix(h, "."+domain) || !domainRE.MatchString(h) {
			continue
		}
		if hosts[h] == nil {
			hosts[h] = map[string]bool{}
		}
		if rec.Source != "" {
			hosts[h][rec.Source] = true
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read subfinder output: %w", err)
	}
	out := make(map[string][]string, len(hosts))
	for h, srcs := range hosts {
		list := make([]string, 0, len(srcs))
		for s := range srcs {
			list = append(list, s)
		}
		sort.Strings(list)
		out[h] = list
	}
	return out, nil
}

func findings(job model.JobMsg, hosts map[string][]string) []model.Finding {
	names := make([]string, 0, len(hosts))
	for h := range hosts {
		names = append(names, h)
	}
	sort.Strings(names)
	out := make([]model.Finding, 0, len(names))
	for _, h := range names {
		n := model.Node{Label: "Hostname", Value: h, TenantID: job.TenantID,
			Properties: map[string]any{"sources": hosts[h]}}
		out = append(out, model.Finding{
			Nodes: []model.Node{n},
			Edges: []model.Edge{{Type: "SUBDOMAIN_OF", From: n, To: job.Node}},
		})
	}
	return out
}

func tail(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		return s[len(s)-n:]
	}
	return s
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

	w := &subfinderWorker{bin: os.Getenv("SUBFINDER_BIN")}
	if w.bin == "" {
		w.bin = "subfinder"
	}
	if pc := os.Getenv("SUBFINDER_PROVIDER_CONFIG"); pc != "" {
		if _, err := os.Stat(pc); err == nil {
			w.providerConfig = pc
		} else {
			log.Warn("provider config not readable; running keyless", "path", pc, "err", err)
		}
	}
	if err := base.Run(ctx, *natsURL, w, log); err != nil && ctx.Err() == nil {
		log.Error("worker error", "err", err)
		os.Exit(1)
	}
}
