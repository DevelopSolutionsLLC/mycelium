// Command nmap port-scans one in-scope IP per job with an unprivileged TCP
// connect scan and records each open port as a Service.
package main

import (
	"bytes"
	"context"
	"encoding/xml"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/DevelopSolutionsLLC/mycelium/internal/dialpolicy"
	"github.com/DevelopSolutionsLLC/mycelium/internal/model"
	"github.com/DevelopSolutionsLLC/mycelium/internal/natsconn"
	"github.com/DevelopSolutionsLLC/mycelium/workers/base"
)

const (
	jobTimeout  = 12 * time.Minute // above --host-timeout, under AckWait
	outputLimit = 8 << 20          // bytes of XML read from one run
)

type nmapWorker struct {
	bin    string
	policy dialpolicy.Policy
	log    *slog.Logger
}

func (w *nmapWorker) Name() string    { return "nmap" }
func (w *nmapWorker) Subject() string { return natsconn.SubjectJobNmap }

// AckWait covers jobTimeout plus start-up and publishing.
func (w *nmapWorker) AckWait() time.Duration { return 14 * time.Minute }

// MaxDeliver is 1: a redelivered job would scan the host a second time.
func (w *nmapWorker) MaxDeliver() int { return 1 }

// args scans one IP literal: no DNS (-n), no host discovery (-Pn), connect
// scan only, so the container needs no raw-socket capability.
func (w *nmapWorker) args(ip netip.Addr) []string {
	a := []string{
		"-sT", "-Pn", "-n", "--unprivileged",
		"--top-ports", "1000", "-sV", "--version-light",
		"--max-rate", "50", "--max-retries", "1", "--host-timeout", "10m",
		"--open", "-oX", "-",
	}
	if ip.Is6() {
		a = append(a, "-6")
	}
	return append(a, ip.String())
}

func (w *nmapWorker) Process(ctx context.Context, job model.JobMsg) ([]model.Finding, error) {
	if job.Node.Label != "IP" {
		return nil, fmt.Errorf("nmap: label %s is not IP", job.Node.Label)
	}
	ip, err := netip.ParseAddr(job.Node.Value)
	if err != nil {
		return nil, fmt.Errorf("nmap: %q is not an IP address", job.Node.Value)
	}
	ip = ip.Unmap()
	if err := w.policy.Check(ip, dialpolicy.ParseAllow(job.Config[model.ConfigAllowCIDRs])); err != nil {
		return nil, fmt.Errorf("nmap: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, jobTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, w.bin, w.args(ip)...)
	cmd.Env = []string{"HOME=/tmp"}
	cmd.WaitDelay = 5 * time.Second
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &limitedWriter{w: &stdout, n: outputLimit}
	cmd.Stderr = &stderr
	start := time.Now()
	err = cmd.Run()
	if ctx.Err() == context.DeadlineExceeded {
		return nil, fmt.Errorf("nmap for %s: timed out after %s", ip, jobTimeout)
	}
	if err != nil {
		return nil, fmt.Errorf("nmap for %s: %w: %s", ip, err, tail(stderr.String(), 300))
	}
	ports, err := parse(stdout.Bytes())
	if err != nil {
		return nil, err
	}
	w.log.Info("nmap run", "ip", ip.String(), "open", len(ports), "duration", time.Since(start).Round(time.Second).String())
	return findings(job, ip, ports), nil
}

type port struct {
	Protocol string `xml:"protocol,attr"`
	ID       int    `xml:"portid,attr"`
	State    struct {
		State string `xml:"state,attr"`
	} `xml:"state"`
	Service struct {
		Name    string `xml:"name,attr"`
		Product string `xml:"product,attr"`
		Version string `xml:"version,attr"`
		Tunnel  string `xml:"tunnel,attr"`
	} `xml:"service"`
}

type nmapRun struct {
	Hosts []struct {
		Ports []port `xml:"ports>port"`
	} `xml:"host"`
	Stats struct {
		Finished struct {
			Exit   string `xml:"exit,attr"`
			Errmsg string `xml:"errormsg,attr"`
		} `xml:"finished"`
	} `xml:"runstats"`
}

// parse returns the open TCP ports in nmap's XML output.
func parse(b []byte) ([]port, error) {
	var run nmapRun
	if err := xml.Unmarshal(b, &run); err != nil {
		return nil, fmt.Errorf("read nmap output: %w", err)
	}
	if run.Stats.Finished.Exit == "error" {
		return nil, fmt.Errorf("nmap: %s", run.Stats.Finished.Errmsg)
	}
	var out []port
	for _, h := range run.Hosts {
		for _, p := range h.Ports {
			if p.Protocol == "tcp" && p.State.State == "open" && p.ID > 0 && p.ID < 65536 {
				out = append(out, p)
			}
		}
	}
	return out, nil
}

// findings writes nmap's guesses under nmap_ keys: the http worker sets name
// and product on the same Service from a real response, and must not lose them.
func findings(job model.JobMsg, ip netip.Addr, ports []port) []model.Finding {
	out := make([]model.Finding, 0, len(ports))
	for _, p := range ports {
		props := map[string]any{"port": p.ID}
		for k, v := range map[string]string{"nmap_name": p.Service.Name, "nmap_product": p.Service.Product,
			"nmap_version": p.Service.Version, "nmap_tunnel": p.Service.Tunnel} {
			if v != "" {
				props[k] = v
			}
		}
		svc := model.Node{
			Label: "Service", Value: net.JoinHostPort(ip.String(), strconv.Itoa(p.ID)) + "/tcp", TenantID: job.TenantID,
			Properties: props,
		}
		out = append(out, model.Finding{
			Nodes: []model.Node{svc},
			Edges: []model.Edge{{Type: "RUNS_SERVICE", From: job.Node, To: svc}},
		})
	}
	return out
}

// limitedWriter keeps the first n bytes and discards the rest.
type limitedWriter struct {
	w io.Writer
	n int
}

func (l *limitedWriter) Write(p []byte) (int, error) {
	if l.n > 0 {
		k := min(len(p), l.n)
		if _, err := l.w.Write(p[:k]); err != nil {
			return 0, err
		}
		l.n -= k
	}
	return len(p), nil
}

func tail(s string, n int) string {
	s = string(bytes.TrimSpace([]byte(s)))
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

	w := &nmapWorker{bin: os.Getenv("NMAP_BIN"), policy: dialpolicy.Local(), log: log}
	if w.bin == "" {
		w.bin = "nmap"
	}
	log.Info("dial policy", "deny", fmt.Sprint(w.policy.Deny))
	if err := base.Run(ctx, *natsURL, w, log); err != nil && ctx.Err() == nil {
		log.Error("worker error", "err", err)
		os.Exit(1)
	}
}
