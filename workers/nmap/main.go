// Command nmap port-scans one in-scope IP per job with an unprivileged TCP
// connect scan and records each open port as a Service; a Network job is
// swept for live hosts, each recorded as an IP.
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
	"strings"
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
	// openOnly lists prefixes where a sweep counts a host up only on an open
	// port: Docker Desktop refuses connects to absent hosts on its LAN (#52).
	openOnly []netip.Prefix
	log      *slog.Logger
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

// pingPorts are the TCP connect-ping ports of a sweep. A refused connection
// also marks a host up, so a host needs none of them open. No 53: firewalls
// that intercept DNS answer it for every address (#49).
const pingPorts = "21,22,23,80,135,139,443,445,554,631,1883,3389,5000,7000,8008,8080,8443,9100,49152,62078"

// Largest sweep: 1024 addresses, as the API allows.
const (
	maxSweepBits4 = 22
	maxSweepBits6 = 118
)

// sweepArgs pings p, or with openProof connect-scans the ping ports: host
// discovery stops at a host's first answer, often a refusal (#52).
func (w *nmapWorker) sweepArgs(p netip.Prefix, openProof bool) []string {
	a := []string{"-sn", "-n", "--unprivileged", "-PS" + pingPorts}
	if openProof {
		a = []string{"-sT", "-Pn", "-n", "--unprivileged", "-p", pingPorts, "--open"}
	}
	a = append(a, "--max-rate", "50", "--max-retries", "1", "--host-timeout", "2m", "-oX", "-")
	if p.Addr().Is6() {
		a = append(a, "-6")
	}
	return append(a, p.String())
}

// checkPrefix refuses a sweep that touches the worker's own networks or any
// address the dial policy refuses. Allow entries are prefixes, so passing
// both ends of p means all of p passes.
func (w *nmapWorker) checkPrefix(p netip.Prefix, allow []netip.Prefix) error {
	if (p.Addr().Is4() && p.Bits() < maxSweepBits4) || (p.Addr().Is6() && p.Bits() < maxSweepBits6) {
		return fmt.Errorf("sweep %s refused: larger than /%d or /%d", p, maxSweepBits4, maxSweepBits6)
	}
	for _, d := range w.policy.Deny {
		if d.Overlaps(p) {
			return fmt.Errorf("sweep %s refused: overlaps the worker's own network %s", p, d)
		}
	}
	for _, a := range []netip.Addr{p.Addr(), lastAddr(p)} {
		if err := w.policy.Check(a, allow); err != nil {
			return err
		}
	}
	return nil
}

func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

func (w *nmapWorker) Process(ctx context.Context, job model.JobMsg) ([]model.Finding, error) {
	switch job.Node.Label {
	case "IP":
		return w.portScan(ctx, job)
	case "Network":
		return w.sweep(ctx, job)
	}
	return nil, fmt.Errorf("nmap: label %s is not IP or Network", job.Node.Label)
}

func (w *nmapWorker) sweep(ctx context.Context, job model.JobMsg) ([]model.Finding, error) {
	p, err := netip.ParsePrefix(job.Node.Value)
	if err != nil || p != p.Masked() || p.Addr().Is4In6() {
		return nil, fmt.Errorf("nmap: %q is not a canonical CIDR prefix", job.Node.Value)
	}
	if err := w.checkPrefix(p, dialpolicy.ParseAllow(job.Config[model.ConfigAllowCIDRs])); err != nil {
		return nil, fmt.Errorf("nmap: %w", err)
	}
	start := time.Now()
	openProof := overlapsAny(w.openOnly, p)
	out, err := w.run(ctx, p.String(), w.sweepArgs(p, openProof))
	if err != nil {
		return nil, err
	}
	up, err := parseUp(out, p, openProof)
	if err != nil {
		return nil, err
	}
	w.log.Info("nmap sweep", "network", p.String(), "up", len(up), "duration", time.Since(start).Round(time.Second).String())
	fs := make([]model.Finding, 0, len(up))
	for _, a := range up {
		ip := model.Node{Label: "IP", Value: a.String(), TenantID: job.TenantID}
		fs = append(fs, model.Finding{Nodes: []model.Node{ip}, Edges: []model.Edge{{Type: "CONTAINS", From: job.Node, To: ip}}})
	}
	return fs, nil
}

func (w *nmapWorker) portScan(ctx context.Context, job model.JobMsg) ([]model.Finding, error) {
	ip, err := netip.ParseAddr(job.Node.Value)
	if err != nil {
		return nil, fmt.Errorf("nmap: %q is not an IP address", job.Node.Value)
	}
	ip = ip.Unmap()
	if err := w.policy.Check(ip, dialpolicy.ParseAllow(job.Config[model.ConfigAllowCIDRs])); err != nil {
		return nil, fmt.Errorf("nmap: %w", err)
	}
	start := time.Now()
	out, err := w.run(ctx, ip.String(), w.args(ip))
	if err != nil {
		return nil, err
	}
	ports, err := parse(out)
	if err != nil {
		return nil, err
	}
	w.log.Info("nmap run", "ip", ip.String(), "open", len(ports), "duration", time.Since(start).Round(time.Second).String())
	return findings(job, ip, ports), nil
}

// run executes nmap with args under jobTimeout and returns its XML output.
func (w *nmapWorker) run(ctx context.Context, target string, args []string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, jobTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, w.bin, args...)
	cmd.Env = []string{"HOME=/tmp"}
	cmd.WaitDelay = 5 * time.Second
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &limitedWriter{w: &stdout, n: outputLimit}
	cmd.Stderr = &stderr
	err := cmd.Run()
	if ctx.Err() == context.DeadlineExceeded {
		return nil, fmt.Errorf("nmap for %s: timed out after %s", target, jobTimeout)
	}
	if err != nil {
		return nil, fmt.Errorf("nmap for %s: %w: %s", target, err, tail(stderr.String(), 300))
	}
	return stdout.Bytes(), nil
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
		Status struct {
			State string `xml:"state,attr"`
		} `xml:"status"`
		Addresses []struct {
			Addr string `xml:"addr,attr"`
			Type string `xml:"addrtype,attr"`
		} `xml:"address"`
		Ports []port `xml:"ports>port"`
	} `xml:"host"`
	Stats struct {
		Finished struct {
			Exit   string `xml:"exit,attr"`
			Errmsg string `xml:"errormsg,attr"`
		} `xml:"finished"`
	} `xml:"runstats"`
}

func decode(b []byte) (nmapRun, error) {
	var run nmapRun
	if err := xml.Unmarshal(b, &run); err != nil {
		return run, fmt.Errorf("read nmap output: %w", err)
	}
	if run.Stats.Finished.Exit == "error" {
		return run, fmt.Errorf("nmap: %s", run.Stats.Finished.Errmsg)
	}
	return run, nil
}

// parseUp returns the up hosts inside p, in nmap's order; with openProof,
// only hosts with an open port.
func parseUp(b []byte, p netip.Prefix, openProof bool) ([]netip.Addr, error) {
	run, err := decode(b)
	if err != nil {
		return nil, err
	}
	var out []netip.Addr
	for _, h := range run.Hosts {
		if h.Status.State != "up" || (openProof && !hasOpen(h.Ports)) {
			continue
		}
		for _, a := range h.Addresses {
			ip, err := netip.ParseAddr(a.Addr)
			if err != nil || (a.Type != "ipv4" && a.Type != "ipv6") || !p.Contains(ip.Unmap()) {
				continue
			}
			out = append(out, ip.Unmap())
		}
	}
	return out, nil
}

func overlapsAny(ps []netip.Prefix, q netip.Prefix) bool {
	for _, p := range ps {
		if p.Overlaps(q) {
			return true
		}
	}
	return false
}

func hasOpen(ps []port) bool {
	for _, p := range ps {
		if p.State.State == "open" {
			return true
		}
	}
	return false
}

// parseCIDRs parses a comma-separated list of canonical prefixes.
func parseCIDRs(csv string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, s := range strings.Split(csv, ",") {
		if s = strings.TrimSpace(s); s == "" {
			continue
		}
		p, err := netip.ParsePrefix(s)
		if err != nil || p != p.Masked() {
			return nil, fmt.Errorf("%q is not a canonical CIDR prefix", s)
		}
		out = append(out, p)
	}
	return out, nil
}

// parse returns the open TCP ports in nmap's XML output.
func parse(b []byte) ([]port, error) {
	run, err := decode(b)
	if err != nil {
		return nil, err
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
	openOnly, err := parseCIDRs(os.Getenv("NMAP_OPEN_PROOF_CIDRS"))
	if err != nil {
		log.Error("NMAP_OPEN_PROOF_CIDRS", "err", err)
		os.Exit(1)
	}
	w.openOnly = openOnly
	log.Info("dial policy", "deny", fmt.Sprint(w.policy.Deny), "open_proof", fmt.Sprint(w.openOnly))
	if err := base.Run(ctx, *natsURL, w, log); err != nil && ctx.Err() == nil {
		log.Error("worker error", "err", err)
		os.Exit(1)
	}
}
