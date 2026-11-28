package main

import (
	"context"
	"flag"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/DevelopSolutionsLLC/mycelium/internal/model"
	"github.com/DevelopSolutionsLLC/mycelium/internal/natsconn"
	"github.com/DevelopSolutionsLLC/mycelium/workers/base"
)

type dnsWorker struct {
	resolver *net.Resolver
}

func (w *dnsWorker) Name() string    { return "dns" }
func (w *dnsWorker) Subject() string { return natsconn.SubjectJobDNS }

func (w *dnsWorker) Process(ctx context.Context, job model.JobMsg) ([]model.Finding, error) {
	if job.Node.Label == "IP" {
		return w.reverse(ctx, job), nil
	}
	var findings []model.Finding

	// A/AAAA records
	ips, err := w.resolver.LookupHost(ctx, job.Node.Value)
	if err == nil {
		for _, ip := range ips {
			ipNode := model.Node{
				Label:    "IP",
				Value:    ip,
				TenantID: job.TenantID,
			}
			findings = append(findings, model.Finding{
				Nodes: []model.Node{ipNode},
				Edges: []model.Edge{{
					Type: "RESOLVES_TO",
					From: job.Node,
					To:   ipNode,
				}},
			})
		}
	}

	// MX records
	mxRecords, err := w.resolver.LookupMX(ctx, job.Node.Value)
	if err == nil {
		for _, mx := range mxRecords {
			host := strings.TrimSuffix(mx.Host, ".")
			if host == "" {
				continue
			}
			mxNode := model.Node{
				Label:      "Hostname",
				Value:      host,
				TenantID:   job.TenantID,
				Properties: map[string]any{"mx_preference": mx.Pref},
			}
			findings = append(findings, model.Finding{
				Nodes: []model.Node{mxNode},
				Edges: []model.Edge{{
					Type: "HAS_MX",
					From: job.Node,
					To:   mxNode,
				}},
			})
		}
	}

	// NS records
	nsRecords, err := w.resolver.LookupNS(ctx, job.Node.Value)
	if err == nil {
		for _, ns := range nsRecords {
			host := strings.TrimSuffix(ns.Host, ".")
			nsNode := model.Node{
				Label:    "Hostname",
				Value:    host,
				TenantID: job.TenantID,
			}
			findings = append(findings, model.Finding{
				Nodes: []model.Node{nsNode},
				Edges: []model.Edge{{
					Type: "HAS_NS",
					From: job.Node,
					To:   nsNode,
				}},
			})
		}
	}

	return findings, nil
}

// reverse records each PTR name of an IP as a Hostname that resolves to it.
// A missing PTR record is the common case, not an error.
func (w *dnsWorker) reverse(ctx context.Context, job model.JobMsg) []model.Finding {
	names, err := w.resolver.LookupAddr(ctx, job.Node.Value)
	if err != nil {
		return nil
	}
	var findings []model.Finding
	for _, name := range names {
		host := strings.ToLower(strings.TrimSuffix(name, "."))
		if host == "" {
			continue
		}
		h := model.Node{Label: "Hostname", Value: host, TenantID: job.TenantID,
			Properties: map[string]any{"from_ptr": true}}
		findings = append(findings, model.Finding{
			Nodes: []model.Node{h},
			Edges: []model.Edge{{Type: "RESOLVES_TO", From: h, To: job.Node}},
		})
	}
	return findings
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

	w := &dnsWorker{resolver: net.DefaultResolver}
	if err := base.Run(ctx, *natsURL, w, log); err != nil && ctx.Err() == nil {
		log.Error("worker error", "err", err)
		os.Exit(1)
	}
}
