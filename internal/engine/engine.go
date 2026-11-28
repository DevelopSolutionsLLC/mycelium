package engine

import (
	"context"
	"log/slog"
	"time"

	"github.com/DevelopSolutionsLLC/mycelium/internal/model"
	"github.com/DevelopSolutionsLLC/mycelium/internal/natsconn"
	"github.com/google/uuid"
)

// Graph is the part of the graph store the engine uses.
type Graph interface {
	MergeNode(ctx context.Context, n model.Node) error
	MergeFindings(ctx context.Context, findings []model.Finding) error
	ObserveNode(ctx context.Context, scanID string, n model.Node) (bool, error)
}

// Bus is the part of the message bus the engine uses.
type Bus interface {
	PublishJob(ctx context.Context, subject string, job model.JobMsg) error
	SubscribeResults(ctx context.Context, consumerName string, handler func(model.ResultMsg)) error
}

// Engine merges worker results into the graph and dispatches follow-up jobs.
type Engine struct {
	graph Graph
	nats  Bus
	log   *slog.Logger
}

// New returns an Engine over the given graph store and bus.
func New(g Graph, n Bus, log *slog.Logger) *Engine {
	return &Engine{graph: g, nats: n, log: log}
}

// Start begins consuming results from NATS and processing them.
// Blocks until ctx is cancelled.
func (e *Engine) Start(ctx context.Context) error {
	e.log.Info("engine started")
	return e.nats.SubscribeResults(ctx, "engine", func(result model.ResultMsg) {
		e.handleResult(ctx, result)
	})
}

// Seed publishes the initial job for a scan's seed node.
func (e *Engine) Seed(ctx context.Context, scan model.Scan) {
	seedNode := model.Node{
		Label:    scan.SeedType,
		Value:    scan.Seed,
		TenantID: scan.TenantID,
	}
	// Edges from the seed MATCH it, so it must exist before any result lands.
	if err := e.graph.MergeNode(ctx, seedNode); err != nil {
		e.log.Error("merge seed node", "scan", scan.ID, "err", err)
		return
	}
	if _, err := e.graph.ObserveNode(ctx, scan.ID, seedNode); err != nil {
		e.log.Error("observe seed node", "scan", scan.ID, "err", err)
		return
	}
	e.dispatchJobs(ctx, scan.ID, seedNode, true)
}

func (e *Engine) handleResult(ctx context.Context, result model.ResultMsg) {
	if result.Error != "" {
		e.log.Warn("worker error", "worker", result.Worker, "scan", result.ScanID, "err", result.Error)
		return
	}

	// Annotate all edges with scan context before merging.
	for i := range result.Findings {
		for j := range result.Findings[i].Edges {
			if result.Findings[i].Edges[j].Properties == nil {
				result.Findings[i].Edges[j].Properties = map[string]any{}
			}
			result.Findings[i].Edges[j].Properties["scan_id"] = result.ScanID
			result.Findings[i].Edges[j].Properties["via_worker"] = result.Worker
			result.Findings[i].Edges[j].Properties["discovered_at"] = time.Now().Unix()
		}
	}

	if err := e.graph.MergeFindings(ctx, result.Findings); err != nil {
		e.log.Error("merge findings", "scan", result.ScanID, "err", err)
		return
	}

	// A node is dispatched once per scan, the first time the scan sees it.
	for _, f := range result.Findings {
		for _, n := range f.Nodes {
			fresh, err := e.graph.ObserveNode(ctx, result.ScanID, n)
			if err != nil {
				e.log.Error("observe node", "scan", result.ScanID, "uid", n.UID(), "err", err)
				continue
			}
			if fresh {
				e.dispatchJobs(ctx, result.ScanID, n, false)
			}
		}
	}
}

func (e *Engine) dispatchJobs(ctx context.Context, scanID string, n model.Node, isSeed bool) {
	subjects, ok := natsconn.LabelSubjects[n.Label]
	if !ok {
		if isSeed {
			e.log.Warn("no workers registered for seed label", "label", n.Label)
		}
		return
	}
	for _, subject := range subjects {
		job := model.JobMsg{
			JobID:    uuid.New().String(),
			ScanID:   scanID,
			TenantID: n.TenantID,
			Node:     n,
		}
		if err := e.nats.PublishJob(ctx, subject, job); err != nil {
			e.log.Error("publish job", "subject", subject, "err", err)
		} else {
			e.log.Debug("dispatched job", "subject", subject, "node", n.Value, "scan", scanID)
		}
	}
}
