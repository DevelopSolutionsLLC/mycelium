package engine

import (
	"context"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/DevelopSolutionsLLC/mycelium/internal/model"
	"github.com/DevelopSolutionsLLC/mycelium/internal/natsconn"
	"github.com/DevelopSolutionsLLC/mycelium/internal/scope"
	"github.com/google/uuid"
)

// Graph is the part of the graph store the engine uses.
type Graph interface {
	MergeNode(ctx context.Context, n model.Node) error
	MergeFindings(ctx context.Context, findings []model.Finding) error
	ObserveNode(ctx context.Context, scanID string, n model.Node, inScope bool) (bool, error)
	ScanScope(ctx context.Context, scanID string) (model.Scan, model.TenantScope, error)
	AddJobs(ctx context.Context, scanID string, n int) error
	FinishJobs(ctx context.Context, scanID string, n int) (bool, error)
	FailIdleScans(ctx context.Context, cutoff time.Time) (int, error)
}

// Bus is the part of the message bus the engine uses.
type Bus interface {
	PublishJob(ctx context.Context, subject string, job model.JobMsg) error
	SubscribeResults(ctx context.Context, consumerName string, handler func(model.ResultMsg)) error
}

// IdleTimeout is how long a running scan may go without job activity
// before the watchdog marks it errored.
const IdleTimeout = 15 * time.Minute

// Engine merges worker results into the graph and dispatches follow-up jobs.
type Engine struct {
	graph Graph
	nats  Bus
	log   *slog.Logger

	mu     sync.Mutex
	scopes map[string]scope.Scope // by scan ID, while the scan runs
}

// New returns an Engine over the given graph store and bus.
func New(g Graph, n Bus, log *slog.Logger) *Engine {
	return &Engine{graph: g, nats: n, log: log, scopes: map[string]scope.Scope{}}
}

// scopeFor returns a scan's scope: its tenant's scope plus its seed.
func (e *Engine) scopeFor(ctx context.Context, scanID string) (scope.Scope, error) {
	e.mu.Lock()
	sc, ok := e.scopes[scanID]
	e.mu.Unlock()
	if ok {
		return sc, nil
	}
	scan, ts, err := e.graph.ScanScope(ctx, scanID)
	if err != nil {
		return scope.Scope{}, err
	}
	sc, err = scope.New(ts.Domains, ts.CIDRs)
	if err != nil {
		return scope.Scope{}, err
	}
	sc = sc.WithSeed(scan.SeedType, scan.Seed)
	e.mu.Lock()
	e.scopes[scanID] = sc
	e.mu.Unlock()
	return sc, nil
}

// watchIdle marks scans errored when their jobs stop reporting, as when a
// worker dies holding a job that exhausts its deliveries.
func (e *Engine) watchIdle(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			n, err := e.graph.FailIdleScans(ctx, now.Add(-IdleTimeout))
			if err != nil {
				e.log.Error("fail idle scans", "err", err)
			} else if n > 0 {
				e.log.Warn("idle scans marked error", "count", n, "idle", IdleTimeout)
			}
		}
	}
}

// finish counts n jobs done for a scan and logs when that completes it.
func (e *Engine) finish(ctx context.Context, scanID string, n int) {
	done, err := e.graph.FinishJobs(ctx, scanID, n)
	if err != nil {
		e.log.Error("finish jobs", "scan", scanID, "err", err)
	} else if done {
		e.mu.Lock()
		delete(e.scopes, scanID)
		e.mu.Unlock()
		e.log.Info("scan completed", "scan", scanID)
	}
}

// Start begins consuming results from NATS and processing them.
// Blocks until ctx is cancelled.
func (e *Engine) Start(ctx context.Context) error {
	e.log.Info("engine started")
	go e.watchIdle(ctx)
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
	sc, err := e.scopeFor(ctx, scan.ID)
	if err != nil {
		e.log.Error("load scan scope", "scan", scan.ID, "err", err)
		return
	}
	if _, err := e.graph.ObserveNode(ctx, scan.ID, seedNode, true); err != nil {
		e.log.Error("observe seed node", "scan", scan.ID, "err", err)
		return
	}
	e.dispatchJobs(ctx, scan.ID, seedNode, sc, true)
	// Completes a scan whose seed has no worker; otherwise a no-op.
	e.finish(ctx, scan.ID, 0)
}

// handleResult merges one job's result. The job is counted done last, so
// the follow-up jobs it dispatches are counted before the scan can complete.
func (e *Engine) handleResult(ctx context.Context, result model.ResultMsg) {
	defer e.finish(ctx, result.ScanID, 1)
	if result.Error != "" {
		e.log.Warn("worker error", "worker", result.Worker, "scan", result.ScanID, "err", result.Error)
		return
	}

	// Without a scope nothing may be dispatched, so nothing is merged.
	sc, err := e.scopeFor(ctx, result.ScanID)
	if err != nil {
		e.log.Error("load scan scope", "scan", result.ScanID, "err", err)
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

	// A node is dispatched once per scan, the first time the scan sees it,
	// and only inside the scan's scope: a third-party MX is recorded only.
	for _, f := range result.Findings {
		for _, n := range f.Nodes {
			in := sc.Contains(n)
			fresh, err := e.graph.ObserveNode(ctx, result.ScanID, n, in)
			if err != nil {
				e.log.Error("observe node", "scan", result.ScanID, "uid", n.UID(), "err", err)
				continue
			}
			if fresh && in {
				e.dispatchJobs(ctx, result.ScanID, n, sc, false)
			}
		}
	}
}

func (e *Engine) dispatchJobs(ctx context.Context, scanID string, n model.Node, sc scope.Scope, isSeed bool) {
	subjects, ok := natsconn.LabelSubjects[n.Label]
	if !ok {
		if isSeed {
			e.log.Warn("no workers registered for seed label", "label", n.Label)
		}
		return
	}
	// Counted before publishing so a fast result cannot complete the scan.
	if err := e.graph.AddJobs(ctx, scanID, len(subjects)); err != nil {
		e.log.Error("count jobs", "scan", scanID, "err", err)
		return
	}
	for _, subject := range subjects {
		job := model.JobMsg{
			JobID:    uuid.New().String(),
			ScanID:   scanID,
			TenantID: n.TenantID,
			Node:     n,
			Config:   map[string]string{model.ConfigAllowCIDRs: strings.Join(sc.CIDRs(), ",")},
		}
		if err := e.nats.PublishJob(ctx, subject, job); err != nil {
			e.log.Error("publish job", "subject", subject, "err", err)
			e.finish(ctx, scanID, 1)
		} else {
			e.log.Debug("dispatched job", "subject", subject, "node", n.Value, "scan", scanID)
		}
	}
}
