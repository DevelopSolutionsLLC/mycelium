package engine

import (
	"context"
	"errors"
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

// IdleTimeout is how long every scan may go without job activity before
// the watchdog marks the running ones errored.
const IdleTimeout = 15 * time.Minute

// Engine merges worker results into the graph and dispatches follow-up jobs.
type Engine struct {
	graph Graph
	nats  Bus
	log   *slog.Logger

	mu    sync.Mutex
	scans map[string]scanPolicy // by scan ID, while the scan runs
}

// scanPolicy is what a scan may dispatch: nodes inside its scope, and
// external workers only when the scan allows them.
type scanPolicy struct {
	scope    scope.Scope
	external bool
	vuln     string // the scan's VulnScan profile; empty disables vuln-scan workers
	portScan bool
}

// New returns an Engine over the given graph store and bus.
func New(g Graph, n Bus, log *slog.Logger) *Engine {
	return &Engine{graph: g, nats: n, log: log, scans: map[string]scanPolicy{}}
}

// policyFor returns a scan's policy: its tenant's scope plus its seed, and
// whether it may use external workers.
func (e *Engine) policyFor(ctx context.Context, scanID string) (scanPolicy, error) {
	e.mu.Lock()
	p, ok := e.scans[scanID]
	e.mu.Unlock()
	if ok {
		return p, nil
	}
	scan, ts, err := e.graph.ScanScope(ctx, scanID)
	if err != nil {
		return scanPolicy{}, err
	}
	if ended(scan.Status) {
		return scanPolicy{}, errScanEnded
	}
	sc, err := scope.New(ts.Domains, ts.CIDRs)
	if err != nil {
		return scanPolicy{}, err
	}
	p = scanPolicy{scope: sc.WithSeed(scan.SeedType, scan.Seed), external: scan.PassiveExternal, vuln: scan.VulnScan, portScan: scan.PortScan}
	e.mu.Lock()
	e.scans[scanID] = p
	e.mu.Unlock()
	return p, nil
}

// errScanEnded rejects a result for a scan that is no longer running: a
// replayed or late result must not merge findings or dispatch jobs.
var errScanEnded = errors.New("scan has ended")

func ended(status string) bool {
	switch status {
	case model.ScanStatusCompleted, model.ScanStatusStopped, model.ScanStatusError:
		return true
	}
	return false
}

// watchIdle marks running scans errored when all jobs stop reporting, as
// when a worker dies holding a job that exhausts its deliveries.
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
				// Drop cached policies so the failed scans' late results end.
				e.mu.Lock()
				clear(e.scans)
				e.mu.Unlock()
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
		delete(e.scans, scanID)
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
	p, err := e.policyFor(ctx, scan.ID)
	if err != nil {
		e.log.Error("load scan scope", "scan", scan.ID, "err", err)
		return
	}
	if _, err := e.graph.ObserveNode(ctx, scan.ID, seedNode, true); err != nil {
		e.log.Error("observe seed node", "scan", scan.ID, "err", err)
		return
	}
	e.dispatchJobs(ctx, scan.ID, seedNode, p, true)
	// Completes a scan whose seed has no worker; otherwise a no-op.
	e.finish(ctx, scan.ID, 0)
}

// handleResult merges one job's result. The job is counted done last, so
// the follow-up jobs it dispatches are counted before the scan can complete.
func (e *Engine) handleResult(ctx context.Context, result model.ResultMsg) {
	if !result.More {
		defer e.finish(ctx, result.ScanID, 1)
	}
	if result.Error != "" {
		e.log.Warn("worker error", "worker", result.Worker, "scan", result.ScanID, "err", result.Error)
		return
	}

	// Without a scope nothing may be dispatched, so nothing is merged.
	p, err := e.policyFor(ctx, result.ScanID)
	if errors.Is(err, errScanEnded) {
		e.log.Debug("drop result for ended scan", "worker", result.Worker, "scan", result.ScanID)
		return
	}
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
			in := p.scope.Contains(n)
			fresh, err := e.graph.ObserveNode(ctx, result.ScanID, n, in)
			if err != nil {
				e.log.Error("observe node", "scan", result.ScanID, "uid", n.UID(), "err", err)
				continue
			}
			if fresh && in {
				e.dispatchJobs(ctx, result.ScanID, n, p, false)
			}
		}
	}
}

func (e *Engine) dispatchJobs(ctx context.Context, scanID string, n model.Node, p scanPolicy, isSeed bool) {
	routed, ok := natsconn.LabelSubjects[n.Label]
	var subjects []string
	for _, s := range routed {
		if natsconn.ExternalSubjects[s] && !p.external {
			continue
		}
		if natsconn.VulnScanSubjects[s] && p.vuln == "" {
			continue
		}
		if natsconn.PortScanSubjects[s] && !p.portScan {
			continue
		}
		subjects = append(subjects, s)
	}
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
			Config:   map[string]string{model.ConfigAllowCIDRs: strings.Join(p.scope.CIDRs(), ",")},
		}
		if natsconn.VulnScanSubjects[subject] {
			job.Config[model.ConfigVulnProfile] = p.vuln
		}
		if err := e.nats.PublishJob(ctx, subject, job); err != nil {
			e.log.Error("publish job", "subject", subject, "err", err)
			e.finish(ctx, scanID, 1)
		} else {
			e.log.Debug("dispatched job", "subject", subject, "node", n.Value, "scan", scanID)
		}
	}
}
