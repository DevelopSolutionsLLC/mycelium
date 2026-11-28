package engine

import (
	"context"
	"io"
	"log/slog"
	"sort"
	"sync"
	"testing"

	"github.com/DevelopSolutionsLLC/mycelium/internal/model"
)

type fakeGraph struct {
	mu     sync.Mutex
	nodes  map[string]model.Node
	edges  []model.Edge
	counts map[string]int
}

func newFakeGraph() *fakeGraph {
	return &fakeGraph{nodes: map[string]model.Node{}, counts: map[string]int{}}
}

func (g *fakeGraph) MergeNode(_ context.Context, n model.Node) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.nodes[n.UID()] = n
	return nil
}

func (g *fakeGraph) MergeFindings(ctx context.Context, fs []model.Finding) error {
	for _, f := range fs {
		for _, n := range f.Nodes {
			_ = g.MergeNode(ctx, n)
		}
		g.mu.Lock()
		g.edges = append(g.edges, f.Edges...)
		g.mu.Unlock()
	}
	return nil
}

func (g *fakeGraph) IsNodeSeen(_ context.Context, uid string) (bool, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	_, ok := g.nodes[uid]
	return ok, nil
}

func (g *fakeGraph) IncrementNodeCount(_ context.Context, scanID string, d int) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.counts[scanID] += d
	return nil
}

type published struct {
	subject string
	job     model.JobMsg
}

type fakeBus struct {
	mu   sync.Mutex
	jobs []published
}

func (b *fakeBus) PublishJob(_ context.Context, subject string, job model.JobMsg) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.jobs = append(b.jobs, published{subject, job})
	return nil
}

func (b *fakeBus) SubscribeResults(ctx context.Context, _ string, _ func(model.ResultMsg)) error {
	<-ctx.Done()
	return nil
}

func (b *fakeBus) subjectsFor(value string) []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []string
	for _, p := range b.jobs {
		if p.job.Node.Value == value {
			out = append(out, p.subject)
		}
	}
	sort.Strings(out)
	return out
}

func newTestEngine() (*Engine, *fakeGraph, *fakeBus) {
	g, b := newFakeGraph(), &fakeBus{}
	return New(g, b, slog.New(slog.NewTextHandler(io.Discard, nil))), g, b
}

func TestSeedStoresSeedBeforeDispatch(t *testing.T) {
	e, g, b := newTestEngine()
	scan := model.Scan{ID: "s1", TenantID: "t1", Seed: "example.com", SeedType: "Domain"}

	e.Seed(context.Background(), scan)

	if _, ok := g.nodes["t1:example.com"]; !ok {
		t.Fatal("seed node not stored")
	}
	if got := b.subjectsFor("example.com"); len(got) == 0 {
		t.Fatal("no job dispatched for the seed")
	}
}

func TestHandleResultDispatchesOnlyNewNodes(t *testing.T) {
	e, g, b := newTestEngine()
	ctx := context.Background()
	seed := model.Node{Label: "Domain", Value: "example.com", TenantID: "t1"}
	known := model.Node{Label: "IP", Value: "192.0.2.1", TenantID: "t1"}
	fresh := model.Node{Label: "Hostname", Value: "ns1.example.com", TenantID: "t1"}
	_ = g.MergeNode(ctx, seed)
	_ = g.MergeNode(ctx, known)

	e.handleResult(ctx, model.ResultMsg{
		ScanID: "s1", TenantID: "t1", Worker: "dns",
		Findings: []model.Finding{
			{Nodes: []model.Node{known}, Edges: []model.Edge{{Type: "RESOLVES_TO", From: seed, To: known}}},
			{Nodes: []model.Node{fresh, fresh}, Edges: []model.Edge{{Type: "HAS_NS", From: seed, To: fresh}}},
		},
	})

	if got := b.subjectsFor("192.0.2.1"); len(got) != 0 {
		t.Errorf("known node dispatched to %v", got)
	}
	if got := b.subjectsFor("ns1.example.com"); len(got) == 0 {
		t.Error("new node not dispatched")
	}
	if g.counts["s1"] != 1 {
		t.Errorf("node count = %d, want 1 (duplicate in one result counted once)", g.counts["s1"])
	}
	for _, edge := range g.edges {
		if edge.Properties["scan_id"] != "s1" || edge.Properties["via_worker"] != "dns" {
			t.Errorf("edge %s lacks scan annotations: %v", edge.Type, edge.Properties)
		}
	}
}

func TestHandleResultIgnoresWorkerError(t *testing.T) {
	e, g, b := newTestEngine()
	e.handleResult(context.Background(), model.ResultMsg{
		ScanID: "s1", Worker: "dns", Error: "lookup failed",
		Findings: []model.Finding{{Nodes: []model.Node{{Label: "IP", Value: "192.0.2.9", TenantID: "t1"}}}},
	})
	if len(g.nodes) != 0 || len(b.jobs) != 0 {
		t.Errorf("error result merged %d nodes and dispatched %d jobs", len(g.nodes), len(b.jobs))
	}
}
