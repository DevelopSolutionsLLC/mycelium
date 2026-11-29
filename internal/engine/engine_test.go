package engine

import (
	"context"
	"io"
	"log/slog"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/DevelopSolutionsLLC/mycelium/internal/model"
	"github.com/DevelopSolutionsLLC/mycelium/internal/natsconn"
)

// routes is how many jobs one node of label dispatches in a scan without
// PassiveExternal.
func routes(label string) int {
	n := 0
	for _, s := range natsconn.LabelSubjects[label] {
		if !natsconn.ExternalSubjects[s] && !natsconn.VulnScanSubjects[s] && !natsconn.PortScanSubjects[s] {
			n++
		}
	}
	return n
}

type fakeGraph struct {
	mu       sync.Mutex
	nodes    map[string]model.Node
	edges    []model.Edge
	counts   map[string]int
	observed map[string]bool
	maxNodes int            // 0 = unlimited, as Tenant.max_nodes_per_scan
	jobs     map[string]int // dispatched minus done, per scan
	finished map[string]bool
	inScope  map[string]bool // by scan|label|uid
	scans    map[string]model.Scan
	scope    model.TenantScope
}

func newFakeGraph() *fakeGraph {
	return &fakeGraph{nodes: map[string]model.Node{}, counts: map[string]int{}, observed: map[string]bool{}, jobs: map[string]int{}, finished: map[string]bool{},
		inScope: map[string]bool{}, scans: map[string]model.Scan{}}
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

func (g *fakeGraph) ScanScope(_ context.Context, scanID string) (model.Scan, model.TenantScope, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.scans[scanID], g.scope, nil
}

func (g *fakeGraph) ObserveNode(_ context.Context, scanID string, n model.Node, in bool) (bool, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	key := scanID + "|" + n.Label + "|" + n.UID()
	if g.observed[key] || (g.maxNodes > 0 && g.counts[scanID] >= g.maxNodes) {
		return false, nil
	}
	g.observed[key] = true
	g.inScope[key] = in
	g.counts[scanID]++
	return true, nil
}

func (g *fakeGraph) AddJobs(_ context.Context, scanID string, n int) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.jobs[scanID] += n
	return nil
}

func (g *fakeGraph) FinishJobs(_ context.Context, scanID string, n int) (bool, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.jobs[scanID] -= n
	if g.jobs[scanID] <= 0 && !g.finished[scanID] {
		g.finished[scanID] = true
		return true, nil
	}
	return false, nil
}

func (g *fakeGraph) FailIdleScans(context.Context, time.Time) (int, error) { return 0, nil }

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

// seed registers a scan with the fake graph and seeds it.
func seed(e *Engine, g *fakeGraph, id, label, value string) {
	scan := model.Scan{ID: id, TenantID: "t1", Seed: value, SeedType: label}
	g.mu.Lock()
	g.scans[id] = scan
	g.mu.Unlock()
	e.Seed(context.Background(), scan)
}

func TestSeedStoresSeedBeforeDispatch(t *testing.T) {
	e, g, b := newTestEngine()
	seed(e, g, "s1", "Domain", "example.com")

	if _, ok := g.nodes["t1:example.com"]; !ok {
		t.Fatal("seed node not stored")
	}
	if got := b.subjectsFor("example.com"); len(got) == 0 {
		t.Fatal("no job dispatched for the seed")
	}
}

func TestHandleResultDispatchesNodesNewToTheScan(t *testing.T) {
	e, g, b := newTestEngine()
	ctx := context.Background()
	seed := model.Node{Label: "Domain", Value: "example.com", TenantID: "t1"}
	known := model.Node{Label: "IP", Value: "192.0.2.1", TenantID: "t1"}
	fresh := model.Node{Label: "Hostname", Value: "ns1.example.com", TenantID: "t1"}
	g.scans["s1"] = model.Scan{ID: "s1", Seed: "example.com", SeedType: "Domain"}
	_, _ = g.ObserveNode(ctx, "s1", seed, true)
	_, _ = g.ObserveNode(ctx, "s1", known, true)

	e.handleResult(ctx, model.ResultMsg{
		ScanID: "s1", TenantID: "t1", Worker: "dns",
		Findings: []model.Finding{
			{Nodes: []model.Node{known}, Edges: []model.Edge{{Type: "RESOLVES_TO", From: seed, To: known}}},
			{Nodes: []model.Node{fresh, fresh}, Edges: []model.Edge{{Type: "HAS_NS", From: seed, To: fresh}}},
		},
	})

	if got := b.subjectsFor("192.0.2.1"); len(got) != 0 {
		t.Errorf("node already observed by the scan dispatched to %v", got)
	}
	if got := b.subjectsFor("ns1.example.com"); len(got) != routes("Hostname") {
		t.Errorf("new node dispatched %d times, want once per route", len(got))
	}
	if g.counts["s1"] != 3 {
		t.Errorf("node count = %d, want 3", g.counts["s1"])
	}
	for _, edge := range g.edges {
		if edge.Properties["scan_id"] != "s1" || edge.Properties["via_worker"] != "dns" {
			t.Errorf("edge %s lacks scan annotations: %v", edge.Type, edge.Properties)
		}
	}
}

func TestSecondScanDispatchesAgain(t *testing.T) {
	e, g, b := newTestEngine()
	for _, id := range []string{"s1", "s2"} {
		seed(e, g, id, "Domain", "example.com")
	}
	if got := b.subjectsFor("example.com"); len(got) != 2*routes("Domain") {
		t.Errorf("seed dispatched %d times across two scans, want once per route per scan", len(got))
	}
	if g.counts["s1"] != 1 || g.counts["s2"] != 1 {
		t.Errorf("counts %v, want 1 each", g.counts)
	}
}

func TestQuotaStopsDispatch(t *testing.T) {
	e, g, b := newTestEngine()
	g.maxNodes = 2
	seed(e, g, "s1", "Domain", "example.com")
	var f model.Finding
	for _, v := range []string{"a.example.com", "b.example.com", "c.example.com"} {
		f.Nodes = append(f.Nodes, model.Node{Label: "Hostname", Value: v, TenantID: "t1"})
	}
	e.handleResult(context.Background(), model.ResultMsg{ScanID: "s1", Worker: "dns", Findings: []model.Finding{f}})
	if g.counts["s1"] != 2 {
		t.Errorf("node count = %d, want the quota 2", g.counts["s1"])
	}
	if got := len(b.subjectsFor("b.example.com")) + len(b.subjectsFor("c.example.com")); got != 0 {
		t.Errorf("%d jobs dispatched past the quota", got)
	}
}

// A consumer replaying its stream redelivers results for finished scans.
func TestHandleResultDropsEndedScan(t *testing.T) {
	e, g, b := newTestEngine()
	ctx := context.Background()
	g.scans["s1"] = model.Scan{ID: "s1", Seed: "example.com", SeedType: "Domain", Status: model.ScanStatusCompleted}
	fresh := model.Node{Label: "Hostname", Value: "www.example.com", TenantID: "t1"}

	e.handleResult(ctx, model.ResultMsg{
		ScanID: "s1", TenantID: "t1", Worker: "dns",
		Findings: []model.Finding{{Nodes: []model.Node{fresh}}},
	})

	if _, ok := g.nodes[fresh.UID()]; ok {
		t.Error("finding merged for a completed scan")
	}
	if got := b.subjectsFor("www.example.com"); len(got) != 0 {
		t.Errorf("completed scan dispatched %v", got)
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

func TestScanCompletesWhenEveryJobReports(t *testing.T) {
	e, g, _ := newTestEngine()
	ctx := context.Background()
	seed(e, g, "s1", "Domain", "example.com")
	if g.finished["s1"] {
		t.Fatal("completed with the seed jobs outstanding")
	}
	host := model.Node{Label: "Hostname", Value: "www.example.com", TenantID: "t1"}
	// The first seed job finds a host; every other job reports nothing.
	e.handleResult(ctx, model.ResultMsg{ScanID: "s1", Worker: "dns",
		Findings: []model.Finding{{Nodes: []model.Node{host}}}})
	outstanding := routes("Domain") - 1 + routes("Hostname")
	for i := 0; i < outstanding; i++ {
		if g.finished["s1"] {
			t.Fatalf("completed with %d jobs outstanding", outstanding-i)
		}
		e.handleResult(ctx, model.ResultMsg{ScanID: "s1", Worker: "http", Error: "no response"})
	}
	if !g.finished["s1"] {
		t.Fatalf("not completed after all jobs reported (outstanding %d)", g.jobs["s1"])
	}
}

func TestSeedWithoutWorkerCompletes(t *testing.T) {
	e, g, _ := newTestEngine()
	seed(e, g, "s1", "ASN", "AS64500") // no worker handles ASN
	if !g.finished["s1"] {
		t.Error("scan with no routable seed did not complete")
	}
}

func TestOutOfScopeNodesAreRecordedNotDispatched(t *testing.T) {
	e, g, b := newTestEngine()
	g.scope = model.TenantScope{CIDRs: []string{"192.168.101.0/24"}}
	seed(e, g, "s1", "Domain", "example.com")
	mx := model.Node{Label: "Hostname", Value: "aspmx.l.google.com", TenantID: "t1"}
	www := model.Node{Label: "Hostname", Value: "www.example.com", TenantID: "t1"}
	e.handleResult(context.Background(), model.ResultMsg{ScanID: "s1", Worker: "dns",
		Findings: []model.Finding{{Nodes: []model.Node{mx, www}}}})

	if got := b.subjectsFor(mx.Value); len(got) != 0 {
		t.Errorf("third-party MX dispatched to %v", got)
	}
	if g.inScope["s1|Hostname|"+mx.UID()] {
		t.Error("third-party MX recorded in scope")
	}
	if got := b.subjectsFor(www.Value); len(got) != routes("Hostname") {
		t.Fatalf("in-scope host dispatched %d times, want once per route", len(got))
	}
	for _, p := range b.jobs {
		if got := p.job.Config[model.ConfigAllowCIDRs]; got != "192.168.101.0/24" {
			t.Errorf("job for %s carries allow_cidrs %q", p.job.Node.Value, got)
		}
	}
}

func TestExternalWorkersOnlyWhenScanAllows(t *testing.T) {
	for _, allow := range []bool{false, true} {
		e, g, b := newTestEngine()
		scan := model.Scan{ID: "s1", TenantID: "t1", Seed: "example.com", SeedType: "Domain", PassiveExternal: allow}
		g.scans["s1"] = scan
		e.Seed(context.Background(), scan)
		got := false
		for _, s := range b.subjectsFor("example.com") {
			if natsconn.ExternalSubjects[s] {
				got = true
			}
		}
		if got != allow {
			t.Errorf("passive_external=%v: external job dispatched=%v", allow, got)
		}
		if g.jobs["s1"] != len(b.jobs) {
			t.Errorf("passive_external=%v: counted %d jobs, published %d", allow, g.jobs["s1"], len(b.jobs))
		}
	}
}

func TestVulnScanWorkersOnlyWhenScanAllows(t *testing.T) {
	saved := natsconn.LabelSubjects["URL"]
	natsconn.LabelSubjects["URL"] = []string{natsconn.SubjectJobNuclei}
	t.Cleanup(func() {
		if saved == nil {
			delete(natsconn.LabelSubjects, "URL")
		} else {
			natsconn.LabelSubjects["URL"] = saved
		}
	})
	for _, profile := range []string{"", "detect"} {
		e, g, b := newTestEngine()
		scan := model.Scan{ID: "s1", TenantID: "t1", Seed: "http://192.0.2.1/", SeedType: "URL", VulnScan: profile}
		g.scans["s1"] = scan
		e.Seed(context.Background(), scan)
		got := b.subjectsFor(scan.Seed)
		if want := profile != ""; (len(got) == 1) != want {
			t.Errorf("vuln_scan=%q: dispatched %v", profile, got)
		}
		for _, p := range b.jobs {
			if p.job.Config[model.ConfigVulnProfile] != profile {
				t.Errorf("vuln_scan=%q: job carries profile %q", profile, p.job.Config[model.ConfigVulnProfile])
			}
		}
		if g.jobs["s1"] != len(b.jobs) {
			t.Errorf("vuln_scan=%q: counted %d jobs, published %d", profile, g.jobs["s1"], len(b.jobs))
		}
	}
}

func TestPortScanWorkersOnlyWhenScanAllows(t *testing.T) {
	saved := natsconn.LabelSubjects["IP"]
	natsconn.LabelSubjects["IP"] = append(append([]string{}, saved...), natsconn.SubjectJobNmap)
	t.Cleanup(func() { natsconn.LabelSubjects["IP"] = saved })
	for _, allow := range []bool{false, true} {
		e, g, b := newTestEngine()
		scan := model.Scan{ID: "s1", TenantID: "t1", Seed: "192.0.2.1", SeedType: "IP", PortScan: allow}
		g.scans["s1"] = scan
		e.Seed(context.Background(), scan)
		got := false
		for _, s := range b.subjectsFor(scan.Seed) {
			if s == natsconn.SubjectJobNmap {
				got = true
			}
		}
		if got != allow {
			t.Errorf("port_scan=%v: nmap dispatched=%v", allow, got)
		}
		if g.jobs["s1"] != len(b.jobs) {
			t.Errorf("port_scan=%v: counted %d jobs, published %d", allow, g.jobs["s1"], len(b.jobs))
		}
	}
}

func TestJobCompletesOnLastPartOnly(t *testing.T) {
	e, g, _ := newTestEngine()
	ctx := context.Background()
	g.scans["s1"] = model.Scan{ID: "s1", TenantID: "t1", Seed: "192.0.2.1", SeedType: "IP"}
	_ = g.AddJobs(ctx, "s1", 1)
	e.handleResult(ctx, model.ResultMsg{ScanID: "s1", Worker: "w", Part: 0, More: true})
	if g.finished["s1"] {
		t.Fatal("completed on a part with More set")
	}
	e.handleResult(ctx, model.ResultMsg{ScanID: "s1", Worker: "w", Part: 1})
	if !g.finished["s1"] {
		t.Fatal("not completed on the last part")
	}
}
