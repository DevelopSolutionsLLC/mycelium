package graph

import (
	"context"
	"fmt"
	"time"

	"github.com/DevelopSolutionsLLC/mycelium/internal/model"
	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
)

func (c *Client) CreateScan(ctx context.Context, s model.Scan) error {
	_, err := neo4j.ExecuteQuery(ctx, c.driver,
		`MERGE (t:Tenant {id: $tid})
		 CREATE (s:Scan {
		   id: $id, seed: $seed, seed_type: $seedType,
		   status: $status, node_count: 0, passive_external: $passiveExternal,
		   vuln_scan: $vulnScan, port_scan: $portScan,
		   jobs_dispatched: 0, jobs_done: 0,
		   started_at: $startedAt, updated_at: $startedAt, tenant_id: $tid
		 })
		 CREATE (t)-[:OWNS]->(s)`,
		map[string]any{
			"id":              s.ID,
			"seed":            s.Seed,
			"seedType":        s.SeedType,
			"passiveExternal": s.PassiveExternal,
			"vulnScan":        s.VulnScan,
			"portScan":        s.PortScan,
			"status":          s.Status,
			"startedAt":       s.StartedAt.Unix(),
			"tid":             s.TenantID,
		},
		neo4j.EagerResultTransformer,
		neo4j.ExecuteQueryWithDatabase(c.database),
	)
	return err
}

func (c *Client) GetScan(ctx context.Context, scanID, tenantID string) (*model.Scan, error) {
	result, err := neo4j.ExecuteQuery(ctx, c.driver,
		`MATCH (t:Tenant {id: $tid})-[:OWNS]->(s:Scan {id: $id})
		 RETURN s`,
		map[string]any{"id": scanID, "tid": tenantID},
		neo4j.EagerResultTransformer,
		neo4j.ExecuteQueryWithDatabase(c.database),
	)
	if err != nil {
		return nil, err
	}
	if len(result.Records) == 0 {
		return nil, fmt.Errorf("scan %s not found", scanID)
	}
	return recordToScan(result.Records[0], tenantID)
}

func (c *Client) ListScans(ctx context.Context, tenantID string) ([]model.Scan, error) {
	result, err := neo4j.ExecuteQuery(ctx, c.driver,
		`MATCH (t:Tenant {id: $tid})-[:OWNS]->(s:Scan)
		 RETURN s ORDER BY s.started_at DESC`,
		map[string]any{"tid": tenantID},
		neo4j.EagerResultTransformer,
		neo4j.ExecuteQueryWithDatabase(c.database),
	)
	if err != nil {
		return nil, err
	}
	scans := make([]model.Scan, 0, len(result.Records))
	for _, rec := range result.Records {
		s, err := recordToScan(rec, tenantID)
		if err != nil {
			continue
		}
		scans = append(scans, *s)
	}
	return scans, nil
}

func (c *Client) UpdateScanStatus(ctx context.Context, scanID, status string) error {
	params := map[string]any{"id": scanID, "status": status}
	cypher := `MATCH (s:Scan {id: $id}) SET s.status = $status`
	if status == model.ScanStatusCompleted || status == model.ScanStatusError || status == model.ScanStatusStopped {
		cypher = `MATCH (s:Scan {id: $id}) SET s.status = $status, s.ended_at = $now`
		params["now"] = time.Now().Unix()
	}
	_, err := neo4j.ExecuteQuery(ctx, c.driver, cypher, params,
		neo4j.EagerResultTransformer,
		neo4j.ExecuteQueryWithDatabase(c.database),
	)
	return err
}

// ObserveNode records that scanID found n, which must already be merged,
// and whether n was inside the scan's scope. It returns true only the first
// time this scan observes n and while the tenant's max_nodes_per_scan
// (0 = unlimited) is not reached; each true adds one to node_count.
func (c *Client) ObserveNode(ctx context.Context, scanID string, n model.Node, inScope bool) (bool, error) {
	if !model.ValidLabels[n.Label] {
		return false, fmt.Errorf("invalid node label: %q", n.Label)
	}
	cypher := fmt.Sprintf(
		`MATCH (t:Tenant)-[:OWNS]->(s:Scan {id: $scan})
		 MATCH (n:%s {uid: $uid})
		 OPTIONAL MATCH (s)-[seen:OBSERVED]->(n)
		 WITH t, s, n, seen
		 WHERE seen IS NULL
		   AND (coalesce(t.max_nodes_per_scan, 0) = 0 OR s.node_count < t.max_nodes_per_scan)
		 CREATE (s)-[:OBSERVED {at: $now, in_scope: $inScope}]->(n)
		 SET s.node_count = s.node_count + 1
		 RETURN count(*) AS created`,
		n.Label,
	)
	result, err := neo4j.ExecuteQuery(ctx, c.driver, cypher,
		map[string]any{"scan": scanID, "uid": n.UID(), "now": time.Now().Unix(), "inScope": inScope},
		neo4j.EagerResultTransformer,
		neo4j.ExecuteQueryWithDatabase(c.database),
	)
	if err != nil {
		return false, err
	}
	if len(result.Records) == 0 {
		return false, nil
	}
	created, _, _ := neo4j.GetRecordValue[int64](result.Records[0], "created")
	return created > 0, nil
}

// ScanScope returns a scan and the scope of the tenant that owns it.
func (c *Client) ScanScope(ctx context.Context, scanID string) (model.Scan, model.TenantScope, error) {
	result, err := neo4j.ExecuteQuery(ctx, c.driver,
		`MATCH (t:Tenant)-[:OWNS]->(s:Scan {id: $id})
		 RETURN s, t.id AS tid, t.scope_domains AS domains, t.scope_cidrs AS cidrs`,
		map[string]any{"id": scanID},
		neo4j.EagerResultTransformer,
		neo4j.ExecuteQueryWithDatabase(c.database),
	)
	if err != nil {
		return model.Scan{}, model.TenantScope{}, err
	}
	if len(result.Records) == 0 {
		return model.Scan{}, model.TenantScope{}, fmt.Errorf("scan %s not found", scanID)
	}
	rec := result.Records[0]
	tid, _, _ := neo4j.GetRecordValue[string](rec, "tid")
	scan, err := recordToScan(rec, tid)
	if err != nil {
		return model.Scan{}, model.TenantScope{}, err
	}
	d, _ := rec.Get("domains")
	cs, _ := rec.Get("cidrs")
	return *scan, model.TenantScope{Domains: stringList(d), CIDRs: stringList(cs)}, nil
}

// AddJobs counts n jobs as dispatched for a scan. The engine calls it
// before publishing, so a fast result cannot complete the scan early.
func (c *Client) AddJobs(ctx context.Context, scanID string, n int) error {
	_, err := neo4j.ExecuteQuery(ctx, c.driver,
		`MATCH (s:Scan {id: $id})
		 SET s.jobs_dispatched = coalesce(s.jobs_dispatched, 0) + $n, s.updated_at = $now`,
		map[string]any{"id": scanID, "n": n, "now": time.Now().Unix()},
		neo4j.EagerResultTransformer,
		neo4j.ExecuteQueryWithDatabase(c.database),
	)
	return err
}

// FinishJobs counts n jobs as done on a running scan and, in the same
// query, marks it completed once every dispatched job is done. It reports
// whether this call completed the scan. n may be 0 to only check
// completion. A replayed result for a finished scan changes nothing.
func (c *Client) FinishJobs(ctx context.Context, scanID string, n int) (bool, error) {
	result, err := neo4j.ExecuteQuery(ctx, c.driver,
		`MATCH (s:Scan {id: $id})
		 WHERE s.status = $running
		 SET s.jobs_done = coalesce(s.jobs_done, 0) + $n, s.updated_at = $now
		 WITH s
		 WHERE s.jobs_done >= coalesce(s.jobs_dispatched, 0)
		 SET s.status = $completed, s.ended_at = $now
		 RETURN count(s) AS completed`,
		map[string]any{
			"id": scanID, "n": n, "now": time.Now().Unix(),
			"running": model.ScanStatusRunning, "completed": model.ScanStatusCompleted,
		},
		neo4j.EagerResultTransformer,
		neo4j.ExecuteQueryWithDatabase(c.database),
	)
	if err != nil || len(result.Records) == 0 {
		return false, err
	}
	done, _, _ := neo4j.GetRecordValue[int64](result.Records[0], "completed")
	return done > 0, nil
}

// FailIdleScans marks running scans errored when no scan has had job
// activity since cutoff (a job whose worker died never reports) and returns
// how many it marked. Workers are shared, so one scan's jobs can wait
// behind another's; only a quiet system means the work is lost (#50).
func (c *Client) FailIdleScans(ctx context.Context, cutoff time.Time) (int, error) {
	result, err := neo4j.ExecuteQuery(ctx, c.driver,
		`MATCH (a:Scan)
		 WITH max(coalesce(a.updated_at, a.started_at)) AS last
		 WHERE last < $cutoff
		 MATCH (s:Scan {status: $running})
		 SET s.status = $failed, s.ended_at = $now
		 RETURN count(s) AS failed`,
		map[string]any{
			"running": model.ScanStatusRunning, "failed": model.ScanStatusError,
			"cutoff": cutoff.Unix(), "now": time.Now().Unix(),
		},
		neo4j.EagerResultTransformer,
		neo4j.ExecuteQueryWithDatabase(c.database),
	)
	if err != nil || len(result.Records) == 0 {
		return 0, err
	}
	n, _, _ := neo4j.GetRecordValue[int64](result.Records[0], "failed")
	return int(n), nil
}

// GraphResult holds the raw node/edge data for the scan graph endpoint.
type GraphResult struct {
	Nodes []map[string]any `json:"nodes"`
	Edges []map[string]any `json:"edges"`
}

func (c *Client) GetScanGraph(ctx context.Context, scanID, tenantID string) (*GraphResult, error) {
	result, err := neo4j.ExecuteQuery(ctx, c.driver,
		// Edges are shared facts whose scan_id names the last scan to see
		// them, so a scan's graph is the edges between nodes it observed.
		`MATCH (:Tenant {id: $tid})-[:OWNS]->(s:Scan {id: $scanId})
		 MATCH (s)-[:OBSERVED]->(from)-[r]->(to)<-[:OBSERVED]-(s)
		 RETURN from, r, to LIMIT 2000`,
		map[string]any{"scanId": scanID, "tid": tenantID},
		neo4j.EagerResultTransformer,
		neo4j.ExecuteQueryWithDatabase(c.database),
	)
	if err != nil {
		return nil, err
	}

	nodeSet := map[string]map[string]any{}
	edges := make([]map[string]any, 0, len(result.Records))

	for _, rec := range result.Records {
		fromNode, _, _ := neo4j.GetRecordValue[neo4j.Node](rec, "from")
		toNode, _, _ := neo4j.GetRecordValue[neo4j.Node](rec, "to")
		rel, _, _ := neo4j.GetRecordValue[neo4j.Relationship](rec, "r")

		fromUID, _ := fromNode.Props["uid"].(string)
		toUID, _ := toNode.Props["uid"].(string)

		if _, ok := nodeSet[fromUID]; !ok {
			nodeSet[fromUID] = nodeProps(fromNode)
		}
		if _, ok := nodeSet[toUID]; !ok {
			nodeSet[toUID] = nodeProps(toNode)
		}
		edges = append(edges, map[string]any{
			"id":         rel.ElementId,
			"type":       rel.Type,
			"source":     fromUID,
			"target":     toUID,
			"properties": rel.Props,
		})
	}

	nodes := make([]map[string]any, 0, len(nodeSet))
	for _, n := range nodeSet {
		nodes = append(nodes, n)
	}
	return &GraphResult{Nodes: nodes, Edges: edges}, nil
}

func recordToScan(rec *neo4j.Record, tenantID string) (*model.Scan, error) {
	node, _, err := neo4j.GetRecordValue[neo4j.Node](rec, "s")
	if err != nil {
		return nil, err
	}
	s := &model.Scan{TenantID: tenantID}
	s.ID, _ = node.Props["id"].(string)
	s.Seed, _ = node.Props["seed"].(string)
	s.SeedType, _ = node.Props["seed_type"].(string)
	s.Status, _ = node.Props["status"].(string)
	s.PassiveExternal, _ = node.Props["passive_external"].(bool)
	s.VulnScan, _ = node.Props["vuln_scan"].(string)
	s.PortScan, _ = node.Props["port_scan"].(bool)
	if nc, ok := node.Props["node_count"].(int64); ok {
		s.NodeCount = int(nc)
	}
	if v, ok := node.Props["jobs_dispatched"].(int64); ok {
		s.JobsDispatched = int(v)
	}
	if v, ok := node.Props["jobs_done"].(int64); ok {
		s.JobsDone = int(v)
	}
	if ts, ok := node.Props["started_at"].(int64); ok {
		s.StartedAt = time.Unix(ts, 0)
	}
	if ts, ok := node.Props["ended_at"].(int64); ok {
		t := time.Unix(ts, 0)
		s.EndedAt = &t
	}
	return s, nil
}

func nodeProps(n neo4j.Node) map[string]any {
	label := ""
	if len(n.Labels) > 0 {
		label = n.Labels[0]
	}
	uid, _ := n.Props["uid"].(string)
	return map[string]any{
		"id":         uid,
		"label":      label,
		"properties": n.Props,
	}
}

// ReadRows runs cypher in a read transaction, so the server refuses any
// write, and returns each record by column name.
func (c *Client) ReadRows(ctx context.Context, cypher string, params map[string]any) ([]map[string]any, error) {
	session := c.driver.NewSession(ctx, neo4j.SessionConfig{DatabaseName: c.database, AccessMode: neo4j.AccessModeRead})
	defer session.Close(ctx)
	rows, err := session.ExecuteRead(ctx, func(tx neo4j.ManagedTransaction) (any, error) {
		res, err := tx.Run(ctx, cypher, params)
		if err != nil {
			return nil, err
		}
		recs, err := res.Collect(ctx)
		if err != nil {
			return nil, err
		}
		out := make([]map[string]any, 0, len(recs))
		for _, r := range recs {
			out = append(out, r.AsMap())
		}
		return out, nil
	})
	if err != nil {
		return nil, err
	}
	return rows.([]map[string]any), nil
}
