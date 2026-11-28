package graph

import (
	"context"
	"fmt"
	"time"

	"github.com/DevelopSolutionsLLC/mycelium/internal/model"
	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
)

func (c *Client) CreateTenant(ctx context.Context, t model.Tenant, keyHash string) error {
	_, err := neo4j.ExecuteQuery(ctx, c.driver,
		`CREATE (t:Tenant {
		   id: $id, name: $name, plan: $plan, created_at: $createdAt,
		   max_scans: $maxScans, max_nodes_per_scan: $maxNodes, scan_concurrency: $concurrency
		 })
		 CREATE (k:APIKey {hash: $keyHash, created_at: $createdAt, label: "default"})
		 CREATE (t)-[:HAS_KEY]->(k)`,
		map[string]any{
			"id":          t.ID,
			"name":        t.Name,
			"plan":        t.Plan,
			"createdAt":   t.CreatedAt.Unix(),
			"maxScans":    t.Quotas.MaxScans,
			"maxNodes":    t.Quotas.MaxNodesPerScan,
			"concurrency": t.Quotas.ScanConcurrency,
			"keyHash":     keyHash,
		},
		neo4j.EagerResultTransformer,
		neo4j.ExecuteQueryWithDatabase(c.database),
	)
	return err
}

func (c *Client) GetTenantByKeyHash(ctx context.Context, keyHash string) (*model.Tenant, error) {
	result, err := neo4j.ExecuteQuery(ctx, c.driver,
		`MATCH (t:Tenant)-[:HAS_KEY]->(k:APIKey {hash: $hash})
		 RETURN t`,
		map[string]any{"hash": keyHash},
		neo4j.EagerResultTransformer,
		neo4j.ExecuteQueryWithDatabase(c.database),
	)
	if err != nil {
		return nil, err
	}
	if len(result.Records) == 0 {
		return nil, fmt.Errorf("invalid API key")
	}
	node, _, err := neo4j.GetRecordValue[neo4j.Node](result.Records[0], "t")
	if err != nil {
		return nil, err
	}
	return tenantFromNode(node), nil
}

func (c *Client) AddAPIKey(ctx context.Context, tenantID, keyHash, label string) error {
	_, err := neo4j.ExecuteQuery(ctx, c.driver,
		`MATCH (t:Tenant {id: $tid})
		 CREATE (k:APIKey {hash: $hash, created_at: $now, label: $label})
		 CREATE (t)-[:HAS_KEY]->(k)`,
		map[string]any{
			"tid":   tenantID,
			"hash":  keyHash,
			"now":   time.Now().Unix(),
			"label": label,
		},
		neo4j.EagerResultTransformer,
		neo4j.ExecuteQueryWithDatabase(c.database),
	)
	return err
}

// SetTenantScope replaces a tenant's scope; the caller validates it.
func (c *Client) SetTenantScope(ctx context.Context, tenantID string, sc model.TenantScope) error {
	result, err := neo4j.ExecuteQuery(ctx, c.driver,
		`MATCH (t:Tenant {id: $tid})
		 SET t.scope_domains = $domains, t.scope_cidrs = $cidrs
		 RETURN count(t) AS n`,
		map[string]any{"tid": tenantID, "domains": nonNil(sc.Domains), "cidrs": nonNil(sc.CIDRs)},
		neo4j.EagerResultTransformer,
		neo4j.ExecuteQueryWithDatabase(c.database),
	)
	if err != nil {
		return err
	}
	if n, _, _ := neo4j.GetRecordValue[int64](result.Records[0], "n"); n == 0 {
		return fmt.Errorf("tenant %s not found", tenantID)
	}
	return nil
}

func nonNil(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}

func stringList(v any) []string {
	items, _ := v.([]any)
	out := make([]string, 0, len(items))
	for _, it := range items {
		if s, ok := it.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func tenantFromNode(node neo4j.Node) *model.Tenant {
	t := &model.Tenant{}
	t.ID, _ = node.Props["id"].(string)
	t.Name, _ = node.Props["name"].(string)
	t.Plan, _ = node.Props["plan"].(string)
	if ts, ok := node.Props["created_at"].(int64); ok {
		t.CreatedAt = time.Unix(ts, 0)
	}
	if v, ok := node.Props["max_scans"].(int64); ok {
		t.Quotas.MaxScans = int(v)
	}
	if v, ok := node.Props["max_nodes_per_scan"].(int64); ok {
		t.Quotas.MaxNodesPerScan = int(v)
	}
	if v, ok := node.Props["scan_concurrency"].(int64); ok {
		t.Quotas.ScanConcurrency = int(v)
	}
	t.Scope.Domains = stringList(node.Props["scope_domains"])
	t.Scope.CIDRs = stringList(node.Props["scope_cidrs"])
	return t
}
