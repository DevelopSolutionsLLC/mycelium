package graph

import (
	"context"
	"fmt"
	"time"

	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
	"github.com/DevelopSolutionsLLC/mycelium/internal/model"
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
	return t
}
