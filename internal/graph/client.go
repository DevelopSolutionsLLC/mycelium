package graph

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
	"github.com/DevelopSolutionsLLC/mycelium/internal/model"
)

type Client struct {
	driver   neo4j.DriverWithContext
	database string
	log      *slog.Logger
}

func New(uri, username, password, database string, log *slog.Logger) (*Client, error) {
	driver, err := neo4j.NewDriverWithContext(uri, neo4j.BasicAuth(username, password, ""))
	if err != nil {
		return nil, fmt.Errorf("neo4j driver: %w", err)
	}
	return &Client{driver: driver, database: database, log: log}, nil
}

func (c *Client) Close(ctx context.Context) {
	c.driver.Close(ctx)
}

func (c *Client) Ping(ctx context.Context) error {
	return c.driver.VerifyConnectivity(ctx)
}

// Bootstrap creates uniqueness constraints for all known node labels.
// Safe to call on every startup (IF NOT EXISTS).
func (c *Client) Bootstrap(ctx context.Context) error {
	session := c.driver.NewSession(ctx, neo4j.SessionConfig{DatabaseName: c.database})
	defer session.Close(ctx)

	stmts := []string{
		`CREATE CONSTRAINT scan_id_unique IF NOT EXISTS FOR (n:Scan) REQUIRE n.id IS UNIQUE`,
		`CREATE CONSTRAINT tenant_id_unique IF NOT EXISTS FOR (n:Tenant) REQUIRE n.id IS UNIQUE`,
	}
	for label := range model.ValidLabels {
		stmts = append(stmts, fmt.Sprintf(
			`CREATE CONSTRAINT %s_uid_unique IF NOT EXISTS FOR (n:%s) REQUIRE n.uid IS UNIQUE`,
			strings.ToLower(label), label,
		))
	}
	for _, stmt := range stmts {
		if _, err := session.Run(ctx, stmt, nil); err != nil {
			return fmt.Errorf("bootstrap %q: %w", stmt, err)
		}
	}
	return nil
}

// MergeNode creates or updates a node. Label must be in ValidLabels.
func (c *Client) MergeNode(ctx context.Context, n model.Node) error {
	if !model.ValidLabels[n.Label] {
		return fmt.Errorf("invalid node label: %q", n.Label)
	}
	props := map[string]any{
		"uid":        n.UID(),
		"value":      n.Value,
		"tenant_id":  n.TenantID,
		"updated_at": time.Now().Unix(),
	}
	for k, v := range n.Properties {
		props[k] = v
	}
	cypher := fmt.Sprintf(
		`MERGE (node:%s {uid: $uid}) SET node += $props`,
		n.Label,
	)
	_, err := neo4j.ExecuteQuery(ctx, c.driver, cypher,
		map[string]any{"uid": n.UID(), "props": props},
		neo4j.EagerResultTransformer,
		neo4j.ExecuteQueryWithDatabase(c.database),
	)
	return err
}

// MergeEdge creates or updates a directed relationship. Both labels and type must be whitelisted.
func (c *Client) MergeEdge(ctx context.Context, e model.Edge) error {
	if !model.ValidLabels[e.From.Label] || !model.ValidLabels[e.To.Label] {
		return fmt.Errorf("invalid edge labels: %s → %s", e.From.Label, e.To.Label)
	}
	if !model.ValidEdgeTypes[e.Type] {
		return fmt.Errorf("invalid edge type: %q", e.Type)
	}
	props := map[string]any{"updated_at": time.Now().Unix()}
	for k, v := range e.Properties {
		props[k] = v
	}
	cypher := fmt.Sprintf(
		`MATCH (from:%s {uid: $fromUID}), (to:%s {uid: $toUID})
		 MERGE (from)-[r:%s]->(to)
		 SET r += $props`,
		e.From.Label, e.To.Label, e.Type,
	)
	_, err := neo4j.ExecuteQuery(ctx, c.driver, cypher,
		map[string]any{
			"fromUID": e.From.UID(),
			"toUID":   e.To.UID(),
			"props":   props,
		},
		neo4j.EagerResultTransformer,
		neo4j.ExecuteQueryWithDatabase(c.database),
	)
	return err
}

// IsNodeSeen returns true if a node with the given UID already exists.
func (c *Client) IsNodeSeen(ctx context.Context, uid string) (bool, error) {
	result, err := neo4j.ExecuteQuery(ctx, c.driver,
		`MATCH (n {uid: $uid}) RETURN count(n) > 0 AS seen`,
		map[string]any{"uid": uid},
		neo4j.EagerResultTransformer,
		neo4j.ExecuteQueryWithDatabase(c.database),
	)
	if err != nil {
		return false, err
	}
	if len(result.Records) == 0 {
		return false, nil
	}
	seen, _, _ := neo4j.GetRecordValue[bool](result.Records[0], "seen")
	return seen, nil
}

// MergeFindings writes all nodes and edges from a batch of findings.
func (c *Client) MergeFindings(ctx context.Context, findings []model.Finding) error {
	for _, f := range findings {
		for _, n := range f.Nodes {
			if err := c.MergeNode(ctx, n); err != nil {
				c.log.Error("merge node failed", "label", n.Label, "value", n.Value, "err", err)
			}
		}
		for _, e := range f.Edges {
			if err := c.MergeEdge(ctx, e); err != nil {
				c.log.Error("merge edge failed", "type", e.Type, "err", err)
			}
		}
	}
	return nil
}
