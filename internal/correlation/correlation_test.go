package correlation

import (
	"context"
	"strings"
	"testing"
	"testing/fstest"
)

func rule(id, severity, match, headline string) string {
	return "id: " + id + "\nseverity: " + severity + "\ntitle: T\nmatch: |\n  " + match + "\nheadline: \"" + headline + "\"\n"
}

func TestDefaultRulesLoad(t *testing.T) {
	rules, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) < 7 {
		t.Errorf("%d rules, want at least 7", len(rules))
	}
}

func TestLoadRefuses(t *testing.T) {
	cases := map[string]string{
		"write":         rule("write", "high", "MATCH (s)-[:OBSERVED]->(n) SET n.x = 1 RETURN n.value AS v", "{{.v}}"),
		"merge":         rule("merge", "high", "MERGE (n:IP {value: 'x'}) RETURN n.value AS v", "{{.v}}"),
		"call":          rule("call", "high", "CALL db.labels() YIELD label RETURN label AS v", "{{.v}}"),
		"no-return":     rule("no-return", "high", "MATCH (s)-[:OBSERVED]->(n)", "x"),
		"severity":      rule("severity", "urgent", "MATCH (s)-->(n) RETURN n.value AS v", "{{.v}}"),
		"Bad_ID":        rule("Bad_ID", "high", "MATCH (s)-->(n) RETURN n.value AS v", "{{.v}}"),
		"name-mismatch": rule("other", "high", "MATCH (s)-->(n) RETURN n.value AS v", "{{.v}}"),
		"template":      rule("template", "high", "MATCH (s)-->(n) RETURN n.value AS v", "{{.v"),
		"unknown-field": rule("unknown-field", "high", "MATCH (s)-->(n) RETURN n.value AS v", "{{.v}}") + "extra: 1\n",
	}
	for name, body := range cases {
		if _, err := Load(fstest.MapFS{name + ".yaml": {Data: []byte(body)}}); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := Load(fstest.MapFS{}); err == nil {
		t.Error("empty rule set accepted")
	}
}

type fakeReader struct {
	queries []string
	params  []map[string]any
	rows    map[string][]map[string]any // by a substring of the query
}

func (f *fakeReader) ReadRows(_ context.Context, cypher string, params map[string]any) ([]map[string]any, error) {
	f.queries = append(f.queries, cypher)
	f.params = append(f.params, params)
	for k, v := range f.rows {
		if strings.Contains(cypher, k) {
			return v, nil
		}
	}
	return nil, nil
}

func TestEvaluateAnchorsAndRanks(t *testing.T) {
	rules, err := Load(fstest.MapFS{
		"low-one.yaml":  {Data: []byte(rule("low-one", "low", "MATCH (s)-->(a:URL) RETURN a.value AS v", "low {{.v}}"))},
		"crit-one.yaml": {Data: []byte(rule("crit-one", "critical", "MATCH (s)-->(b:CVE) RETURN b.value AS v", "crit {{.v}}"))},
	})
	if err != nil {
		t.Fatal(err)
	}
	rd := &fakeReader{rows: map[string][]map[string]any{
		"a:URL": {{"v": "u2"}, {"v": "u1"}},
		"b:CVE": {{"v": "CVE-1"}},
	}}
	cs, err := Evaluate(context.Background(), rd, rules, "t1", "s1")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, c := range cs {
		got = append(got, c.Headline)
	}
	if strings.Join(got, "|") != "crit CVE-1|low u1|low u2" {
		t.Errorf("order %v", got)
	}
	for i, q := range rd.queries {
		if !strings.HasPrefix(q, Anchor) || !strings.HasSuffix(q, "LIMIT $limit") {
			t.Errorf("query not anchored and limited:\n%s", q)
		}
		if p := rd.params[i]; p["tid"] != "t1" || p["scanId"] != "s1" || p["limit"] != MaxRows {
			t.Errorf("params %v", p)
		}
	}
}

func TestEvaluateReportsMissingColumn(t *testing.T) {
	rules, _ := Load(fstest.MapFS{"r.yaml": {Data: []byte(rule("r", "info", "MATCH (s)-->(a) RETURN a.value AS v", "{{.missing}}"))}})
	rd := &fakeReader{rows: map[string][]map[string]any{"(a)": {{"v": "x"}}}}
	if _, err := Evaluate(context.Background(), rd, rules, "t1", "s1"); err == nil {
		t.Error("headline with a missing column rendered")
	}
}
