// Package correlation turns patterns in one scan's graph into ranked
// headlines, using read-only Cypher rules embedded in the binary.
package correlation

import (
	"bytes"
	"context"
	"embed"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strings"
	"text/template"

	"gopkg.in/yaml.v3"
)

// MaxRows caps the correlations one rule reports for one scan.
const MaxRows = 200

// Anchor binds s to the tenant's scan; every rule's match follows it.
const Anchor = "MATCH (:Tenant {id: $tid})-[:OWNS]->(s:Scan {id: $scanId})\n"

// severityRank orders severities, most severe first.
var severityRank = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

var (
	idRE = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
	// Clauses that write or reach outside the graph. Rules are repository
	// files, and run in read transactions as well.
	forbiddenRE = regexp.MustCompile(`(?i)\b(CREATE|MERGE|SET|DELETE|DETACH|REMOVE|CALL|LOAD|FOREACH|USE)\b`)
	returnRE    = regexp.MustCompile(`(?i)\bRETURN\b`)
)

// Rule is one correlation: a Cypher match over the scan graph and the
// headline each returned row renders.
type Rule struct {
	ID       string `yaml:"id" json:"id"`
	Severity string `yaml:"severity" json:"severity"`
	Title    string `yaml:"title" json:"title"`
	Match    string `yaml:"match" json:"-"`
	Headline string `yaml:"headline" json:"-"`
	tmpl     *template.Template
}

// Correlation is one rule match in one scan.
type Correlation struct {
	Rule     string         `json:"rule"`
	Severity string         `json:"severity"`
	Title    string         `json:"title"`
	Headline string         `json:"headline"`
	Fields   map[string]any `json:"fields"`
}

// Reader runs a read-only query and returns each row by column name.
type Reader interface {
	ReadRows(ctx context.Context, cypher string, params map[string]any) ([]map[string]any, error)
}

//go:embed rules/*.yaml
var embedded embed.FS

// Default returns the embedded rules.
func Default() ([]Rule, error) {
	sub, err := fs.Sub(embedded, "rules")
	if err != nil {
		return nil, err
	}
	return Load(sub)
}

// Load reads every *.yaml rule in fsys, sorted by file name.
func Load(fsys fs.FS) ([]Rule, error) {
	names, err := fs.Glob(fsys, "*.yaml")
	if err != nil {
		return nil, err
	}
	sort.Strings(names)
	seen := map[string]bool{}
	rules := make([]Rule, 0, len(names))
	for _, name := range names {
		b, err := fs.ReadFile(fsys, name)
		if err != nil {
			return nil, err
		}
		var r Rule
		dec := yaml.NewDecoder(bytes.NewReader(b))
		dec.KnownFields(true)
		if err := dec.Decode(&r); err != nil {
			return nil, fmt.Errorf("rule %s: %w", name, err)
		}
		if err := r.validate(); err != nil {
			return nil, fmt.Errorf("rule %s: %w", name, err)
		}
		if want := strings.TrimSuffix(path.Base(name), ".yaml"); r.ID != want {
			return nil, fmt.Errorf("rule %s: id %q must match the file name", name, r.ID)
		}
		if seen[r.ID] {
			return nil, fmt.Errorf("rule %s: duplicate id %q", name, r.ID)
		}
		seen[r.ID] = true
		rules = append(rules, r)
	}
	if len(rules) == 0 {
		return nil, fmt.Errorf("no correlation rules found")
	}
	return rules, nil
}

func (r *Rule) validate() error {
	if !idRE.MatchString(r.ID) {
		return fmt.Errorf("id %q is not kebab-case", r.ID)
	}
	if _, ok := severityRank[r.Severity]; !ok {
		return fmt.Errorf("severity %q is not critical, high, medium, low or info", r.Severity)
	}
	if strings.TrimSpace(r.Title) == "" {
		return fmt.Errorf("title is empty")
	}
	if m := forbiddenRE.FindString(r.Match); m != "" {
		return fmt.Errorf("match uses %s; rules are read-only", strings.ToUpper(m))
	}
	if !returnRE.MatchString(r.Match) {
		return fmt.Errorf("match has no RETURN")
	}
	t, err := template.New(r.ID).Option("missingkey=error").Parse(r.Headline)
	if err != nil {
		return fmt.Errorf("headline: %w", err)
	}
	r.tmpl = t
	return nil
}

// Evaluate runs every rule against one scan and returns the matches, most
// severe first. A rule that fails stops the evaluation.
func Evaluate(ctx context.Context, rd Reader, rules []Rule, tenantID, scanID string) ([]Correlation, error) {
	params := map[string]any{"tid": tenantID, "scanId": scanID, "limit": MaxRows}
	out := []Correlation{}
	for _, r := range rules {
		rows, err := rd.ReadRows(ctx, Anchor+r.Match+"\nLIMIT $limit", params)
		if err != nil {
			return nil, fmt.Errorf("rule %s: %w", r.ID, err)
		}
		for _, row := range rows {
			var b strings.Builder
			if err := r.tmpl.Execute(&b, row); err != nil {
				return nil, fmt.Errorf("rule %s headline: %w", r.ID, err)
			}
			out = append(out, Correlation{Rule: r.ID, Severity: r.Severity, Title: r.Title, Headline: b.String(), Fields: row})
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if a, b := severityRank[out[i].Severity], severityRank[out[j].Severity]; a != b {
			return a < b
		}
		if out[i].Rule != out[j].Rule {
			return out[i].Rule < out[j].Rule
		}
		return out[i].Headline < out[j].Headline
	})
	return out, nil
}
