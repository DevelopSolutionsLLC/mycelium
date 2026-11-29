package model

import "time"

// ValidLabels is the whitelist of node labels workers may emit.
var ValidLabels = map[string]bool{
	"Domain":      true,
	"Hostname":    true,
	"IP":          true,
	"URL":         true,
	"Certificate": true,
	"CVE":         true,
	"ASN":         true,
	"Port":        true,
	"Email":       true,
	"Service":     true,
	"Finding":     true, // a vulnerability-scan match, e.g. one Nuclei result
	"Network":     true, // a CIDR prefix, swept for live hosts
}

// ValidEdgeTypes is the whitelist of relationship types.
var ValidEdgeTypes = map[string]bool{
	"RESOLVES_TO":   true,
	"CONTAINS":      true, // Network CONTAINS IP
	"HAS_PORT":      true,
	"RUNS_SERVICE":  true,
	"HAS_CERT":      true,
	"HAS_MX":        true,
	"HAS_NS":        true,
	"SUBDOMAIN_OF":  true,
	"HOSTED_ON":     true,
	"OWNED_BY":      true,
	"VULNERABLE_TO": true,
	"MEMBER_OF":     true,
	"FOUND_IN":      true,
}

type Node struct {
	Label      string         `json:"label"`
	Value      string         `json:"value"`
	TenantID   string         `json:"tenant_id"`
	Properties map[string]any `json:"properties,omitempty"`
}

func (n Node) UID() string {
	return n.TenantID + ":" + n.Value
}

type Edge struct {
	Type       string         `json:"type"`
	From       Node           `json:"from"`
	To         Node           `json:"to"`
	Properties map[string]any `json:"properties,omitempty"`
}

type Finding struct {
	Nodes []Node `json:"nodes"`
	Edges []Edge `json:"edges"`
}

// ConfigAllowCIDRs is the JobMsg.Config key listing, comma-separated, the
// private prefixes a worker may connect to for this job.
const ConfigAllowCIDRs = "allow_cidrs"

// ConfigVulnProfile is the JobMsg.Config key carrying the scan's VulnScan
// profile to vuln-scan workers.
const ConfigVulnProfile = "vuln_profile"

// VulnProfiles are the accepted Scan.VulnScan values: detect sends only
// GET requests; kev runs CISA known-exploited checks, some of which POST.
var VulnProfiles = map[string]bool{"detect": true, "kev": true}

type JobMsg struct {
	JobID    string            `json:"job_id"`
	ScanID   string            `json:"scan_id"`
	TenantID string            `json:"tenant_id"`
	Node     Node              `json:"node"`
	Config   map[string]string `json:"config,omitempty"`
}

type ResultMsg struct {
	JobID    string    `json:"job_id"`
	ScanID   string    `json:"scan_id"`
	TenantID string    `json:"tenant_id"`
	Worker   string    `json:"worker"`
	Findings []Finding `json:"findings"`
	Error    string    `json:"error,omitempty"`
	// A job's findings may span several results, numbered from 0 by Part;
	// every part but the last sets More, and only the last completes the job.
	Part int  `json:"part,omitempty"`
	More bool `json:"more,omitempty"`
}

type Tenant struct {
	ID        string       `json:"id"`
	Name      string       `json:"name"`
	Plan      string       `json:"plan"`
	CreatedAt time.Time    `json:"created_at"`
	Quotas    TenantQuotas `json:"quotas"`
	Scope     TenantScope  `json:"scope"`
}

// TenantScope lists the domain suffixes and CIDRs a tenant's scans may
// probe beyond each scan's own seed. Empty means the seed only.
type TenantScope struct {
	Domains []string `json:"domains"`
	CIDRs   []string `json:"cidrs"`
}

type TenantQuotas struct {
	MaxScans        int `json:"max_scans"`
	MaxNodesPerScan int `json:"max_nodes_per_scan"`
	ScanConcurrency int `json:"scan_concurrency"`
}

type Scan struct {
	ID       string `json:"id"`
	TenantID string `json:"tenant_id"`
	Seed     string `json:"seed"`
	SeedType string `json:"seed_type"`
	// PassiveExternal lets the scan query third-party sources (crt.sh,
	// subfinder's providers), which learn every name the scan asks about.
	PassiveExternal bool `json:"passive_external"`
	// VulnScan names the vulnerability-scan profile (VulnProfiles); empty
	// means no active vulnerability probes.
	VulnScan string `json:"vuln_scan,omitempty"`
	// PortScan lets the scan run port scanners (nmap) against in-scope IPs.
	PortScan  bool   `json:"port_scan,omitempty"`
	Status    string `json:"status"`
	NodeCount int    `json:"node_count"`
	// JobsDispatched and JobsDone drive completion: a running scan whose
	// done count reaches its dispatched count is completed.
	JobsDispatched int        `json:"jobs_dispatched"`
	JobsDone       int        `json:"jobs_done"`
	StartedAt      time.Time  `json:"started_at"`
	EndedAt        *time.Time `json:"ended_at,omitempty"`
}

const (
	ScanStatusQueued    = "queued"
	ScanStatusRunning   = "running"
	ScanStatusCompleted = "completed"
	ScanStatusStopped   = "stopped"
	ScanStatusError     = "error"
)
