// Command nuclei runs ProjectDiscovery Nuclei against one in-scope URL per
// job, with the templates of the scan's vuln_scan profile.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/DevelopSolutionsLLC/mycelium/internal/dialpolicy"
	"github.com/DevelopSolutionsLLC/mycelium/internal/model"
	"github.com/DevelopSolutionsLLC/mycelium/internal/natsconn"
	"github.com/DevelopSolutionsLLC/mycelium/workers/base"
)

const (
	jobTimeout   = 10 * time.Minute // under AckWait, itself under the engine's 15-min IdleTimeout
	outputLimit  = 20 << 20         // bytes of JSONL read from one run
	lineLimit    = 1 << 20
	findingLimit = 500
	valueLimit   = 512 // Finding values longer than this are hashed
	descLimit    = 500
)

var cveRE = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)

type nucleiWorker struct {
	bin              string
	templatesDir     string // -ud: Nuclei reads helper files only under it
	profiles         map[string][]string
	policy           dialpolicy.Policy
	nucleiVersion    string
	templatesVersion string
	log              *slog.Logger
}

func (w *nucleiWorker) Name() string    { return "nuclei" }
func (w *nucleiWorker) Subject() string { return natsconn.SubjectJobNuclei }

// AckWait covers jobTimeout plus start-up and publishing.
func (w *nucleiWorker) AckWait() time.Duration { return 12 * time.Minute }

// MaxDeliver is 1: a redelivered job would probe the device a second time.
func (w *nucleiWorker) MaxDeliver() int { return 1 }

// target is a vetted job URL: http or https on an IP literal.
type target struct {
	url  string
	addr netip.Addr
	port string
}

// vet refuses anything but an http(s) URL whose IP-literal host passes the
// dial policy, so Nuclei never resolves a name or reaches a refused address.
func (w *nucleiWorker) vet(job model.JobMsg) (target, error) {
	if job.Node.Label != "URL" {
		return target{}, fmt.Errorf("nuclei: label %s is not URL", job.Node.Label)
	}
	u, err := url.Parse(job.Node.Value)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.Opaque != "" {
		return target{}, fmt.Errorf("nuclei: %q is not a plain http(s) URL", job.Node.Value)
	}
	addr, err := netip.ParseAddr(u.Hostname())
	if err != nil {
		return target{}, fmt.Errorf("nuclei: %q has a named host; only IP literals are probed", job.Node.Value)
	}
	if err := w.policy.Check(addr, dialpolicy.ParseAllow(job.Config[model.ConfigAllowCIDRs])); err != nil {
		return target{}, fmt.Errorf("nuclei: %w", err)
	}
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
	}
	return target{url: u.Scheme + "://" + net.JoinHostPort(addr.String(), port) + "/", addr: addr, port: port}, nil
}

func (w *nucleiWorker) args(t target, templates []string) []string {
	a := []string{
		"-u", t.url,
		"-duc", "-ni", "-nc", "-silent", "-j", "-or", "-ot",
		"-ud", w.templatesDir, "-dr", "-pt", "http",
		"-rl", "5", "-c", "2", "-bs", "1", "-pc", "1",
		"-retries", "0", "-timeout", "8", "-mhe", "10",
		"-etags", strings.Join(excludedTags, ","), "-es", "unknown",
		"-stats", "-sj", "-si", "3600",
	}
	for _, p := range templates {
		a = append(a, "-t", p)
	}
	return a
}

func (w *nucleiWorker) Process(ctx context.Context, job model.JobMsg) ([]model.Finding, error) {
	profile := job.Config[model.ConfigVulnProfile]
	templates, ok := w.profiles[profile]
	if !ok {
		return nil, fmt.Errorf("nuclei: unknown vuln_profile %q", profile)
	}
	t, err := w.vet(job)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, jobTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, w.bin, w.args(t, templates)...)
	// Negative serials: embedded devices' certificates (see workers/http).
	cmd.Env = []string{"HOME=/tmp", "GODEBUG=x509negativeserial=1"}
	// A killed run's children may hold stdout open; stop waiting for them.
	cmd.WaitDelay = 5 * time.Second
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	start := time.Now()
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start nuclei: %w", err)
	}
	results, parseErr := parse(io.LimitReader(out, outputLimit), t)
	_, _ = io.Copy(io.Discard, out)
	waitErr := cmd.Wait()
	w.log.Info("nuclei run", "url", t.url, "profile", profile, "templates", len(templates),
		"results", len(results), "duration", time.Since(start).Round(time.Second).String(),
		"stats", lastStats(stderr.String()))
	if ctx.Err() == context.DeadlineExceeded {
		return nil, fmt.Errorf("nuclei for %s: timed out after %s", t.url, jobTimeout)
	}
	if waitErr != nil {
		return nil, fmt.Errorf("nuclei for %s: %w: %s", t.url, waitErr, tail(stderr.String(), 300))
	}
	if parseErr != nil {
		return nil, parseErr
	}
	return w.findings(job, profile, results), nil
}

// stringList decodes a JSON string or list of strings.
type stringList []string

func (s *stringList) UnmarshalJSON(b []byte) error {
	var one string
	if json.Unmarshal(b, &one) == nil {
		if one != "" {
			*s = []string{one}
		}
		return nil
	}
	var many []string
	if err := json.Unmarshal(b, &many); err != nil {
		return err
	}
	*s = many
	return nil
}

type result struct {
	TemplateID  string `json:"template-id"`
	MatcherName string `json:"matcher-name"`
	Host        string `json:"host"`
	Port        string `json:"port"`
	MatchedAt   string `json:"matched-at"`
	Extracted   []any  `json:"extracted-results"`
	Info        struct {
		Name           string     `json:"name"`
		Severity       string     `json:"severity"`
		Description    string     `json:"description"`
		Tags           stringList `json:"tags"`
		Classification struct {
			CVE  stringList `json:"cve-id"`
			CWE  stringList `json:"cwe-id"`
			CVSS float64    `json:"cvss-score"`
		} `json:"classification"`
	} `json:"info"`
}

// parse reads Nuclei's JSONL, keeping results for the target's host and
// port only and at most findingLimit distinct ones.
func parse(r io.Reader, t target) ([]result, error) {
	var out []result
	seen := map[string]bool{}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), lineLimit)
	for sc.Scan() {
		var res result
		if json.Unmarshal(sc.Bytes(), &res) != nil || res.TemplateID == "" {
			continue
		}
		host, err := netip.ParseAddr(strings.Trim(res.Host, "[]"))
		if err != nil || host != t.addr || res.Port != t.port {
			continue
		}
		key := res.TemplateID + "|" + res.MatcherName + "|" + res.MatchedAt
		if seen[key] || len(out) >= findingLimit {
			continue
		}
		seen[key] = true
		out = append(out, res)
	}
	if err := sc.Err(); err != nil && !errors.Is(err, bufio.ErrTooLong) {
		return nil, fmt.Errorf("read nuclei output: %w", err)
	}
	return out, nil
}

func (w *nucleiWorker) findings(job model.JobMsg, profile string, results []result) []model.Finding {
	out := make([]model.Finding, 0, len(results))
	for _, r := range results {
		value := "nuclei:" + r.TemplateID
		if r.MatcherName != "" {
			value += ":" + r.MatcherName
		}
		value += "@" + r.MatchedAt
		if len(value) > valueLimit {
			sum := sha256.Sum256([]byte(value))
			value = "nuclei:" + r.TemplateID + "@sha256:" + hex.EncodeToString(sum[:])
		}
		var cves []string
		for _, id := range r.Info.Classification.CVE {
			if id = strings.ToUpper(strings.TrimSpace(id)); cveRE.MatchString(id) {
				cves = append(cves, id)
			}
		}
		sort.Strings(cves)
		desc := strings.TrimSpace(r.Info.Description)
		if d := []rune(desc); len(d) > descLimit {
			desc = string(d[:descLimit])
		}
		// Extracted values can be credentials; only their count is kept.
		node := model.Node{Label: "Finding", Value: value, TenantID: job.TenantID, Properties: map[string]any{
			"tool":              "nuclei",
			"profile":           profile,
			"template_id":       r.TemplateID,
			"name":              r.Info.Name,
			"severity":          strings.ToLower(r.Info.Severity),
			"matcher_name":      r.MatcherName,
			"matched_at":        r.MatchedAt,
			"tags":              []string(r.Info.Tags),
			"cve_ids":           cves,
			"cwe_ids":           []string(r.Info.Classification.CWE),
			"cvss_score":        r.Info.Classification.CVSS,
			"description":       desc,
			"extracted_count":   len(r.Extracted),
			"nuclei_version":    w.nucleiVersion,
			"templates_version": w.templatesVersion,
		}}
		f := model.Finding{
			Nodes: []model.Node{node},
			Edges: []model.Edge{{Type: "FOUND_IN", From: node, To: job.Node}},
		}
		for _, id := range cves {
			cve := model.Node{Label: "CVE", Value: id, TenantID: job.TenantID}
			f.Nodes = append(f.Nodes, cve)
			f.Edges = append(f.Edges, model.Edge{Type: "VULNERABLE_TO", From: job.Node, To: cve,
				Properties: map[string]any{"template_id": r.TemplateID, "severity": node.Properties["severity"]}})
		}
		out = append(out, f)
	}
	return out
}

// lastStats returns Nuclei's final -sj stats line from stderr, if any.
func lastStats(stderr string) string {
	lines := strings.Split(strings.TrimSpace(stderr), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if l := strings.TrimSpace(lines[i]); strings.HasPrefix(l, "{") && strings.Contains(l, `"requests"`) {
			return l
		}
	}
	return ""
}

func tail(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		return s[len(s)-n:]
	}
	return s
}

// check loads both profiles and has Nuclei validate them, for CI and
// image builds; it needs no network.
func check(ctx context.Context, bin, templatesDir string, profiles map[string][]string) error {
	for _, name := range []string{"detect", "kev"} {
		list := profiles[name]
		a := []string{"-duc", "-ni", "-nc", "-ud", templatesDir, "-validate"}
		for _, p := range list {
			a = append(a, "-t", p)
		}
		cmd := exec.CommandContext(ctx, bin, a...)
		cmd.Env = []string{"HOME=/tmp"}
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("validate %s profile: %w: %s", name, err, tail(string(out), 500))
		}
		fmt.Printf("profile %s: %d templates valid\n", name, len(list))
	}
	return nil
}

func main() {
	natsURL := flag.String("nats", "nats://localhost:4222", "NATS server URL")
	checkOnly := flag.Bool("check", false, "load and validate the profiles, then exit")
	flag.Parse()
	if v := os.Getenv("NATS_URL"); v != "" {
		*natsURL = v
	}
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	root := os.Getenv("NUCLEI_TEMPLATES")
	profiles, err := loadProfiles(root)
	if err != nil {
		log.Error("load profiles", "root", root, "err", err)
		os.Exit(1)
	}
	w := &nucleiWorker{
		bin:              os.Getenv("NUCLEI_BIN"),
		templatesDir:     root,
		profiles:         profiles,
		policy:           dialpolicy.Local(),
		nucleiVersion:    os.Getenv("NUCLEI_VERSION"),
		templatesVersion: os.Getenv("NUCLEI_TEMPLATES_VERSION"),
		log:              log,
	}
	if w.bin == "" {
		w.bin = "nuclei"
	}
	if *checkOnly {
		if err := check(ctx, w.bin, root, profiles); err != nil {
			log.Error("check failed", "err", err)
			os.Exit(1)
		}
		return
	}
	log.Info("profiles loaded", "detect", len(profiles["detect"]), "kev", len(profiles["kev"]),
		"templates_version", w.templatesVersion, "deny", fmt.Sprint(w.policy.Deny))
	if err := base.Run(ctx, *natsURL, w, log); err != nil && ctx.Err() == nil {
		log.Error("worker error", "err", err)
		os.Exit(1)
	}
}
