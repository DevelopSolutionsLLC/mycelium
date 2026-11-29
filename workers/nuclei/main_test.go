package main

import (
	"context"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DevelopSolutionsLLC/mycelium/internal/dialpolicy"
	"github.com/DevelopSolutionsLLC/mycelium/internal/model"
)

func writeTemplate(t *testing.T, root, rel, body string) {
	t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func tpl(tags, severity, request string) string {
	return "id: x\ninfo:\n  name: x\n  severity: " + severity + "\n  tags: " + tags + "\nhttp:\n" + request
}

const get = "  - method: GET\n    path:\n      - \"{{BaseURL}}/\"\n"

func TestLoadProfiles(t *testing.T) {
	root := t.TempDir()
	writeTemplate(t, root, "http/iot/printer.yaml", tpl("iot,printer,discovery", "info", get))
	writeTemplate(t, root, "http/technologies/tech-detect.yaml", tpl("tech,discovery", "info", get))
	writeTemplate(t, root, "http/technologies/wordpress.yaml", tpl("tech,wordpress", "info", get))
	writeTemplate(t, root, "http/exposed-panels/router-post.yaml",
		tpl("panel,router", "info", "  - method: POST\n    path:\n      - \"{{BaseURL}}/login\"\n"))
	writeTemplate(t, root, "http/exposed-panels/router-raw.yaml",
		tpl("panel,router", "info", "  - raw:\n      - |\n        GET / HTTP/1.1\n"))
	writeTemplate(t, root, "http/exposed-panels/camera-oob.yaml",
		tpl("panel,camera", "info", get+"    headers:\n      X: \"{{interactsh-url}}\"\n"))
	writeTemplate(t, root, "http/iot/nas-login.yaml", tpl("nas,default-login", "high", get))
	writeTemplate(t, root, "http/iot/unknown.yaml", tpl("iot", "unknown", get))
	writeTemplate(t, root, "http/cves/2023/CVE-2023-1.yaml", tpl("cve,kev,router", "critical",
		"  - method: POST\n    path:\n      - \"{{BaseURL}}/x\"\n"))
	writeTemplate(t, root, "http/cves/2023/CVE-2023-2.yaml", tpl("cve,kev,intrusive", "critical", get))
	writeTemplate(t, root, "http/cves/2023/CVE-2023-3.yaml", tpl("cve,router", "high", get))

	profiles, err := loadProfiles(root)
	if err != nil {
		t.Fatal(err)
	}
	rel := func(list []string) string {
		var out []string
		for _, p := range list {
			r, _ := filepath.Rel(root, p)
			out = append(out, r)
		}
		return strings.Join(out, " ")
	}
	if got := rel(profiles["detect"]); got != "http/iot/printer.yaml http/technologies/tech-detect.yaml" {
		t.Errorf("detect = %s", got)
	}
	// kev may write (the scan owner opted in), but never intrusive tags.
	if got := rel(profiles["kev"]); got != "http/cves/2023/CVE-2023-1.yaml" {
		t.Errorf("kev = %s", got)
	}
}

func TestLoadProfilesRefusesEmpty(t *testing.T) {
	root := t.TempDir()
	writeTemplate(t, root, "http/iot/printer.yaml", tpl("iot", "info", get))
	if _, err := loadProfiles(root); err == nil {
		t.Error("empty kev profile accepted")
	}
}

// fakeBin writes a script that records its arguments, prints out and sleeps.
func fakeBin(t *testing.T, out string, sleep int) (bin, argsFile string) {
	t.Helper()
	dir := t.TempDir()
	argsFile = filepath.Join(dir, "args")
	outFile := filepath.Join(dir, "out")
	if err := os.WriteFile(outFile, []byte(out), 0o600); err != nil {
		t.Fatal(err)
	}
	bin = filepath.Join(dir, "nuclei")
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" > '" + argsFile + "'\nenv > '" + argsFile + ".env'\ncat '" + outFile + "'\n" +
		"echo '{\"requests\":\"2\",\"duration\":\"0:00:01\"}' >&2\nsleep " + string(rune('0'+sleep)) + "\n"
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return bin, argsFile
}

func newTestWorker(bin string) *nucleiWorker {
	return &nucleiWorker{
		bin:              bin,
		templatesDir:     "/t",
		profiles:         map[string][]string{"detect": {"/t/a.yaml", "/t/b.yaml"}, "kev": {"/t/c.yaml"}},
		policy:           dialpolicy.Policy{Deny: []netip.Prefix{netip.MustParsePrefix("172.27.0.0/16")}},
		nucleiVersion:    "v3.11.1",
		templatesVersion: "v10.5.3",
		log:              slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
}

func urlJob(v, profile string) model.JobMsg {
	return model.JobMsg{TenantID: "t1", Node: model.Node{Label: "URL", Value: v, TenantID: "t1"},
		Config: map[string]string{model.ConfigAllowCIDRs: "192.168.101.0/24", model.ConfigVulnProfile: profile}}
}

func TestProcessParsesResults(t *testing.T) {
	out := `{"template-id":"epson-wf-series","info":{"name":"Epson WF","severity":"info","tags":["iot","printer"]},"host":"192.168.101.250","port":"80","matched-at":"http://192.168.101.250/PRESENTATION/HTML/TOP/PRTINFO.HTML"}
{"template-id":"cve-x","matcher-name":"m","info":{"name":"X","severity":"critical","description":"d","tags":"cve,kev","classification":{"cve-id":["cve-2023-1389"],"cwe-id":["cwe-78"],"cvss-score":9.8}},"host":"192.168.101.250","port":"80","matched-at":"http://192.168.101.250/cgi","extracted-results":["secret"]}
{"template-id":"epson-wf-series","info":{"name":"Epson WF","severity":"info"},"host":"192.168.101.250","port":"80","matched-at":"http://192.168.101.250/PRESENTATION/HTML/TOP/PRTINFO.HTML"}
{"template-id":"other-host","info":{"severity":"info"},"host":"192.168.101.9","port":"80","matched-at":"http://192.168.101.9/"}
{"template-id":"other-port","info":{"severity":"info"},"host":"192.168.101.250","port":"8080","matched-at":"http://192.168.101.250:8080/"}
not json
`
	bin, argsFile := fakeBin(t, out, 0)
	w := newTestWorker(bin)
	fs, err := w.Process(context.Background(), urlJob("http://192.168.101.250/", "detect"))
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 2 {
		t.Fatalf("%d findings, want 2 (duplicate and off-target results dropped)", len(fs))
	}
	f := fs[1]
	n := f.Nodes[0]
	if n.Label != "Finding" || n.Value != "nuclei:cve-x:m@http://192.168.101.250/cgi" {
		t.Errorf("finding node %s %q", n.Label, n.Value)
	}
	p := n.Properties
	if p["severity"] != "critical" || p["extracted_count"] != 1 || p["templates_version"] != "v10.5.3" || p["profile"] != "detect" {
		t.Errorf("properties %v", p)
	}
	if strings.Contains(strings.Join(func() []string {
		var s []string
		for _, v := range p {
			if str, ok := v.(string); ok {
				s = append(s, str)
			}
		}
		return s
	}(), " "), "secret") {
		t.Error("extracted value stored")
	}
	if len(f.Nodes) != 2 || f.Nodes[1].Label != "CVE" || f.Nodes[1].Value != "CVE-2023-1389" {
		t.Errorf("cve node %v", f.Nodes[1:])
	}
	types := map[string]bool{}
	for _, e := range f.Edges {
		types[e.Type] = true
	}
	if !types["FOUND_IN"] || !types["VULNERABLE_TO"] {
		t.Errorf("edges %v", types)
	}

	args, _ := os.ReadFile(argsFile)
	want := strings.Join([]string{"-u", "http://192.168.101.250:80/",
		"-duc", "-ni", "-nc", "-silent", "-j", "-or", "-ot", "-ud", "/t", "-dr", "-pt", "http",
		"-rl", "5", "-c", "2", "-bs", "1", "-pc", "1", "-retries", "0", "-timeout", "8", "-mhe", "10",
		"-etags", strings.Join(excludedTags, ","), "-es", "unknown", "-stats", "-sj", "-si", "3600",
		"-t", "/t/a.yaml", "-t", "/t/b.yaml"}, "\n") + "\n"
	if string(args) != want {
		t.Errorf("args\n%s\nwant\n%s", args, want)
	}
	env, _ := os.ReadFile(argsFile + ".env")
	for _, line := range strings.Split(strings.TrimSpace(string(env)), "\n") {
		k, _, _ := strings.Cut(line, "=")
		switch k {
		case "HOME", "GODEBUG", "PWD", "SHLVL", "_":
		default:
			t.Errorf("subprocess inherits %s", k)
		}
	}
}

func TestProcessRefusesTargets(t *testing.T) {
	bin, argsFile := fakeBin(t, "", 0)
	w := newTestWorker(bin)
	for _, j := range []model.JobMsg{
		urlJob("http://printer.zozo.local/", "detect"),      // named host
		urlJob("ftp://192.168.101.250/", "detect"),          // scheme
		urlJob("http://user:pw@192.168.101.250/", "detect"), // userinfo
		urlJob("http://192.168.106.10/", "detect"),          // private, outside allow_cidrs
		urlJob("http://127.0.0.1/", "detect"),               // loopback
		urlJob("http://172.27.0.5/", "detect"),              // the worker's own network
		urlJob("http://192.168.101.250/", ""),               // no profile
		urlJob("http://192.168.101.250/", "full"),           // unknown profile
		{Node: model.Node{Label: "IP", Value: "192.168.101.250"}, Config: map[string]string{model.ConfigVulnProfile: "detect"}},
	} {
		if _, err := w.Process(context.Background(), j); err == nil {
			t.Errorf("Process(%s %q, %q) accepted", j.Node.Label, j.Node.Value, j.Config[model.ConfigVulnProfile])
		}
	}
	if _, err := os.Stat(argsFile); err == nil {
		t.Error("nuclei ran for a refused target")
	}
}

func TestProcessReportsTimeout(t *testing.T) {
	bin, _ := fakeBin(t, "", 5)
	w := newTestWorker(bin)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if _, err := w.Process(ctx, urlJob("http://192.168.101.250/", "kev")); err == nil {
		t.Error("killed run reported success")
	}
}

func TestTimeoutsNest(t *testing.T) {
	w := newTestWorker("")
	if !(jobTimeout < w.AckWait() && w.AckWait() < 15*time.Minute) {
		t.Errorf("job %v, AckWait %v: want job < AckWait < 15m idle watchdog", jobTimeout, w.AckWait())
	}
}
