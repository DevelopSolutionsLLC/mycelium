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

const sampleXML = `<?xml version="1.0"?>
<nmaprun><host><ports>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="9.9"/></port>
<port protocol="tcp" portid="8443"><state state="open"/><service name="http" product="httpd" tunnel="ssl"/></port>
<port protocol="tcp" portid="81"><state state="filtered"/><service name="hosts2-ns"/></port>
</ports></host>
<runstats><finished exit="success"/></runstats></nmaprun>
`

// fakeBin writes a script that records its arguments, prints out and sleeps.
func fakeBin(t *testing.T, out string, sleep int) (bin, argsFile string) {
	t.Helper()
	dir := t.TempDir()
	argsFile = filepath.Join(dir, "args")
	outFile := filepath.Join(dir, "out")
	if err := os.WriteFile(outFile, []byte(out), 0o600); err != nil {
		t.Fatal(err)
	}
	bin = filepath.Join(dir, "nmap")
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" > '" + argsFile + "'\ncat '" + outFile + "'\nsleep " + string(rune('0'+sleep)) + "\n"
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return bin, argsFile
}

func newTestWorker(bin string) *nmapWorker {
	return &nmapWorker{bin: bin,
		policy: dialpolicy.Policy{Deny: []netip.Prefix{netip.MustParsePrefix("172.27.0.0/16")}},
		log:    slog.New(slog.NewTextHandler(io.Discard, nil))}
}

func ipJob(v string) model.JobMsg {
	return model.JobMsg{TenantID: "t1", Node: model.Node{Label: "IP", Value: v, TenantID: "t1"},
		Config: map[string]string{model.ConfigAllowCIDRs: "192.168.101.0/24"}}
}

func TestProcessRecordsOpenPorts(t *testing.T) {
	bin, argsFile := fakeBin(t, sampleXML, 0)
	fs, err := newTestWorker(bin).Process(context.Background(), ipJob("192.168.101.10"))
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 2 {
		t.Fatalf("%d findings, want 2 open ports", len(fs))
	}
	svc := fs[1].Nodes[0]
	if svc.Label != "Service" || svc.Value != "192.168.101.10:8443/tcp" ||
		svc.Properties["nmap_name"] != "http" || svc.Properties["nmap_tunnel"] != "ssl" || svc.Properties["port"] != 8443 {
		t.Errorf("service %s %q %v", svc.Label, svc.Value, svc.Properties)
	}
	if _, ok := svc.Properties["nmap_version"]; ok {
		t.Errorf("service %s %q %v", svc.Label, svc.Value, svc.Properties)
	}
	if e := fs[0].Edges[0]; e.Type != "RUNS_SERVICE" || e.From.Value != "192.168.101.10" {
		t.Errorf("edge %+v", e)
	}
	args, _ := os.ReadFile(argsFile)
	want := strings.Join([]string{"-sT", "-Pn", "-n", "--unprivileged", "--top-ports", "1000",
		"-sV", "--version-light", "--max-rate", "50", "--max-retries", "1", "--host-timeout", "10m",
		"--open", "-oX", "-", "192.168.101.10"}, "\n") + "\n"
	if string(args) != want {
		t.Errorf("args\n%s\nwant\n%s", args, want)
	}
}

func TestProcessRefusesTargets(t *testing.T) {
	bin, argsFile := fakeBin(t, sampleXML, 0)
	w := newTestWorker(bin)
	for _, j := range []model.JobMsg{
		ipJob("printer.zozo.local"),
		ipJob("192.168.106.10"),
		ipJob("127.0.0.1"),
		ipJob("172.27.0.5"),
		ipJob("-iL/etc/passwd"),
		{Node: model.Node{Label: "Hostname", Value: "192.168.101.10"}},
	} {
		if _, err := w.Process(context.Background(), j); err == nil {
			t.Errorf("Process(%s %q) accepted", j.Node.Label, j.Node.Value)
		}
	}
	if _, err := os.Stat(argsFile); err == nil {
		t.Error("nmap ran for a refused target")
	}
}

func TestProcessReportsNmapError(t *testing.T) {
	bin, _ := fakeBin(t, `<nmaprun><runstats><finished exit="error" errormsg="boom"/></runstats></nmaprun>`, 0)
	if _, err := newTestWorker(bin).Process(context.Background(), ipJob("192.168.101.10")); err == nil {
		t.Error("nmap error exit reported success")
	}
}

func TestProcessReportsTimeout(t *testing.T) {
	bin, _ := fakeBin(t, sampleXML, 5)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if _, err := newTestWorker(bin).Process(ctx, ipJob("192.168.101.10")); err == nil {
		t.Error("killed run reported success")
	}
}

func TestTimeoutsNest(t *testing.T) {
	w := newTestWorker("")
	if !(10*time.Minute < jobTimeout && jobTimeout < w.AckWait() && w.AckWait() < 15*time.Minute) {
		t.Errorf("host-timeout 10m < job %v < AckWait %v < 15m idle watchdog", jobTimeout, w.AckWait())
	}
}
