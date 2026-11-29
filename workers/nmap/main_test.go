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

const sweepXML = `<?xml version="1.0"?>
<nmaprun>
<host><status state="up"/><address addr="192.168.101.1" addrtype="ipv4"/></host>
<host><status state="down"/><address addr="192.168.101.2" addrtype="ipv4"/></host>
<host><status state="up"/><address addr="192.168.101.10" addrtype="ipv4"/><address addr="AA:BB:CC:DD:EE:FF" addrtype="mac"/></host>
<host><status state="up"/><address addr="10.9.9.9" addrtype="ipv4"/></host>
<runstats><finished exit="success"/></runstats></nmaprun>
`

func networkJob(v string) model.JobMsg {
	return model.JobMsg{TenantID: "t1", Node: model.Node{Label: "Network", Value: v, TenantID: "t1"},
		Config: map[string]string{model.ConfigAllowCIDRs: "192.168.101.0/24"}}
}

func TestSweepRecordsUpHosts(t *testing.T) {
	bin, argsFile := fakeBin(t, sweepXML, 0)
	fs, err := newTestWorker(bin).Process(context.Background(), networkJob("192.168.101.0/24"))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range fs {
		if f.Nodes[0].Label != "IP" || f.Edges[0].Type != "CONTAINS" || f.Edges[0].From.Value != "192.168.101.0/24" {
			t.Errorf("finding %+v", f)
		}
		got = append(got, f.Nodes[0].Value)
	}
	if strings.Join(got, " ") != "192.168.101.1 192.168.101.10" {
		t.Errorf("up hosts %v; want only up hosts inside the prefix", got)
	}
	args, _ := os.ReadFile(argsFile)
	want := strings.Join([]string{"-sn", "-n", "--unprivileged", "-PS" + pingPorts,
		"--max-rate", "50", "--max-retries", "1", "--host-timeout", "2m", "-oX", "-", "192.168.101.0/24"}, "\n") + "\n"
	if string(args) != want {
		t.Errorf("args\n%s\nwant\n%s", args, want)
	}
	if strings.Contains(","+pingPorts+",", ",53,") {
		t.Error("ping ports include 53, which DNS interception answers for every address")
	}
}

// -Pn marks every address up; only the open port proves a host.
const openSweepXML = `<?xml version="1.0"?>
<nmaprun>
<host><status state="up"/><address addr="192.168.101.10" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="8443"><state state="open"/></port></ports></host>
<host><status state="up"/><address addr="192.168.101.177" addrtype="ipv4"/><ports></ports></host>
<runstats><finished exit="success"/></runstats></nmaprun>
`

func TestSweepOpenProof(t *testing.T) {
	bin, argsFile := fakeBin(t, openSweepXML, 0)
	w := newTestWorker(bin)
	w.openOnly = []netip.Prefix{netip.MustParsePrefix("192.168.101.0/24")}
	fs, err := w.Process(context.Background(), networkJob("192.168.101.0/24"))
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 || fs[0].Nodes[0].Value != "192.168.101.10" {
		t.Errorf("findings %+v; want only the host with an open port", fs)
	}
	args, _ := os.ReadFile(argsFile)
	want := strings.Join([]string{"-sT", "-Pn", "-n", "--unprivileged", "-p", pingPorts, "--open",
		"--max-rate", "50", "--max-retries", "1", "--host-timeout", "2m", "-oX", "-", "192.168.101.0/24"}, "\n") + "\n"
	if string(args) != want {
		t.Errorf("args\n%s\nwant\n%s", args, want)
	}
}

func TestParseCIDRs(t *testing.T) {
	if ps, err := parseCIDRs(" 192.168.101.0/24, fd00::/64 ,"); err != nil || len(ps) != 2 {
		t.Errorf("parseCIDRs = %v, %v", ps, err)
	}
	for _, bad := range []string{"192.168.101.5/24", "192.168.101.0", "nope"} {
		if _, err := parseCIDRs(bad); err == nil {
			t.Errorf("parseCIDRs(%q) accepted", bad)
		}
	}
}

func TestSweepRefusesPrefixes(t *testing.T) {
	bin, argsFile := fakeBin(t, sweepXML, 0)
	w := newTestWorker(bin)
	for _, v := range []string{
		"192.168.101.5/24",     // not canonical
		"192.168.100.0/22",     // part outside allow_cidrs
		"192.168.106.0/24",     // private, outside allow_cidrs
		"172.27.0.0/24",        // the worker's own network
		"172.26.0.0/15",        // larger than /22
		"127.0.0.0/24",         // loopback
		"169.254.1.0/24",       // link-local
		"::ffff:c0a8:6500/120", // IPv4-mapped
	} {
		if _, err := w.Process(context.Background(), networkJob(v)); err == nil {
			t.Errorf("sweep of %s accepted", v)
		}
	}
	if _, err := os.Stat(argsFile); err == nil {
		t.Error("nmap ran for a refused prefix")
	}
}

func TestLastAddr(t *testing.T) {
	for in, want := range map[string]string{
		"192.168.101.0/24": "192.168.101.255",
		"192.168.100.0/22": "192.168.103.255",
		"10.0.0.7/32":      "10.0.0.7",
		"fd00::/120":       "fd00::ff",
	} {
		if got := lastAddr(netip.MustParsePrefix(in)).String(); got != want {
			t.Errorf("lastAddr(%s) = %s, want %s", in, got, want)
		}
	}
}
