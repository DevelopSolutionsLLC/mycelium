package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DevelopSolutionsLLC/mycelium/internal/model"
)

// fakeBin writes a script that records its arguments and prints body.
func fakeBin(t *testing.T, body string, exit int) (bin, argsFile string) {
	t.Helper()
	dir := t.TempDir()
	argsFile = filepath.Join(dir, "args")
	out := filepath.Join(dir, "out")
	if err := os.WriteFile(out, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	bin = filepath.Join(dir, "subfinder")
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" > '" + argsFile + "'\ncat '" + out + "'\necho 'boom' >&2\nexit " + string(rune('0'+exit)) + "\n"
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return bin, argsFile
}

func job(v string) model.JobMsg {
	return model.JobMsg{TenantID: "t1", Node: model.Node{Label: "Domain", Value: v, TenantID: "t1"}}
}

func TestProcessParsesJSONL(t *testing.T) {
	out := `{"host":"www.example.com","input":"example.com","source":"crtname"}
{"host":"WWW.example.com.","input":"example.com","source":"anubis"}
{"host":"api.example.com","input":"example.com","source":"anubis"}
{"host":"example.com","input":"example.com","source":"x"}
{"host":"example.com.evil.net","input":"example.com","source":"x"}
{"host":"bad host.example.com","input":"example.com","source":"x"}
not json
`
	bin, argsFile := fakeBin(t, out, 0)
	w := &subfinderWorker{bin: bin, providerConfig: "/run/secrets/pc.yaml"}
	fs, err := w.Process(context.Background(), job("Example.com"))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]any{}
	for _, f := range fs {
		got[f.Nodes[0].Value] = f.Nodes[0].Properties["sources"]
		if f.Edges[0].Type != "SUBDOMAIN_OF" || f.Edges[0].To.Value != "Example.com" {
			t.Errorf("edge %+v", f.Edges[0])
		}
	}
	if len(got) != 2 || strings.Join(got["www.example.com"].([]string), ",") != "anubis,crtname" {
		t.Errorf("hosts %v", got)
	}
	args, _ := os.ReadFile(argsFile)
	want := "-d\nexample.com\n-oJ\n-silent\n-duc\n-nc\n-es\ncrtsh\n-timeout\n30\n-max-time\n3\n-pc\n/run/secrets/pc.yaml\n"
	if string(args) != want {
		t.Errorf("args\n%s\nwant\n%s", args, want)
	}
}

func TestProcessRejectsNonNames(t *testing.T) {
	bin, argsFile := fakeBin(t, "", 0)
	w := &subfinderWorker{bin: bin}
	for _, v := range []string{"-h", "example.com;id", "a b.com", "localhost", "*.example.com", ""} {
		if _, err := w.Process(context.Background(), job(v)); err == nil {
			t.Errorf("Process(%q) accepted", v)
		}
	}
	if _, err := os.Stat(argsFile); err == nil {
		t.Error("binary ran for a rejected value")
	}
}

func TestProcessReportsFailure(t *testing.T) {
	bin, _ := fakeBin(t, "", 3)
	w := &subfinderWorker{bin: bin}
	_, err := w.Process(context.Background(), job("example.com"))
	if err == nil || !strings.Contains(err.Error(), "boom") {
		t.Errorf("err %v, want the exit status and stderr", err)
	}
}
