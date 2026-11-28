package base

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/DevelopSolutionsLLC/mycelium/internal/model"
)

func TestResultsSplitsLargeFindings(t *testing.T) {
	job := model.JobMsg{JobID: "j1", ScanID: "s1", TenantID: "t1"}
	var fs []model.Finding
	for i := 0; i < 5000; i++ {
		fs = append(fs, model.Finding{Nodes: []model.Node{{Label: "Hostname",
			Value: fmt.Sprintf("host-%04d.%s.example.com", i, strings.Repeat("x", 40)), TenantID: "t1"}}})
	}
	rs := results(job, "subfinder", fs, errors.New("partial"))
	if len(rs) < 2 {
		t.Fatalf("%d parts, want several", len(rs))
	}
	total := 0
	for i, r := range rs {
		b, _ := json.Marshal(r)
		if len(b) > MaxResultBytes+4096 {
			t.Errorf("part %d is %d bytes", i, len(b))
		}
		if r.Part != i || r.More != (i < len(rs)-1) || r.JobID != "j1" {
			t.Errorf("part %d header %+v", i, r)
		}
		if (r.Error != "") != (i == len(rs)-1) {
			t.Errorf("part %d error %q", i, r.Error)
		}
		total += len(r.Findings)
	}
	if total != len(fs) {
		t.Errorf("%d findings across parts, want %d", total, len(fs))
	}
}

func TestResultsAlwaysHasFinalPart(t *testing.T) {
	rs := results(model.JobMsg{JobID: "j"}, "dns", nil, nil)
	if len(rs) != 1 || rs[0].More || rs[0].Part != 0 {
		t.Errorf("results for no findings: %+v", rs)
	}
}
