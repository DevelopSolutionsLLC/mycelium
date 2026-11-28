package natsconn

import (
	"strings"
	"testing"

	"github.com/DevelopSolutionsLLC/mycelium/internal/model"
)

func TestLabelSubjectsUseValidLabelsAndJobSubjects(t *testing.T) {
	for label, subjects := range LabelSubjects {
		if !model.ValidLabels[label] {
			t.Errorf("routed label %q is not in model.ValidLabels", label)
		}
		for _, s := range subjects {
			if !strings.HasPrefix(s, "jobs.") {
				t.Errorf("label %q routes to %q, outside the JOBS stream's jobs.>", label, s)
			}
		}
	}
}

func TestNodeUID(t *testing.T) {
	n := model.Node{Label: "Domain", Value: "example.com", TenantID: "t1"}
	if got := n.UID(); got != "t1:example.com" {
		t.Errorf("UID() = %q", got)
	}
}
