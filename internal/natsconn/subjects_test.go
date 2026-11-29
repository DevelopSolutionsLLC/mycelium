package natsconn

import (
	"strings"
	"testing"
	"time"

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

func TestVulnScanRouting(t *testing.T) {
	for _, label := range []string{"Finding", "CVE"} {
		if s, ok := LabelSubjects[label]; ok {
			t.Errorf("%s routes to %v; a match must not start more probes", label, s)
		}
	}
	for _, s := range LabelSubjects["URL"] {
		if !VulnScanSubjects[s] {
			t.Errorf("URL routes to %s, which is not gated on vuln_scan", s)
		}
	}
}

func TestPortScanRouting(t *testing.T) {
	for label, subs := range LabelSubjects {
		for _, s := range subs {
			if s == SubjectJobNmap && label != "IP" && label != "Network" {
				t.Errorf("%s routes to nmap; only IP literals and Networks are scanned", label)
			}
		}
	}
	if !PortScanSubjects[SubjectJobNmap] {
		t.Error("nmap is not gated on port_scan")
	}
}

func TestNodeUID(t *testing.T) {
	n := model.Node{Label: "Domain", Value: "example.com", TenantID: "t1"}
	if got := n.UID(); got != "t1:example.com" {
		t.Errorf("UID() = %q", got)
	}
}

func TestJobConsumerConfigDefaultsAndOverrides(t *testing.T) {
	d := jobConsumerConfig("jobs.dns", "dns-workers", JobOptions{})
	if d.AckWait != DefaultJobOptions().AckWait || d.MaxDeliver != 3 {
		t.Errorf("defaults: AckWait %v MaxDeliver %d", d.AckWait, d.MaxDeliver)
	}
	if d.FilterSubject != "jobs.dns" || d.Name != "dns-workers" {
		t.Errorf("subject/name: %q %q", d.FilterSubject, d.Name)
	}
	// Without Durable the server deletes the consumer after 5 s idle.
	if d.Durable != d.Name || d.InactiveThreshold != 0 {
		t.Errorf("durable %q inactive %v", d.Durable, d.InactiveThreshold)
	}
	o := jobConsumerConfig("jobs.subfinder", "subfinder-workers", JobOptions{AckWait: 6 * time.Minute, MaxDeliver: 2})
	if o.AckWait != 6*time.Minute || o.MaxDeliver != 2 {
		t.Errorf("override: AckWait %v MaxDeliver %d", o.AckWait, o.MaxDeliver)
	}
}
