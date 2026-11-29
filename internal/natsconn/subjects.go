package natsconn

const (
	StreamJobs    = "JOBS"
	StreamResults = "RESULTS"

	SubjectResults = "results"

	SubjectJobDNS       = "jobs.dns"
	SubjectJobHTTP      = "jobs.http"
	SubjectJobNmap      = "jobs.nmap"
	SubjectJobNuclei    = "jobs.nuclei"
	SubjectJobSubfinder = "jobs.subfinder"
	SubjectJobCerts     = "jobs.certs"
	SubjectJobShodan    = "jobs.shodan"
)

// LabelSubjects maps a node label to the worker subjects that process it.
// A subject is listed only once its worker exists: a job with no consumer
// stays queued, and a scan waiting on it never completes.
var LabelSubjects = map[string][]string{
	"Domain":   {SubjectJobDNS, SubjectJobHTTP, SubjectJobCerts, SubjectJobSubfinder},
	"Hostname": {SubjectJobDNS, SubjectJobHTTP},
	// PTR lookup, HTTP probe and, for port_scan scans, nmap; the engine
	// dispatches an IP only inside the scope, and workers dial private ones
	// only in allow_cidrs.
	"IP": {SubjectJobDNS, SubjectJobHTTP, SubjectJobNmap},
	// The http worker probes only web Services nmap found off its default
	// ports; any other Service job returns at once.
	"Service": {SubjectJobHTTP},
	// A sweep for live hosts; nmap runs only in port_scan scans.
	"Network": {SubjectJobNmap},
	// Vulnerability probes, only for vuln_scan scans (VulnScanSubjects).
	// Finding and CVE have no route: a match never starts more probes.
	"URL": {SubjectJobNuclei},
}

// ExternalSubjects are workers that send the node's name to a third party.
// The engine dispatches them only for scans with PassiveExternal set, so an
// internal zone is not disclosed by default.
var ExternalSubjects = map[string]bool{
	SubjectJobCerts:     true,
	SubjectJobSubfinder: true,
}

// VulnScanSubjects are workers that send active vulnerability probes. The
// engine dispatches them only for scans with a VulnScan profile.
var VulnScanSubjects = map[string]bool{
	SubjectJobNuclei: true,
}

// PortScanSubjects are port scanners. The engine dispatches them only for
// scans with PortScan set.
var PortScanSubjects = map[string]bool{
	SubjectJobNmap: true,
}
