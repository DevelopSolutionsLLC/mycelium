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
	"Domain":   {SubjectJobDNS, SubjectJobHTTP},
	"Hostname": {SubjectJobDNS, SubjectJobHTTP},
}
