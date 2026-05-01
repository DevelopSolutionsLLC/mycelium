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

// LabelSubjects maps a node label to the worker subjects that should process it.
var LabelSubjects = map[string][]string{
	"Domain":   {SubjectJobDNS, SubjectJobSubfinder, SubjectJobCerts},
	"Hostname": {SubjectJobDNS, SubjectJobHTTP},
	"IP":       {SubjectJobHTTP, SubjectJobNmap, SubjectJobShodan},
	"URL":      {SubjectJobHTTP},
}
