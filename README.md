# Mycelium

Continuous threat exposure management platform. Seed it with a domain, IP, or ASN and it maps your full attack surface as a graph — discovering subdomains, open ports, services, certificates, and CVEs by orchestrating open-source recon tools as isolated microservice workers.

Every finding is a node. Every causal relationship is a directed edge. The result is a queryable graph you can traverse from seed to CVE in a single query.

**Early-stage implementation.** The core architecture, worker model, and repository layout are established. Additional connectors, processing stages, and production hardening are still in development. Read what follows as the design it is being built to, not a description of a finished system.

---

## How it works

1. You POST a scan with a seed (e.g. `example.com`, type `Domain`)
2. The engine dispatches jobs to workers over NATS JetStream
3. Workers run recon tools, publish findings back to the engine
4. The engine merges nodes and edges into Neo4j, deduplicates, and dispatches downstream jobs for newly discovered nodes
5. The cycle continues until no new nodes are produced
6. Query the graph or view results via the API / Neo4j Browser

```
Domain ──RESOLVES_TO──► IP ──HAS_PORT──► Port ──RUNS_SERVICE──► Service
  │                                                                  │
  └──HAS_MX──► Hostname                              VULNERABLE_TO──► CVE
  │
  └──HAS_NS──► Hostname ──RESOLVES_TO──► IP ──HAS_PORT──► Port ...
```

---

## Stack

| Component | Technology |
|---|---|
| API + engine | Go |
| Graph database | Neo4j 5 Community |
| Message bus | NATS JetStream |
| Workers | Go (one binary per tool) |
| Frontend | React + Vite (Phase 4) |
| Deployment | Docker Compose |

---

## Quickstart

**Prerequisites:** Docker + Docker Compose

```bash
git clone https://github.com/DevelopSolutionsLLC/mycelium
cd mycelium
cp config.example.yaml config.yaml
```

Edit `config.yaml`: set `admin_key` (`openssl rand -base64 32`) and a Neo4j password. Put the same password in `.env`, which Compose reads and git ignores:

```bash
printf 'NEO4J_PASS=%s\n' '<the neo4j password from config.yaml>' > .env
chmod 600 .env
```

Set `MYCELIUM_API_PORT` in `.env` when port 8080 is taken. Compose refuses to start without `NEO4J_PASS`.

```bash
make up       # starts neo4j, nats, api and the workers
make logs     # tail all service logs
```

The API is live at `http://localhost:8080`. Neo4j Browser is at `http://localhost:7474`.

**Create a tenant and get an API key:**
```bash
curl -X POST http://localhost:8080/api/tenants \
  -H "Authorization: Bearer <your-admin-key>" \
  -H "Content-Type: application/json" \
  -d '{"name": "acme", "plan": "pro"}'
# Response includes api_key — save it, it's shown once
```

**Start a scan:**
```bash
curl -X POST http://localhost:8080/api/scans \
  -H "Authorization: Bearer <tenant-api-key>" \
  -H "Content-Type: application/json" \
  -d '{"seed": "example.com", "seed_type": "Domain"}'
```

**Check results:**
```bash
curl http://localhost:8080/api/scans/<scan-id>/graph \
  -H "Authorization: Bearer <tenant-api-key>"
```

Or open Neo4j Browser at `http://localhost:7474` and run:
```cypher
MATCH path = (d:Domain)-[*1..6]->(n)
WHERE d.value = 'example.com'
RETURN path LIMIT 100
```

---

## Scaling workers

Each worker type is a separate container with independent resource limits. Scale any of them without touching the others:

```bash
make scale svc=worker-dns n=4
```

---

## API reference

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| `GET` | `/api/health` | none | Health check |
| `POST` | `/api/tenants` | admin key | Create tenant, returns API key |
| `POST` | `/api/tenants/keys` | admin key | Add API key to existing tenant |
| `POST` | `/api/tenants/scope` | admin key | Set the domains and CIDRs a tenant's scans may probe: `{tenant_id, domains, cidrs}` |
| `POST` | `/api/scans` | tenant key | Start a scan |
| `GET` | `/api/scans` | tenant key | List scans |
| `GET` | `/api/scans/:id` | tenant key | Scan status, node count, jobs dispatched and done |
| `GET` | `/api/scans/:id/graph` | tenant key | Full node/edge graph for the scan |
| `GET` | `/api/scans/:id/correlations` | tenant key | Rule matches (known CVE, panel over HTTP, legacy TLS, cleartext remote access, …), most severe first |

**Seed types:** `Domain`, `Hostname`, `IP`, `URL`, `ASN`, `Email`, `Network`

**Network seeds:** a canonical CIDR prefix of at most 1024 addresses (`/22` for IPv4, `/118` for IPv6), only with `"port_scan": true`. nmap sweeps it for live hosts with TCP connect pings, and each host is then probed and port-scanned like an `IP` seed. On Docker Desktop a connect to an absent host on the Docker host's own LAN is refused at once, so every address there sweeps up: list that LAN in `NMAP_OPEN_PROOF_CIDRS` (comma-separated, e.g. `192.168.101.0/24` in `.env`), and a sweep there connect-scans the ping ports and counts a host only when one is open (about 2.5 minutes per /24 at the 50-packet/s rate). Ping-only discovery stops at a host's first answer, often a refusal, so it cannot tell. Hosts there with every ping port closed are missed (#52).

**Scope:** a scan dispatches jobs only for hosts under its seed or the tenant's scope; other discovered hosts (a third-party MX, a cloud nameserver) are stored with `in_scope: false` on their `OBSERVED` edge and never probed. With a tenant scope set, a seed outside it is refused with 403.

**External sources:** `certs` (crt.sh) and `subfinder` send the queried domain to third parties, so they run only for scans started with `"passive_external": true`. Leave it off for internal zones.

**Vulnerability scans:** active vulnerability probes run only for scans started with `"vuln_scan": "detect"` (GET-only device and technology detection) or `"vuln_scan": "kev"` (CISA known-exploited checks, some of which send POST, PUT, DELETE or PATCH). A tenant without a scope gets 403.

**Port scans:** port scanners (nmap) run only for scans started with `"port_scan": true`, again only for a tenant with a scope.

**Completion:** a scan is `completed` once every dispatched job has reported, and `error` after 15 minutes without job activity.

---

## Workers

| Worker | Status | Triggers | Produces |
|---|---|---|---|
| `dns` | ✅ Built | Domain, Hostname, IP (in scope) | IP, Hostname (MX/NS, PTR) |
| `http` | ✅ | Domain, Hostname, IP (in scope); Service (web ports nmap found) | URL, Certificate, Service, Hostname (SANs) |
| `certs` | ✅ (`passive_external` scans) | Domain | Hostname, Certificate (crt.sh) |
| `subfinder` | ✅ (`passive_external` scans) | Domain | Hostname (keyless sources; mount a provider config and set `SUBFINDER_PROVIDER_CONFIG` for keyed ones) |
| `nmap` | ✅ (`port_scan` scans) | IP | Service |
| `nuclei` | ✅ (`vuln_scan` scans) | URL (IP-literal host) | Finding, CVE |
| `shodan` | 🔜 Phase 3 | IP | Port, Service, CVE |

---

## Adding a worker

Every worker implements a single interface:

```go
type Worker interface {
    Name()    string
    Subject() string
    Process(ctx context.Context, job model.JobMsg) ([]model.Finding, error)
}
```

Create `workers/<name>/main.go`, call `base.Run()`, add a Dockerfile, add the service to `docker-compose.yml`. The engine routes jobs to it automatically based on the NATS subject.

---

## Project structure

```
cmd/myco/          — API server + engine entrypoint
internal/
  model/           — shared types (Node, Edge, Finding, Job, Result, Tenant, Scan)
  graph/           — Neo4j client (tenant-scoped queries, MERGE helpers)
  natsconn/        — NATS JetStream client (streams, pub/sub)
  engine/          — result consumer, deduplication, job dispatch
  api/             — Chi router, auth middleware, REST handlers
  config/          — YAML config loader
workers/
  base/            — Worker interface + Run() harness
  dns/             — DNS resolution worker
ui/                — React + Vite frontend (Phase 4)
correlations/      — YAML correlation rules (Phase 3)
docker-compose.yml
Makefile
config.example.yaml
```

---

## Multi-tenancy

All data is namespace-isolated by `tenant_id`. Every node in Neo4j carries a `tenant_id` property and every query filters by it — tenants cannot see each other's data. API keys are hashed (SHA-256) at rest; the plain key is returned once at creation and never stored.

Plans: `free` (5 scans, 1K nodes), `pro` (50 scans, 50K nodes), `enterprise` (500 scans, 500K nodes).

---

## Development

```bash
# Run tests (CI also runs the gofmt check and the smoke test)
gofmt -l cmd internal workers
go test -race ./...

# End-to-end check against a running stack: creates a tenant, scans,
# waits for completion and checks counters and graph
MYCELIUM_ADMIN_KEY=<admin_key> MYCELIUM_API_PORT=8080 bash scripts/smoke.sh example.com

# Build everything
go build ./...

# Local dev (requires neo4j + nats running separately)
cp config.example.yaml config.yaml
go run ./cmd/myco -config config.yaml

# UI dev server (proxies /api → localhost:8080)
cd ui && npm install && npm run dev
```
