# Mycelium — CLAUDE.md

Mycelium is a multi-tenant Continuous Threat Exposure Management (CTEM) platform.
It maps attack surfaces as a graph in Neo4j, orchestrates open-source recon tools
as isolated microservice workers communicating over NATS JetStream, and exposes a
Go REST API with a React frontend.

---

## Commands

**Start the full stack (Docker):**
```bash
make up          # docker compose up -d
make down        # stop everything
make logs        # tail all logs
make logs svc=worker-dns   # tail one service
make build       # rebuild all images
make rebuild svc=worker-dns  # rebuild + restart one service
make scale svc=worker-dns n=4
make reset       # wipe volumes and restart clean
```

**Local development (no Docker):**
```bash
cp config.example.yaml config.yaml   # edit neo4j password + admin_key
go run ./cmd/myco -config config.yaml  # start API server

# In a separate terminal (requires NATS + Neo4j already running):
go run ./workers/dns -nats nats://localhost:4222
```

**Test:**
```bash
gofmt -l cmd internal workers   # must print nothing; CI fails otherwise
go test -race ./...             # unit tests (engine against fakes, workers against httptest/fake binaries)
MYCELIUM_ADMIN_KEY=<admin_key> MYCELIUM_API_PORT=8080 bash scripts/smoke.sh example.com   # end to end on a running stack
```

**Build binaries:**
```bash
go build ./...           # verify everything compiles
go build -o bin/myco ./cmd/myco
go build -o bin/worker-dns ./workers/dns
```

**React UI (dev mode):**
```bash
cd ui && npm install && npm run dev   # starts on :5173, proxies /api → :8080
```

---

## Architecture

```
POST /api/scans
      │
      ▼
  Engine.Seed()
      │  publishes JobMsg to NATS "jobs.dns", "jobs.subfinder", etc.
      ▼
  worker-dns / worker-http / worker-nmap / ...
      │  each subscribes to its subject, processes, publishes ResultMsg to "results"
      ▼
  Engine.handleResult()
      │  merges findings into Neo4j, deduplicates, dispatches downstream jobs
      ▼
  Neo4j graph (nodes: Domain/IP/Port/CVE/etc, edges tagged with scan_id)
```

Workers **never write to Neo4j directly** — only the engine does.
Workers only know about NATS.

### Key packages

| Package | Purpose |
|---|---|
| `internal/model` | Shared types: Node, Edge, Finding, JobMsg, ResultMsg, Tenant, Scan |
| `internal/graph` | Neo4j client — MergeNode, MergeEdge, tenant/scan CRUD, graph queries |
| `internal/natsconn` | NATS JetStream client — stream setup, typed pub/sub |
| `internal/engine` | Result consumer, per-scan novelty via ObserveNode, scope check, job counting and completion, downstream dispatch |
| `internal/scope` | Domain-suffix and CIDR scope; decides which nodes a scan may dispatch |
| `internal/api` | Chi router, API-key auth middleware, REST endpoints |
| `internal/correlation` | Embedded YAML rules: read-only Cypher over one scan's graph, rendered as ranked headlines |
| `internal/config` | YAML config loader |
| `workers/base` | Worker interface + Run() harness all workers embed |
| `workers/dns` | A/AAAA/MX/NS resolution worker (pure Go) |

### Node labels (whitelist in `internal/model/types.go`)
`Domain`, `Hostname`, `IP`, `URL`, `Certificate`, `CVE`, `ASN`, `Port`, `Email`, `Service`

### Edge types (whitelist in `internal/model/types.go`)
`RESOLVES_TO`, `HAS_PORT`, `RUNS_SERVICE`, `HAS_CERT`, `HAS_MX`, `HAS_NS`,
`SUBDOMAIN_OF`, `HOSTED_ON`, `OWNED_BY`, `VULNERABLE_TO`, `MEMBER_OF`, `FOUND_IN`

---

## Multi-tenancy

- Every node in Neo4j has a `tenant_id` property and a `uid = tenant_id:value` unique key
- Every API request carries `Authorization: Bearer <api_key>`; middleware hashes it (SHA-256) and looks up the tenant
- Admin endpoints (`POST /api/tenants`, `POST /api/tenants/keys`, `POST /api/tenants/scope`) require a separate static `admin_key` from config
- A scan dispatches only nodes inside its seed or the tenant's scope; jobs carry the allowed CIDRs in `Config["allow_cidrs"]` for workers that dial
- NATS messages carry `tenant_id`; workers echo it back in results — they never validate it

---

## REST API

```
GET  /api/health                   no auth
POST /api/tenants                  admin key — creates tenant, returns plain API key (shown once)
POST /api/tenants/keys             admin key — adds API key to existing tenant
POST /api/tenants/scope            admin key — {tenant_id, domains, cidrs}; seed-only when empty

POST /api/scans                    tenant key — {seed, seed_type, passive_external, vuln_scan, port_scan}; external workers (crt.sh, subfinder) only when passive_external; vuln-scan workers (nuclei) only when vuln_scan is detect or kev, port scanners (nmap) only when port_scan; a Network seed requires port_scan; both only for a tenant with a scope (403 otherwise)
GET  /api/scans                    tenant key — list scans
GET  /api/scans/:id                tenant key — status, node count, jobs dispatched/done
GET  /api/scans/:id/graph          tenant key — nodes + edges for this scan (for graph viz)
GET  /api/scans/:id/correlations   tenant key — rule matches for this scan, most severe first
```

---

## CI/CD + Mac Mini Deployment

**Pipeline:** `.github/workflows/deploy.yml`
- `test` job — runs on free GitHub ubuntu runners: `go build`, `go vet`, the gofmt check and `go test -race ./...`
- `smoke` job — on the same runners: starts api, nats, neo4j and the dns, http, nuclei and nmap workers with throwaway credentials, then runs `scripts/smoke.sh example.com` (must produce no `Finding` and no nmap `Service`) and a `vuln_scan=detect`, `port_scan` scan of the `Network` seed `<runner IP>/32` against `scripts/smoke-fixture` on port 8080 (must produce `epson-wf-series` and an nmap `Service` on 8080)
- `nuclei-image` job — builds the nuclei image and runs `-check` with no network
- `deploy` job — runs on the self-hosted Mac Mini (`runs-on: self-hosted`), only when started by hand (`workflow_dispatch` on `main`): deployed workers can reach the home network
  - Writes `config.yaml` from GitHub Secrets (`NEO4J_PASSWORD`, `MYCELIUM_ADMIN_KEY`) and passes the same password to Compose as `NEO4J_PASS`
  - `docker compose build` → `docker compose up -d --remove-orphans`
  - Health check loop: polls `http://localhost:8080/api/health` up to 12× (60s total)

**GitHub Secrets required** (repo Settings → Secrets → Actions):
- `NEO4J_PASSWORD` — Neo4j password
- `MYCELIUM_ADMIN_KEY` — generate with `openssl rand -base64 32`

**Mac Mini setup (run once):**
```bash
bash scripts/bootstrap-mac.sh          # Homebrew + Go + Colima + Docker + launchd auto-start
bash scripts/setup-runner.sh <token>   # token from GitHub → Settings → Actions → Runners → New
```
Token URL: `https://github.com/DevelopSolutionsLLC/mycelium/settings/actions/runners/new`

**Runner management:**
```bash
launchctl list | grep actions           # check runner is running
tail -f /tmp/github-runner.log          # runner logs
launchctl unload ~/Library/LaunchAgents/com.github.actions.runner.plist   # stop
launchctl load  ~/Library/LaunchAgents/com.github.actions.runner.plist    # start
```

---

## Implementation Phases

### Phase 1 — COMPLETE
- Go module, Docker Compose (neo4j + nats + api + worker-dns)
- `internal/model`, `internal/graph`, `internal/natsconn`, `internal/engine`, `internal/api`
- `workers/base` harness, `workers/dns` (A/AAAA/MX/NS)
- Makefile control surface

### Phase 2 — COMPLETE: Core passive workers
- `workers/http` — HTTPS and HTTP probe on 443, 80, 8443 and 8080 (pure Go `net/http`), no redirect following; offers legacy TLS suites, accepts negative certificate serials (`//go:debug x509negativeserial=1`) and records `tls_version`/`tls_cipher`; for a `Service` whose `nmap_name` contains `http`, on any other port, it probes that one port (https first when `nmap_tunnel` is `ssl`)
  - Triggers on: `Domain`, `Hostname`, in-scope `IP`
  - Produces: `URL`, `Certificate`, `Service`, `Hostname` (certificate SANs)
  - Dials only public addresses and private ones inside the job's `allow_cidrs`; never loopback, link-local or its own networks
- `workers/certs` — crt.sh certificate transparency, one request per 15 s
  - Triggers on: `Domain`, `passive_external` scans only
  - Produces: `Hostname`, `Certificate`
- `workers/subfinder` — subprocess wrapper around subfinder v2.17.0
  - Triggers on: `Domain`, `passive_external` scans only
  - Produces: `Hostname`
- Engine support: per-scan novelty, scope, completion, bounded redelivery, multi-part results
- `workers/dns` also answers in-scope `IP` nodes with PTR lookups → `Hostname` RESOLVES_TO `IP`

### Phase 3 — Invasive tool workers + correlation engine
- `Network` seeds: a canonical prefix of at most /22 (IPv4) or /118 (IPv6), only for `port_scan` scans; the prefix joins the scan scope
  - nmap sweeps it with `-sn --unprivileged -PS<21 common ports> --max-rate 50`; a refused connection also marks a host up, so a host needs none of those ports open, but a host that drops every probe is missed
  - Each up host becomes an `IP` (Network CONTAINS IP) and gets the dns, http and nmap jobs
  - The worker refuses a prefix that overlaps its own networks or whose first or last address fails `dialpolicy` with `allow_cidrs`
- `workers/nmap` — nmap 7.97 from Alpine 3.22 (pinned by base digest and package version), one replica
  - Runs only for `port_scan` scans, one in-scope `IP` literal per job; the address must pass `internal/dialpolicy` with `allow_cidrs`
  - `-sT -Pn -n --unprivileged --top-ports 1000 -sV --version-light --max-rate 50 --max-retries 1 --host-timeout 10m`: a connect scan, so the container keeps `cap_drop: [ALL]`; measured 2026-11-28: 34 s against the Asus router
  - Produces one `Service` per open TCP port (IP RUNS_SERVICE Service); nmap's guesses go under `nmap_name`, `nmap_product`, `nmap_version` and `nmap_tunnel`, so the http worker's `name` and `product` survive
  - A web `Service` it finds on another port routes to the http worker, so the URL reaches Nuclei in `vuln_scan` scans
- `workers/nuclei` — Nuclei v3.11.1 with templates v10.5.3 baked into the image (pinned by digest and archive checksum)
  - Runs only for `vuln_scan` scans, one in-scope IP-literal `URL` per job; the address must pass `internal/dialpolicy` with `allow_cidrs`
  - Profiles chosen by the worker from template metadata: `detect` (252 GET-only device and technology templates) and `kev` (318 CISA KEV templates, 200 of which POST or send raw requests); both drop intrusive, DoS, fuzzing, brute-force, default-login, OOB and upload tags
  - `-rl 5 -c 2 -bs 1 -retries 0 -timeout 8 -dr -ni -duc`, one replica; measured 2026-11-28 against a local fixture: 107 requests in 21 s, averaging 5/s with bursts of 10 in one second
  - Job timeout 10 min, AckWait 12 min, MaxDeliver 1 (a retry would probe the device again)
  - Produces: `Finding` (one per match, FOUND_IN the URL) and `CVE` (URL VULNERABLE_TO); extracted values are not stored
  - Nuclei opens a metrics listener on the container's localhost:9092; no flag disables it
- `workers/shodan` — Shodan API client (requires `SHODAN_API_KEY` env var)
- `internal/correlation` — rules in `internal/correlation/rules/*.yaml`, embedded in the binary; the file name is the rule `id`
  - Each rule has `severity` (critical, high, medium, low, info), `title`, `match` (Cypher after the anchor `MATCH (:Tenant {id: $tid})-[:OWNS]->(s:Scan {id: $scanId})`; scope nodes with `(s)-[:OBSERVED]->(n)`; no `LIMIT`, the evaluator appends `LIMIT 200`) and `headline` (a Go template over the row's columns)
  - The loader refuses write and procedure clauses, a missing `RETURN`, unknown fields and duplicate IDs; rules run in Neo4j read transactions
  - Served by `GET /api/scans/:id/correlations`

### Phase 4 — React UI + WebSocket + scheduling
- Replace placeholder `ui/src/App.tsx` with real pages:
  - `Scans.tsx` — scan list + launch form
  - `ScanDetail.tsx` — real-time progress via WebSocket, findings table
  - `GraphView.tsx` — Cytoscape.js interactive graph from `GET /api/scans/:id/graph`
- Add `GET /api/scans/:id/ws` WebSocket endpoint to Go API (stream engine events)
- `vite build` output goes to `web/static/` (embedded into Go binary via `go:embed`)
- Continuous monitoring: cron re-scans + delta detection

---

## Adding a New Worker

1. Create `workers/<name>/main.go` — implement the `base.Worker` interface:
   ```go
   type Worker interface {
       Name() string                                                    // e.g. "http"
       Subject() string                                                 // e.g. natsconn.SubjectJobHTTP
       Process(ctx context.Context, job model.JobMsg) ([]model.Finding, error)
   }
   ```
2. Call `base.Run(ctx, natsURL, &myWorker{}, log)` from `main()`
3. Create `workers/<name>/Dockerfile` (copy `workers/dns/Dockerfile`, change build path)
4. Add the service to `docker-compose.yml` with resource limits
5. Add the new subject constant to `internal/natsconn/subjects.go`
6. Add the label → subject mapping to `natsconn.LabelSubjects`

The worker receives jobs automatically. List a subject in `LabelSubjects` only
once its worker exists: a job with no consumer never reports, so its scan
never completes. A worker whose jobs can outlast the 1-minute AckWait
implements `base.AckWaiter`.

---

## Config (`config.example.yaml`)

```yaml
neo4j:
  uri: bolt://localhost:7687
  username: neo4j
  password: changeme
  database: neo4j
nats:
  url: nats://localhost:4222
api:
  port: 8080
  admin_key: "generate with: openssl rand -base64 32"
```

Copy to `config.yaml` (gitignored) before running locally, and put the same
Neo4j password in `.env` as `NEO4J_PASS` (gitignored); Compose refuses to
start without it. `MYCELIUM_API_PORT` in `.env` moves the API off 8080.

## Compose

- Images are pinned: `nats:2.15.3-alpine`, `neo4j:5.26.33-community` (the 5.26 LTS line). Bump from release notes.
- JetStream stores in the `nats_data` volume, so queued jobs survive a recreate. Consumers are durable (`Durable` equals `Name`); without it the server deletes a consumer after 5 s with no pull. A subscriber replaces an ephemeral consumer of the same name and recreates one the server has lost. Job consumers pull one message at a time so a queued job cannot outlive AckWait. The engine drops results for scans that are no longer running, since a recreated consumer replays its stream.
- Neo4j: heap 512m–1g, page cache 512m, container limit 2 GB. These are starting values, not measured under load.
- API and workers run `read_only`, with `cap_drop: [ALL]` and `no-new-privileges`. Each has CPU and memory limits.

---

## Neo4j

- Community Edition (single database, no multi-db)
- Tenant isolation via `tenant_id` property on every node + query-level filtering
- Constraints bootstrapped on startup: `<label>_uid_unique` for each node label
- Neo4j Browser available at `http://localhost:7474` when running via Docker Compose
- Useful Cypher for debugging:
  ```cypher
  MATCH (n) RETURN labels(n), count(n)   // node counts by label
  MATCH (n)-[r]->(m) WHERE r.scan_id = "..." RETURN n,r,m LIMIT 100
  MATCH path=(d:Domain)-[*1..6]->(c:CVE) RETURN path LIMIT 50
  ```
