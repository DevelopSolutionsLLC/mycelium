.PHONY: up down build logs ps scale-dns scale-nuclei reset

# Start the full stack
up:
	docker compose up -d

# Stop all services
down:
	docker compose down

# Rebuild all images
build:
	docker compose build

# Rebuild and restart a specific service: make rebuild svc=worker-dns
rebuild:
	docker compose up -d --build $(svc)

# Stream logs for all services (or a specific one: make logs svc=worker-dns)
logs:
	docker compose logs -f $(svc)

# Show running services and resource usage
ps:
	docker compose ps
	docker stats --no-stream

# Scale a worker up/down: make scale svc=worker-dns n=4
scale:
	docker compose up -d --scale $(svc)=$(n) --no-recreate

# Shortcuts for common scaling operations
scale-dns:
	docker compose up -d --scale worker-dns=$(n) --no-recreate

scale-nuclei:
	docker compose up -d --scale worker-nuclei=$(n) --no-recreate

# Wipe all data and restart clean
reset:
	docker compose down -v
	docker compose up -d

# Open the Neo4j browser
neo4j-browser:
	@echo "Neo4j Browser: http://localhost:7474"
	@which xdg-open >/dev/null 2>&1 && xdg-open http://localhost:7474 || true

# Build Go binaries locally (no Docker)
build-local:
	go build -o bin/myco ./cmd/myco
	go build -o bin/worker-dns ./workers/dns
	go build -o bin/worker-http ./workers/http
	go build -o bin/worker-certs ./workers/certs
	go build -o bin/worker-subfinder ./workers/subfinder

# Run the API server locally (requires neo4j + nats running)
run-local:
	go run ./cmd/myco -config config.yaml
