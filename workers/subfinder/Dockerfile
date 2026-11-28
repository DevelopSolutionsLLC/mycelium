FROM golang:1.25-alpine AS builder
WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -o worker ./workers/subfinder

# subfinder v2.17.0, pinned by its multi-arch index digest.
FROM projectdiscovery/subfinder:v2.17.0@sha256:2f5ddea311db2a8b848e40f1b669fc655d0eb78b74a74ead93d3850e372b12bf AS subfinder

FROM gcr.io/distroless/static-debian12
COPY --from=builder /app/worker /worker
COPY --from=subfinder /usr/local/bin/subfinder /usr/local/bin/subfinder
ENV SUBFINDER_BIN=/usr/local/bin/subfinder \
    HOME=/tmp
ENTRYPOINT ["/worker"]
