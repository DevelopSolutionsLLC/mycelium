# syntax=docker/dockerfile:1.7
FROM golang:1.25-alpine AS builder
WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -o worker ./workers/nuclei

# nuclei-templates v10.5.3, pinned by archive checksum; only the HTTP
# templates and their helpers ship.
FROM golang:1.25-alpine AS templates
ADD --checksum=sha256:6a4b0670b52c5186391ed41bbe26de5f14a682aa7dc37aa9bec6e896accf2be5 \
    https://github.com/projectdiscovery/nuclei-templates/archive/refs/tags/v10.5.3.tar.gz /t.tgz
RUN mkdir /templates && tar -xzf /t.tgz -C /templates --strip-components=1 \
      nuclei-templates-10.5.3/http nuclei-templates-10.5.3/helpers

# nuclei v3.11.1, pinned by its multi-arch index digest. The binary is
# static, so only it is copied; the upstream image also carries chromium.
FROM projectdiscovery/nuclei:v3.11.1@sha256:582d5546902e67052097cb2d07296c642d50a1afc5e44623cb038845df9a32eb AS nuclei

FROM gcr.io/distroless/static-debian12
COPY --from=builder /app/worker /worker
COPY --from=nuclei /usr/local/bin/nuclei /usr/local/bin/nuclei
COPY --from=templates /templates /opt/nuclei-templates
ENV NUCLEI_BIN=/usr/local/bin/nuclei \
    NUCLEI_TEMPLATES=/opt/nuclei-templates \
    NUCLEI_VERSION=v3.11.1 \
    NUCLEI_TEMPLATES_VERSION=v10.5.3 \
    HOME=/tmp
ENTRYPOINT ["/worker"]
