# syntax=docker/dockerfile:1.7
FROM golang:1.25-alpine AS builder
WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -o worker ./workers/nmap

# nmap 7.97 from Alpine 3.22, pinned by base digest and package version.
# -sV needs the NSE libraries: without them nmap exits with
# "could not locate nse_main.lua".
FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
RUN apk add --no-cache nmap=7.97-r0 nmap-nselibs=7.97-r0 nmap-scripts=7.97-r0
COPY --from=builder /app/worker /worker
ENV NMAP_BIN=/usr/bin/nmap HOME=/tmp
USER 65534:65534
ENTRYPOINT ["/worker"]
