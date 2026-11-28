FROM golang:1.25-alpine AS builder
WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -o worker ./workers/certs

FROM gcr.io/distroless/static-debian12
COPY --from=builder /app/worker /worker
ENTRYPOINT ["/worker"]
