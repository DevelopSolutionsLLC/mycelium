FROM golang:1.25-alpine AS builder
WORKDIR /app

# Install Node for React build
RUN apk add --no-cache nodejs npm

# Download Go deps first (cache layer)
COPY go.mod go.sum ./
RUN go mod download

COPY . .

# Build React UI
RUN if [ -d ui ] && [ -f ui/package.json ]; then \
      cd ui && npm ci && npm run build && cp -r dist/. ../web/static/; \
    fi

# Build Go binary
RUN CGO_ENABLED=0 GOOS=linux go build -o myco ./cmd/myco

FROM gcr.io/distroless/static-debian12
COPY --from=builder /app/myco /myco
COPY --from=builder /app/web/static /web/static
ENTRYPOINT ["/myco"]
