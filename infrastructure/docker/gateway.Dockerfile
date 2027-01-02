FROM golang:1.27-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/bsx-gateway ./cmd/gateway

FROM alpine:3.21
RUN addgroup -S bankshield && adduser -S -G bankshield bankshield
WORKDIR /app
COPY --from=builder /out/bsx-gateway /usr/local/bin/bsx-gateway
RUN mkdir -p /app/data/go_gateway_spool && chown -R bankshield:bankshield /app
USER bankshield
EXPOSE 8091
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD wget -q -O /dev/null http://127.0.0.1:8091/healthz || exit 1
CMD ["bsx-gateway"]
