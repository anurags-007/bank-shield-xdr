FROM rust:1.101-slim-bookworm AS builder
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p bsx-worker

FROM debian:bookworm-slim
RUN groupadd -r bankshield && useradd -r -g bankshield bankshield && \
    apt-get update && apt-get install -y --no-install-recommends curl ca-certificates && \
    rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=builder /src/target/release/bsx-worker /usr/local/bin/bsx-worker
RUN mkdir -p /app/data && chown -R bankshield:bankshield /app
USER bankshield
EXPOSE 8092
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8092/healthz || exit 1
CMD ["bsx-worker"]
