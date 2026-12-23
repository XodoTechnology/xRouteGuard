# syntax=docker/dockerfile:1

# ---- build ----
FROM rust:bookworm AS builder
WORKDIR /app

# Dependency layer cache: build deps first, then the crate.
COPY Cargo.toml Cargo.lock build.rs ./
COPY src ./src
COPY templates ./templates
COPY assets ./assets
COPY openapi.yaml ./
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/app/target \
    cargo build --release --locked \
    && cp target/release/xrouteguard /out-xrouteguard

# ---- runtime ----
FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -r -u 10001 -m xrouteguard

COPY --from=builder /out-xrouteguard /usr/local/bin/xrouteguard
COPY xrouteguard.example.toml /etc/xrouteguard/xrouteguard.toml

USER xrouteguard
WORKDIR /home/xrouteguard
# Pre-create the data dir owned by the runtime user: Docker initializes
# anonymous volumes from image content, preserving this ownership.
RUN mkdir -p /home/xrouteguard/data && chown xrouteguard:xrouteguard /home/xrouteguard/data
VOLUME ["/home/xrouteguard/data"]

EXPOSE 8080 9657

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD curl -fsS --max-time 4 http://127.0.0.1:8080/api/v1/health || exit 1

# First run: set XR_ADMIN_PASSWORD or run `xrouteguard create-admin`.
ENTRYPOINT ["xrouteguard", "serve", "--config", "/etc/xrouteguard/xrouteguard.toml"]
