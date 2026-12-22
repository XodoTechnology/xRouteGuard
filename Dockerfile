# syntax=docker/dockerfile:1

# ---- build ----
FROM rust:1.85-bookworm AS builder
WORKDIR /app

# Dependency layer cache: build deps first, then the crate.
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY templates ./templates
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/app/target \
    cargo build --release --locked

# ---- runtime ----
FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -r -u 10001 -m xrouteguard

COPY --from=builder /app/target/release/xrouteguard /usr/local/bin/xrouteguard
COPY xrouteguard.example.toml /etc/xrouteguard/xrouteguard.example.toml

USER xrouteguard
WORKDIR /home/xrouteguard
VOLUME ["/home/xrouteguard/data"]

EXPOSE 8080 9657

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD bash -c 'exec 3<>/dev/tcp/127.0.0.1/8080 && printf "GET /api/v1/health HTTP/1.0\r\n\r\n" >&3 && head -1 <&3 | grep -q "200"' || exit 1

# First run: set XR_ADMIN_PASSWORD or run `xrouteguard create-admin`.
ENTRYPOINT ["xrouteguard", "serve", "--config", "/etc/xrouteguard/xrouteguard.toml"]
