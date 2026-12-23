#!/usr/bin/env bash
# xRouteGuard installer — bare-metal Linux.
#
#   curl -fsSL https://raw.githubusercontent.com/XodoTechnology/xRouteGuard/main/install.sh | sudo bash
#   ./install.sh --build          # build from a local checkout instead
#   ./install.sh --version 0.2.0  # pin a release
#   XR_ADMIN_PASSWORD=secret ./install.sh   # preset the first-run admin password
#
# Installs the binary to /usr/local/bin, writes /etc/xrouteguard/xrouteguard.toml,
# and (with --service) installs + starts a systemd unit.
set -euo pipefail

REPO="XodoTechnology/xRouteGuard"
BIN="xrouteguard"
PREFIX="/usr/local"
ETC_DIR="/etc/xrouteguard"
DATA_DIR="/var/lib/xrouteguard"
VERSION="latest"
BUILD_FROM_SOURCE=0
WITH_SERVICE=1
NO_START=0
ADMIN_PASSWORD="${XR_ADMIN_PASSWORD:-}"

usage() { sed -n '2,12p' "$0"; exit "${1:-0}"; }

while [ $# -gt 0 ]; do
  case "$1" in
    --version) VERSION="$2"; shift 2 ;;
    --build) BUILD_FROM_SOURCE=1; shift ;;
    --prefix) PREFIX="$2"; shift 2 ;;
    --data-dir) DATA_DIR="$2"; shift 2 ;;
    --no-service) WITH_SERVICE=0; shift ;;
    --no-start) NO_START=1; shift ;;
    --admin-password) ADMIN_PASSWORD="$2"; shift 2 ;;
    -h|--help) usage 0 ;;
    *) echo "unknown flag: $1" >&2; usage 1 ;;
  esac
done

log() { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
die() { printf '\033[1;31merror:\033[0m %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "run as root (or use sudo)"

# ---------- 1. obtain the binary ----------
if [ "$BUILD_FROM_SOURCE" -eq 1 ]; then
  command -v cargo >/dev/null || die "cargo not found — install Rust or drop --build"
  log "building from source (release)"
  (cd "$(dirname "$0")" && cargo build --release --locked)
  BIN_PATH="$(cd "$(dirname "$0")" && pwd)/target/release/xrouteguard"
else
  OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
  ARCH="$(uname -m)"
  case "$ARCH" in
    x86_64|amd64) ARCH="x86_64" ;;
    aarch64|arm64) ARCH="aarch64" ;;
    *) die "unsupported arch: $ARCH" ;;
  esac
  [ "$OS" = "linux" ] || die "prebuilt binaries are linux-only; use --build on $OS"
  if [ "$VERSION" = "latest" ]; then
    VERSION="$(curl -fsSL "https://api.github.com/repos/$REPO/releases/latest" \
      | grep -o '"tag_name": *"[^"]*"' | head -1 | cut -d'"' -f4)"
    [ -n "$VERSION" ] || die "could not resolve latest release"
  fi
  NAME="xrouteguard-${OS}-${ARCH}"
  URL="https://github.com/$REPO/releases/download/$VERSION/$NAME"
  log "downloading $URL"
  TMP="$(mktemp -d)"
  curl -fsSL "$URL" -o "$TMP/$BIN"
  chmod +x "$TMP/$BIN"
  BIN_PATH="$TMP/$BIN"
fi

# ---------- 2. install ----------
log "installing binary to $PREFIX/bin/$BIN"
install -m 0755 "$BIN_PATH" "$PREFIX/bin/$BIN"

log "creating user + directories"
id -u xrouteguard >/dev/null 2>&1 || useradd --system --home "$DATA_DIR" --shell /usr/sbin/nologin xrouteguard
mkdir -p "$ETC_DIR" "$DATA_DIR" "$DATA_DIR/repo" "$DATA_DIR/tmp"
chown -R xrouteguard:xrouteguard "$DATA_DIR"

# Optional environment file for first-run secrets (admin password, webhook,
# S3 keys...). Only consulted on the very first start when the users table is
# empty, but kept for later XR_* overrides. Root:xrouteguard, 0640 — never
# world-readable like a unit file would be.
ENV_FILE="$ETC_DIR/env"
if [ -n "$ADMIN_PASSWORD" ]; then
  umask 027
  printf 'XR_ADMIN_PASSWORD=%s\n' "$ADMIN_PASSWORD" > "$ENV_FILE"
  chown root:xrouteguard "$ENV_FILE"
  chmod 0640 "$ENV_FILE"
  unset ADMIN_PASSWORD
  log "wrote $ENV_FILE with XR_ADMIN_PASSWORD (first-run admin password preset)"
fi

if [ ! -f "$ETC_DIR/xrouteguard.toml" ]; then
  EXAMPLE="$(dirname "$0")/xrouteguard.example.toml"
  [ -f "$EXAMPLE" ] || EXAMPLE="/tmp/xrg-example.toml"
  if [ ! -f "$EXAMPLE" ] && [ "$BUILD_FROM_SOURCE" -eq 0 ]; then
    curl -fsSL "https://raw.githubusercontent.com/$REPO/main/xrouteguard.example.toml" -o "$EXAMPLE"
  fi
  [ -f "$EXAMPLE" ] || die "could not obtain xrouteguard.example.toml"
  sed "s|^data_dir = .*|data_dir = \"$DATA_DIR\"|" "$EXAMPLE" > "$ETC_DIR/xrouteguard.toml"
  chmod 0640 "$ETC_DIR/xrouteguard.toml"
  chown root:xrouteguard "$ETC_DIR/xrouteguard.toml"
  log "wrote $ETC_DIR/xrouteguard.toml — EDIT repo_https_base/repo_rsync_base before serving"
fi

# ---------- 3. systemd ----------
if [ "$WITH_SERVICE" -eq 1 ]; then
  log "installing systemd unit"
  cat > /etc/systemd/system/xrouteguard.service <<EOF
[Unit]
Description=xRouteGuard — self-hosted RPKI CA and publication server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=xrouteguard
Group=xrouteguard
ExecStart=$PREFIX/bin/$BIN serve --config $ETC_DIR/xrouteguard.toml
Restart=on-failure
RestartSec=5
EnvironmentFile=-$ENV_FILE
# Hardening
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=$DATA_DIR
PrivateTmp=true

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable xrouteguard >/dev/null 2>&1 || true
  if [ "$NO_START" -eq 0 ]; then
    systemctl restart xrouteguard || systemctl start xrouteguard
    sleep 1
    systemctl --no-pager --lines=5 status xrouteguard || true
  fi
fi

cat <<EOF

Done. xRouteGuard $VERSION installed.

  UI:       http://<host>:8080/ui/
  API:      http://<host>:8080/api/v1/
  Metrics:  http://<host>:9657/metrics

First login: user 'admin' at http://<host>:8080/ui/
  - password preset via XR_ADMIN_PASSWORD/--admin-password, or
  - generated on first start: journalctl -u xrouteguard | grep "generated password"

Managing credentials later:
  - UI:     account icon (top-right) → change your own password;
            Admin → Users → 'Reset pw' to reset anyone (admin only)
  - CLI:    sudo -u xrouteguard $PREFIX/bin/$BIN set-password admin --password 'newpw'
            (works while the service runs; invalidates that user's sessions)
  - API:    POST /api/v1/users/{id}/password

Next steps:
  1. Edit $ETC_DIR/xrouteguard.toml — set repo_https_base / repo_rsync_base
     to your public repository URIs (RPKI requires https://).
  2. See docs/INSTALL.md for TLS, rsync, backups and validator setup.
EOF
