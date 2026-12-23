# Installing xRouteGuard

xRouteGuard is a single static Rust binary — no database server, no runtime
dependencies. Pick whichever path fits your environment.

---

## Option A — install script (bare metal, recommended)

```bash
curl -fsSL https://raw.githubusercontent.com/XodoTechnology/xRouteGuard/main/install.sh | sudo bash
```

The script downloads the latest release binary for your architecture
(`x86_64`/`aarch64` Linux), installs it to `/usr/local/bin`, creates the
`xrouteguard` user, writes `/etc/xrouteguard/xrouteguard.toml`, and installs
+ starts a hardened systemd unit.

Useful flags:

```bash
./install.sh --version 0.2.0     # pin a release
./install.sh --build             # build from a local checkout (needs cargo)
./install.sh --no-service        # binary + config only, no systemd
./install.sh --data-dir /srv/xrg # custom data directory
./install.sh --admin-password 'secret'   # preset first-run admin password
#   (or: XR_ADMIN_PASSWORD=secret ./install.sh)
```

Then edit `/etc/xrouteguard/xrouteguard.toml` — at minimum set
`repo_https_base` and `repo_rsync_base` to your public repository URIs —
and `systemctl restart xrouteguard`.

### First-run admin password

On the very first start (empty users table) the `admin` user is created:

1. **Preset** — `XR_ADMIN_PASSWORD` env or `--admin-password` flag at install
   time writes `/etc/xrouteguard/env` (mode `0640`, root:xrouteguard) which the
   systemd unit loads via `EnvironmentFile=`.
2. **Generated** — otherwise a random 24-hex password is logged once:

   ```bash
   journalctl -u xrouteguard | grep "generated password"
   ```

The env password is only consumed on first run — afterwards it is ignored,
so it's safe to leave in the env file.

### Changing passwords later

| Where | How |
|---|---|
| UI (self) | Account icon (top-right) → current + new password. Invalidates all sessions. |
| UI (admin) | Admin → Users → "Reset pw" per user — no current password needed, sessions invalidated. |
| CLI | `xrouteguard set-password <user> --password 'newpw'` — also reads `XR_ADMIN_PASSWORD`/`_FILE` or generates one. Works while the service runs. |
| API | `POST /api/v1/users/{id}/password` — self-service requires `current_password`; admins may omit it for other users. |

Additional users: Admin → Users → "Add user" (role `admin` or `user`), or
`xrouteguard create-admin --username bob --password 'secret'`.

---

## Option B — Docker / Podman

```bash
docker run -d --name xrouteguard \
  -p 8080:8080 -p 9657:9657 \
  -v xrouteguard-data:/home/xrouteguard/data \
  -e XR_ADMIN_PASSWORD='choose-a-strong-password' \
  -e XR_REPO_HTTPS_BASE='https://rpki.example.com/rpki' \
  -e XR_REPO_RSYNC_BASE='rsync://rpki.example.com/rpki' \
  ghcr.io/xodotechnology/xrouteguard:latest
```

Or with compose:

```bash
git clone https://github.com/XodoTechnology/xRouteGuard
cd xRouteGuard
docker compose up -d
```

The image runs as an unprivileged user, has a built-in `HEALTHCHECK`, and
stores all state (SQLite DB, repository, keys metadata) in the
`/home/xrouteguard/data` volume. Build locally with `docker compose up -d
--build` or `docker build -t xrouteguard .`.

### Credentials in Docker

The first-run `admin` password can come from (in priority order):

1. `XR_ADMIN_PASSWORD_FILE=/run/secrets/xrg_admin_password` — the Docker /
   Kubernetes secrets convention. Mount a file (compose `secrets:` or a
   bind mount) containing just the password; see the commented examples in
   `docker-compose.yml`.
2. `XR_ADMIN_PASSWORD=...` — plain env var (visible via `docker inspect`;
   fine for lab use, prefer the file for production).
3. Nothing set → a random password is generated and printed once in
   `docker logs xrouteguard`.

All of these only apply on **first run** (empty users table). To change
passwords afterwards:

```bash
# your own password — UI: account icon top-right → change password
# reset anyone (admin) — UI: Admin → Users → 'Reset pw'
# break-glass / scripted:
docker exec -it xrouteguard xrouteguard set-password admin --password 'newpw'
docker exec -it xrouteguard xrouteguard create-admin --username bob --password 'secret'
```

`set-password` and `create-admin` accept `--password`, `XR_ADMIN_PASSWORD`,
or `XR_ADMIN_PASSWORD_FILE`; with none of those they generate a random
password and print it. Both work while the server is running and invalidate
the affected user's sessions.

> **TLS:** the container serves plain HTTP by default. RPKI objects embed
> `https://` notify URIs, so put a TLS-terminating proxy (Caddy, nginx,
> Traefik) in front — or mount certs and set `XR_TLS_CERT`/`XR_TLS_KEY` to
> use the built-in TLS listener.

---

## Option C — manual binary

```bash
# from a release tarball
curl -fsSLO https://github.com/XodoTechnology/xRouteGuard/releases/latest/download/xrouteguard-linux-x86_64
chmod +x xrouteguard-linux-x86_64
sudo mv xrouteguard-linux-x86_64 /usr/local/bin/xrouteguard

# or build from source
cargo install --path . --locked
```

Run with defaults (data in `./data`, UI on `:8080`):

```bash
xrouteguard serve
# or with a config file:
xrouteguard serve --config /etc/xrouteguard/xrouteguard.toml
```

Copy `xrouteguard.example.toml` to `xrouteguard.toml` and edit — every
setting also has an `XR_*` environment override (see `src/config.rs`).

---

## Post-install checklist

1. **Repository URIs** — `repo_https_base` (e.g.
   `https://rpki.example.com/rpki`) and `repo_rsync_base`
   (`rsync://rpki.example.com/rpki`) are baked into certificates, manifests
   and RRDP payloads. They must match how validators will reach you.
2. **Admin password** — preset via `XR_ADMIN_PASSWORD`/`_FILE` or
   `--admin-password`, or read the generated one from logs; afterwards use
   UI → Account (self) / Admin → Users → Reset pw (admin) or
   `xrouteguard set-password`.
3. **TLS** — terminate TLS in front of the HTTP listener (or use
   `tls_cert`/`tls_key`). Validators require HTTPS for RRDP/notify.
4. **rsync (optional)** — point any rsync daemon at
   `<data_dir>/repo` (see `examples/rsyncd.conf`) for `rsync://` access.
5. **Backups** — `[backup]` schedules SQLite + repo snapshots locally or to
   S3; `xrouteguard backup` / `xrouteguard restore` for CLI control.
6. **BGP feed** — enabled by default; the collector subscribes to RIPE RIS
   Live for prefixes covered by your CA certificates and computes ROV
   status + hijack alerts. Set `[bgp] enabled = false` to opt out.

## Verify it works

```bash
curl localhost:8080/api/v1/health          # {"status":"ok",...}
curl localhost:9657/metrics | head         # Prometheus metrics
open http://localhost:8080/ui/             # login → dashboard
```

Then create a trust anchor (CAs → New CA → `self_signed` → Exchange tab →
Bootstrap), add a ROA, and watch the repository populate under
`<data_dir>/repo` — or hit `https://<you>/rpki/manifest.xml` once DNS/TLS
are in place.
