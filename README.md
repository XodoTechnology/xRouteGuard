# xRouteGuard

A self-hosted, fully open-source RPKI Certificate Authority and publication
server, written in Rust.

xRouteGuard lets you run your own RPKI CA hierarchy: issue certificates and
ROAs, act as a parent or child in the RPKI exchange protocol, publish
repository objects over HTTPS/RRDP for the global RPKI, and monitor everything
through a web UI, REST API and Prometheus metrics.

## Features

- **RPKI CA** — trust anchors, intermediate CAs, local children; RSA-2048
  keys generated and stored in the database (aws-lc-rs, no external HSM needed)
- **ROA + ASPA management** — create/delete Route Origin Authorizations and
  ASPA provider authorizations (RFC 6493), validated against the CA's
  allocated resources
- **Parent/child exchange, both directions** — RFC 8183 ID-exchange
  (`child_request` / `parent_response`) and RFC 6492 provisioning protocol
  (list / issue / revoke): xRouteGuard can run as a child requesting
  certificates *and* as a parent accepting child requests, issuing certs
  from CSRs and serving provisioning to children. Arbitrary-depth
  hierarchies are supported; parent resource allocations are tracked
  across local and external children (no over-issuance), parents with
  children can't be deleted accidentally, and CAs can be re-parented
  (old provisioning certs are revoked best-effort, cycles rejected)
- **Publication server** — serves the RPKI repository layout over HTTPS
  (`ca.cer`, `crl.der`, ROAs, ASPAs, child certs, `manifest.xml`) with
  correct content types; RRDP (RFC 8182) snapshot/delta/notification
  support; optional mirroring of the whole repository (incl. RRDP) to
  S3-compatible object storage for CDN/bucket hosting
- **Durable state** — all state lives in a single SQLite database; dirty
  flags persist across restarts so publishes resume without resyncing, and
  RRDP session/serial counters survive restarts
- **Web UI** — server-rendered dashboard: CA list, per-CA detail with
  ROAs / exchange / BGP / repository tabs, users, API tokens, backups,
  audit log
- **REST API** — `/api/v1` covering CAs, ROAs, exchange, BGP, repo objects,
  backups, notifications, users and tokens; Bearer-token and session auth
- **BGP sync + ROV** — RIPE RIS Live websocket collector (on by default,
  `ca` mode records every announcement of a CA-covered prefix, any origin);
  per-announcement RPKI route-origin-validation status
  (valid / invalid / not-found), ROA suggestions, `bgp.invalid_rov`
  webhook alerts when an unauthorized origin announces a covered prefix,
  and `bgp.aspa_invalid` alerts when an ASPA-authorized origin is reached
  via an unauthorized provider (AS-path validation)
- **Security posture report** — `/ui/security` + `GET /api/v1/security`:
  ROV statistics across all announcements, invalid origins (hijack
  candidates), announced prefixes lacking ROA coverage, and certificates
  expiring within 90 days
- **Delegation portal** — per-CA capability links let customers submit
  RFC 8183 `child_request`s without an account; requests queue for admin
  approval, link revocable at any time
- **GitOps config** — `GET /api/v1/config/export` + `POST
  /api/v1/config/apply` (or `xrouteguard config-export` /
  `config-apply`): declarative JSON for all CAs/ROAs/ASPAs with
  create/skip/prune diff semantics; keys and certs are never touched
- **Multi-target publish** — `[[publish.targets]]` mirrors every CA's
  repository to N S3-compatible stores/CDNs independently, with
  per-target health in `/api/v1/stats`
- **Backups** — scheduled snapshots (SQLite `VACUUM INTO` + repository
  tarball, optional AES-256-GCM encryption) to local disk and/or S3
  (including S3-compatible stores like MinIO); retention pruning;
  `xrouteguard backup` / `xrouteguard restore` CLI
- **Metrics** — Prometheus endpoint: publish counters, CA gauges, BGP
  announcement stats, backup status, cert expiry
- **Notifications** — webhook events for ROA changes, cert expiry warnings,
  backups and exchange activity
- **Audit log** — every mutating API/UI action recorded per CA and globally
- **RTR server** — RFC 8210 HTTPS+JSON VRP feed (`/api/notify`,
  `/api/list`, `/api/delta`) for relying parties
- **Pluggable signing** — keys in SQLite (default) or delegated to an
  external helper for HSM/PKCS#11/KMS (`[signer] backend = "command"`)
- **OpenAPI spec** — interactive docs at `/api/docs`, spec at
  `/api/v1/openapi.yaml`
- **Version stamping** — builds embed the git commit SHA and dirty flag;
  reported via `xrouteguard version`, `/api/v1/version`, `/api/v1/health`,
  the metrics `xrg_version_info` gauge and a UI footer

## Quick start

```sh
cargo build --release

# first run creates an admin user (password printed to the log,
# or set XR_ADMIN_PASSWORD)
XR_ADMIN_PASSWORD=secret ./target/release/xrouteguard serve
```

UI: `http://localhost:8080/ui/` — API: `http://localhost:8080/api/v1/`
Metrics: `http://localhost:9657/metrics` — Repository: `http://localhost:8080/rpki/`

Copy `xrouteguard.example.toml` to `xrouteguard.toml` (or rely on
environment variables) and adjust `repo_https_base` /
`repo_rsync_base` to your public addresses **before** creating CAs — those
URIs are baked into certificates and manifests.

### Creating a trust anchor

1. Log in to the UI (or `POST /api/v1/login`), create a CA with
   `parent_kind: "self_signed"`.
2. Bootstrap it with your allocated resources:
   `POST /api/v1/cas/{handle}/bootstrap` with
   `{"resources": {"asn": ["64512"], "ipv4": ["192.0.2.0/24"], "ipv6": []}}`.
3. Add ROAs under the CA's ROAs tab. The publish loop picks up changes
   automatically (15 s) and serves them under `/rpki/{handle}/`.

### Install

See **[docs/INSTALL.md](docs/INSTALL.md)** for the full guide. Quickest
options:

```sh
# bare metal (downloads release binary + systemd unit)
curl -fsSL https://raw.githubusercontent.com/XodoTechnology/xRouteGuard/main/install.sh | sudo bash

# docker
docker run -d --name xrouteguard \
  -p 8080:8080 -p 9657:9657 \
  -v xrouteguard-data:/home/xrouteguard/data \
  -e XR_ADMIN_PASSWORD=secret \
  -e XR_REPO_HTTPS_BASE=https://rpki.example.com/rpki \
  -e XR_REPO_RSYNC_BASE=rsync://rpki.example.com/rpki \
  ghcr.io/xodotechnology/xrouteguard:latest
```

Or `docker compose up -d` with the included `docker-compose.yml`, or
`docker build -t xrouteguard .` to build locally. Mount a config over
`/etc/xrouteguard/xrouteguard.toml` for anything beyond env vars.

### CLI

```
xrouteguard serve                 # run the daemon (default)
xrouteguard create-admin          # create an admin user
xrouteguard set-password <user>   # reset a password (sessions invalidated)
xrouteguard backup                # run one backup cycle now
xrouteguard restore <file> [--passphrase ...]
xrouteguard config-export [--out f.json]   # export CAs/ROAs/ASPAs as JSON
xrouteguard config-apply <file>             # apply a config document (GitOps)
```

Passwords: first run reads `XR_ADMIN_PASSWORD` or `XR_ADMIN_PASSWORD_FILE`
(Docker/K8s secret file convention); afterwards change them in the UI
(account icon → self, Admin → Users → Reset pw → anyone) or via
`set-password`.

## Configuration

All settings live in `xrouteguard.toml` (see
[`xrouteguard.example.toml`](xrouteguard.example.toml)) and can be
overridden with `XR_*` environment variables. Highlights:

| Setting | Purpose |
|---|---|
| `repo_https_base` / `repo_rsync_base` | Public URIs embedded in certs, manifests, RRDP |
| `tls_cert` / `tls_key` | Optional built-in TLS (PEM); otherwise use a reverse proxy |
| `[bgp]` | RIS Live feed: mode `ca`/`asn`/`prefix`, ROV + hijack alerts |
| `[notify]` | Webhook URL for events + cert-expiry warnings |
| `[backup]` | Schedule, destinations (`local`, `s3`), retention, encryption |
| `[publish]` | Optional S3 mirror of published repositories (`s3_bucket`, …) |

## Repository layout

Each CA publishes under its own directory (e.g. `/rpki/<handle>/`):

```
ca.cer            CA certificate (self-signed or issued by parent)
crl.der           RFC 5280 CRL signed by the CA
roa-<id>.asa      Route Origin Authorizations
aspa-<id>.asa     ASPA provider authorizations (RFC 6493)
child-*.cer       locally issued child CA certificates
xchild-*.cer      certificates issued to external children (RFC 8183/6492)
manifest.xml      RFC 9286 manifest (CMS/DER signed object)
rrdp/
  notification.xml  RRDP notification file
  snapshot.xml      full snapshot (every N publishes)
  delta/<n>.xml     incremental deltas
```

RRDP session IDs and serial numbers are persisted, so snapshots resume
correctly after restarts and validators can delta-sync from where they left
off.

## API overview

```
POST   /api/v1/login                     session login
GET    /api/v1/cas                       list CAs
POST   /api/v1/cas                       create CA
GET    /api/v1/cas/{h}                   CA detail (+ children)
POST   /api/v1/cas/{h}/bootstrap         self-signed TA bootstrap
POST   /api/v1/cas/{h}/rebootstrap        re-issue TA cert (new resources)
POST   /api/v1/cas/{h}/reparent           move CA to a different parent
POST   /api/v1/cas/{h}/roas              add ROA      DELETE /api/v1/roas/{id}
GET    /api/v1/cas/{h}/aspas             list ASPAs  POST .../aspas
DELETE /api/v1/aspas/{id}                delete ASPA
POST   /api/v1/cas/{h}/exchange          start exchange
GET    /api/v1/cas/{h}/exchange          exchange status
GET    /api/v1/cas/{h}/exchange/child-request   RFC 8183 child request XML
POST   /api/v1/cas/{h}/exchange/parent-response import parent response
GET    /api/v1/cas/{h}/exchange/csr      download CSR for manual exchange
POST   /api/v1/cas/{h}/exchange/cert     import issued certificate
POST   /api/v1/cas/{h}/exchange/provisioning/{list,issue,revoke}
POST   /api/v1/cas/{h}/exchange/requests submit child_request (parent role)
GET    /api/v1/cas/{h}/exchange/requests list incoming requests
POST   /api/v1/exchange-requests/{id}/{issue,reject}
GET    /api/v1/exchange-requests/{id}/{parent-response,cert}
POST   /api/v1/provisioning/{handle}     RFC 6492 CMS endpoint (children)
GET    /api/v1/cas/{h}/bgp/announcements BGP view + ROV status per announcement
GET    /api/v1/cas/{h}/bgp/suggestions   ROA suggestions from BGP data
GET    /api/v1/rov?prefix=&asn=          RPKI route-origin-validation check
GET    /api/v1/security                  BGP security posture report
GET    /api/v1/config/export             GitOps config document (JSON)
POST   /api/v1/config/apply              apply config document (diff semantics)
GET|POST|DELETE /api/v1/cas/{h}/delegate delegation portal token (admin)
POST   /api/v1/cas/{h}/publish           force repository republish
GET    /api/v1/cas/{h}/repo/objects      published objects + hashes
GET    /api/v1/backups                   backup history
POST   /api/v1/backups/run               run a backup now (admin)
GET    /api/v1/backups/{id}/download     download backup archive (admin)
GET    /api/v1/audit                     audit log
GET    /api/v1/users|tokens|notifications|stats
GET    /api/v1/cas/{h}/cert              download CA certificate (DER)
POST   /api/v1/notifications/test        fire a test webhook notification
GET    /api/v1/version                   version + git build info
GET    /api/v1/health                    health + version
```

API tokens (`xrg_...`) are created under Users & tokens in the UI; send them
as `Authorization: Bearer xrg_...`.

## Backups

Each backup is a `.tar.gz` (optionally `.xenc` when a passphrase is set)
containing a consistent SQLite snapshot (`VACUUM INTO`) plus the full
repository directory. Destinations:

- `local` — `backup.local_dir`
- `s3` — `backup.s3_bucket` (+ optional `s3_endpoint` for MinIO etc.)

Old backups beyond `backup.keep` are pruned automatically.

Restore stops the daemon, extracts the archive over `data_dir`, and you
start it again — no resync needed.

## Remote publication

With `[publish] s3_bucket` set, every successful republish also mirrors
the CA's entire repository directory — objects *and* `rrdp/` files — to
`{s3_prefix}{handle}/` in the bucket (S3 or S3-compatible stores like
MinIO via `s3_endpoint`). Remote objects that disappear locally are
deleted, so the bucket stays an exact replica. Point validators at the
bucket's HTTPS endpoint (or a CDN in front of it) as an alternative to
the built-in repo server. `xrg_remote_publish_total` /
`xrg_remote_publish_errors_total` metrics track sync health.

For federation/HA, `[[publish.targets]]` accepts any number of
additional targets — each CA's repo is mirrored to every target after
each publish, failures are isolated per target, and per-target health
(`ok`, `error`, last-sync timestamp) is exposed in `/api/v1/stats` as
`publish_targets`. The legacy `[publish] s3_*` fields still work and
count as the first target.

## RTR (RFC 8210)

xRouteGuard serves the VRP set (ROAs + ASPAs of active CAs) over the
HTTPS+JSON RTR protocol on the main listener:

- `GET /api/notify` — session id, serial, retry/expire timers
- `GET /api/list/{session}/{serial}` — full VRP snapshot
- `GET /api/delta/{session}/{serial}/{notifySerial}` — changes since a serial

Point validators at `https://<host>/api/notify` (Routinator `--rtr`,
OctoRPKI `rtr.server_urls`, etc.). Every ROA/ASPA change — including CA
suspension and deletion — is logged to an RTR change table that survives
restarts; clients whose serial predates the retained log get a 404 and
reset via `/api/list`.

## rsync:// transport

xRouteGuard does not implement the rsync wire protocol —
validators fetch repositories over HTTPS/RRDP, which is what the global
RPKI uses today. If you still need `rsync://` URIs (embedded in certificates
via `repo_rsync_base`), the repository is already a plain directory tree at
`{data_dir}/repo/` — serve it with any rsync daemon:

```sh
# stock rsync or the pure-Rust oc-rsync
rsync --daemon --config=examples/rsyncd.conf
```

`examples/rsyncd.conf` maps module `rpki` → `{data_dir}/repo` read-only, so
`rsync://<host>/rpki/<handle>/ca.cer` resolves exactly like the HTTPS layout.

## API docs

Interactive OpenAPI docs (Scalar UI): `http://<host>/api/docs` —
spec also at `/api/v1/openapi.yaml`.

## Development

```sh
cargo test          # unit + integration tests (publish roundtrip, RRDP, exchange)
cargo clippy --all-targets
cargo build --release
```

The test suite includes an end-to-end publish test that bootstraps a TA,
signs ROAs/CRLs/manifests and parses the resulting repository objects and
RRDP files with `rpki`'s own decoders.

## License

MIT OR Apache-2.0 — your choice.
