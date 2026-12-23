# xRouteGuard — agent notes

## Git / commits

- **No AI attribution in commit messages.** Do NOT add "Generated with
  Devin", "Co-Authored-By: Devin", or any tool/assistant trailers.
  Plain commit messages only (user requirement).
- Verify with: `cargo build`, `cargo clippy --all-targets -- -D warnings`,
  `cargo fmt --check`, `cargo test` (29 tests).

## Layout

- `src/` — Rust crate root is `src/` itself (Cargo.toml inside it).
- `templates/` — Askama UI templates; `assets/app.js` is the only JS
  (CSP is `default-src 'self'` — no inline scripts/handlers allowed;
  use `data-confirm` / `data-copy` delegation).
- `docs/INSTALL.md` — install guide; `install.sh` — bare-metal installer.
- Example config: `xrouteguard.example.toml`; env overrides are `XR_*`
  (see `Config::apply_env` in `src/config.rs`).

## Ops

- First-run admin password: `XR_ADMIN_PASSWORD` or
  `XR_ADMIN_PASSWORD_FILE` (Docker secrets convention), else generated
  and logged. Change later via UI account page, Admin → Users reset,
  `xrouteguard set-password`, or `POST /api/v1/users/{id}/password`.
- Release: push a `v*` tag → `.github/workflows/release.yml` builds
  linux x86_64/aarch64 binaries + GHCR image + SHA256SUMS.
