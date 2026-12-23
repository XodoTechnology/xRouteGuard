//! xRouteGuard — self-hosted RPKI CA & publication server.

use aws_lc_rs::rand::SecureRandom;
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::sync::Arc;
use xrouteguard::app::AppState;
use xrouteguard::config::Config;
use xrouteguard::storage::Storage;

#[derive(Parser)]
#[command(
    name = "xrouteguard",
    version,
    about = "Self-hosted RPKI CA & publication server"
)]
struct Cli {
    /// Path to the TOML configuration file.
    #[arg(long, global = true, default_value = "xrouteguard.toml")]
    config: PathBuf,

    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the daemon (default).
    Serve,
    /// Run one backup cycle and exit.
    Backup,
    /// Restore the data directory from a backup archive.
    Restore {
        /// Backup file (.tar.gz or .tar.gz.xenc).
        file: String,
        /// Passphrase for encrypted backups.
        #[arg(long)]
        passphrase: Option<String>,
    },
    /// Create an admin user (first-run helper).
    CreateAdmin {
        #[arg(long)]
        username: Option<String>,
        #[arg(long)]
        password: Option<String>,
    },
    /// Set/reset a user's password (break-glass / docker exec helper).
    /// Invalidates the user's existing sessions.
    SetPassword {
        /// Username to update.
        username: String,
        /// New password. If omitted, XR_ADMIN_PASSWORD is used, then a
        /// random one is generated and printed.
        #[arg(long)]
        password: Option<String>,
    },
    /// Print version and build metadata.
    Version,
    /// Export the declarative config document (CAs, ROAs, ASPAs) as JSON.
    ConfigExport {
        /// Write to this file instead of stdout.
        #[arg(long)]
        out: Option<String>,
    },
    /// Apply a config document exported by `config-export` (GitOps).
    /// Additive by default; the document's `prune` flag controls deletion.
    ConfigApply {
        /// Path to the JSON config document.
        file: String,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // rustls can't auto-pick a provider with both aws-lc-rs and ring in the
    // dependency tree; install aws-lc-rs explicitly.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let cli = Cli::parse();
    init_logging();

    let config = Arc::new(Config::load(&cli.config)?);
    config.ensure_dirs()?;

    match cli.cmd.unwrap_or(Cmd::Serve) {
        Cmd::Serve => serve(config).await,
        Cmd::Backup => {
            let state = init_state(config).await?;
            let done = xrouteguard::backup::run_backup(&state).await?;
            println!("backup destinations: {}", done.join(", "));
            Ok(())
        }
        Cmd::Restore { file, passphrase } => {
            xrouteguard::backup::restore(
                &config.data_dir,
                &PathBuf::from(&file),
                passphrase.as_deref(),
            )?;
            println!("restored {} into {}", file, config.data_dir.display());
            Ok(())
        }
        Cmd::CreateAdmin { username, password } => {
            let storage = Arc::new(Storage::open(&config.db_path())?);
            let username = username.unwrap_or_else(|| "admin".into());
            if storage.get_user_by_name(&username)?.is_some() {
                anyhow::bail!("user {username:?} already exists");
            }
            let password = password.or_else(admin_password_env).unwrap_or_else(|| {
                let mut b = [0u8; 12];
                aws_lc_rs::rand::SystemRandom::new()
                    .fill(&mut b)
                    .expect("rng");
                hex::encode(b)
            });
            let hash = xrouteguard::api::auth::hash_password(&password);
            storage.insert_user(&username, &hash, "admin")?;
            println!("created admin user {username:?}");
            if admin_password_env().is_none() && password.len() == 24 {
                println!("generated password: {password}");
            }
            Ok(())
        }
        Cmd::SetPassword { username, password } => {
            let storage = Arc::new(Storage::open(&config.db_path())?);
            let user = storage
                .get_user_by_name(&username)?
                .ok_or_else(|| anyhow::anyhow!("user {username:?} not found"))?;
            let password = password.or_else(admin_password_env).unwrap_or_else(|| {
                let mut b = [0u8; 12];
                aws_lc_rs::rand::SystemRandom::new()
                    .fill(&mut b)
                    .expect("rng");
                hex::encode(b)
            });
            if password.len() < 8 {
                anyhow::bail!("password must be at least 8 characters");
            }
            let hash = xrouteguard::api::auth::hash_password(&password);
            storage.update_user_password(user.id, &hash)?;
            println!("password updated for {username:?} (sessions invalidated)");
            if admin_password_env().is_none() && password.len() == 24 {
                println!("generated password: {password}");
            }
            Ok(())
        }
        Cmd::Version => {
            println!(
                "{}",
                serde_json::to_string_pretty(&xrouteguard::version::detail())?
            );
            Ok(())
        }
        Cmd::ConfigExport { out } => {
            let state = init_state(config).await?;
            let doc = xrouteguard::gitops::export(&state)?;
            let json = serde_json::to_string_pretty(&doc)?;
            match out {
                Some(path) => {
                    std::fs::write(&path, format!("{json}\n"))?;
                    eprintln!("wrote {}", path);
                }
                None => println!("{json}"),
            }
            Ok(())
        }
        Cmd::ConfigApply { file } => {
            let state = init_state(config).await?;
            let text = std::fs::read_to_string(&file)?;
            let doc: xrouteguard::gitops::ConfigDoc = serde_json::from_str(&text)
                .map_err(|e| anyhow::anyhow!("invalid config document: {e}"))?;
            let rep = xrouteguard::gitops::apply(&state, &doc, "cli")?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
            if !rep.errors.is_empty() {
                anyhow::bail!("{} error(s) during apply", rep.errors.len());
            }
            Ok(())
        }
    }
}

fn init_logging() {
    use tracing_subscriber::EnvFilter;
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();
}

async fn init_state(config: Arc<Config>) -> anyhow::Result<Arc<AppState>> {
    let storage = Arc::new(Storage::open(&config.db_path())?);
    bootstrap_admin(&storage, &config).await?;
    let state = Arc::new(AppState::new(config, storage));
    state.load_dirty_flags();
    Ok(state)
}

/// Resolve the admin password from the environment. Supports the Docker /
/// Kubernetes secrets convention `XR_ADMIN_PASSWORD_FILE` (path to a file
/// containing the password) in addition to plain `XR_ADMIN_PASSWORD`.
fn admin_password_env() -> Option<String> {
    if let Ok(path) = std::env::var("XR_ADMIN_PASSWORD_FILE") {
        if let Ok(pw) = std::fs::read_to_string(&path) {
            let pw = pw.trim().to_string();
            if !pw.is_empty() {
                return Some(pw);
            }
        }
        tracing::warn!("XR_ADMIN_PASSWORD_FILE={path} unreadable or empty — ignoring");
    }
    std::env::var("XR_ADMIN_PASSWORD")
        .ok()
        .filter(|p| !p.is_empty())
}

/// First-run: create the `admin` user if the users table is empty.
async fn bootstrap_admin(storage: &Arc<Storage>, _config: &Config) -> anyhow::Result<()> {
    if !storage.list_users()?.is_empty() {
        return Ok(());
    }
    let from_file = std::env::var("XR_ADMIN_PASSWORD_FILE").is_ok();
    let password = admin_password_env().unwrap_or_else(|| {
        let mut b = [0u8; 12];
        aws_lc_rs::rand::SystemRandom::new()
            .fill(&mut b)
            .expect("rng");
        hex::encode(b)
    });
    let hash = xrouteguard::api::auth::hash_password(&password);
    storage.insert_user("admin", &hash, "admin")?;
    if from_file || std::env::var("XR_ADMIN_PASSWORD").is_ok() {
        tracing::info!("created initial admin user (password from environment)");
    } else {
        tracing::warn!("created initial admin user 'admin'");
        tracing::warn!("generated password: {password}");
        tracing::warn!("set XR_ADMIN_PASSWORD or run `xrouteguard create-admin` to change it");
    }
    Ok(())
}

async fn serve(config: Arc<Config>) -> anyhow::Result<()> {
    let state = init_state(config.clone()).await?;

    // ---- background tasks ----
    {
        let st = state.clone();
        tokio::spawn(async move { xrouteguard::publish::run(st).await });
    }
    {
        let st = state.clone();
        tokio::spawn(async move { xrouteguard::bgp::run(st).await });
    }
    {
        let st = state.clone();
        tokio::spawn(async move { xrouteguard::notify::run(st).await });
    }
    if state.config.backup.enabled {
        let st = state.clone();
        tokio::spawn(async move { xrouteguard::backup::run(st).await });
    }

    // ---- main HTTP router: API + UI + repository ----
    let prefix = state
        .config
        .repo_path_prefix
        .trim_end_matches('/')
        .to_string();
    let app = xrouteguard::api::router()
        .merge(xrouteguard::ui::router())
        .merge(xrouteguard::rtr::router())
        .route(
            &format!("{prefix}/{{*path}}"),
            axum::routing::get(repo_file),
        )
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            xrouteguard::api::count_request,
        ))
        .layer(axum::middleware::from_fn(security_headers))
        .with_state(state.clone());

    // ---- metrics listener ----
    let metrics_state = state.clone();
    let metrics_addr = state.config.metrics_addr;
    tokio::spawn(async move {
        let router = axum::Router::new()
            .route(
                "/metrics",
                axum::routing::get(move |st: axum::extract::State<Arc<AppState>>| {
                    let st = st.clone();
                    async move {
                        (
                            [(
                                axum::http::header::CONTENT_TYPE,
                                "text/plain; version=0.0.4",
                            )],
                            st.metrics.render(&st.storage, &st.config),
                        )
                    }
                }),
            )
            .with_state(metrics_state);
        match tokio::net::TcpListener::bind(metrics_addr).await {
            Ok(l) => {
                tracing::info!("metrics listening on {metrics_addr}");
                let _ = axum::serve(l, router).await;
            }
            Err(e) => tracing::error!("metrics bind {metrics_addr} failed: {e}"),
        }
    });

    // ---- HTTP(S) listener ----
    let addr = state.config.http_addr;
    if let (Some(cert), Some(key)) = (&state.config.tls_cert, &state.config.tls_key) {
        let rustls_config = axum_server::tls_rustls::RustlsConfig::from_pem_file(cert, key)
            .await
            .map_err(|e| anyhow::anyhow!("TLS config failed: {e}"))?;
        tracing::info!(
            "xRouteGuard {} ({}) listening on https://{addr}",
            env!("CARGO_PKG_VERSION"),
            xrouteguard::version::display()
        );
        tracing::info!("UI: https://{addr}/ui/  API: https://{addr}/api/v1/  repo: {prefix}/");
        let handle = axum_server::Handle::new();
        let server = axum_server::bind_rustls(addr, rustls_config).serve(app.into_make_service());
        tokio::spawn(async move {
            shutdown_signal().await;
            handle.graceful_shutdown(Some(std::time::Duration::from_secs(10)));
        });
        server.await?;
    } else {
        let listener = tokio::net::TcpListener::bind(addr).await?;
        tracing::info!(
            "xRouteGuard {} ({}) listening on http://{addr}",
            env!("CARGO_PKG_VERSION"),
            xrouteguard::version::display()
        );
        tracing::info!("UI: http://{addr}/ui/  API: http://{addr}/api/v1/  repo: {prefix}/");
        if state.config.tls_cert.is_some() || state.config.tls_key.is_some() {
            tracing::warn!("only one of tls_cert/tls_key is set; serving plain HTTP");
        }
        axum::serve(listener, app)
            .with_graceful_shutdown(shutdown_signal())
            .await?;
    }
    Ok(())
}

/// Baseline security headers on every response. `/api/docs` gets a
/// relaxed CSP because Scalar loads its UI bundle from jsdelivr.
async fn security_headers(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::http::HeaderValue;
    let is_docs = req.uri().path() == "/api/docs";
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    h.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    h.insert("x-frame-options", HeaderValue::from_static("DENY"));
    h.insert("referrer-policy", HeaderValue::from_static("same-origin"));
    let csp = if is_docs {
        "default-src 'self'; script-src 'self' https://cdn.jsdelivr.net; \
         style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; \
         img-src 'self' data:; font-src 'self' data: https://cdn.jsdelivr.net; \
         connect-src 'self'"
    } else {
        "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'"
    };
    h.insert("content-security-policy", HeaderValue::from_static(csp));
    resp
}

/// Resolve on SIGINT or SIGTERM so `serve` shuts down cleanly under
/// systemd/docker stop.
async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let term = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {}
        _ = term => {}
    }
    tracing::info!("shutdown signal received, draining connections");
}

/// Serve repository files from `{data_dir}/repo/` under the configured prefix.
async fn repo_file(
    axum::extract::State(state): axum::extract::State<Arc<AppState>>,
    axum::extract::Path(path): axum::extract::Path<String>,
) -> axum::response::Response {
    use axum::http::{header, StatusCode};
    use axum::response::IntoResponse;

    let clean = path.trim_start_matches('/');
    // Path traversal guard (reject `..`, empty segments, and backslashes
    // so the check holds even if the data dir ever lands on Windows).
    if clean.is_empty()
        || clean
            .split('/')
            .any(|s| s == ".." || s.is_empty() || s.contains('\\'))
    {
        return StatusCode::NOT_FOUND.into_response();
    }
    let fs_path = state.config.repo_dir().join(clean);
    let bytes = match tokio::fs::read(&fs_path).await {
        Ok(b) => b,
        Err(_) => return StatusCode::NOT_FOUND.into_response(),
    };
    let ctype = xrouteguard::publish::content_type_for(clean);
    (
        [
            (header::CONTENT_TYPE, ctype),
            (header::CACHE_CONTROL, "public, max-age=60"),
        ],
        bytes,
    )
        .into_response()
}
