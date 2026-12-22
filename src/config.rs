use crate::error::Result;
use serde::Deserialize;
use std::net::SocketAddr;
use std::path::PathBuf;

/// Top-level configuration, loaded from `xrouteguard.toml` plus `XR_*` env vars.
#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
pub struct Config {
    /// Directory holding the SQLite database, repo staging and keys metadata.
    pub data_dir: PathBuf,

    /// Address the HTTP server (UI + API + repository) listens on.
    pub http_addr: SocketAddr,

    /// Address the Prometheus metrics endpoint listens on.
    pub metrics_addr: SocketAddr,

    /// Path prefix under which repository content is served, e.g. `/rpki`.
    /// Must match the path component of `repo_https_base`.
    pub repo_path_prefix: String,

    /// Public HTTPS base URI of this server's repository endpoint,
    /// e.g. `https://rpki.example.com/rpki` (no trailing slash).
    /// Used to build RRDP notification/snapshot/delta URIs.
    pub repo_https_base: String,

    /// Canonical rsync base URI used as the object identifier root inside
    /// certificates, manifests and RRDP payloads,
    /// e.g. `rsync://rpki.example.com/rpki`.
    pub repo_rsync_base: String,

    /// Optional TLS for the HTTP server (PEM cert + key). When unset,
    /// plain HTTP is served — use a TLS-terminating reverse proxy or
    /// Let's Encrypt via Caddy/nginx in front for production.
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,

    /// How often the repository is refreshed even without changes (seconds).
    pub manifest_refresh_secs: u64,

    /// Validity (days) of self-signed TA certificates.
    pub ta_cert_days: u32,

    /// Validity (hours) of end-entity certificates inside signed objects.
    pub ee_cert_hours: u32,

    /// BGP data collection.
    pub bgp: BgpConfig,

    /// Webhook notification channel.
    pub notify: NotifyConfig,

    /// Backup configuration.
    pub backup: BackupConfig,

    /// Remote publication target (mirrors repo objects to object storage).
    pub publish: PublishConfig,

    /// Signing backend for CA keys.
    pub signer: SignerConfig,

    /// Session lifetime for UI logins (hours).
    pub session_hours: u64,

    /// Set the `Secure` attribute on session cookies. Auto-enabled when
    /// `tls_cert` is configured; set explicitly for TLS-terminated proxies.
    pub secure_cookies: bool,
}

/// Private-key backend used for all RPKI signing.
///
/// `backend = "db"` (default) keeps RSA keys in the SQLite database.
/// `backend = "command"` delegates signing to an external helper program
/// (HSM, PKCS#11, cloud KMS CLI, ...) — see `signer-command.sh.example`.
#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
pub struct SignerConfig {
    /// `db` or `command`.
    pub backend: String,
    /// Path to the helper executable (command backend only).
    pub command: String,
}

impl Default for SignerConfig {
    fn default() -> Self {
        SignerConfig {
            backend: "db".to_string(),
            command: String::new(),
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
pub struct BgpConfig {
    /// Enable the BGP announcement collector.
    pub enabled: bool,
    /// `asn` = subscribe to announcements whose AS path contains our ASNs;
    /// `prefix` = watch specific prefixes (any origin).
    pub mode: String,
    /// Our own AS numbers (used in `asn` mode).
    pub own_asns: Vec<u32>,
    /// Prefixes to watch in `prefix` mode.
    pub watch_prefixes: Vec<String>,
    /// RIPE RIS Live websocket endpoint.
    pub ris_url: String,
    /// Reconnect delay base (seconds).
    pub reconnect_secs: u64,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
pub struct NotifyConfig {
    /// Generic webhook URL receiving JSON events (POST).
    pub webhook_url: Option<String>,
    /// Optional bearer token sent as `Authorization: Bearer ...`.
    pub webhook_token: Option<String>,
    /// Emit a notification when a certificate is within this many days of expiry.
    pub cert_expiry_warn_days: u32,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
pub struct BackupConfig {
    /// Enable scheduled backups.
    pub enabled: bool,
    /// Interval between backups (hours).
    pub interval_hours: u64,
    /// How many backups to retain per destination.
    pub keep: usize,
    /// Optional passphrase; when set, backup archives are AES-256-GCM encrypted.
    pub passphrase: Option<String>,
    /// Comma-separated destinations: `local`, `s3`.
    pub destinations: String,
    /// Local backup directory.
    pub local_dir: PathBuf,
    /// S3 bucket name.
    pub s3_bucket: String,
    /// Key prefix inside the bucket.
    pub s3_prefix: String,
    /// Optional S3-compatible endpoint (e.g. MinIO `http://minio:9000`).
    pub s3_endpoint: Option<String>,
    /// AWS region (ignored by most S3-compatible stores).
    pub s3_region: String,
    /// Access key; falls back to `XR_S3_ACCESS_KEY` env / default provider chain.
    pub s3_access_key: Option<String>,
    /// Secret key; falls back to `XR_S3_SECRET_KEY` env / default provider chain.
    pub s3_secret_key: Option<String>,
}

/// Remote publication to an S3-compatible object store. After each
/// republish the CA's repository tree (including RRDP files) is mirrored
/// under `{s3_prefix}/{handle}/` so validators can fetch from a bucket/CDN.
#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
pub struct PublishConfig {
    /// S3 bucket name; empty disables remote publication.
    /// Legacy single-target form — prefer `[[publish.targets]]`.
    pub s3_bucket: String,
    /// Key prefix inside the bucket.
    pub s3_prefix: String,
    /// Optional S3-compatible endpoint (e.g. MinIO `http://minio:9000`).
    pub s3_endpoint: Option<String>,
    /// AWS region (ignored by most S3-compatible stores).
    pub s3_region: String,
    /// Access key; falls back to `XR_S3_ACCESS_KEY` env / default provider chain.
    pub s3_access_key: Option<String>,
    /// Secret key; falls back to `XR_S3_SECRET_KEY` env / default provider chain.
    pub s3_secret_key: Option<String>,
    /// Additional publication targets — every CA's repo tree is mirrored
    /// to each one after every publish (federation/HA).
    #[serde(default)]
    pub targets: Vec<PublishTarget>,
}

/// One remote publication target (S3-compatible object store).
#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
pub struct PublishTarget {
    /// Display name used in status reporting (default: bucket).
    pub name: String,
    /// S3 bucket name.
    pub bucket: String,
    /// Key prefix inside the bucket.
    pub prefix: String,
    /// Optional S3-compatible endpoint.
    pub endpoint: Option<String>,
    /// AWS region.
    pub region: String,
    /// Access key (env `XR_S3_ACCESS_KEY`/`AWS_ACCESS_KEY_ID` fallback).
    pub access_key: Option<String>,
    /// Secret key (env `XR_S3_SECRET_KEY`/`AWS_SECRET_ACCESS_KEY` fallback).
    pub secret_key: Option<String>,
}

impl Default for PublishTarget {
    fn default() -> Self {
        PublishTarget {
            name: String::new(),
            bucket: String::new(),
            prefix: "rpki/".to_string(),
            endpoint: None,
            region: "us-east-1".to_string(),
            access_key: None,
            secret_key: None,
        }
    }
}

impl PublishConfig {
    /// All effective targets: the legacy `s3_*` fields (when a bucket is
    /// set) plus every `[[publish.targets]]` entry.
    pub fn effective_targets(&self) -> Vec<PublishTarget> {
        let mut out = Vec::new();
        if !self.s3_bucket.is_empty() {
            out.push(PublishTarget {
                name: format!("s3:{}", self.s3_bucket),
                bucket: self.s3_bucket.clone(),
                prefix: self.s3_prefix.clone(),
                endpoint: self.s3_endpoint.clone(),
                region: self.s3_region.clone(),
                access_key: self.s3_access_key.clone(),
                secret_key: self.s3_secret_key.clone(),
            });
        }
        for t in &self.targets {
            if !t.bucket.is_empty() {
                out.push(t.clone());
            }
        }
        out
    }
}

impl Default for PublishConfig {
    fn default() -> Self {
        PublishConfig {
            s3_bucket: String::new(),
            s3_prefix: "rpki/".to_string(),
            s3_endpoint: None,
            s3_region: "us-east-1".to_string(),
            s3_access_key: None,
            s3_secret_key: None,
            targets: Vec::new(),
        }
    }
}

impl Default for Config {
    fn default() -> Self {
        Config {
            data_dir: PathBuf::from("./data"),
            http_addr: "0.0.0.0:8080".parse().unwrap(),
            metrics_addr: "0.0.0.0:9657".parse().unwrap(),
            repo_path_prefix: "/rpki".to_string(),
            repo_https_base: "https://localhost:8443/rpki".to_string(),
            repo_rsync_base: "rsync://localhost/rpki".to_string(),
            tls_cert: None,
            tls_key: None,
            manifest_refresh_secs: 86_400,
            ta_cert_days: 3650,
            ee_cert_hours: 168,
            bgp: BgpConfig::default(),
            notify: NotifyConfig::default(),
            backup: BackupConfig::default(),
            publish: PublishConfig::default(),
            signer: SignerConfig::default(),
            session_hours: 168,
            secure_cookies: false,
        }
    }
}

impl Default for BgpConfig {
    fn default() -> Self {
        BgpConfig {
            enabled: true,
            mode: "ca".to_string(),
            own_asns: Vec::new(),
            watch_prefixes: Vec::new(),
            ris_url: "wss://ris-live.ripe.net/v1/ws/".to_string(),
            reconnect_secs: 30,
        }
    }
}

impl Default for NotifyConfig {
    fn default() -> Self {
        NotifyConfig {
            webhook_url: None,
            webhook_token: None,
            cert_expiry_warn_days: 30,
        }
    }
}

impl Default for BackupConfig {
    fn default() -> Self {
        BackupConfig {
            enabled: true,
            interval_hours: 24,
            keep: 14,
            passphrase: None,
            destinations: "local".to_string(),
            local_dir: PathBuf::from("./backups"),
            s3_bucket: String::new(),
            s3_prefix: "xrouteguard/".to_string(),
            s3_endpoint: None,
            s3_region: "us-east-1".to_string(),
            s3_access_key: None,
            s3_secret_key: None,
        }
    }
}

impl Config {
    /// Load configuration from `path` (TOML) if it exists, then apply
    /// `XR_*` environment variable overrides.
    pub fn load(path: &std::path::Path) -> Result<Self> {
        let mut cfg = if path.exists() {
            let text = std::fs::read_to_string(path)?;
            toml::from_str::<Config>(&text)?
        } else {
            Config::default()
        };
        cfg.apply_env();
        Ok(cfg)
    }

    fn apply_env(&mut self) {
        if let Ok(v) = std::env::var("XR_DATA_DIR") {
            self.data_dir = v.into();
        }
        if let Ok(v) = std::env::var("XR_HTTP_ADDR") {
            if let Ok(a) = v.parse() {
                self.http_addr = a;
            }
        }
        if let Ok(v) = std::env::var("XR_METRICS_ADDR") {
            if let Ok(a) = v.parse() {
                self.metrics_addr = a;
            }
        }
        if let Ok(v) = std::env::var("XR_REPO_HTTPS_BASE") {
            self.repo_https_base = v;
        }
        if let Ok(v) = std::env::var("XR_REPO_RSYNC_BASE") {
            self.repo_rsync_base = v;
        }
        if let Ok(v) = std::env::var("XR_REPO_PATH_PREFIX") {
            self.repo_path_prefix = v;
        }
        if let Ok(v) = std::env::var("XR_TLS_CERT") {
            self.tls_cert = Some(v.into());
        }
        if let Ok(v) = std::env::var("XR_TLS_KEY") {
            self.tls_key = Some(v.into());
        }
        if let Ok(v) = std::env::var("XR_BGP_ENABLED") {
            self.bgp.enabled = v == "1" || v.eq_ignore_ascii_case("true");
        }
        if let Ok(v) = std::env::var("XR_NOTIFY_WEBHOOK_URL") {
            self.notify.webhook_url = Some(v);
        }
        if let Ok(v) = std::env::var("XR_BACKUP_S3_BUCKET") {
            self.backup.s3_bucket = v;
        }
        if let Ok(v) = std::env::var("XR_BACKUP_S3_ENDPOINT") {
            self.backup.s3_endpoint = Some(v);
        }
        if let Ok(v) = std::env::var("XR_BACKUP_S3_ACCESS_KEY") {
            self.backup.s3_access_key = Some(v);
        }
        if let Ok(v) = std::env::var("XR_BACKUP_S3_SECRET_KEY") {
            self.backup.s3_secret_key = Some(v);
        }
        if let Ok(v) = std::env::var("XR_BACKUP_PASSPHRASE") {
            self.backup.passphrase = Some(v);
        }
        if let Ok(v) = std::env::var("XR_PUBLISH_S3_BUCKET") {
            self.publish.s3_bucket = v;
        }
        if let Ok(v) = std::env::var("XR_PUBLISH_S3_PREFIX") {
            self.publish.s3_prefix = v;
        }
        if let Ok(v) = std::env::var("XR_PUBLISH_S3_ENDPOINT") {
            self.publish.s3_endpoint = Some(v);
        }
        if let Ok(v) = std::env::var("XR_PUBLISH_S3_ACCESS_KEY") {
            self.publish.s3_access_key = Some(v);
        }
        if let Ok(v) = std::env::var("XR_PUBLISH_S3_SECRET_KEY") {
            self.publish.s3_secret_key = Some(v);
        }
    }

    /// Ensure all required directories exist.
    pub fn ensure_dirs(&self) -> Result<()> {
        std::fs::create_dir_all(&self.data_dir)?;
        std::fs::create_dir_all(self.data_dir.join("repo"))?;
        std::fs::create_dir_all(self.data_dir.join("tmp"))?;
        Ok(())
    }

    /// Path of the SQLite database file.
    pub fn db_path(&self) -> PathBuf {
        self.data_dir.join("xrouteguard.db")
    }

    /// Path of the on-disk repository staging area.
    pub fn repo_dir(&self) -> PathBuf {
        self.data_dir.join("repo")
    }

    /// Local backup directory; relative paths resolve under `data_dir`.
    pub fn backup_local_dir(&self) -> PathBuf {
        let d = &self.backup.local_dir;
        if d.is_absolute() {
            d.clone()
        } else {
            self.data_dir.join(d)
        }
    }

    pub fn repo_ca_dir(&self, handle: &str) -> PathBuf {
        self.repo_dir().join(handle)
    }
}
