//! Scheduled backups: a consistent SQLite snapshot (`VACUUM INTO`) plus the
//! on-disk repository tree, packed as `.tar.gz`, optionally AES-256-GCM
//! encrypted, then shipped to local disk and/or S3-compatible object storage.

use crate::app::AppState;
use crate::error::{Error, Result};
use aws_lc_rs::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::rand::{self, SecureRandom};
use flate2::write::GzEncoder;
use flate2::Compression;
use object_store::aws::{AmazonS3, AmazonS3Builder};
use object_store::path::Path as ObjPath;
use object_store::{ObjectStore, ObjectStoreExt, PutPayload};
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tar::Builder;

const NONCE_LEN: usize = 12;

/// Background scheduler.
pub async fn run(state: Arc<AppState>) {
    let cfg = state.config.backup.clone();
    if !cfg.enabled {
        tracing::info!("backups disabled");
        return;
    }
    // Run once shortly after startup, then on interval.
    let mut ticker = tokio::time::interval(Duration::from_secs(cfg.interval_hours.max(1) * 3600));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ticker.tick().await; // skip immediate first tick
    loop {
        ticker.tick().await;
        if let Err(e) = run_backup(&state).await {
            tracing::error!("backup failed: {e}");
        }
    }
}

/// Run one backup cycle across all configured destinations.
pub async fn run_backup(state: &Arc<AppState>) -> Result<Vec<String>> {
    let cfg = &state.config.backup;
    let dests: Vec<&str> = cfg
        .destinations
        .split(',')
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    if dests.is_empty() {
        return Err(Error::Config("no backup destinations configured".into()));
    }

    let (archive, filename) = create_archive(state).await?;
    let mut done = Vec::new();
    for dest in dests.iter().copied() {
        let r = match dest {
            "local" => backup_local(state, &archive, &filename).await,
            "s3" => backup_s3(state, &archive, &filename).await,
            other => Err(Error::Config(format!(
                "unknown backup destination {other:?}"
            ))),
        };
        match r {
            Ok(loc) => {
                state.storage.insert_backup(
                    dest,
                    &loc,
                    archive.len() as i64,
                    cfg.passphrase.is_some(),
                    "ok",
                    None,
                )?;
                done.push(format!("{dest}:{loc}"));
            }
            Err(e) => {
                let msg = e.to_string();
                let _ = state.storage.insert_backup(
                    dest,
                    "",
                    0,
                    cfg.passphrase.is_some(),
                    "error",
                    Some(&msg),
                );
                tracing::error!("backup to {dest} failed: {msg}");
            }
        }
    }
    // Prune old backups per destination.
    for dest in &dests {
        let _ = prune(state, dest).await;
    }
    Ok(done)
}

// ================= archive creation =================

#[derive(Serialize)]
struct Manifest<'a> {
    kind: &'a str,
    version: &'a str,
    created_at: i64,
    encrypted: bool,
}

/// Build the backup archive bytes and filename.
async fn create_archive(state: &Arc<AppState>) -> Result<(Vec<u8>, String)> {
    let ts = crate::model::now();
    let stamp = time::OffsetDateTime::from_unix_timestamp(ts)
        .map(|t| {
            t.format(&time::format_description::well_known::Rfc3339)
                .unwrap_or_else(|_| ts.to_string())
        })
        .unwrap_or_else(|_| ts.to_string());
    let safe: String = stamp
        .chars()
        .map(|c| if c == ':' { '-' } else { c })
        .collect();
    let base = format!("xrouteguard-{safe}");
    let encrypted = state.config.backup.passphrase.is_some();
    let filename = if encrypted {
        format!("{base}.tar.gz.xenc")
    } else {
        format!("{base}.tar.gz")
    };

    // Stage files in a temp dir.
    let tmp = state
        .config
        .data_dir
        .join("tmp")
        .join(format!("backup-{ts}"));
    std::fs::create_dir_all(&tmp)?;
    let db_snap = tmp.join("xrouteguard.db");
    state.storage.vacuum_into(&db_snap)?;

    let mut tar_bytes = Vec::new();
    {
        let enc = GzEncoder::new(&mut tar_bytes, Compression::default());
        let mut tar = Builder::new(enc);
        tar.append_path_with_name(&db_snap, "xrouteguard.db")?;

        let repo = state.config.repo_dir();
        if repo.exists() {
            tar.append_dir_all("repo", &repo)?;
        }

        let manifest = Manifest {
            kind: "xrouteguard-backup",
            version: env!("CARGO_PKG_VERSION"),
            created_at: ts,
            encrypted,
        };
        let mbytes = serde_json::to_vec_pretty(&manifest)?;
        let mut header = tar::Header::new_gnu();
        header.set_size(mbytes.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        tar.append_data(&mut header, "MANIFEST.json", mbytes.as_slice())?;
        tar.finish()?;
    }

    let _ = std::fs::remove_dir_all(&tmp);

    let bytes = if let Some(pass) = &state.config.backup.passphrase {
        encrypt(&tar_bytes, pass)?
    } else {
        tar_bytes
    };
    Ok((bytes, filename))
}

// ================= encryption =================

const PBKDF2_ITERATIONS: u32 = 100_000;
/// Magic prefix distinguishing the PBKDF2 format from legacy archives
/// (which were `nonce || ciphertext` keyed by a single SHA-256 of the
/// passphrase — kept readable in `decrypt` for restore compatibility).
const XENC_MAGIC: &[u8; 5] = b"XRBG1";
const SALT_LEN: usize = 16;

fn key_from_passphrase(pass: &str) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut k = [0u8; 32];
    k.copy_from_slice(&Sha256::digest(pass.as_bytes()));
    k
}

fn pbkdf2_key(pass: &str, salt: &[u8]) -> [u8; 32] {
    use aws_lc_rs::pbkdf2;
    let mut k = [0u8; 32];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        std::num::NonZeroU32::new(PBKDF2_ITERATIONS).unwrap(),
        salt,
        pass.as_bytes(),
        &mut k,
    );
    k
}

fn aead_key(key_bytes: &[u8; 32]) -> Result<LessSafeKey> {
    Ok(LessSafeKey::new(
        UnboundKey::new(&aead::AES_256_GCM, key_bytes)
            .map_err(|e| Error::crypto(format!("aead key: {e}")))?,
    ))
}

/// AES-256-GCM encrypt: output = `XRBG1` || salt(16) || nonce(12) || ct||tag.
pub fn encrypt(plain: &[u8], passphrase: &str) -> Result<Vec<u8>> {
    let mut salt = [0u8; SALT_LEN];
    rand::SystemRandom::new()
        .fill(&mut salt)
        .map_err(|e| Error::crypto(format!("rng: {e}")))?;
    let key = aead_key(&pbkdf2_key(passphrase, &salt))?;

    let mut nonce_bytes = [0u8; NONCE_LEN];
    rand::SystemRandom::new()
        .fill(&mut nonce_bytes)
        .map_err(|e| Error::crypto(format!("rng: {e}")))?;
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);

    let mut in_out = plain.to_vec();
    key.seal_in_place_append_tag(nonce, Aad::empty(), &mut in_out)
        .map_err(|e| Error::crypto(format!("encrypt failed: {e}")))?;

    let mut out = Vec::with_capacity(XENC_MAGIC.len() + SALT_LEN + NONCE_LEN + in_out.len());
    out.extend_from_slice(XENC_MAGIC);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&in_out);
    Ok(out)
}

/// Decrypt data produced by [`encrypt`] (PBKDF2 format) or by the legacy
/// `nonce || ct` format keyed by plain SHA-256(passphrase).
pub fn decrypt(data: &[u8], passphrase: &str) -> Result<Vec<u8>> {
    if data.starts_with(XENC_MAGIC) {
        let hdr = XENC_MAGIC.len() + SALT_LEN + NONCE_LEN;
        if data.len() < hdr + 16 {
            return Err(Error::crypto("ciphertext too short"));
        }
        let salt = &data[XENC_MAGIC.len()..XENC_MAGIC.len() + SALT_LEN];
        let nonce_bytes = &data[XENC_MAGIC.len() + SALT_LEN..hdr];
        let ct = &data[hdr..];
        let key = aead_key(&pbkdf2_key(passphrase, salt))?;
        let mut nonce_arr = [0u8; NONCE_LEN];
        nonce_arr.copy_from_slice(nonce_bytes);
        let nonce = Nonce::assume_unique_for_key(nonce_arr);
        let mut in_out = ct.to_vec();
        let plain = key
            .open_in_place(nonce, Aad::empty(), &mut in_out)
            .map_err(|_| Error::crypto("decryption failed (wrong passphrase?)"))?;
        return Ok(plain.to_vec());
    }
    // Legacy format: nonce(12) || ciphertext, key = SHA-256(passphrase).
    if data.len() < NONCE_LEN + 16 {
        return Err(Error::crypto("ciphertext too short"));
    }
    let (nonce_bytes, ct) = data.split_at(NONCE_LEN);
    let mut nonce_arr = [0u8; NONCE_LEN];
    nonce_arr.copy_from_slice(nonce_bytes);
    let nonce = Nonce::assume_unique_for_key(nonce_arr);
    let key = aead_key(&key_from_passphrase(passphrase))?;
    let mut in_out = ct.to_vec();
    let plain = key
        .open_in_place(nonce, Aad::empty(), &mut in_out)
        .map_err(|_| Error::crypto("decryption failed (wrong passphrase?)"))?;
    Ok(plain.to_vec())
}

// ================= destinations =================

async fn backup_local(state: &Arc<AppState>, bytes: &[u8], filename: &str) -> Result<String> {
    let dir = state.config.backup_local_dir();
    std::fs::create_dir_all(&dir)?;
    let path = dir.join(filename);
    std::fs::write(&path, bytes)?;
    Ok(path.to_string_lossy().to_string())
}

/// Build an S3 object store from backup config (shared by put/get).
fn s3_client(cfg: &crate::config::BackupConfig) -> Result<AmazonS3> {
    let access = cfg
        .s3_access_key
        .clone()
        .or_else(|| std::env::var("AWS_ACCESS_KEY_ID").ok())
        .or_else(|| std::env::var("XR_S3_ACCESS_KEY").ok());
    let secret = cfg
        .s3_secret_key
        .clone()
        .or_else(|| std::env::var("AWS_SECRET_ACCESS_KEY").ok())
        .or_else(|| std::env::var("XR_S3_SECRET_KEY").ok());
    let (Some(ak), Some(sk)) = (access, secret) else {
        return Err(Error::Config(
            "S3 credentials missing (set s3_access_key/s3_secret_key or AWS_* env)".into(),
        ));
    };

    let mut builder = AmazonS3Builder::new()
        .with_bucket_name(cfg.s3_bucket.as_str())
        .with_region(cfg.s3_region.as_str())
        .with_access_key_id(ak)
        .with_secret_access_key(sk);
    if let Some(ep) = &cfg.s3_endpoint {
        builder = builder.with_endpoint(ep.as_str());
        if ep.starts_with("http://") {
            builder = builder.with_allow_http(true);
        }
    }
    builder
        .build()
        .map_err(|e| Error::other(format!("s3 client: {e}")))
}

async fn backup_s3(state: &Arc<AppState>, bytes: &[u8], filename: &str) -> Result<String> {
    let cfg = &state.config.backup;
    if cfg.s3_bucket.is_empty() {
        return Err(Error::Config("s3_bucket not configured".into()));
    }
    let store = s3_client(cfg)?;

    let path = if cfg.s3_prefix.is_empty() {
        ObjPath::from(filename)
    } else {
        ObjPath::from(format!("{}/{}", cfg.s3_prefix.trim_matches('/'), filename))
    };
    store
        .put(&path, PutPayload::from(bytes.to_vec()))
        .await
        .map_err(|e| Error::other(format!("s3 put: {e}")))?;
    Ok(format!("s3://{}/{}", cfg.s3_bucket, path.as_ref()))
}

// ================= download =================

/// Fetch a recorded backup's bytes from its destination.
/// `location` is a filesystem path (local) or `s3://bucket/key` URI.
pub async fn fetch_backup(
    state: &Arc<AppState>,
    row: &crate::storage::BackupRow,
) -> Result<Vec<u8>> {
    if row.status != "ok" || row.location.is_empty() {
        return Err(Error::BadRequest("backup not available".into()));
    }
    match row.destination.as_str() {
        "local" => {
            let path = std::path::PathBuf::from(&row.location);
            // Guard against path escape: must live under the backup dir.
            let dir = state.config.backup_local_dir();
            let canon = path.canonicalize().unwrap_or_else(|_| path.clone());
            let base = dir.canonicalize().unwrap_or(dir.clone());
            if !canon.starts_with(&base) {
                return Err(Error::BadRequest("backup path outside backup dir".into()));
            }
            tokio::fs::read(&canon).await.map_err(Error::from)
        }
        "s3" => {
            let cfg = &state.config.backup;
            let store = s3_client(cfg)?;
            let (bucket, key) = row
                .location
                .strip_prefix("s3://")
                .and_then(|s| s.split_once('/'))
                .ok_or_else(|| Error::BadRequest("bad s3 backup location".into()))?;
            if bucket != cfg.s3_bucket {
                return Err(Error::BadRequest("backup bucket mismatch".into()));
            }
            // object_store is bound to the configured bucket; use the key only.
            let path = ObjPath::from(key);
            let res = store
                .get(&path)
                .await
                .map_err(|e| Error::other(format!("s3 get: {e}")))?;
            let bytes = res
                .bytes()
                .await
                .map_err(|e| Error::other(format!("s3 read: {e}")))?;
            Ok(bytes.to_vec())
        }
        other => Err(Error::BadRequest(format!(
            "cannot download backup from destination {other:?}"
        ))),
    }
}

// ================= restore =================

/// Restore a backup archive into `data_dir`: replaces the SQLite database
/// and repository tree. `passphrase` is required for `.xenc` archives.
pub fn restore(data_dir: &Path, archive_path: &Path, passphrase: Option<&str>) -> Result<()> {
    let mut bytes = std::fs::read(archive_path)?;
    if archive_path
        .extension()
        .map(|e| e == "xenc")
        .unwrap_or(false)
    {
        let pass = passphrase
            .ok_or_else(|| Error::Config("backup is encrypted; --passphrase required".into()))?;
        bytes = decrypt(&bytes, pass)?;
    }

    // Extract tar.gz into a staging dir first (never write directly into a
    // live data dir).
    let stage = data_dir
        .join("tmp")
        .join(format!("restore-{}", crate::model::now()));
    std::fs::create_dir_all(&stage)?;
    let gz = flate2::read::GzDecoder::new(bytes.as_slice());
    let mut archive = tar::Archive::new(gz);
    archive
        .unpack(&stage)
        .map_err(|e| Error::other(format!("tar extract failed: {e}")))?;

    let db_src = stage.join("xrouteguard.db");
    if !db_src.exists() {
        let _ = std::fs::remove_dir_all(&stage);
        return Err(Error::Config("backup archive has no xrouteguard.db".into()));
    }
    // Verify the manifest kind if present.
    let manifest = stage.join("MANIFEST.json");
    if manifest.exists() {
        if let Ok(text) = std::fs::read_to_string(&manifest) {
            let v: serde_json::Value = serde_json::from_str(&text).unwrap_or_default();
            if v.get("kind").and_then(|k| k.as_str()) != Some("xrouteguard-backup") {
                let _ = std::fs::remove_dir_all(&stage);
                return Err(Error::Config("not an xrouteguard backup archive".into()));
            }
        }
    }

    std::fs::create_dir_all(data_dir)?;
    std::fs::copy(&db_src, data_dir.join("xrouteguard.db"))?;
    let repo_src = stage.join("repo");
    let repo_dst = data_dir.join("repo");
    if repo_src.exists() {
        if repo_dst.exists() {
            std::fs::remove_dir_all(&repo_dst)?;
        }
        copy_dir(&repo_src, &repo_dst)?;
    }
    let _ = std::fs::remove_dir_all(&stage);
    Ok(())
}

fn copy_dir(src: &Path, dst: &Path) -> Result<()> {
    std::fs::create_dir_all(dst)?;
    for e in std::fs::read_dir(src)? {
        let e = e?;
        let ty = e.file_type()?;
        let to = dst.join(e.file_name());
        if ty.is_dir() {
            copy_dir(&e.path(), &to)?;
        } else {
            std::fs::copy(e.path(), &to)?;
        }
    }
    Ok(())
}

// ================= pruning =================

async fn prune(state: &Arc<AppState>, dest: &str) -> Result<()> {
    let keep = state.config.backup.keep.max(1);
    match dest {
        "local" => {
            let dir = state.config.backup_local_dir();
            let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
                .map(|rd| {
                    rd.flatten()
                        .map(|e| e.path())
                        .filter(|p| {
                            p.file_name()
                                .and_then(|n| n.to_str())
                                .map(|n| n.starts_with("xrouteguard-") && n != "xrouteguard.db.tmp")
                                .unwrap_or(false)
                        })
                        .filter(|p| p.is_file())
                        .collect()
                })
                .unwrap_or_default();
            files.sort();
            for f in files.iter().rev().skip(keep) {
                let _ = std::fs::remove_file(f);
            }
        }
        "s3" => {
            // List and delete oldest beyond keep.
            let cfg = &state.config.backup;
            let Ok(store) = s3_client(cfg) else {
                return Ok(());
            };
            let prefix = cfg.s3_prefix.trim_matches('/');
            let prefix_path = if prefix.is_empty() {
                None
            } else {
                Some(ObjPath::from(prefix))
            };
            let mut stream = store.list(prefix_path.as_ref());
            let mut metas = Vec::new();
            use futures_util::StreamExt;
            while let Some(m) = stream.next().await {
                if let Ok(m) = m {
                    metas.push(m);
                }
            }
            metas.sort_by_key(|m| m.last_modified);
            for m in metas.iter().rev().skip(keep) {
                let _ = store.delete(&m.location).await;
            }
        }
        _ => {}
    }
    Ok(())
}
