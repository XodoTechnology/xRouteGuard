//! Remote publication: mirror each CA's repository tree to an
//! S3-compatible object store so validators can fetch objects from a
//! bucket/CDN in addition to (or instead of) the built-in HTTPS server.
//!
//! The mirror is a full sync of `{data_dir}/repo/{handle}/` — including
//! RRDP files — to `{publish.s3_prefix}/{handle}/` in the bucket. Remote
//! keys that no longer exist locally are deleted.

use crate::app::AppState;
use crate::config::PublishConfig;
use crate::error::{Error, Result};
use crate::model::CaStatus;
use futures_util::StreamExt;
use object_store::aws::AmazonS3Builder;
use object_store::path::Path as ObjPath;
use object_store::{Attribute, Attributes, ObjectStore, ObjectStoreExt, PutOptions, PutPayload};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Called at the end of a successful republish. Spawns an async mirror
/// sync; a no-op when remote publication isn't configured or the caller
/// has no tokio runtime (synchronous paths such as tests).
pub fn kick_remote_sync(state: &Arc<AppState>, ca_id: i64) {
    if state.config.publish.s3_bucket.is_empty() {
        return;
    }
    let Ok(rt) = tokio::runtime::Handle::try_current() else {
        return;
    };
    let st = state.clone();
    rt.spawn(async move {
        match sync_ca(&st, ca_id).await {
            Ok(()) => tracing::debug!("remote publish for CA {ca_id} complete"),
            Err(e) => {
                tracing::warn!("remote publish for CA {ca_id} failed: {e}");
                st.metrics.note_remote_publish(false);
            }
        }
    });
}

/// Full-sync one CA's repository directory to the remote bucket.
pub async fn sync_ca(state: &Arc<AppState>, ca_id: i64) -> Result<()> {
    let ca = state.ca_by_id(ca_id)?;
    if ca.status != CaStatus::Active {
        return Ok(());
    }
    let cfg = state.config.publish.clone();
    let store = s3_store(&cfg)?;
    let base = base_prefix(&cfg.s3_prefix, &ca.handle);

    // Collect every file under the CA's repo dir (rrdp/ included).
    let local_dir = state.config.repo_ca_dir(&ca.handle);
    let mut local: BTreeMap<String, PathBuf> = BTreeMap::new();
    collect_files(&local_dir, &local_dir, &mut local)?;

    for (rel, fs_path) in &local {
        let bytes = tokio::fs::read(fs_path).await?;
        let mut attrs = Attributes::new();
        attrs.insert(
            Attribute::ContentType,
            crate::publish::content_type_for(rel).into(),
        );
        attrs.insert(Attribute::CacheControl, "public, max-age=60".into());
        let opts = PutOptions {
            attributes: attrs,
            ..Default::default()
        };
        store
            .put_opts(
                &ObjPath::from(format!("{base}/{rel}")),
                PutPayload::from(bytes),
                opts,
            )
            .await
            .map_err(|e| Error::other(format!("remote put {rel}: {e}")))?;
    }

    // Delete remote keys that no longer exist locally.
    let prefix = ObjPath::from(format!("{base}/"));
    let mut stream = store.list(Some(&prefix));
    let mut stale = Vec::new();
    while let Some(meta) = stream.next().await {
        let meta = meta.map_err(|e| Error::other(format!("remote list: {e}")))?;
        let key = meta.location.to_string();
        let rel = key
            .strip_prefix(&format!("{base}/"))
            .unwrap_or(key.as_str())
            .to_string();
        if !local.contains_key(&rel) {
            stale.push(meta.location);
        }
    }
    for loc in stale {
        store
            .delete(&loc)
            .await
            .map_err(|e| Error::other(format!("remote delete {}: {e}", loc.as_ref())))?;
    }

    state.metrics.note_remote_publish(true);
    Ok(())
}

fn collect_files(root: &Path, dir: &Path, out: &mut BTreeMap<String, PathBuf>) -> Result<()> {
    if !dir.exists() {
        return Ok(());
    }
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            collect_files(root, &path, out)?;
        } else {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            out.insert(rel, path);
        }
    }
    Ok(())
}

fn base_prefix(prefix: &str, handle: &str) -> String {
    let p = prefix.trim_matches('/');
    if p.is_empty() {
        handle.to_string()
    } else {
        format!("{p}/{handle}")
    }
}

fn s3_store(cfg: &PublishConfig) -> Result<Box<dyn ObjectStore>> {
    let access = cfg
        .s3_access_key
        .clone()
        .or_else(|| std::env::var("XR_S3_ACCESS_KEY").ok())
        .or_else(|| std::env::var("AWS_ACCESS_KEY_ID").ok());
    let secret = cfg
        .s3_secret_key
        .clone()
        .or_else(|| std::env::var("XR_S3_SECRET_KEY").ok())
        .or_else(|| std::env::var("AWS_SECRET_ACCESS_KEY").ok());
    let (Some(access), Some(secret)) = (access, secret) else {
        return Err(Error::Config(
            "S3 credentials missing (set publish.s3_access_key/s3_secret_key \
             or AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY)"
                .into(),
        ));
    };
    let mut builder = AmazonS3Builder::new()
        .with_bucket_name(cfg.s3_bucket.as_str())
        .with_region(cfg.s3_region.as_str())
        .with_access_key_id(access)
        .with_secret_access_key(secret);
    if let Some(ep) = &cfg.s3_endpoint {
        builder = builder.with_endpoint(ep.as_str());
    }
    builder
        .build()
        .map(|s| Box::new(s) as Box<dyn ObjectStore>)
        .map_err(|e| Error::other(format!("s3 client: {e}")))
}
