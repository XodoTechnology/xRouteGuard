//! Remote publication: mirror each CA's repository tree to one or more
//! S3-compatible object stores so validators can fetch objects from a
//! bucket/CDN in addition to (or instead of) the built-in HTTPS server.
//!
//! The mirror is a full sync of `{data_dir}/repo/{handle}/` — including
//! RRDP files — to `{target.prefix}/{handle}/` in each configured
//! bucket. Remote keys that no longer exist locally are deleted.
//!
//! Multiple `[[publish.targets]]` give publication federation: every
//! target receives every publish, and one failing target never blocks
//! the others. Per-target last status is recorded in settings and
//! exposed via `/api/v1/stats` (`publish_targets`).

use crate::app::AppState;
use crate::config::PublishTarget;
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
/// sync per configured target; a no-op when remote publication isn't
/// configured or the caller has no tokio runtime (synchronous paths such
/// as tests).
pub fn kick_remote_sync(state: &Arc<AppState>, ca_id: i64) {
    let targets = state.config.publish.effective_targets();
    if targets.is_empty() {
        return;
    }
    let Ok(rt) = tokio::runtime::Handle::try_current() else {
        return;
    };
    for target in targets {
        let st = state.clone();
        rt.spawn(async move {
            match sync_ca_target(&st, ca_id, &target).await {
                Ok(()) => {
                    tracing::debug!(
                        "remote publish for CA {ca_id} -> {} complete",
                        target_name(&target)
                    );
                    record_status(&st, &target, true, "");
                }
                Err(e) => {
                    let msg = e.to_string();
                    tracing::warn!(
                        "remote publish for CA {ca_id} -> {} failed: {msg}",
                        target_name(&target)
                    );
                    record_status(&st, &target, false, &msg);
                    st.metrics.note_remote_publish(false);
                }
            }
        });
    }
}

fn target_name(t: &PublishTarget) -> String {
    if t.name.is_empty() {
        format!("s3:{}", t.bucket)
    } else {
        t.name.clone()
    }
}

/// Persist per-target health as `publish_target:{name}` JSON settings.
fn record_status(state: &Arc<AppState>, t: &PublishTarget, ok: bool, err: &str) {
    let name = target_name(t);
    let v = serde_json::json!({
        "ok": ok,
        "error": err,
        "ts": crate::model::now(),
        "target": format!("s3://{}/{}", t.bucket, t.prefix.trim_end_matches('/')),
    });
    let _ = state
        .storage
        .set_setting(&format!("publish_target:{name}"), &v.to_string());
}

/// Last-known status of every configured publish target.
pub fn target_status(state: &Arc<AppState>) -> Vec<serde_json::Value> {
    state
        .config
        .publish
        .effective_targets()
        .iter()
        .map(|t| {
            let name = target_name(t);
            let status = state
                .storage
                .get_setting(&format!("publish_target:{name}"))
                .ok()
                .flatten()
                .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok());
            serde_json::json!({
                "name": name,
                "target": format!("s3://{}/{}", t.bucket, t.prefix.trim_end_matches('/')),
                "status": status,
            })
        })
        .collect()
}

/// Full-sync one CA's repository directory to one remote target.
pub async fn sync_ca_target(
    state: &Arc<AppState>,
    ca_id: i64,
    target: &PublishTarget,
) -> Result<()> {
    let ca = state.ca_by_id(ca_id)?;
    if ca.status != CaStatus::Active {
        return Ok(());
    }
    let store = s3_store(target)?;
    let base = base_prefix(&target.prefix, &ca.handle);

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

fn s3_store(t: &PublishTarget) -> Result<Box<dyn ObjectStore>> {
    let access = t
        .access_key
        .clone()
        .or_else(|| std::env::var("XR_S3_ACCESS_KEY").ok())
        .or_else(|| std::env::var("AWS_ACCESS_KEY_ID").ok());
    let secret = t
        .secret_key
        .clone()
        .or_else(|| std::env::var("XR_S3_SECRET_KEY").ok())
        .or_else(|| std::env::var("AWS_SECRET_ACCESS_KEY").ok());
    let (Some(access), Some(secret)) = (access, secret) else {
        return Err(Error::Config(format!(
            "S3 credentials missing for target {:?} \
             (set access_key/secret_key or AWS_* env)",
            target_name(t)
        )));
    };
    let mut builder = AmazonS3Builder::new()
        .with_bucket_name(t.bucket.as_str())
        .with_region(t.region.as_str())
        .with_access_key_id(access)
        .with_secret_access_key(secret);
    if let Some(ep) = &t.endpoint {
        builder = builder.with_endpoint(ep.as_str());
        if ep.starts_with("http://") {
            builder = builder.with_allow_http(true);
        }
    }
    builder
        .build()
        .map(|s| Box::new(s) as Box<dyn ObjectStore>)
        .map_err(|e| Error::other(format!("s3 client: {e}")))
}
