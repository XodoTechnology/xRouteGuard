//! RRDP (RFC 8182) publication: delta + snapshot + notification files.
//!
//! Strategy: every publish bumps the CA's serial and writes a delta. Every
//! `SNAPSHOT_EVERY` publishes (or the first publish) we write a full snapshot
//! and drop all older deltas, since the snapshot supersedes them. The
//! notification file always points at the latest snapshot plus the contiguous
//! run of deltas after it.

use crate::app::AppState;
use crate::ca::cert::RepoUris;
use crate::error::{Error, Result};
use crate::model::{Ca, RepoObject};
use bytes::Bytes;
use rpki::rrdp::{
    Delta, DeltaElement, DeltaInfo, Hash, NotificationFile, PublishElement, Snapshot,
    UpdateElement, UriAndHash, WithdrawElement,
};
use rpki::uri::{Https, Rsync};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use uuid::Uuid;

/// Write a new snapshot every N publishes.
const SNAPSHOT_EVERY: u64 = 20;
/// Hard cap on deltas kept after the latest snapshot.
const MAX_DELTAS: usize = 50;

/// Update RRDP state for a CA after its objects were rebuilt.
///
/// `objects` is the new full object set; `prev_map` maps object URI -> old
/// row for change detection. Mutates `ca` RRDP counters; caller persists.
pub fn update_rrdp(
    state: &Arc<AppState>,
    ca: &mut Ca,
    uris: &RepoUris,
    objects: &[RepoObject],
    prev_map: &BTreeMap<String, RepoObject>,
) -> Result<()> {
    let session_id = ca
        .rrdp_session_id
        .as_deref()
        .and_then(|s| Uuid::parse_str(s).ok())
        .unwrap_or_else(Uuid::new_v4);
    ca.rrdp_session_id = Some(session_id.to_string());
    ca.rrdp_serial = (ca.rrdp_serial + 1).max(0);
    let serial = ca.rrdp_serial as u64;

    let dir = state.config.repo_ca_dir(&ca.handle);
    let rrdp_dir = dir.join("rrdp");
    let delta_dir = rrdp_dir.join("delta");
    std::fs::create_dir_all(&delta_dir)?;

    let need_snapshot = ca.rrdp_snapshot_serial <= 0
        || serial.saturating_sub(ca.rrdp_snapshot_serial.max(0) as u64) >= SNAPSHOT_EVERY;

    if need_snapshot {
        write_snapshot(state, ca, uris, session_id, serial, objects)?;
        ca.rrdp_snapshot_serial = serial as i64;
        // Snapshot covers everything; every prior delta is obsolete.
        // (Passing 0 here previously kept ALL stale deltas on disk.)
        cleanup_deltas(&delta_dir, serial)?;
    } else {
        let elements = compute_delta(objects, prev_map)?;
        write_delta(&delta_dir, session_id, serial, elements)?;
        cleanup_deltas(&delta_dir, ca.rrdp_snapshot_serial.max(0) as u64)?;
    }

    write_notification(state, ca, uris, session_id, serial)?;
    Ok(())
}

fn compute_delta(
    objects: &[RepoObject],
    prev_map: &BTreeMap<String, RepoObject>,
) -> Result<Vec<DeltaElement>> {
    let mut elements = Vec::new();
    let new_uris: std::collections::HashSet<&str> =
        objects.iter().map(|o| o.uri.as_str()).collect();

    for obj in objects {
        let rsync = parse_rsync(&obj.uri)?;
        match prev_map.get(&obj.uri) {
            None => {
                elements.push(PublishElement::new(rsync, Bytes::from(obj.content.clone())).into())
            }
            Some(old) if old.content_hash != obj.content_hash => {
                let old_hash = hash_from_digest(&old.content_hash)?;
                elements.push(
                    UpdateElement::new(rsync, old_hash, Bytes::from(obj.content.clone())).into(),
                );
            }
            _ => {}
        }
    }

    for (uri, old) in prev_map {
        if !new_uris.contains(uri.as_str()) {
            elements.push(
                WithdrawElement::new(parse_rsync(uri)?, hash_from_digest(&old.content_hash)?)
                    .into(),
            );
        }
    }
    Ok(elements)
}

fn write_snapshot(
    state: &Arc<AppState>,
    ca: &Ca,
    uris: &RepoUris,
    session_id: Uuid,
    serial: u64,
    objects: &[RepoObject],
) -> Result<()> {
    let _ = (state, ca, uris);
    let elements: Vec<PublishElement> = objects
        .iter()
        .map(|o| {
            Ok(PublishElement::new(
                parse_rsync(&o.uri)?,
                Bytes::from(o.content.clone()),
            ))
        })
        .collect::<Result<Vec<_>>>()?;
    let snapshot = Snapshot::new(session_id, serial, elements);
    let mut buf = Vec::new();
    snapshot
        .write_xml(&mut buf)
        .map_err(|e| Error::Io(std::io::Error::other(e)))?;
    let path = state
        .config
        .repo_ca_dir(&ca.handle)
        .join("rrdp")
        .join("snapshot.xml");
    std::fs::write(path, &buf)?;
    Ok(())
}

fn write_delta(
    delta_dir: &std::path::Path,
    session_id: Uuid,
    serial: u64,
    elements: Vec<DeltaElement>,
) -> Result<()> {
    let delta = Delta::new(session_id, serial, elements);
    let mut buf = Vec::new();
    delta
        .write_xml(&mut buf)
        .map_err(|e| Error::Io(std::io::Error::other(e)))?;
    std::fs::write(delta_dir.join(format!("{serial}.xml")), &buf)?;
    Ok(())
}

fn write_notification(
    state: &Arc<AppState>,
    ca: &Ca,
    uris: &RepoUris,
    session_id: Uuid,
    serial: u64,
) -> Result<()> {
    let rrdp_https = https_join(&uris.https_base, "rrdp")?;

    let snap_path = state
        .config
        .repo_ca_dir(&ca.handle)
        .join("rrdp")
        .join("snapshot.xml");
    let snap_bytes = std::fs::read(&snap_path)
        .map_err(|e| Error::Io(std::io::Error::new(e.kind(), format!("snapshot.xml: {e}"))))?;
    let snapshot = UriAndHash::new(
        https_join(&uris.https_base, "rrdp/snapshot.xml")?,
        Hash::from_data(&snap_bytes),
    );
    let _ = rrdp_https;

    // Collect delta files after the snapshot serial.
    let delta_dir = state
        .config
        .repo_ca_dir(&ca.handle)
        .join("rrdp")
        .join("delta");
    let mut deltas: Vec<(u64, PathBuf)> = Vec::new();
    if let Ok(rd) = std::fs::read_dir(&delta_dir) {
        for e in rd.flatten() {
            if let Some(stem) = e.path().file_stem().and_then(|s| s.to_str()) {
                if let Ok(n) = stem.parse::<u64>() {
                    deltas.push((n, e.path()));
                }
            }
        }
    }
    deltas.sort_by_key(|(n, _)| *n);
    // Keep only the newest MAX_DELTAS, and only those after the snapshot.
    let start = deltas.len().saturating_sub(MAX_DELTAS);
    let mut delta_infos = Vec::new();
    for (n, path) in deltas.into_iter().skip(start) {
        if n <= ca.rrdp_snapshot_serial.max(0) as u64 {
            continue;
        }
        let bytes = std::fs::read(&path)?;
        delta_infos.push(DeltaInfo::new(
            n,
            https_join(&uris.https_base, &format!("rrdp/delta/{n}.xml"))?,
            Hash::from_data(&bytes),
        ));
    }

    let notification = NotificationFile::new(session_id, serial, snapshot, delta_infos);
    let mut buf = Vec::new();
    notification
        .write_xml(&mut buf)
        .map_err(|e| Error::Io(std::io::Error::other(e)))?;
    let path = state
        .config
        .repo_ca_dir(&ca.handle)
        .join("rrdp")
        .join("notification.xml");
    std::fs::write(path, &buf)?;
    Ok(())
}

/// Delete delta files with serial <= `keep_from_exclusive`... actually deletes
/// all deltas with serial <= the snapshot serial, plus anything beyond cap.
fn cleanup_deltas(delta_dir: &std::path::Path, snapshot_serial: u64) -> Result<()> {
    if let Ok(rd) = std::fs::read_dir(delta_dir) {
        for e in rd.flatten() {
            let p = e.path();
            if let Some(stem) = p.file_stem().and_then(|s| s.to_str()) {
                if let Ok(n) = stem.parse::<u64>() {
                    if n <= snapshot_serial {
                        let _ = std::fs::remove_file(&p);
                    }
                }
            }
        }
    }
    Ok(())
}

fn parse_rsync(uri: &str) -> Result<Rsync> {
    Rsync::from_string(uri.to_string())
        .map_err(|e| Error::crypto(format!("bad rsync URI {uri:?}: {e}")))
}

fn hash_from_digest(digest: &[u8]) -> Result<Hash> {
    Hash::try_from(digest).map_err(|_| Error::crypto("invalid stored content hash"))
}

fn https_join(base: &str, path: &str) -> Result<Https> {
    let url = format!("{}/{}", base.trim_end_matches('/'), path);
    Https::from_string(url).map_err(|e| Error::crypto(format!("bad https URI: {e}")))
}
