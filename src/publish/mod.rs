//! Repository publication: builds all RPKI objects for a CA, writes them to
//! the on-disk repository tree and maintains the RRDP protocol files.
//!
//! Layout served per CA under `{repo_path_prefix}/{handle}/`:
//!
//! ```text
//! ca.cer               CA certificate (DER)
//! crl.der              CRL (DER)
//! manifest.xml         RPKI manifest (signed object)
//! roa-<id>.asa         ROAs (signed objects)
//! child-<handle>.cer   issued child CA certificates
//! rrdp/notification.xml
//! rrdp/snapshot.xml
//! rrdp/delta/<serial>.xml
//! ```

pub mod remote;
pub mod rrdp;

use crate::app::AppState;
use crate::ca::cert::{self, RepoUris};
use crate::error::{Error, Result};
use crate::model::*;
use chrono::TimeDelta;
use rpki::crypto::signature::RpkiSignatureAlgorithm;
use rpki::crypto::signer::Signer;
use rpki::repository::aspa::AspaBuilder;
use rpki::repository::cert::Cert;
use rpki::repository::crl::{CrlEntry, TbsCertList};
use rpki::repository::manifest::{FileAndHash, ManifestContent};
use rpki::repository::resources::Asn;
use rpki::repository::roa::RoaBuilder;
use rpki::repository::sigobj::SignedObjectBuilder;
use rpki::repository::x509::{Serial, Time, Validity};
use rpki::uri::Rsync;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

/// A fully-built repository file ready to be written.
struct RepoFile {
    /// Repository-relative path, e.g. `roa-1.asa`.
    rel_path: String,
    /// Canonical rsync object URI.
    uri: String,
    /// Object kind for bookkeeping.
    kind: &'static str,
    content: Vec<u8>,
}

/// Republish a CA's repository: rebuild all objects, write files, update
/// RRDP state. Safe to call repeatedly; it is idempotent.
pub fn republish(state: &Arc<AppState>, ca_id: i64) -> Result<()> {
    let mut ca = state.ca_by_id(ca_id)?;
    if ca.status != CaStatus::Active {
        tracing::debug!("CA {} not active, skipping publish", ca.handle);
        return Ok(());
    }
    let cert_der = ca
        .cert_der
        .clone()
        .ok_or_else(|| Error::Conflict("CA has no certificate".into()))?;
    let parsed = cert::parse_cert(&cert_der)?;
    let key_id = ca
        .key_id
        .ok_or_else(|| Error::Conflict("CA has no key".into()))?;
    let uris = cert::uris_for_ca(&state.config, &ca);

    let mut files: Vec<RepoFile> = Vec::new();

    // --- ca.cer (the CA's own certificate; served but not in manifest) ---
    files.push(RepoFile {
        rel_path: "ca.cer".into(),
        uri: uri_string(&uris, "ca.cer")?,
        kind: "ca",
        content: cert_der.clone(),
    });

    // --- crl.der ---
    let crl_der = build_crl(state, &ca, &parsed, key_id)?;
    files.push(RepoFile {
        rel_path: "crl.der".into(),
        uri: uri_string(&uris, "crl.der")?,
        kind: "crl",
        content: crl_der,
    });

    // --- ROAs ---
    let roas = state.storage.list_roas(ca_id)?;
    for roa in &roas {
        let (content, ee_serial_hex) = build_roa(state, &ca, &uris, roa, key_id)?;
        // Persist the EE serial so we can revoke on deletion.
        if roa.ee_serial != Some(ee_serial_hex.clone()) {
            let mut r = roa.clone();
            r.ee_serial = Some(ee_serial_hex);
            r.updated_at = now();
            state.storage.update_roa(&r)?;
        }
        files.push(RepoFile {
            rel_path: format!("roa-{}.asa", roa.id),
            uri: uri_string(&uris, &format!("roa-{}.asa", roa.id))?,
            kind: "roa",
            content,
        });
    }

    // --- ASPAs ---
    let aspas = state.storage.list_aspas(ca_id)?;
    for aspa in &aspas {
        let (content, ee_serial_hex) = build_aspa(state, &ca, &uris, aspa, key_id)?;
        if aspa.ee_serial != Some(ee_serial_hex.clone()) {
            let mut a = aspa.clone();
            a.ee_serial = Some(ee_serial_hex);
            a.updated_at = now();
            state.storage.update_aspa(&a)?;
        }
        files.push(RepoFile {
            rel_path: format!("aspa-{}.asa", aspa.id),
            uri: uri_string(&uris, &format!("aspa-{}.asa", aspa.id))?,
            kind: "aspa",
            content,
        });
    }

    // --- child certificates (local children of this CA) ---
    for child in state.storage.list_children(ca_id)? {
        if child.status != CaStatus::Active {
            continue;
        }
        if let Some(cder) = &child.cert_der {
            let fname = format!("child-{}.cer", child.handle);
            files.push(RepoFile {
                rel_path: fname.clone(),
                uri: uri_string(&uris, &fname)?,
                kind: "child_cert",
                content: cder.clone(),
            });
        }
    }

    // --- externally-issued child certs (RFC 8183/6492 exchange requests) ---
    for req in state.storage.list_issued_child_certs(ca_id)? {
        if let Some(cder) = &req.cert_der {
            let fname = crate::ca::exchange_server::child_cert_filename(&req);
            files.push(RepoFile {
                rel_path: fname.clone(),
                uri: uri_string(&uris, &fname)?,
                kind: "child_cert",
                content: cder.clone(),
            });
        }
    }

    // --- manifest.xml (covers everything except itself and ca.cer) ---
    let manifest_der = build_manifest(state, &ca, &uris, &parsed, key_id, &files)?;
    files.push(RepoFile {
        rel_path: "manifest.xml".into(),
        uri: uri_string(&uris, "manifest.xml")?,
        kind: "manifest",
        content: manifest_der,
    });

    // --- write files to disk ---
    write_files(state, &ca.handle, &files)?;

    // --- update repo_objects + RRDP ---
    let objects: Vec<RepoObject> = files
        .iter()
        .map(|f| RepoObject {
            ca_id,
            uri: f.uri.clone(),
            filename: f.rel_path.clone(),
            kind: f.kind.to_string(),
            content_hash: sha256(&f.content),
            content: f.content.clone(),
            updated_at: now(),
        })
        .collect();

    let prev = state.storage.list_repo_objects(ca_id)?;
    let prev_map: BTreeMap<String, RepoObject> =
        prev.into_iter().map(|o| (o.uri.clone(), o)).collect();

    state.storage.replace_repo_objects(ca_id, &objects)?;

    // RRDP delta + maybe snapshot (mutates ca counters).
    rrdp::update_rrdp(state, &mut ca, &uris, &objects, &prev_map)?;

    // Persist updated CA row (rrdp counters changed), then clear dirty flag.
    ca.updated_at = now();
    state.storage.update_ca(&ca)?;
    state.clear_dirty(ca_id);

    state.metrics.note_publish(&ca.handle, true);

    // Mirror the repository to remote object storage (async, best-effort).
    remote::kick_remote_sync(state, ca_id);
    Ok(())
}

/// Convenience: mark dirty + republish synchronously (used by CLI/tests).
pub fn publish_now(state: &Arc<AppState>, ca_id: i64) -> Result<()> {
    republish(state, ca_id)
}

/// Background loop: drains the durable dirty-flag set and periodically
/// refreshes manifests/CRLs so they never go stale.
///
/// Dirty flags are persisted in the DB, so work interrupted by a restart is
/// picked up automatically — no resync needed (the "snapshot" behaviour).
pub async fn run(state: Arc<AppState>) {
    let mut ticker = tokio::time::interval(std::time::Duration::from_secs(15));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticker.tick().await;
        // Rehydrate durable dirty flags (covers restart + cross-process marks).
        state.load_dirty_flags();
        for ca_id in state.take_dirty() {
            match republish(&state, ca_id) {
                Ok(()) => tracing::debug!("republished CA id {ca_id}"),
                Err(e) => {
                    tracing::warn!("republish CA {ca_id} failed: {e}");
                    // Re-mark so the next tick retries.
                    let _ = state.storage.set_ca_dirty(ca_id, true);
                    state.load_dirty_flags();
                }
            }
        }
        // Periodic refresh: republish CAs whose last publish is older than
        // manifest_refresh_secs so manifests/CRLs roll over before expiry.
        let refresh = state.config.manifest_refresh_secs.max(3600);
        if let Ok(cas) = state.storage.list_cas() {
            let now = now();
            for ca in cas {
                if ca.status != CaStatus::Active {
                    continue;
                }
                if now - ca.updated_at > refresh as i64 {
                    state.mark_dirty(ca.id);
                }
            }
        }
    }
}

fn now() -> i64 {
    crate::model::now()
}

fn sha256(data: &[u8]) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    Sha256::digest(data).to_vec()
}

fn uri_string(uris: &RepoUris, file: &str) -> Result<String> {
    let u = Rsync::from_string(format!("{}/{file}", uris.rsync_base.trim_end_matches('/')))
        .map_err(|e| Error::crypto(format!("bad object URI: {e}")))?;
    Ok(u.as_str().to_string())
}

fn rsync_uri(uris: &RepoUris, file: &str) -> Result<Rsync> {
    Rsync::from_string(format!("{}/{file}", uris.rsync_base.trim_end_matches('/')))
        .map_err(|e| Error::crypto(format!("bad rsync URI: {e}")))
}

/// Content-Type for a repository file, used by both the built-in HTTPS
/// repo server and the remote object-store mirror.
pub fn content_type_for(path: &str) -> &'static str {
    let name = path.rsplit('/').next().unwrap_or(path);
    if name == "manifest.xml" {
        "application/rpki-manifest"
    } else if path.contains("/rrdp/") || name.ends_with(".xml") {
        "application/xml"
    } else if name.ends_with(".asa") {
        // Covers both ROAs and ASPAs.
        "application/octet-stream"
    } else if name.ends_with(".cer") {
        "application/pkix-cert"
    } else if name.ends_with(".crl") || name == "crl.der" {
        "application/pkix-crl"
    } else {
        "application/octet-stream"
    }
}

// ================= CRL =================

fn build_crl(state: &Arc<AppState>, ca: &Ca, cert: &Cert, key_id: i64) -> Result<Vec<u8>> {
    let signer = state.signer.as_ref();
    let pubkey = signer
        .get_key_info(&key_id)
        .map_err(|e| Error::crypto(e.to_string()))?;
    let akid = pubkey.key_identifier();
    let issuer_name = cert.subject().clone();

    let mut entries: Vec<CrlEntry> = Vec::new();
    for rev in state.storage.list_revoked(ca.id)? {
        if let Ok(raw) = hex::decode(&rev.serial) {
            if let Ok(serial) = Serial::from_slice(&raw) {
                entries.push(CrlEntry::new(serial, Time::now()));
            }
        }
    }

    let crl_number = Serial::from(ca.manifest_number.max(1) as u64);
    let tbs = TbsCertList::new(
        RpkiSignatureAlgorithm::default(),
        issuer_name,
        Time::now(),
        Time::now() + TimeDelta::try_days(7).unwrap(),
        entries,
        akid,
        crl_number,
    );
    let crl = tbs
        .into_crl(signer, &key_id)
        .map_err(|e| Error::crypto(format!("CRL signing failed: {e}")))?;
    Ok(crl.to_captured().into_bytes().to_vec())
}

// ================= ROA =================

fn build_roa(
    state: &Arc<AppState>,
    _ca: &Ca,
    uris: &RepoUris,
    roa: &Roa,
    key_id: i64,
) -> Result<(Vec<u8>, String)> {
    let signer = state.signer.as_ref();
    if roa.prefixes.is_empty() {
        return Err(Error::BadRequest(format!("ROA {} has no prefixes", roa.id)));
    }
    let mut builder = RoaBuilder::new(Asn::from_u32(roa.asn));
    for p in &roa.prefixes {
        let (addr, len) = parse_prefix_checked(&p.prefix)?;
        builder.push_addr(addr, len, p.max_length);
    }

    let ee_serial = Serial::short_random(signer, 12).map_err(|e| Error::crypto(e.to_string()))?;
    let ee_serial_hex = hex::encode(ee_serial.into_array());

    let obj_uri = rsync_uri(uris, &format!("roa-{}.asa", roa.id))?;
    let sigobj = SignedObjectBuilder::new(
        ee_serial,
        validity_hours(state.config.ee_cert_hours),
        rsync_uri(uris, "crl.der")?,
        rsync_uri(uris, "ca.cer")?,
        obj_uri,
    );
    let roa_obj = builder
        .finalize(sigobj, signer, &key_id)
        .map_err(|e| Error::crypto(format!("ROA signing failed: {e}")))?;
    Ok((roa_obj.to_captured().into_bytes().to_vec(), ee_serial_hex))
}

fn parse_prefix_checked(s: &str) -> Result<(std::net::IpAddr, u8)> {
    parse_prefix(s).map_err(Error::BadRequest)
}

// ================= ASPA =================

fn build_aspa(
    state: &Arc<AppState>,
    _ca: &Ca,
    uris: &RepoUris,
    aspa: &Aspa,
    key_id: i64,
) -> Result<(Vec<u8>, String)> {
    let signer = state.signer.as_ref();
    let providers: Vec<Asn> = aspa.providers.iter().map(|a| Asn::from_u32(*a)).collect();
    let builder = AspaBuilder::new(Asn::from_u32(aspa.customer_as), providers)
        .map_err(|_| Error::BadRequest("duplicate provider AS".into()))?;

    let ee_serial = Serial::short_random(signer, 12).map_err(|e| Error::crypto(e.to_string()))?;
    let ee_serial_hex = hex::encode(ee_serial.into_array());

    let obj_uri = rsync_uri(uris, &format!("aspa-{}.asa", aspa.id))?;
    let sigobj = SignedObjectBuilder::new(
        ee_serial,
        validity_hours(state.config.ee_cert_hours),
        rsync_uri(uris, "crl.der")?,
        rsync_uri(uris, "ca.cer")?,
        obj_uri,
    );
    let aspa_obj = builder
        .finalize(sigobj, signer, &key_id)
        .map_err(|e| Error::crypto(format!("ASPA signing failed: {e}")))?;
    Ok((aspa_obj.to_captured().into_bytes().to_vec(), ee_serial_hex))
}

fn validity_hours(h: u32) -> Validity {
    Validity::new(
        Time::now() - TimeDelta::try_minutes(5).unwrap(),
        Time::now() + TimeDelta::try_hours(h as i64).unwrap(),
    )
}

// ================= manifest =================

fn build_manifest(
    state: &Arc<AppState>,
    ca: &Ca,
    uris: &RepoUris,
    cert: &Cert,
    key_id: i64,
    files: &[RepoFile],
) -> Result<Vec<u8>> {
    let signer = state.signer.as_ref();

    // fileList: every published object except the manifest itself and ca.cer.
    let mut entries: Vec<FileAndHash<Vec<u8>, Vec<u8>>> = Vec::new();
    for f in files {
        if f.kind == "manifest" || f.kind == "ca" {
            continue;
        }
        entries.push(FileAndHash::new(
            f.rel_path.clone().into_bytes(),
            sha256(&f.content),
        ));
    }

    let manifest_number = ca.manifest_number + 1;
    let content = ManifestContent::new(
        Serial::from(manifest_number as u64),
        Time::now(),
        Time::now() + TimeDelta::try_hours(24).unwrap(),
        rpki::crypto::digest::DigestAlgorithm::default(),
        entries,
    );

    let pubkey = signer
        .get_key_info(&key_id)
        .map_err(|e| Error::crypto(e.to_string()))?;
    let ee_serial = Serial::short_random(signer, 12).map_err(|e| Error::crypto(e.to_string()))?;

    let sigobj = SignedObjectBuilder::new(
        ee_serial,
        validity_hours(state.config.ee_cert_hours),
        rsync_uri(uris, "crl.der")?,
        rsync_uri(uris, "ca.cer")?,
        rsync_uri(uris, "manifest.xml")?,
    );
    let _ = (cert, pubkey);
    let manifest = content
        .into_manifest(sigobj, signer, &key_id)
        .map_err(|e| Error::crypto(format!("manifest signing failed: {e}")))?;
    Ok(manifest.to_captured().into_bytes().to_vec())
}

// ================= disk =================

fn write_files(state: &Arc<AppState>, handle: &str, files: &[RepoFile]) -> Result<()> {
    let dir = state.config.repo_ca_dir(handle);
    std::fs::create_dir_all(dir.join("rrdp").join("delta"))?;

    let mut written: std::collections::HashSet<String> = std::collections::HashSet::new();
    for f in files {
        let path: PathBuf = dir.join(&f.rel_path);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        // Skip write if unchanged.
        if path.exists() {
            if let Ok(existing) = std::fs::read(&path) {
                if existing == f.content {
                    written.insert(f.rel_path.clone());
                    continue;
                }
            }
        }
        std::fs::write(&path, &f.content)?;
        written.insert(f.rel_path.clone());
    }

    // Remove stale top-level object files (not rrdp/, not dirs).
    if let Ok(entries) = std::fs::read_dir(&dir) {
        for e in entries.flatten() {
            let p = e.path();
            if p.is_dir() {
                continue;
            }
            if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                if !written.contains(name) {
                    let _ = std::fs::remove_file(&p);
                }
            }
        }
    }
    Ok(())
}
