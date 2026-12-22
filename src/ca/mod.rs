//! Certificate authority lifecycle: creation, bootstrap, ROA management.

pub mod cert;
pub mod exchange;
pub mod exchange_server;
pub mod resources;

use crate::app::AppState;
use crate::ca::cert::RepoUris;
use crate::ca::resources as res;
use crate::error::{Error, Result};
use crate::model::*;
use std::sync::Arc;

/// Parameters for creating a new CA.
#[derive(Clone, Debug)]
pub struct NewCa {
    pub handle: String,
    pub name: String,
    /// rsync base override; defaults to `{config.repo_rsync_base}/{handle}`.
    pub repo_rsync_base: Option<String>,
    /// https base override.
    pub repo_https_base: Option<String>,
    /// Parent configuration (None = not yet decided).
    pub parent_kind: Option<ParentKind>,
    /// For local parents: parent CA id.
    pub parent_ca_id: Option<i64>,
}

/// Validate a handle (used in URLs and repo paths).
pub fn valid_handle(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// Create a new (uninitialized) CA: generates its signing + identity keys.
pub fn create_ca(state: &Arc<AppState>, new: &NewCa) -> Result<Ca> {
    if !valid_handle(&new.handle) {
        return Err(Error::BadRequest(
            "handle must be 1-64 chars of [a-zA-Z0-9_-]".into(),
        ));
    }
    if state.storage.get_ca_by_handle(&new.handle)?.is_some() {
        return Err(Error::Conflict(format!(
            "CA {:?} already exists",
            new.handle
        )));
    }
    if let Some(pk) = new.parent_kind {
        if pk == ParentKind::Local {
            let pid = new
                .parent_ca_id
                .ok_or_else(|| Error::BadRequest("local parent requires parent_ca_id".into()))?;
            let parent = state.ca_by_id(pid)?;
            if parent.status != CaStatus::Active {
                return Err(Error::Conflict("parent CA is not active".into()));
            }
        }
    }

    // Generate keys eagerly so the CA is ready to bootstrap.
    let key_id = state.signer.create_stored_key("ca")?;
    let id_key_id = state.signer.create_stored_key("id")?;

    let rsync_base = new.repo_rsync_base.clone().unwrap_or_else(|| {
        format!(
            "{}/{}",
            state.config.repo_rsync_base.trim_end_matches('/'),
            new.handle
        )
    });
    let https_base = new.repo_https_base.clone().unwrap_or_else(|| {
        format!(
            "{}/{}",
            state.config.repo_https_base.trim_end_matches('/'),
            new.handle
        )
    });
    let notify_uri = format!("{}/rrdp/notification.xml", https_base.trim_end_matches('/'));

    let now = now();
    let ca = Ca {
        id: 0,
        handle: new.handle.clone(),
        name: new.name.clone(),
        status: CaStatus::Uninitialized,
        parent_kind: new.parent_kind,
        parent_ca_id: new.parent_ca_id,
        key_id: Some(key_id),
        id_key_id: Some(id_key_id),
        cert_der: None,
        resources: None,
        requested_resources: None,
        repo_rsync_base: rsync_base,
        repo_https_base: https_base,
        notify_uri: Some(notify_uri),
        manifest_number: 0,
        rrdp_session_id: None,
        rrdp_serial: 0,
        rrdp_snapshot_serial: 0,
        exchange_state: None,
        dirty: false,
        created_at: now,
        updated_at: now,
    };
    let id = state.storage.insert_ca(&ca)?;
    state.audit(
        Some(id),
        "system",
        "ca.create",
        &format!("created CA {}", new.handle),
    );
    state.ca_by_id(id)
}

/// Bootstrap a CA as a self-signed trust anchor.
pub fn bootstrap_self_signed(
    state: &Arc<AppState>,
    ca_id: i64,
    resources: &Resources,
) -> Result<Ca> {
    let mut ca = state.ca_by_id(ca_id)?;
    if ca.status == CaStatus::Active {
        return Err(Error::Conflict("CA is already active".into()));
    }
    issue_self_signed(state, &mut ca, resources)?;
    ca.parent_kind = Some(ParentKind::SelfSigned);
    state.storage.update_ca(&ca)?;
    state.audit(
        Some(ca_id),
        "system",
        "ca.bootstrap_ta",
        "self-signed TA created",
    );
    state.mark_dirty(ca_id);
    state.metrics.set_ca_status(&ca.handle, ca.status.as_str());
    Ok(ca)
}

/// Re-issue an active self-signed TA certificate with new resources.
/// The same signing key is reused; the new cert replaces `ca.cer` on the
/// next publish. ROAs/ASPs outside the new resources stay published but
/// fail validation until fixed — same behaviour as Krill.
pub fn rebootstrap_ta(
    state: &Arc<AppState>,
    ca_id: i64,
    resources: &Resources,
    user: &str,
) -> Result<Ca> {
    let mut ca = state.ca_by_id(ca_id)?;
    if ca.parent_kind != Some(ParentKind::SelfSigned) {
        return Err(Error::BadRequest(
            "only self-signed trust anchors can be re-bootstrapped".into(),
        ));
    }
    if ca.status != CaStatus::Active {
        return Err(Error::Conflict("CA is not active".into()));
    }
    issue_self_signed(state, &mut ca, resources)?;
    state.storage.update_ca(&ca)?;
    state.audit(
        Some(ca_id),
        user,
        "ca.rebootstrap_ta",
        "TA resources updated",
    );
    state.mark_dirty(ca_id);
    Ok(ca)
}

/// Build and install a fresh self-signed certificate on `ca`.
fn issue_self_signed(state: &Arc<AppState>, ca: &mut Ca, resources: &Resources) -> Result<()> {
    validate_resources_or_all(resources)?;
    let key_id = ca
        .key_id
        .ok_or_else(|| Error::Conflict("CA has no key".into()))?;
    let pubkey = state.signer.public_key(key_id)?;
    let uris = RepoUris {
        rsync_base: ca.repo_rsync_base.clone(),
        https_base: ca.repo_https_base.clone(),
        notify_uri: ca.notify_uri.clone().unwrap_or_default(),
    };
    let cert = cert::build_self_signed_cert(
        state.signer.as_ref(),
        &key_id,
        &pubkey,
        resources,
        cert::validity_days(state.config.ta_cert_days),
        &uris,
    )?;
    ca.cert_der = Some(cert::cert_to_der(&cert));
    ca.resources = Some(resources.clone());
    ca.status = CaStatus::Active;
    ca.updated_at = now();
    Ok(())
}

/// Prepare a CA for parent exchange (manual/provisioning/local).
/// Generates the identity certificate and, for local parents, issues the
/// child certificate immediately.
pub fn prepare_exchange(state: &Arc<AppState>, ca_id: i64, requested: &Resources) -> Result<Ca> {
    let mut ca = state.ca_by_id(ca_id)?;
    let kind = ca
        .parent_kind
        .ok_or_else(|| Error::BadRequest("CA has no parent_kind configured".into()))?;
    validate_resources_or_all(requested)?;
    ca.requested_resources = Some(requested.clone());
    ca.updated_at = now();
    state.storage.update_ca(&ca)?;

    match kind {
        ParentKind::SelfSigned => {
            return Err(Error::BadRequest(
                "use bootstrap_self_signed for TA CAs".into(),
            ));
        }
        ParentKind::Local => {
            issue_from_local_parent(state, &mut ca, requested)?;
        }
        ParentKind::Manual | ParentKind::Provisioning => {
            exchange::initiate_exchange(state, &mut ca)?;
        }
    }
    state.storage.update_ca(&ca)?;
    state.mark_dirty(ca_id);
    Ok(ca)
}

/// Issue this CA's certificate from a local parent CA on this instance.
fn issue_from_local_parent(
    state: &Arc<AppState>,
    ca: &mut Ca,
    requested: &Resources,
) -> Result<()> {
    let parent_id = ca
        .parent_ca_id
        .ok_or_else(|| Error::BadRequest("local parent requires parent_ca_id".into()))?;
    let parent = state.ca_by_id(parent_id)?;
    if parent.status != CaStatus::Active || parent.cert_der.is_none() {
        return Err(Error::Conflict("parent CA is not active".into()));
    }
    // Check requested resources are covered by parent's cert.
    let parent_cert = cert::parse_cert(parent.cert_der.as_ref().unwrap())?;
    res::check_resources_covered(&parent_cert, requested)?;

    // Sibling overlap check: requested must not intersect siblings' resources.
    for sibling in state.storage.list_children(parent_id)? {
        if sibling.id == ca.id {
            continue;
        }
        if let Some(sres) = &sibling.resources {
            if res::resources_intersect(requested, sres) {
                return Err(Error::Conflict(format!(
                    "requested resources overlap with sibling CA {:?}",
                    sibling.handle
                )));
            }
        }
    }

    let key_id = ca
        .key_id
        .ok_or_else(|| Error::Conflict("CA has no key".into()))?;
    let child_pubkey = state.signer.public_key(key_id)?;
    let parent_cert_der = parent.cert_der.clone().unwrap();
    let parent_cert = cert::parse_cert(&parent_cert_der)?;
    let issuer_name = cert::cert_subject_name(&parent_cert);

    let child_uris = RepoUris {
        rsync_base: ca.repo_rsync_base.clone(),
        https_base: ca.repo_https_base.clone(),
        notify_uri: ca.notify_uri.clone().unwrap_or_default(),
    };
    let parent_uris = cert::uris_for_ca(&state.config, &parent);

    let child_cert = cert::issue_child_cert(
        state.signer.as_ref(),
        &parent
            .key_id
            .ok_or_else(|| Error::Conflict("parent has no key".into()))?,
        &issuer_name,
        &child_pubkey,
        requested,
        cert::validity_days(state.config.ta_cert_days),
        &child_uris,
        &parent_uris,
    )?;

    ca.cert_der = Some(cert::cert_to_der(&child_cert));
    ca.resources = Some(requested.clone());
    ca.status = CaStatus::Active;
    ca.updated_at = now();
    state.audit(
        Some(ca.id),
        "system",
        "ca.issue_local",
        &format!("issued by local parent {}", parent.handle),
    );
    // The parent must republish so the child cert appears in its repo.
    state.mark_dirty(parent_id);
    Ok(())
}

/// Suspend or resume a CA.
pub fn set_status(state: &Arc<AppState>, ca_id: i64, status: CaStatus, user: &str) -> Result<Ca> {
    let mut ca = state.ca_by_id(ca_id)?;
    let was_active = ca.status == CaStatus::Active;
    let now_active = status == CaStatus::Active;
    ca.status = status;
    ca.updated_at = now();
    state.storage.update_ca(&ca)?;
    // Keep the RTR VRP set in step with CA status.
    if was_active != now_active {
        crate::rtr::set_ca_vrps(state, ca_id, now_active);
    }
    state.audit(Some(ca_id), user, "ca.status", status.as_str());
    state.metrics.set_ca_status(&ca.handle, status.as_str());
    Ok(ca)
}

/// Delete a CA and its data.
pub fn delete_ca(state: &Arc<AppState>, ca_id: i64, user: &str) -> Result<()> {
    let ca = state.ca_by_id(ca_id)?;
    // Withdraw its VRPs before the cascade removes the rows.
    crate::rtr::set_ca_vrps(state, ca_id, false);
    state.storage.delete_ca(ca_id)?;
    let _ = std::fs::remove_dir_all(state.config.repo_ca_dir(&ca.handle));
    state.audit(Some(ca_id), user, "ca.delete", &ca.handle);
    Ok(())
}

/// Add a ROA to a CA after validating coverage against its certificate.
pub fn add_roa(
    state: &Arc<AppState>,
    ca_id: i64,
    asn: u32,
    prefixes: Vec<RoaPrefix>,
    comment: &str,
    user: &str,
) -> Result<Roa> {
    let ca = state.ca_by_id(ca_id)?;
    if ca.status != CaStatus::Active {
        return Err(Error::Conflict("CA is not active".into()));
    }
    if prefixes.is_empty() {
        return Err(Error::BadRequest(
            "ROA must contain at least one prefix".into(),
        ));
    }
    // Duplicate check.
    for existing in state.storage.list_roas(ca_id)? {
        if existing.asn == asn && existing.prefixes == prefixes {
            return Err(Error::Conflict("identical ROA already exists".into()));
        }
    }
    // Coverage check against the CA cert.
    let cert_der = ca
        .cert_der
        .clone()
        .ok_or_else(|| Error::Conflict("CA has no certificate".into()))?;
    let cert = cert::parse_cert(&cert_der)?;
    res::check_roa_covered(&cert, asn, &prefixes)?;

    let now = now();
    let roa = Roa {
        id: 0,
        ca_id,
        asn,
        prefixes,
        comment: comment.to_string(),
        ee_serial: None,
        created_at: now,
        updated_at: now,
    };
    let id = state.storage.insert_roa(&roa)?;
    let roa = Roa { id, ..roa };
    state.audit(
        Some(ca_id),
        user,
        "roa.add",
        &format!("AS{asn} {} prefix(es)", roa_count(&roa)),
    );
    crate::rtr::announce_roa(state, &roa);
    state.mark_dirty(ca_id);
    state.notify(
        "roa.added",
        Some(ca_id),
        serde_json::json!({
            "asn": asn, "prefixes": roa.prefixes.iter().map(|p| &p.prefix).collect::<Vec<_>>(),
        }),
    );
    Ok(roa)
}

/// Delete a ROA.
pub fn delete_roa(state: &Arc<AppState>, roa_id: i64, user: &str) -> Result<Roa> {
    let roa = state
        .storage
        .delete_roa(roa_id)?
        .ok_or_else(|| Error::NotFound(format!("ROA {roa_id} not found")))?;
    // Revoke the EE cert embedded in the object so validators drop it.
    if let Some(serial) = &roa.ee_serial {
        state
            .storage
            .add_revoked(roa.ca_id, serial, "roa deleted")?;
    }
    crate::rtr::withdraw_roa(state, &roa);
    state.audit(
        Some(roa.ca_id),
        user,
        "roa.delete",
        &format!("AS{} ROA {}", roa.asn, roa.id),
    );
    state.mark_dirty(roa.ca_id);
    state.notify(
        "roa.deleted",
        Some(roa.ca_id),
        serde_json::json!({
            "asn": roa.asn, "id": roa.id,
        }),
    );
    Ok(roa)
}

/// List ROAs for a CA.
pub fn list_roas(state: &Arc<AppState>, ca_id: i64) -> Result<Vec<Roa>> {
    state.storage.list_roas(ca_id)
}

// ================= ASPA (RFC 6493) =================

/// Add an ASPA after validating customer/provider ASes against the CA cert.
pub fn add_aspa(
    state: &Arc<AppState>,
    ca_id: i64,
    customer_as: u32,
    providers: Vec<u32>,
    comment: &str,
    user: &str,
) -> Result<Aspa> {
    let ca = state.ca_by_id(ca_id)?;
    if ca.status != CaStatus::Active {
        return Err(Error::Conflict("CA is not active".into()));
    }
    if providers.is_empty() {
        return Err(Error::BadRequest(
            "ASPA must list at least one provider AS".into(),
        ));
    }
    if customer_as == 0 {
        return Err(Error::BadRequest("customer AS 0 is reserved".into()));
    }
    if providers.contains(&customer_as) {
        return Err(Error::BadRequest(
            "customer AS cannot also be a provider".into(),
        ));
    }
    let mut sorted = providers.clone();
    sorted.sort_unstable();
    sorted.dedup();
    if sorted.len() != providers.len() {
        return Err(Error::BadRequest("duplicate provider AS".into()));
    }
    // Duplicate (customer, providers) check.
    for existing in state.storage.list_aspas(ca_id)? {
        if existing.customer_as == customer_as && existing.providers == sorted {
            return Err(Error::Conflict("identical ASPA already exists".into()));
        }
    }
    // Coverage: customer + every provider must be in the CA's AS resources.
    let cert_der = ca
        .cert_der
        .clone()
        .ok_or_else(|| Error::Conflict("CA has no certificate".into()))?;
    let cert = cert::parse_cert(&cert_der)?;
    let asres = cert
        .as_resources()
        .clone()
        .to_blocks()
        .map_err(|_| Error::BadRequest("certificate has inherited AS resources".into()))?;
    for asn in std::iter::once(&customer_as).chain(sorted.iter()) {
        if !asres.contains_asn(rpki::repository::resources::Asn::from_u32(*asn)) {
            return Err(Error::BadRequest(format!(
                "AS{asn} is not covered by the CA certificate"
            )));
        }
    }

    let now = now();
    let aspa = Aspa {
        id: 0,
        ca_id,
        customer_as,
        providers: sorted,
        comment: comment.to_string(),
        ee_serial: None,
        created_at: now,
        updated_at: now,
    };
    let id = state.storage.insert_aspa(&aspa)?;
    let aspa = Aspa { id, ..aspa };
    state.audit(
        Some(ca_id),
        user,
        "aspa.add",
        &format!("AS{} via {} provider(s)", customer_as, aspa.providers.len()),
    );
    crate::rtr::announce_aspa(state, &aspa);
    state.mark_dirty(ca_id);
    state.notify(
        "aspa.added",
        Some(ca_id),
        serde_json::json!({
            "customer_as": customer_as, "providers": aspa.providers,
        }),
    );
    Ok(aspa)
}

/// Delete an ASPA (revokes its EE certificate).
pub fn delete_aspa(state: &Arc<AppState>, aspa_id: i64, user: &str) -> Result<Aspa> {
    let aspa = state
        .storage
        .delete_aspa(aspa_id)?
        .ok_or_else(|| Error::NotFound(format!("ASPA {aspa_id} not found")))?;
    if let Some(serial) = &aspa.ee_serial {
        state
            .storage
            .add_revoked(aspa.ca_id, serial, "aspa deleted")?;
    }
    crate::rtr::withdraw_aspa(state, &aspa);
    state.audit(
        Some(aspa.ca_id),
        user,
        "aspa.delete",
        &format!("AS{} ASPA {}", aspa.customer_as, aspa.id),
    );
    state.mark_dirty(aspa.ca_id);
    state.notify(
        "aspa.deleted",
        Some(aspa.ca_id),
        serde_json::json!({"customer_as": aspa.customer_as, "id": aspa.id}),
    );
    Ok(aspa)
}

/// List ASPAs for a CA.
pub fn list_aspas(state: &Arc<AppState>, ca_id: i64) -> Result<Vec<Aspa>> {
    state.storage.list_aspas(ca_id)
}

fn roa_count(r: &Roa) -> usize {
    r.prefixes.len()
}

fn validate_resources_or_all(res: &Resources) -> Result<()> {
    crate::model::validate_resources(res).map_err(Error::BadRequest)
}

fn now() -> i64 {
    crate::model::now()
}
