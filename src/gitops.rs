//! GitOps-style declarative configuration: export every CA's ROAs and
//! ASPAs (plus CA skeletons) as a JSON document, then apply a document
//! back with diff semantics — create missing objects, skip existing
//! ones, optionally prune undeclared ROAs/ASPAs.
//!
//! The document describes *intent*, not keys or certificates: applying
//! never touches signing keys, CA certificates, or exchange state.
//! ROA/ASPA additions go through the normal `add_roa`/`add_aspa` paths,
//! so coverage validation, RTR notification and republication all apply.

use crate::app::AppState;
use crate::ca::{self, NewCa};
use crate::error::{Error, Result};
use crate::model::{ParentKind, Resources, RoaPrefix};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

pub const KIND: &str = "xrouteguard-config";
pub const VERSION: u32 = 1;

// ================= document =================

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ConfigDoc {
    /// Always `"xrouteguard-config"`.
    pub kind: String,
    /// Schema version (currently 1).
    pub version: u32,
    /// When true, ROAs/ASPAs not declared in the document are deleted.
    #[serde(default)]
    pub prune: bool,
    #[serde(default)]
    pub cas: Vec<CaDoc>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CaDoc {
    pub handle: String,
    #[serde(default)]
    pub name: Option<String>,
    /// Informational on export (`active`, `uninitialized`, ...).
    #[serde(default)]
    pub status: Option<String>,
    /// `self_signed`, `manual`, `provisioning` or `local`.
    #[serde(default)]
    pub parent_kind: Option<String>,
    /// For `local` parents: the parent CA's handle.
    #[serde(default)]
    pub parent_handle: Option<String>,
    /// Desired resources — applied via bootstrap for new self-signed
    /// CAs; ignored for parented CAs (resources come from the parent).
    #[serde(default)]
    pub resources: Option<Resources>,
    #[serde(default)]
    pub roas: Vec<RoaDoc>,
    #[serde(default)]
    pub aspas: Vec<AspaDoc>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RoaDoc {
    pub asn: u32,
    pub prefixes: Vec<RoaPrefix>,
    #[serde(default)]
    pub comment: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AspaDoc {
    pub customer_as: u32,
    pub providers: Vec<u32>,
    #[serde(default)]
    pub comment: String,
}

// ================= export =================

/// Build the declarative document for all CAs.
pub fn export(state: &Arc<AppState>) -> Result<ConfigDoc> {
    let cas = state.storage.list_cas()?;
    let handle_of = |id: Option<i64>| -> Option<String> {
        id.and_then(|i| state.storage.get_ca(i).ok().flatten())
            .map(|c| c.handle)
    };
    let mut out = Vec::with_capacity(cas.len());
    for ca in &cas {
        let roas = state
            .storage
            .list_roas(ca.id)?
            .iter()
            .map(|r| RoaDoc {
                asn: r.asn,
                prefixes: r.prefixes.clone(),
                comment: r.comment.clone(),
            })
            .collect();
        let aspas = state
            .storage
            .list_aspas(ca.id)?
            .iter()
            .map(|a| AspaDoc {
                customer_as: a.customer_as,
                providers: a.providers.clone(),
                comment: a.comment.clone(),
            })
            .collect();
        out.push(CaDoc {
            handle: ca.handle.clone(),
            name: Some(ca.name.clone()),
            status: Some(format!("{:?}", ca.status).to_lowercase()),
            parent_kind: ca.parent_kind.map(|k| k.as_str().to_string()),
            parent_handle: handle_of(ca.parent_ca_id),
            resources: ca.resources.clone(),
            roas,
            aspas,
        });
    }
    Ok(ConfigDoc {
        kind: KIND.to_string(),
        version: VERSION,
        prune: false,
        cas: out,
    })
}

// ================= apply =================

#[derive(Clone, Debug, Default, Serialize)]
pub struct ApplyReport {
    pub created_cas: Vec<String>,
    pub existing_cas: Vec<String>,
    pub added_roas: usize,
    pub added_aspas: usize,
    pub removed_roas: usize,
    pub removed_aspas: usize,
    pub errors: Vec<String>,
}

/// Apply a [`ConfigDoc`]. Best-effort per item: failures are collected
/// into `report.errors` rather than aborting the whole apply.
pub fn apply(state: &Arc<AppState>, doc: &ConfigDoc, user: &str) -> Result<ApplyReport> {
    if doc.kind != KIND {
        return Err(Error::BadRequest(format!(
            "not an {KIND} document (kind={:?})",
            doc.kind
        )));
    }
    let mut rep = ApplyReport::default();
    for cd in &doc.cas {
        apply_ca(state, cd, doc.prune, user, &mut rep);
    }
    Ok(rep)
}

fn apply_ca(state: &Arc<AppState>, cd: &CaDoc, prune: bool, user: &str, rep: &mut ApplyReport) {
    let ca = match state.storage.get_ca_by_handle(&cd.handle) {
        Ok(Some(c)) => {
            rep.existing_cas.push(c.handle.clone());
            c
        }
        Ok(None) => match create_declared_ca(state, cd, user) {
            Ok(c) => {
                rep.created_cas.push(c.handle.clone());
                c
            }
            Err(e) => {
                rep.errors.push(format!("ca {}: {e}", cd.handle));
                return;
            }
        },
        Err(e) => {
            rep.errors
                .push(format!("ca {}: lookup failed: {e}", cd.handle));
            return;
        }
    };

    // ROAs — additive by default, pruned when requested.
    let existing_roas = state.storage.list_roas(ca.id).unwrap_or_default();
    for rd in &cd.roas {
        if existing_roas
            .iter()
            .any(|r| r.asn == rd.asn && r.prefixes == rd.prefixes)
        {
            continue;
        }
        match ca::add_roa(state, ca.id, rd.asn, rd.prefixes.clone(), &rd.comment, user) {
            Ok(_) => rep.added_roas += 1,
            Err(e) => rep
                .errors
                .push(format!("ca {} roa AS{}: {e}", cd.handle, rd.asn)),
        }
    }
    if prune {
        let declared: Vec<&RoaDoc> = cd.roas.iter().collect();
        for r in existing_roas {
            let keep = declared.iter().any(|d| {
                d.asn == r.asn
                    && d.prefixes.len() == r.prefixes.len()
                    && d.prefixes.iter().all(|p| r.prefixes.contains(p))
            });
            if !keep {
                match ca::delete_roa(state, r.id, user) {
                    Ok(_) => rep.removed_roas += 1,
                    Err(e) => rep
                        .errors
                        .push(format!("ca {} roa {}: {e}", cd.handle, r.id)),
                }
            }
        }
    }

    // ASPAs — same semantics.
    let existing_aspas = state.storage.list_aspas(ca.id).unwrap_or_default();
    for ad in &cd.aspas {
        let mut want = ad.providers.clone();
        want.sort_unstable();
        want.dedup();
        if existing_aspas
            .iter()
            .any(|a| a.customer_as == ad.customer_as && a.providers == want)
        {
            continue;
        }
        match ca::add_aspa(
            state,
            ca.id,
            ad.customer_as,
            ad.providers.clone(),
            &ad.comment,
            user,
        ) {
            Ok(_) => rep.added_aspas += 1,
            Err(e) => rep
                .errors
                .push(format!("ca {} aspa AS{}: {e}", cd.handle, ad.customer_as)),
        }
    }
    if prune {
        for a in existing_aspas {
            let keep = cd.aspas.iter().any(|d| {
                let mut want = d.providers.clone();
                want.sort_unstable();
                want.dedup();
                d.customer_as == a.customer_as && want == a.providers
            });
            if !keep {
                match ca::delete_aspa(state, a.id, user) {
                    Ok(_) => rep.removed_aspas += 1,
                    Err(e) => rep
                        .errors
                        .push(format!("ca {} aspa {}: {e}", cd.handle, a.id)),
                }
            }
        }
    }
}

/// Create a CA declared in the document. Only `self_signed` CAs are
/// bootstrapped automatically (they need no parent); parented CAs are
/// created as shells and still require the normal exchange flow.
fn create_declared_ca(state: &Arc<AppState>, cd: &CaDoc, user: &str) -> Result<crate::model::Ca> {
    let kind = cd
        .parent_kind
        .as_deref()
        .map(|k| {
            ParentKind::parse(k)
                .ok_or_else(|| Error::BadRequest(format!("unknown parent_kind {k:?}")))
        })
        .transpose()?;

    let mut parent_ca_id = None;
    if kind == Some(ParentKind::Local) {
        let h = cd
            .parent_handle
            .as_deref()
            .ok_or_else(|| Error::BadRequest("local parent requires parent_handle".into()))?;
        let p = state
            .storage
            .get_ca_by_handle(h)?
            .ok_or_else(|| Error::BadRequest(format!("parent CA {h:?} not found")))?;
        parent_ca_id = Some(p.id);
    }

    let new = NewCa {
        handle: cd.handle.clone(),
        name: cd.name.clone().unwrap_or_else(|| cd.handle.clone()),
        repo_rsync_base: None,
        repo_https_base: None,
        parent_kind: kind,
        parent_ca_id,
    };
    let ca = ca::create_ca(state, &new)?;
    state.audit(Some(ca.id), user, "gitops.ca.create", &cd.handle);

    if kind == Some(ParentKind::SelfSigned) {
        let res = cd.resources.clone().unwrap_or_default();
        if res.is_empty() {
            return Err(Error::BadRequest(
                "self_signed CA in config requires resources".into(),
            ));
        }
        crate::model::validate_resources(&res).map_err(Error::BadRequest)?;
        let ca = ca::bootstrap_self_signed(state, ca.id, &res)?;
        return Ok(ca);
    }
    Ok(ca)
}
