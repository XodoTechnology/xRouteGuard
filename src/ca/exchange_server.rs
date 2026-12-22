//! Parent-side CA exchange: RFC 8183 `child_request` handling and the
//! RFC 6492 provisioning *server* endpoint.
//!
//! Flow:
//! 1. A remote child posts its RFC 8183 `child_request` XML to
//!    [`handle_child_request`]; we validate its identity certificate and
//!    reply with a `parent_response` containing our IdCert and the URL of
//!    our provisioning service.
//! 2. The child then either sends its CSR out-of-band (manual issuance via
//!    [`issue_request_cert`]) or speaks RFC 6492 CMS directly to
//!    [`handle_provisioning`] (`list` / `issue` / `revoke`).
//! 3. Issued child certificates are stored on the exchange request and
//!    published by the normal republish path under `child-*.cer`.

use crate::app::AppState;
use crate::ca::cert::{self, RepoUris};
use crate::ca::exchange;
use crate::ca::resources as res;
use crate::ca::valid_handle;
use crate::error::{Error, Result};
use crate::model::*;
use base64::Engine;
use rpki::ca::csr::RpkiCaCsr;
use rpki::ca::idcert::IdCert;
use rpki::ca::idexchange::{ChildRequest, ParentHandle, ParentResponse, ServiceUri};
use rpki::ca::provisioning::{
    IssuanceResponse, IssuedCert, Message, NotPerformedResponse, Payload, ProvisioningCms,
    RequestResourceLimit, ResourceClassEntitlements, ResourceClassListResponse, ResourceClassName,
    RevocationRequest, RevocationResponse, SigningCert,
};
use rpki::repository::cert::Cert;
use rpki::repository::resources::ResourceSet;
use std::sync::Arc;

const CLASS_NAME: &str = "0";

/// Get (or lazily create) the RFC 6494 identity certificate DER for a CA.
///
/// The same IdCert is used whether the CA acts as a child (exchange client)
/// or as a parent (this module / provisioning server).
pub fn id_cert_der(state: &Arc<AppState>, ca_id: i64) -> Result<Vec<u8>> {
    let ca = state.ca_by_id(ca_id)?;
    let mut ex = exchange::load_exchange(state, ca_id)?;
    if let Some(der) = &ex.idcert_der {
        return Ok(der.clone());
    }
    let id_key_id = ca
        .id_key_id
        .ok_or_else(|| Error::Conflict("CA has no identity key".into()))?;
    let id_cert = IdCert::new_ta(
        rpki::repository::x509::Validity::new(
            rpki::repository::x509::Time::now() - chrono::TimeDelta::try_days(1).unwrap(),
            rpki::repository::x509::Time::now()
                + chrono::TimeDelta::try_days(state.config.ta_cert_days as i64).unwrap(),
        ),
        &id_key_id,
        state.signer.as_ref(),
    )
    .map_err(|e| Error::crypto(format!("id cert creation failed: {e}")))?;
    let der = id_cert.to_captured().into_bytes().to_vec();
    ex.idcert_der = Some(der.clone());
    exchange::save_exchange(state, ca_id, &ex)?;
    Ok(der)
}

/// Public provisioning service URI for a parent CA, e.g.
/// `https://host/api/v1/provisioning/<handle>`.
pub fn service_uri(state: &Arc<AppState>, ca: &Ca) -> Result<ServiceUri> {
    let origin = origin_of(&state.config.repo_https_base);
    let uri = format!("{origin}/api/v1/provisioning/{}", ca.handle);
    uri.parse::<ServiceUri>()
        .map_err(|e| Error::crypto(format!("bad service URI {uri}: {e}")))
}

/// Extract `scheme://authority` from a base URI.
fn origin_of(base: &str) -> String {
    let no_scheme = base.split("://").nth(1).unwrap_or(base);
    let authority = no_scheme.split('/').next().unwrap_or(no_scheme);
    let scheme = base.split("://").next().unwrap_or("https");
    format!("{scheme}://{authority}")
}

/// Handle an incoming RFC 8183 `child_request` XML. Stores the request and
/// the generated `parent_response`, returning the request row.
pub fn handle_child_request(
    state: &Arc<AppState>,
    parent_ca_id: i64,
    xml: &str,
    user: &str,
) -> Result<crate::storage::ExchangeRequest> {
    let parent = state.ca_by_id(parent_ca_id)?;
    if parent.status != CaStatus::Active {
        return Err(Error::Conflict("parent CA is not active".into()));
    }

    let req = ChildRequest::parse(xml.as_bytes())
        .map_err(|e| Error::BadRequest(format!("invalid child_request XML: {e}")))?;
    let child_idcert = req
        .validate()
        .map_err(|e| Error::BadRequest(format!("child id cert invalid: {e}")))?;
    let child_handle = req.child_handle().name().to_string();
    if !valid_handle(&child_handle) {
        return Err(Error::BadRequest("invalid child handle".into()));
    }
    let child_idcert_der = child_idcert.to_captured().into_bytes().to_vec();

    // One live request per (parent, child handle).
    if state
        .storage
        .find_exchange_request(parent_ca_id, &child_handle, None)?
        .map(|r| r.status != "rejected")
        .unwrap_or(false)
    {
        return Err(Error::Conflict(format!(
            "a request from {child_handle:?} already exists"
        )));
    }

    let id =
        state
            .storage
            .insert_exchange_request(parent_ca_id, &child_handle, &child_idcert_der)?;

    let parent_idcert_der = id_cert_der(state, parent_ca_id)?;
    let resp = ParentResponse::new(
        rpki::ca::publication::Base64::from_content(&parent_idcert_der),
        ParentHandle::new(Arc::from(parent.handle.as_str())),
        req.child_handle().clone(),
        service_uri(state, &parent)?,
        Some(id.to_string()),
    );
    let xml_out = resp.to_xml_string();

    // Persist the response so the admin can re-download it later.
    if let Some(mut row) = state.storage.get_exchange_request(id)? {
        row.parent_response_xml = Some(xml_out.clone().into_bytes());
        state.storage.update_exchange_request(&row)?;
    }

    state.audit(
        Some(parent_ca_id),
        user,
        "exchange.child_request",
        &format!("request #{} from {child_handle}", id),
    );
    state.notify(
        "exchange.child_request",
        Some(parent_ca_id),
        serde_json::json!({"request_id": id, "child": child_handle}),
    );
    state
        .storage
        .get_exchange_request(id)?
        .ok_or_else(|| Error::NotFound(format!("request {id} vanished")))
}

// ================= delegation portal =================

/// Setting key holding a CA's delegation token.
fn delegate_key(ca_id: i64) -> String {
    format!("delegate_token:{ca_id}")
}

/// The CA's delegation token, if one has been generated.
pub fn delegation_token(state: &Arc<AppState>, ca_id: i64) -> Option<String> {
    state
        .storage
        .get_setting(&delegate_key(ca_id))
        .ok()
        .flatten()
}

/// Generate (or rotate) a delegation token for a CA.
pub fn set_delegation_token(state: &Arc<AppState>, ca_id: i64) -> Result<String> {
    let tok = crate::api::auth::new_token("xrd");
    state.storage.set_setting(&delegate_key(ca_id), &tok)?;
    Ok(tok)
}

/// Revoke a CA's delegation token.
pub fn clear_delegation_token(state: &Arc<AppState>, ca_id: i64) -> Result<()> {
    state.storage.set_setting(&delegate_key(ca_id), "")?;
    Ok(())
}

/// Validate a delegation `(handle, key)` pair → the parent CA. Returns
/// None for unknown handle, missing token, or wrong key — callers should
/// answer 404 without revealing which part failed.
pub fn delegation_parent(
    state: &Arc<AppState>,
    handle: &str,
    key: &str,
) -> Option<crate::model::Ca> {
    let ca = state.storage.get_ca_by_handle(handle).ok()??;
    if ca.status != CaStatus::Active {
        return None;
    }
    let want = delegation_token(state, ca.id)?;
    if want.is_empty() || want != key {
        return None;
    }
    Some(ca)
}

/// List exchange requests for a parent CA.
pub fn list_requests(
    state: &Arc<AppState>,
    parent_ca_id: i64,
    status: Option<&str>,
) -> Result<Vec<crate::storage::ExchangeRequest>> {
    state.storage.list_exchange_requests(parent_ca_id, status)
}

/// Reject a pending exchange request.
pub fn reject_request(
    state: &Arc<AppState>,
    request_id: i64,
    user: &str,
) -> Result<crate::storage::ExchangeRequest> {
    let mut req = state
        .storage
        .get_exchange_request(request_id)?
        .ok_or_else(|| Error::NotFound(format!("request {request_id} not found")))?;
    if req.status == "issued" {
        return Err(Error::Conflict("cannot reject an issued request".into()));
    }
    req.status = "rejected".into();
    state.storage.update_exchange_request(&req)?;
    state.audit(
        Some(req.parent_ca_id),
        user,
        "exchange.reject",
        &format!("request #{} from {}", req.id, req.child_handle),
    );
    Ok(req)
}

/// Issue a child certificate from a CSR (manual RFC 8183 completion).
/// `resources` is the allocation granted to the child; it must be covered
/// by the parent's certificate. Returns the certificate DER.
pub fn issue_request_cert(
    state: &Arc<AppState>,
    request_id: i64,
    csr_der: &[u8],
    resources: &Resources,
    user: &str,
) -> Result<Vec<u8>> {
    let mut req = state
        .storage
        .get_exchange_request(request_id)?
        .ok_or_else(|| Error::NotFound(format!("request {request_id} not found")))?;
    if req.status == "rejected" || req.status == "revoked" {
        return Err(Error::Conflict(format!("request is {}", req.status)));
    }
    if req.cert_der.is_some() {
        return Err(Error::Conflict(
            "request already has an issued certificate".into(),
        ));
    }
    let parent = state.ca_by_id(req.parent_ca_id)?;
    if parent.status != CaStatus::Active || parent.cert_der.is_none() {
        return Err(Error::Conflict("parent CA is not active".into()));
    }
    let parent_cert = cert::parse_cert(parent.cert_der.as_ref().unwrap())?;
    res::check_resources_covered(&parent_cert, resources)?;
    crate::ca::check_allocation_available(state, parent.id, resources, None, Some(request_id))?;

    let csr: RpkiCaCsr =
        RpkiCaCsr::decode(csr_der).map_err(|e| Error::BadRequest(format!("bad CSR: {e}")))?;
    let der = issue_cert_for_csr(state, &parent, &parent_cert, &csr, resources)?;

    let cert = cert::parse_cert(&der)?;
    req.csr_b64 = Some(base64::engine::general_purpose::STANDARD.encode(csr_der));
    req.cert_der = Some(der.clone());
    req.cert_serial = Some(cert::cert_serial_hex(&cert));
    req.requested_resources = Some(serde_json::to_string(resources)?);
    req.status = "issued".into();
    state.storage.update_exchange_request(&req)?;

    state.mark_dirty(parent.id);
    state.audit(
        Some(parent.id),
        user,
        "exchange.issue",
        &format!("issued cert to {} (request #{})", req.child_handle, req.id),
    );
    state.notify(
        "exchange.issued",
        Some(parent.id),
        serde_json::json!({"request_id": req.id, "child": req.child_handle}),
    );
    Ok(der)
}

/// Filename used when publishing an externally-issued child certificate.
/// The `xchild-` prefix and request id keep it distinct from local
/// children (`child-<handle>.cer`).
pub fn child_cert_filename(req: &crate::storage::ExchangeRequest) -> String {
    format!(
        "xchild-{}-{}.cer",
        sanitize_handle(&req.child_handle),
        req.id
    )
}

fn sanitize_handle(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect()
}

/// Sign a child certificate for a CSR under `parent`, allocating `resources`.
fn issue_cert_for_csr(
    state: &Arc<AppState>,
    parent: &Ca,
    parent_cert: &Cert,
    csr: &RpkiCaCsr,
    resources: &Resources,
) -> Result<Vec<u8>> {
    let child_pubkey = csr.public_key().clone();
    let issuer_name = cert::cert_subject_name(parent_cert);
    let parent_key_id = parent
        .key_id
        .ok_or_else(|| Error::Conflict("parent has no key".into()))?;
    let parent_uris = cert::uris_for_ca(&state.config, parent);
    let child_uris = uris_from_csr(csr, parent);
    let child_cert = cert::issue_child_cert(
        state.signer.as_ref(),
        &parent_key_id,
        &issuer_name,
        &child_pubkey,
        resources,
        cert::validity_days(state.config.ta_cert_days),
        &child_uris,
        &parent_uris,
    )?;
    Ok(cert::cert_to_der(&child_cert))
}

/// Derive repository URIs for an issued child from its CSR's SIA attributes.
fn uris_from_csr(csr: &RpkiCaCsr, parent: &Ca) -> RepoUris {
    let rsync_base = csr
        .ca_repository()
        .map(|u| u.to_string())
        .or_else(|| {
            csr.rpki_manifest().map(|m| {
                // manifest URI is <base>/manifest.xml — strip the filename.
                m.to_string().trim_end_matches("/manifest.xml").to_string()
            })
        })
        .unwrap_or_else(|| parent.repo_rsync_base.clone());
    let notify_uri = csr
        .rpki_notify()
        .map(|u| u.to_string())
        .unwrap_or_else(|| parent.notify_uri.clone().unwrap_or_default());
    // https_base is unused for certificate fields; derive best-effort.
    let https_base = rsync_base
        .replacen("rsync://", "https://", 1)
        .replace(":873/", "/");
    RepoUris {
        rsync_base,
        https_base,
        notify_uri,
    }
}

// ================= RFC 6492 provisioning server =================

/// Handle a raw RFC 6492 CMS provisioning request for `parent_handle`.
/// Returns the CMS response bytes to send back.
pub async fn handle_provisioning(
    state: &Arc<AppState>,
    parent_handle: &str,
    body: &[u8],
) -> Result<Vec<u8>> {
    let parent = state.ca_by_handle(parent_handle)?;
    if parent.status != CaStatus::Active {
        return Err(Error::Conflict("parent CA is not active".into()));
    }

    let cms = ProvisioningCms::decode(body)
        .map_err(|e| Error::BadRequest(format!("bad provisioning CMS: {e}")))?;

    // Identify the child by sender handle and validate the CMS signature
    // against its stored identity certificate.
    let sender_name = cms.message().sender().name().to_string();
    let req_row = state
        .storage
        .find_exchange_request(parent.id, &sender_name, None)?
        .filter(|r| r.status != "rejected")
        .ok_or_else(|| Error::Unauthorized(format!("no exchange request for {sender_name:?}")))?;
    let child_idcert = IdCert::decode(req_row.child_idcert_der.as_slice())
        .map_err(|e| Error::crypto(format!("child id cert decode failed: {e}")))?;
    cms.validate(child_idcert.public_key())
        .map_err(|e| Error::Crypto(format!("provisioning CMS validation failed: {e}")))?;

    let msg = cms.into_message();
    let parent_sender = rpki::ca::idexchange::SenderHandle::new(Arc::from(parent.handle.as_str()));
    let child_recipient =
        rpki::ca::idexchange::RecipientHandle::new(Arc::from(sender_name.as_str()));

    let response = match msg.into_payload() {
        Payload::List => {
            let classes = provisioning_list_response(state, &parent)?;
            Message::list_response(parent_sender, child_recipient, classes)
        }
        Payload::Issue(issue_req) => {
            match provisioning_issue(state, &parent, &req_row, issue_req) {
                Ok(resp) => Message::issue_response(parent_sender, child_recipient, resp),
                Err(e) => not_performed(parent_sender.clone(), child_recipient.clone(), &e)?,
            }
        }
        Payload::Revoke(rev_req) => {
            provisioning_revoke(state, &parent, &req_row, &rev_req)?;
            let rresp = RevocationResponse::from(&rev_req);
            Message::revoke_response(parent_sender, child_recipient, rresp)
        }
        Payload::ListResponse(_)
        | Payload::IssueResponse(_)
        | Payload::RevokeResponse(_)
        | Payload::ErrorResponse(_) => {
            return Err(Error::BadRequest(
                "unexpected provisioning message type".into(),
            ));
        }
    };

    let id_key = parent
        .id_key_id
        .ok_or_else(|| Error::Conflict("parent has no identity key".into()))?;
    let out = ProvisioningCms::create(response, &id_key, state.signer.as_ref())
        .map_err(|e| Error::crypto(format!("provisioning response signing failed: {e}")))?;
    Ok(out.to_bytes().to_vec())
}

/// Build the `list` response: a single resource class "0" containing the
/// parent's allocatable resources and this child's issued certs.
fn provisioning_list_response(
    state: &Arc<AppState>,
    parent: &Ca,
) -> Result<ResourceClassListResponse> {
    let parent_cert = cert::parse_cert(
        parent
            .cert_der
            .as_ref()
            .ok_or_else(|| Error::Conflict("parent has no certificate".into()))?,
    )?;
    let parent_set = cert_resource_set(&parent_cert)?;

    // Issued certs for every known child of this parent.
    let requests = state.storage.list_issued_child_certs(parent.id)?;
    let parent_uris = cert::uris_for_ca(&state.config, parent);
    let signing_cert = SigningCert::new(
        parent_uris
            .rsync("ca.cer")
            .map_err(|e| Error::crypto(e.to_string()))?,
        parent_cert.clone(),
    );

    // Group issued certs per child handle into one entitlement class each.
    // RFC 6492 allows multiple classes; we use class "0" for the parent's
    // full allocation and include all issued certs there.
    let mut issued = Vec::new();
    for r in &requests {
        let Some(cder) = &r.cert_der else { continue };
        let Ok(ccert) = cert::parse_cert(cder) else {
            continue;
        };
        let fname = child_cert_filename(r);
        let cert_url = parent_uris
            .rsync(&fname)
            .map_err(|e| Error::crypto(e.to_string()))?;
        let limit = r
            .requested_resources
            .as_deref()
            .and_then(|s| serde_json::from_str::<Resources>(s).ok())
            .map(|res| {
                let mut l = RequestResourceLimit::new();
                let _ = exchange::apply_requested_to_limit(&mut l, &res);
                l
            })
            .unwrap_or_default();
        issued.push(IssuedCert::new(cert_url, limit, ccert));
    }

    let ent = ResourceClassEntitlements::new(
        ResourceClassName::from(CLASS_NAME.to_string()),
        parent_set,
        parent_cert.validity().not_after(),
        issued,
        signing_cert,
    );
    Ok(ResourceClassListResponse::new(vec![ent]))
}

/// Handle an RFC 6492 `issue` request: validate the CSR + resource limit,
/// sign a child certificate, and return the `IssuanceResponse`.
fn provisioning_issue(
    state: &Arc<AppState>,
    parent: &Ca,
    req_row: &crate::storage::ExchangeRequest,
    issue_req: rpki::ca::provisioning::IssuanceRequest,
) -> Result<IssuanceResponse> {
    if issue_req.class_name().as_ref() != CLASS_NAME {
        return Err(Error::Provisioning(1201));
    }
    if let Some(existing_der) = &req_row.cert_der {
        // Key reuse / already-issued check: a second issue for the same
        // child is only allowed with a *different* key.
        let csr = issue_req.csr();
        let existing = cert::parse_cert(existing_der)?;
        if existing.subject_public_key_info() == csr.public_key() {
            return Err(Error::Provisioning(1204));
        }
    }

    let parent_cert = cert::parse_cert(
        parent
            .cert_der
            .as_ref()
            .ok_or_else(|| Error::Conflict("parent has no certificate".into()))?,
    )?;
    let parent_set = cert_resource_set(&parent_cert)?;
    let granted = issue_req
        .limit()
        .apply_to(&parent_set)
        .map_err(|_| Error::Provisioning(1201))?;
    if granted.is_empty() {
        return Err(Error::Provisioning(1202));
    }
    let granted_res = res::resource_set_to_resources(&granted);
    crate::ca::check_allocation_available(state, parent.id, &granted_res, None, Some(req_row.id))?;

    let der = issue_cert_for_csr(state, parent, &parent_cert, issue_req.csr(), &granted_res)?;
    let child_cert = cert::parse_cert(&der)?;

    // Persist issuance on the request row.
    let mut row = req_row.clone();
    row.cert_der = Some(der);
    row.cert_serial = Some(cert::cert_serial_hex(&child_cert));
    row.requested_resources = Some(serde_json::to_string(&granted_res)?);
    row.status = "issued".into();
    state.storage.update_exchange_request(&row)?;
    state.mark_dirty(parent.id);
    state.audit(
        Some(parent.id),
        "provisioning",
        "exchange.issue",
        &format!("provisioned cert to {}", row.child_handle),
    );

    let parent_uris = cert::uris_for_ca(&state.config, parent);
    let fname = child_cert_filename(&row);
    let cert_url = parent_uris
        .rsync(&fname)
        .map_err(|e| Error::crypto(e.to_string()))?;
    let issued = IssuedCert::new(cert_url, issue_req.limit().clone(), child_cert.clone());
    let signing_cert = SigningCert::new(
        parent_uris
            .rsync("ca.cer")
            .map_err(|e| Error::crypto(e.to_string()))?,
        parent_cert,
    );
    Ok(IssuanceResponse::new(
        issue_req.class_name().clone(),
        granted,
        child_cert.validity().not_after(),
        issued,
        signing_cert,
    ))
}

/// Handle an RFC 6492 `revoke` request.
fn provisioning_revoke(
    state: &Arc<AppState>,
    parent: &Ca,
    req_row: &crate::storage::ExchangeRequest,
    rev_req: &RevocationRequest,
) -> Result<()> {
    let (_class, key) = rev_req.clone().unpack();
    let Some(cder) = &req_row.cert_der else {
        return Err(Error::Provisioning(1302));
    };
    let cert = cert::parse_cert(cder)?;
    let skid = cert.subject_key_identifier();
    if skid.as_slice() != key.as_slice() {
        return Err(Error::Provisioning(1302));
    }
    if let Some(serial) = &req_row.cert_serial {
        state
            .storage
            .add_revoked(parent.id, serial, "provisioning revoke")?;
    }
    let mut row = req_row.clone();
    row.status = "revoked".into();
    state.storage.update_exchange_request(&row)?;
    state.mark_dirty(parent.id);
    state.audit(
        Some(parent.id),
        "provisioning",
        "exchange.revoke",
        &format!("revoked cert for {}", row.child_handle),
    );
    Ok(())
}

/// Parent certificate resources as an rpki [`ResourceSet`].
fn cert_resource_set(cert: &Cert) -> Result<ResourceSet> {
    let r = res::cert_resources(cert);
    res::resources_to_set(&r)
}

fn not_performed(
    sender: rpki::ca::idexchange::SenderHandle,
    recipient: rpki::ca::idexchange::RecipientHandle,
    err: &Error,
) -> Result<Message> {
    // Map our error to the closest RFC 6492 status; default 2001.
    let npr = match err {
        Error::Provisioning(code) => match code {
            1201 => NotPerformedResponse::err_1201(),
            1202 => NotPerformedResponse::err_1202(),
            1203 => NotPerformedResponse::err_1203(),
            1204 => NotPerformedResponse::err_1204(),
            1301 => NotPerformedResponse::err_1301(),
            1302 => NotPerformedResponse::err_1302(),
            _ => NotPerformedResponse::err_2001(),
        },
        Error::Conflict(_) => NotPerformedResponse::err_1201(),
        Error::BadRequest(_) => NotPerformedResponse::err_1203(),
        Error::NotFound(_) => NotPerformedResponse::err_1302(),
        _ => NotPerformedResponse::err_2001(),
    };
    Message::not_performed_response(sender, recipient, npr)
        .map_err(|e| Error::crypto(format!("not_performed encode: {e}")))
}
