//! Parent/child CA exchange: RFC 8183 out-of-band handshake and RFC 6492
//! provisioning protocol client.
//!
//! Flow (manual / provisioning):
//! 1. [`initiate_exchange`] — create our IdCert, emit a `child_request` XML
//!    (or prepare a provisioning session).
//! 2. Parent replies with a `parent_response` XML (manual) or we talk CMS
//!    directly to the provisioning service URI.
//! 3. [`import_parent_response`] stores parent identity; a CSR is generated.
//! 4. The parent signs the CSR; the resulting certificate is imported via
//!    [`import_cert`], activating the CA.

use crate::app::AppState;
use crate::ca::cert::{self, RepoUris};
use crate::ca::resources as res;
use crate::error::{Error, Result};
use crate::model::*;
use rpki::ca::csr::{self, RpkiCaCsr};
use rpki::ca::idcert::IdCert;
use rpki::ca::idexchange::{
    ChildHandle, ChildRequest, ParentResponse, RecipientHandle, SenderHandle,
};
use rpki::ca::provisioning::{
    IssuanceRequest, IssuanceResponse, Message, Payload, ProvisioningCms, RequestResourceLimit,
    ResourceClassName, RevocationRequest,
};
use rpki::ca::publication::Base64;
use rpki::repository::resources::{Ipv4Blocks, Ipv6Blocks};
use rpki::repository::x509::Validity;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// Snapshot of the parent a CA is moving away from (re-parenting).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PrevParent {
    pub kind: String,
    #[serde(default)]
    pub parent_ca_id: Option<i64>,
    #[serde(default)]
    pub service_uri: Option<String>,
    #[serde(default)]
    pub parent_handle: Option<String>,
    #[serde(default)]
    pub cert_serial: Option<String>,
    pub at: i64,
}

/// Misc JSON state kept inside `exchange_state.state_json`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ExchangeMeta {
    /// base64 DER of the CSR awaiting a parent signature.
    #[serde(default)]
    pub csr_b64: Option<String>,
    /// Parent handle reported in the parent response.
    #[serde(default)]
    pub parent_handle: Option<String>,
    /// Last error message for UI display.
    #[serde(default)]
    pub last_error: Option<String>,
    /// Previous parent recorded by a re-parent operation.
    #[serde(default)]
    pub prev_parent: Option<PrevParent>,
}

/// Load the exchange row for a CA (or an empty default).
pub(crate) fn load_exchange(
    state: &Arc<AppState>,
    ca_id: i64,
) -> Result<crate::storage::ExchangeState> {
    Ok(state
        .storage
        .get_exchange(ca_id)?
        .unwrap_or(crate::storage::ExchangeState {
            state_json: "{}".into(),
            idcert_der: None,
            child_request_xml: None,
            parent_response_xml: None,
            service_uri: None,
            parent_idcert_der: None,
        }))
}

pub(crate) fn save_exchange(
    state: &Arc<AppState>,
    ca_id: i64,
    ex: &crate::storage::ExchangeState,
) -> Result<()> {
    state.storage.put_exchange(ca_id, ex)
}

pub(crate) fn meta(ex: &crate::storage::ExchangeState) -> ExchangeMeta {
    serde_json::from_str(&ex.state_json).unwrap_or_default()
}

pub(crate) fn set_meta(ex: &mut crate::storage::ExchangeState, m: &ExchangeMeta) -> Result<()> {
    ex.state_json = serde_json::to_string(m)?;
    Ok(())
}

/// Begin an exchange: create the identity cert and child request.
///
/// For `ParentKind::Provisioning`, `service_uri` must be present in the
/// exchange row already (set via [`set_service_uri`]).
pub fn initiate_exchange(state: &Arc<AppState>, ca: &mut Ca) -> Result<()> {
    let kind = ca
        .parent_kind
        .ok_or_else(|| Error::BadRequest("CA has no parent_kind".into()))?;
    if kind == ParentKind::SelfSigned || kind == ParentKind::Local {
        return Err(Error::BadRequest(format!(
            "exchange not applicable for {:?} parent",
            kind
        )));
    }

    // IdCert: self-signed identity certificate under the CA's identity key.
    let id_key_id = ca
        .id_key_id
        .ok_or_else(|| Error::Conflict("CA has no identity key".into()))?;
    let id_cert = IdCert::new_ta(
        Validity::new(
            rpki::repository::x509::Time::now() - chrono::TimeDelta::try_days(1).unwrap(),
            rpki::repository::x509::Time::now() + chrono::TimeDelta::try_days(3650).unwrap(),
        ),
        &id_key_id,
        state.signer.as_ref(),
    )
    .map_err(|e| Error::crypto(format!("id cert creation failed: {e}")))?;
    let idcert_der = id_cert.to_captured().into_bytes().to_vec();

    // RFC 8183 child request.
    let child_handle = ChildHandle::new(Arc::from(ca.handle.as_str()));
    let request = ChildRequest::new(Base64::from_content(&idcert_der), child_handle);
    let request_xml = request.to_xml_string();

    let mut ex = load_exchange(state, ca.id)?;
    ex.idcert_der = Some(idcert_der);
    ex.child_request_xml = Some(request_xml.into_bytes());
    ex.parent_response_xml = None;
    ex.parent_idcert_der = None;
    let mut m = meta(&ex);
    m.csr_b64 = None;
    m.parent_handle = None;
    m.last_error = None;
    set_meta(&mut ex, &m)?;
    save_exchange(state, ca.id, &ex)?;

    ca.status = CaStatus::PendingParent;
    ca.updated_at = now();
    Ok(())
}

/// Set the provisioning service URI (RFC 6492 endpoint).
pub fn set_service_uri(state: &Arc<AppState>, ca_id: i64, uri: &str) -> Result<()> {
    let mut ex = load_exchange(state, ca_id)?;
    ex.service_uri = Some(uri.to_string());
    save_exchange(state, ca_id, &ex)
}

/// Exchange info for API/UI.
pub fn exchange_info(state: &Arc<AppState>, ca_id: i64) -> Result<serde_json::Value> {
    let ex = load_exchange(state, ca_id)?;
    let m = meta(&ex);
    let prev = m.prev_parent.as_ref().map(|p| {
        let at = time::OffsetDateTime::from_unix_timestamp(p.at)
            .ok()
            .and_then(|t| {
                t.format(&time::format_description::well_known::Rfc3339)
                    .ok()
            })
            .unwrap_or_else(|| p.at.to_string());
        format!(
            "{} (kind {}, at {})",
            p.parent_handle
                .clone()
                .or_else(|| p.parent_ca_id.map(|i| format!("ca#{i}")))
                .unwrap_or_else(|| "unknown".into()),
            p.kind,
            at
        )
    });
    Ok(serde_json::json!({
        "has_id_cert": ex.idcert_der.is_some(),
        "child_request_xml": ex.child_request_xml
            .as_deref().map(String::from_utf8_lossy).map(|s| s.into_owned()),
        "has_parent_response": ex.parent_response_xml.is_some(),
        "service_uri": ex.service_uri,
        "has_parent_id_cert": ex.parent_idcert_der.is_some(),
        "parent_handle": m.parent_handle,
        "csr_ready": m.csr_b64.is_some(),
        "last_error": m.last_error,
        "prev_parent": prev,
    }))
}

/// Download the RFC 8183 child request XML.
pub fn child_request_xml(state: &Arc<AppState>, ca_id: i64) -> Result<String> {
    let ex = load_exchange(state, ca_id)?;
    let bytes = ex
        .child_request_xml
        .ok_or_else(|| Error::NotFound("no child request; run exchange first".into()))?;
    String::from_utf8(bytes).map_err(|e| Error::crypto(format!("child request not utf8: {e}")))
}

/// Download the CSR (DER, base64-encoded PEM-less) for manual flows.
pub fn csr_der(state: &Arc<AppState>, ca_id: i64) -> Result<Vec<u8>> {
    ensure_csr(state, ca_id)
}

/// Return the CSR for this CA, generating and storing it on first use.
///
/// Unlike the RFC 8183 flow (which builds the CSR only after a
/// `parent_response`), out-of-band parents — e.g. RIRs like ARIN/RIPE that
/// simply sign a submitted CSR — need the CSR before any response exists.
pub fn ensure_csr(state: &Arc<AppState>, ca_id: i64) -> Result<Vec<u8>> {
    let ca = state.ca_by_id(ca_id)?;
    let mut ex = load_exchange(state, ca_id)?;
    let mut m = meta(&ex);
    if let Some(b64) = &m.csr_b64 {
        return base64::Engine::decode(&base64::engine::general_purpose::STANDARD, b64)
            .map_err(|e| Error::crypto(format!("bad stored CSR: {e}")));
    }
    let csr = build_csr(state, &ca)?;
    use base64::Engine;
    m.csr_b64 = Some(base64::engine::general_purpose::STANDARD.encode(&csr));
    set_meta(&mut ex, &m)?;
    save_exchange(state, ca_id, &ex)?;
    Ok(csr)
}

/// Import a parent response XML (RFC 8183 §5.2.3 / §5.2.4).
pub fn import_parent_response(
    state: &Arc<AppState>,
    ca_id: i64,
    xml: &str,
    user: &str,
) -> Result<Ca> {
    let mut ca = state.ca_by_id(ca_id)?;
    let resp = ParentResponse::parse(xml.as_bytes())
        .map_err(|e| Error::BadRequest(format!("invalid parent_response XML: {e}")))?;

    // Validate the parent's identity certificate.
    let id_cert = resp
        .validate()
        .map_err(|e| Error::BadRequest(format!("parent id cert invalid: {e}")))?;
    let parent_idcert_der = id_cert.to_captured().into_bytes().to_vec();

    let mut ex = load_exchange(state, ca_id)?;
    ex.parent_response_xml = Some(xml.as_bytes().to_vec());
    ex.parent_idcert_der = Some(parent_idcert_der);
    let mut m = meta(&ex);
    m.parent_handle = Some(resp.parent_handle().name().to_string());
    m.last_error = None;
    set_meta(&mut ex, &m)?;
    save_exchange(state, ca_id, &ex)?;

    // Generate our CSR now that we know the parent.
    let csr = build_csr(state, &ca)?;
    use base64::Engine;
    m.csr_b64 = Some(base64::engine::general_purpose::STANDARD.encode(&csr));
    set_meta(&mut ex, &m)?;
    save_exchange(state, ca_id, &ex)?;

    ca.status = CaStatus::PendingParent;
    ca.updated_at = now();
    state.storage.update_ca(&ca)?;
    state.audit(
        Some(ca_id),
        user,
        "exchange.parent_response",
        "imported parent response",
    );
    Ok(ca)
}

/// Build the RFC 6492 CSR for this CA.
fn build_csr(state: &Arc<AppState>, ca: &Ca) -> Result<Vec<u8>> {
    let key_id = ca
        .key_id
        .ok_or_else(|| Error::Conflict("CA has no signing key".into()))?;
    let uris = RepoUris {
        rsync_base: ca.repo_rsync_base.clone(),
        https_base: ca.repo_https_base.clone(),
        notify_uri: ca.notify_uri.clone().unwrap_or_default(),
    };
    let captured = <csr::Csr<(), ()>>::construct_rpki_ca(
        state.signer.as_ref(),
        &key_id,
        &uris.rsync("")?,
        &uris.rsync("manifest.xml")?,
        Some(&uris.notify()?),
    )
    .map_err(|e| Error::crypto(format!("CSR construction failed: {e}")))?;
    Ok(captured.into_bytes().to_vec())
}

/// Import a signed CA certificate (DER) — completes manual exchange.
pub fn import_cert(state: &Arc<AppState>, ca_id: i64, cert_der: Vec<u8>, user: &str) -> Result<Ca> {
    let mut ca = state.ca_by_id(ca_id)?;
    let cert = cert::parse_cert(&cert_der)?;
    // The imported object must be a CA certificate, currently valid.
    if !cert.is_ca() {
        return Err(Error::BadRequest(
            "certificate is not a CA certificate".into(),
        ));
    }
    let now_ts = crate::model::now();
    let not_before: chrono::DateTime<chrono::Utc> = cert.validity().not_before().into();
    if not_before.timestamp() > now_ts {
        return Err(Error::BadRequest("certificate is not yet valid".into()));
    }
    let not_after: chrono::DateTime<chrono::Utc> = cert.validity().not_after().into();
    if not_after.timestamp() < now_ts {
        return Err(Error::BadRequest("certificate is already expired".into()));
    }
    // Sanity: the cert's public key must match our CA key.
    let our_pub = state.signer.public_key(
        ca.key_id
            .ok_or_else(|| Error::Conflict("CA has no key".into()))?,
    )?;
    if cert.subject_public_key_info() != &our_pub {
        return Err(Error::BadRequest(
            "certificate public key does not match this CA's key".into(),
        ));
    }
    let resources = res::cert_resources(&cert);
    ca.cert_der = Some(cert_der);
    ca.resources = Some(resources);
    ca.status = CaStatus::Active;
    ca.updated_at = now();
    state.storage.update_ca(&ca)?;
    state.mark_dirty(ca_id);
    state.audit(
        Some(ca_id),
        user,
        "exchange.import_cert",
        "CA certificate imported",
    );
    state.notify(
        "ca.activated",
        Some(ca_id),
        serde_json::json!({
            "handle": ca.handle,
        }),
    );
    Ok(ca)
}

// ================= RFC 6492 provisioning client =================

/// Result summary of a provisioning list call.
#[derive(Clone, Debug, serde::Serialize)]
pub struct ProvisioningClass {
    pub name: String,
    pub asn: Vec<String>,
    pub ipv4: Vec<String>,
    pub ipv6: Vec<String>,
    pub issued_count: usize,
}

/// Send a `list` request to the provisioning service.
pub async fn provisioning_list(
    state: &Arc<AppState>,
    ca_id: i64,
) -> Result<Vec<ProvisioningClass>> {
    let ca = state.ca_by_id(ca_id)?;
    let (service_uri, parent_pub) = provisioning_endpoint(state, &ca)?;

    let sender = SenderHandle::new(Arc::from(ca.handle.as_str()));
    let recipient = recipient_handle(state, ca_id, &ca)?;
    let msg = Message::list(sender, recipient);
    let cms = provisioning_cms(state, &ca, msg)?;

    let resp_bytes = post_cms(state, &service_uri, &cms.to_bytes()).await?;
    let resp = ProvisioningCms::decode(&resp_bytes)
        .map_err(|e| Error::crypto(format!("bad provisioning response: {e}")))?;
    resp.validate(&parent_pub)
        .map_err(|e| Error::crypto(format!("provisioning response validation failed: {e}")))?;

    match resp.into_message().into_payload() {
        Payload::ListResponse(list) => Ok(list
            .classes()
            .iter()
            .map(|c| {
                let rs = c.resource_set();
                ProvisioningClass {
                    name: c.class_name().to_string(),
                    asn: blocks_to_strings(rs.asn()),
                    ipv4: blocks_to_strings(rs.ipv4()),
                    ipv6: blocks_to_strings(rs.ipv6()),
                    issued_count: c.issued_certs().len(),
                }
            })
            .collect()),
        Payload::ErrorResponse(e) => Err(Error::Conflict(format!(
            "provisioning error {}: {}",
            e.status(),
            e.description()
                .map(String::as_str)
                .unwrap_or("no description")
        ))),
        _ => Err(Error::Crypto(
            "unexpected provisioning response type".into(),
        )),
    }
}

/// Send an `issue` request using our stored CSR.
pub async fn provisioning_issue(
    state: &Arc<AppState>,
    ca_id: i64,
    class_name: Option<String>,
    user: &str,
) -> Result<Ca> {
    let ca = state.ca_by_id(ca_id)?;
    let ex = load_exchange(state, ca_id)?;
    let m = meta(&ex);
    let csr_b64 = m.csr_b64.clone().ok_or_else(|| {
        Error::Conflict("no CSR; import a parent response or set service uri first".into())
    })?;
    use base64::Engine;
    let csr_der = base64::engine::general_purpose::STANDARD
        .decode(&csr_b64)
        .map_err(|e| Error::crypto(format!("bad CSR: {e}")))?;
    let csr: RpkiCaCsr = RpkiCaCsr::decode(csr_der.as_slice())
        .map_err(|e| Error::crypto(format!("CSR decode failed: {e}")))?;

    let mut limit = RequestResourceLimit::new();
    if let Some(req) = &ca.requested_resources {
        apply_requested_to_limit(&mut limit, req)?;
    }

    let (service_uri, parent_pub) = provisioning_endpoint(state, &ca)?;
    let sender = SenderHandle::new(Arc::from(ca.handle.as_str()));
    let recipient = recipient_handle(state, ca_id, &ca)?;
    let cname = ResourceClassName::from(class_name.unwrap_or_else(|| "0".into()));
    let req = IssuanceRequest::new(cname, limit, csr);
    let msg = Message::issue(sender, recipient, req);
    let cms = provisioning_cms(state, &ca, msg)?;

    let resp_bytes = post_cms(state, &service_uri, &cms.to_bytes()).await?;
    let resp = ProvisioningCms::decode(&resp_bytes)
        .map_err(|e| Error::crypto(format!("bad issue response: {e}")))?;
    resp.validate(&parent_pub)
        .map_err(|e| Error::crypto(format!("issue response validation failed: {e}")))?;

    match resp.into_message().into_payload() {
        Payload::IssueResponse(ir) => {
            let issued = IssuanceResponse::into_issued(ir);
            let cert = issued.cert().clone();
            let der = cert.to_captured().into_bytes().to_vec();
            drop(parent_pub);
            import_cert(state, ca_id, der, user)?;
            Ok(state.ca_by_id(ca_id)?)
        }
        Payload::ErrorResponse(e) => Err(Error::Conflict(format!(
            "provisioning issue failed {}: {}",
            e.status(),
            e.description()
                .map(String::as_str)
                .unwrap_or("no description")
        ))),
        _ => Err(Error::Crypto("unexpected issue response type".into())),
    }
}

/// Send a `revoke` request for our issued certificate.
pub async fn provisioning_revoke(
    state: &Arc<AppState>,
    ca_id: i64,
    class_name: Option<String>,
    user: &str,
) -> Result<Ca> {
    let ca = state.ca_by_id(ca_id)?;
    let (service_uri, parent_pub) = provisioning_endpoint(state, &ca)?;
    send_revoke(state, &ca, &service_uri, &parent_pub, class_name, user).await?;
    state.ca_by_id(ca_id)
}

/// Revoke against an explicit provisioning endpoint — used by re-parenting
/// to retire the certificate at the *previous* parent before the exchange
/// state (service URI, parent IdCert) is overwritten.
pub async fn revoke_at_endpoint(
    state: &Arc<AppState>,
    ca: &Ca,
    service_uri: &str,
    parent_idcert_der: &[u8],
    class_name: Option<String>,
    user: &str,
) -> Result<()> {
    let idcert = IdCert::decode(parent_idcert_der)
        .map_err(|e| Error::crypto(format!("parent id cert decode failed: {e}")))?;
    send_revoke(
        state,
        ca,
        service_uri,
        &idcert.public_key().clone(),
        class_name,
        user,
    )
    .await
}

async fn send_revoke(
    state: &Arc<AppState>,
    ca: &Ca,
    service_uri: &str,
    parent_pub: &rpki::crypto::keys::PublicKey,
    class_name: Option<String>,
    user: &str,
) -> Result<()> {
    // The revocation key is the key identifier of our CA public key —
    // the same identifier the parent recorded when issuing our cert.
    let key_id = ca
        .key_id
        .ok_or_else(|| Error::Conflict("CA has no signing key".into()))?;
    let pubkey = state.signer.public_key(key_id)?;
    let key = pubkey.key_identifier();

    let sender = SenderHandle::new(Arc::from(ca.handle.as_str()));
    let recipient = recipient_handle(state, ca.id, ca)?;
    let cname = ResourceClassName::from(class_name.unwrap_or_else(|| "0".into()));
    let req = RevocationRequest::new(cname, key);
    let msg = Message::revoke(sender, recipient, req);
    let cms = provisioning_cms(state, ca, msg)?;

    let resp_bytes = post_cms(state, service_uri, &cms.to_bytes()).await?;
    let resp = ProvisioningCms::decode(&resp_bytes)
        .map_err(|e| Error::crypto(format!("bad revoke response: {e}")))?;
    resp.validate(parent_pub)
        .map_err(|e| Error::crypto(format!("revoke response validation failed: {e}")))?;

    match resp.into_message().into_payload() {
        Payload::RevokeResponse(_) => {
            state.audit(
                Some(ca.id),
                user,
                "exchange.revoke",
                "certificate revocation acknowledged by parent",
            );
            Ok(())
        }
        Payload::ErrorResponse(e) => Err(Error::Conflict(format!(
            "provisioning revoke failed {}: {}",
            e.status(),
            e.description()
                .map(String::as_str)
                .unwrap_or("no description")
        ))),
        _ => Err(Error::Crypto("unexpected revoke response type".into())),
    }
}

fn provisioning_cms(state: &Arc<AppState>, ca: &Ca, msg: Message) -> Result<ProvisioningCms> {
    let id_key = ca
        .id_key_id
        .ok_or_else(|| Error::Conflict("CA has no identity key".into()))?;
    ProvisioningCms::create(msg, &id_key, state.signer.as_ref())
        .map_err(|e| Error::crypto(format!("provisioning CMS signing failed: {e}")))
}

/// Resolve service URI + parent public key for CMS validation.
fn provisioning_endpoint(
    state: &Arc<AppState>,
    ca: &Ca,
) -> Result<(String, rpki::crypto::keys::PublicKey)> {
    let ex = load_exchange(state, ca.id)?;
    let service_uri = ex
        .service_uri
        .clone()
        .ok_or_else(|| Error::Conflict("no provisioning service URI configured".into()))?;
    let parent_der = ex.parent_idcert_der.clone().ok_or_else(|| {
        Error::Conflict("no parent identity certificate; complete RFC 8183 exchange first".into())
    })?;
    let idcert = IdCert::decode(parent_der.as_slice())
        .map_err(|e| Error::crypto(format!("parent id cert decode failed: {e}")))?;
    Ok((service_uri, idcert.public_key().clone()))
}

fn recipient_handle(state: &Arc<AppState>, ca_id: i64, _ca: &Ca) -> Result<RecipientHandle> {
    let ex = load_exchange(state, ca_id)?;
    let m = meta(&ex);
    let name = m
        .parent_handle
        .or_else(|| {
            ex.service_uri.as_deref().map(|u| {
                u.trim_start_matches("https://")
                    .trim_start_matches("http://")
                    .split('/')
                    .next()
                    .unwrap_or("parent")
                    .to_string()
            })
        })
        .unwrap_or_else(|| "parent".to_string());
    let _ = state;
    Ok(RecipientHandle::new(Arc::from(name.as_str())))
}

async fn post_cms(state: &Arc<AppState>, url: &str, body: &[u8]) -> Result<Vec<u8>> {
    // http_strict refuses redirects — a provisioning endpoint that 3xxs
    // elsewhere must not silently retarget signed CMS payloads.
    let resp = state
        .http_strict
        .post(url)
        .header("Content-Type", "application/cms")
        .body(body.to_vec())
        .send()
        .await?;
    if !resp.status().is_success() {
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        return Err(Error::Conflict(format!(
            "provisioning endpoint returned {status}: {}",
            &text[..text.len().min(500)]
        )));
    }
    // Bound the response: CMS payloads are certs/requests, never MBs.
    const MAX_CMS_RESPONSE: usize = 4 * 1024 * 1024;
    if let Some(len) = resp.content_length() {
        if len as usize > MAX_CMS_RESPONSE {
            return Err(Error::BadRequest("provisioning response too large".into()));
        }
    }
    let mut resp = resp;
    let mut out = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        out.extend_from_slice(&chunk);
        if out.len() > MAX_CMS_RESPONSE {
            return Err(Error::BadRequest("provisioning response too large".into()));
        }
    }
    Ok(out)
}

pub(crate) fn apply_requested_to_limit(
    limit: &mut RequestResourceLimit,
    res: &Resources,
) -> Result<()> {
    use rpki::repository::resources::{AsBlocksBuilder, IpBlocksBuilder};
    let mut asb = AsBlocksBuilder::new();
    for s in &res.asn {
        asb.push(res::parse_as_block(s)?);
    }
    let as_blocks = asb.finalize();
    if !as_blocks.is_empty() {
        limit.with_asn(as_blocks);
    }
    let mut v4b = IpBlocksBuilder::new();
    for s in &res.ipv4 {
        v4b.push(res::parse_v4_block(s)?);
    }
    let v4 = v4b.finalize();
    if !v4.is_empty() {
        limit.with_ipv4(Ipv4Blocks::from(v4));
    }
    let mut v6b = IpBlocksBuilder::new();
    for s in &res.ipv6 {
        v6b.push(res::parse_v6_block(s)?);
    }
    let v6 = v6b.finalize();
    if !v6.is_empty() {
        limit.with_ipv6(Ipv6Blocks::from(v6));
    }
    Ok(())
}

/// Best-effort display of a resource block set (one string per family).
fn blocks_to_strings<B: std::fmt::Display>(blocks: &B) -> Vec<String> {
    vec![blocks.to_string()]
}

fn now() -> i64 {
    crate::model::now()
}
