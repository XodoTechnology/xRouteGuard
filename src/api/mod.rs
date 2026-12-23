//! REST API (`/api/v1`) + authentication.
//!
//! Two credential types are accepted on API routes:
//! * `Authorization: Bearer xrg_...` — API tokens (for automation)
//! * `xrg_session` cookie — browser sessions (for the UI)

pub mod auth;

use crate::app::AppState;
use crate::error::Error;
use axum::extract::{FromRequestParts, Path, Query, Request, State};
use axum::http::{header, request::Parts, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

pub const SESSION_COOKIE: &str = "xrg_session";

/// Authenticated principal.
#[derive(Clone, Debug)]
pub struct AuthUser {
    pub name: String,
    pub role: String,
    /// True when authenticated via API token (no session).
    pub via_token: bool,
}

impl AuthUser {
    pub fn is_admin(&self) -> bool {
        self.role == "admin"
    }
}

/// API error → HTTP response.
pub struct ApiError {
    pub status: StatusCode,
    pub message: String,
}

impl ApiError {
    fn new(status: StatusCode, msg: impl Into<String>) -> Self {
        ApiError {
            status,
            message: msg.into(),
        }
    }
}

impl From<Error> for ApiError {
    fn from(e: Error) -> Self {
        let status = match &e {
            Error::NotFound(_) => StatusCode::NOT_FOUND,
            Error::BadRequest(_) => StatusCode::BAD_REQUEST,
            Error::Unauthorized(_) => StatusCode::UNAUTHORIZED,
            Error::Conflict(_) => StatusCode::CONFLICT,
            Error::Config(_) => StatusCode::INTERNAL_SERVER_ERROR,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        };
        ApiError::new(status, e.to_string())
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(json!({ "error": self.message }))).into_response()
    }
}

pub type ApiResult<T> = Result<T, ApiError>;

fn ok(v: Value) -> ApiResult<Json<Value>> {
    Ok(Json(v))
}

fn ca_json(_state: &AppState, ca: &crate::model::Ca) -> Value {
    json!({
        "id": ca.id,
        "handle": ca.handle,
        "name": ca.name,
        "status": ca.status.as_str(),
        "parent_kind": ca.parent_kind.map(|k| k.as_str()),
        "parent_ca_id": ca.parent_ca_id,
        "has_cert": ca.cert_der.is_some(),
        "resources": ca.resources,
        "requested_resources": ca.requested_resources,
        "repo_rsync_base": ca.repo_rsync_base,
        "repo_https_base": ca.repo_https_base,
        "notify_uri": ca.notify_uri,
        "manifest_number": ca.manifest_number,
        "rrdp_serial": ca.rrdp_serial,
        "rrdp_snapshot_serial": ca.rrdp_snapshot_serial,
        "dirty": ca.dirty,
        "created_at": ca.created_at,
        "updated_at": ca.updated_at,
    })
}

fn roa_json(r: &crate::model::Roa) -> Value {
    json!({
        "id": r.id, "ca_id": r.ca_id, "asn": r.asn,
        "prefixes": r.prefixes, "comment": r.comment,
        "created_at": r.created_at, "updated_at": r.updated_at,
    })
}

fn aspa_json(a: &crate::model::Aspa) -> Value {
    json!({
        "id": a.id, "ca_id": a.ca_id, "customer_as": a.customer_as,
        "providers": a.providers, "comment": a.comment,
        "created_at": a.created_at, "updated_at": a.updated_at,
    })
}

fn audit_json(a: &crate::model::AuditEntry) -> Value {
    json!({
        "id": a.id, "ts": a.ts, "ca_id": a.ca_id,
        "user": a.user, "action": a.action, "details": a.details,
    })
}

// ================= auth extractor =================

impl FromRequestParts<Arc<AppState>> for AuthUser {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, Self::Rejection> {
        // 1. Bearer token
        if let Some(h) = parts.headers.get(header::AUTHORIZATION) {
            if let Ok(s) = h.to_str() {
                if let Some(tok) = s.strip_prefix("Bearer ") {
                    let hash = auth::token_hash(tok.trim());
                    if let Ok(Some(row)) = state.storage.get_token_by_hash(&hash) {
                        let _ = state.storage.touch_token(row.id);
                        return Ok(AuthUser {
                            name: format!("token:{}", row.name),
                            role: row.role,
                            via_token: true,
                        });
                    }
                    return Err(ApiError::new(StatusCode::UNAUTHORIZED, "invalid API token"));
                }
            }
        }
        // 2. Session cookie
        if let Some(cookie) = parts.headers.get(header::COOKIE) {
            if let Ok(s) = cookie.to_str() {
                for kv in s.split(';') {
                    let kv = kv.trim();
                    if let Some(v) = kv.strip_prefix(&format!("{SESSION_COOKIE}=")) {
                        let hash = auth::token_hash(v);
                        if let Ok(Some(sess)) = state.storage.get_session(&hash) {
                            if sess.expires_at > crate::model::now() {
                                if let Ok(Some(user)) = state.storage.get_user(sess.user_id) {
                                    return Ok(AuthUser {
                                        name: user.username,
                                        role: user.role,
                                        via_token: false,
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }
        Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "authentication required",
        ))
    }
}

/// Session-only extractor for UI (same logic, rejects API tokens).
pub struct SessionUser(pub AuthUser);

impl FromRequestParts<Arc<AppState>> for SessionUser {
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, Self::Rejection> {
        let user = AuthUser::from_request_parts(parts, state)
            .await
            .map_err(|e| e.into_response())?;
        if user.via_token {
            return Err((StatusCode::UNAUTHORIZED, "session required").into_response());
        }
        Ok(SessionUser(user))
    }
}

// ================= router =================

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        // health (unauthenticated)
        .route("/api/v1/health", get(health))
        // auth
        .route("/api/v1/login", post(login))
        .route("/api/v1/logout", post(logout))
        .route("/api/v1/me", get(me))
        // CAs
        .route("/api/v1/cas", get(list_cas).post(create_ca))
        .route("/api/v1/cas/{handle}", get(get_ca).delete(delete_ca))
        .route("/api/v1/cas/{handle}/status", post(set_status))
        .route("/api/v1/cas/{handle}/publish", post(publish_now))
        .route("/api/v1/cas/{handle}/bootstrap", post(bootstrap))
        .route("/api/v1/cas/{handle}/rebootstrap", post(rebootstrap))
        .route("/api/v1/cas/{handle}/reparent", post(reparent))
        .route(
            "/api/v1/cas/{handle}/exchange",
            get(exchange_info).post(start_exchange),
        )
        .route(
            "/api/v1/cas/{handle}/exchange/child-request",
            get(child_request),
        )
        .route(
            "/api/v1/cas/{handle}/exchange/parent-response",
            post(parent_response),
        )
        .route("/api/v1/cas/{handle}/exchange/csr", get(download_csr))
        .route("/api/v1/cas/{handle}/exchange/cert", post(import_cert))
        .route(
            "/api/v1/cas/{handle}/exchange/service-uri",
            post(set_service_uri),
        )
        .route(
            "/api/v1/cas/{handle}/exchange/provisioning/list",
            post(prov_list),
        )
        .route(
            "/api/v1/cas/{handle}/exchange/provisioning/issue",
            post(prov_issue),
        )
        .route(
            "/api/v1/cas/{handle}/exchange/provisioning/revoke",
            post(prov_revoke),
        )
        // parent-side exchange: incoming child requests + issuance
        .route(
            "/api/v1/cas/{handle}/exchange/requests",
            get(list_exchange_requests).post(submit_child_request),
        )
        .route(
            "/api/v1/exchange-requests/{id}/reject",
            post(reject_exchange_request),
        )
        .route(
            "/api/v1/exchange-requests/{id}/issue",
            post(issue_exchange_request),
        )
        .route(
            "/api/v1/exchange-requests/{id}/parent-response",
            get(exchange_request_response),
        )
        .route(
            "/api/v1/exchange-requests/{id}/cert",
            get(exchange_request_cert),
        )
        // RFC 6492 provisioning endpoint (CMS-authenticated, no session)
        .route("/api/v1/provisioning/{handle}", post(provisioning_endpoint))
        // ROAs
        .route("/api/v1/cas/{handle}/roas", get(list_roas).post(add_roa))
        .route("/api/v1/roas/{id}", delete(delete_roa))
        .route("/api/v1/cas/{handle}/aspas", get(list_aspas).post(add_aspa))
        .route("/api/v1/aspas/{id}", delete(delete_aspa))
        // BGP
        .route(
            "/api/v1/cas/{handle}/bgp/announcements",
            get(bgp_announcements),
        )
        .route("/api/v1/cas/{handle}/bgp/suggestions", get(bgp_suggestions))
        .route(
            "/api/v1/cas/{handle}/delegate",
            get(get_delegate).post(set_delegate).delete(delete_delegate),
        )
        .route("/api/v1/rov", get(rov_check))
        .route("/api/v1/security", get(security_report))
        .route("/api/v1/config/export", get(config_export))
        .route("/api/v1/config/apply", post(config_apply))
        // repo objects
        .route("/api/v1/cas/{handle}/repo/objects", get(repo_objects))
        // audit
        .route("/api/v1/audit", get(list_audit))
        .route("/api/v1/cas/{handle}/audit", get(ca_audit))
        // users
        .route("/api/v1/users", get(list_users).post(create_user))
        .route("/api/v1/users/{id}", delete(delete_user))
        .route("/api/v1/users/{id}/password", post(change_password))
        // tokens
        .route("/api/v1/tokens", get(list_tokens).post(create_token))
        .route("/api/v1/tokens/{id}", delete(revoke_token))
        // backups
        .route("/api/v1/backups", get(list_backups))
        .route("/api/v1/backups/run", post(run_backup))
        .route("/api/v1/backups/{id}/download", get(download_backup))
        // notifications
        .route("/api/v1/notifications", get(list_notifications))
        .route("/api/v1/notifications/test", post(test_notification))
        // CA certificate download
        .route("/api/v1/cas/{handle}/cert", get(download_ca_cert))
        // stats + version + OpenAPI
        .route("/api/v1/stats", get(stats))
        .route("/api/v1/version", get(version))
        .route("/api/v1/openapi.yaml", get(openapi_spec))
        .route("/api/docs", get(api_docs))
        .layer(tower_http::trace::TraceLayer::new_for_http())
}

/// Count every request for the `xrg_http_requests_total` metric.
/// Applied once to the merged app in `main` via `from_fn_with_state`.
pub async fn count_request(
    State(state): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Response {
    state.metrics.inc_http_request();
    next.run(req).await
}

// ================= handlers =================

async fn health(State(state): State<Arc<AppState>>) -> ApiResult<Json<Value>> {
    let mut v = crate::version::detail();
    v["ok"] = json!(true);
    v["uptime_secs"] = json!(crate::model::now() - state.started_at);
    v["dirty_cas"] = json!(state.storage.list_dirty_cas().map(|c| c.len()).unwrap_or(0));
    ok(v)
}

async fn me(user: AuthUser) -> ApiResult<Json<Value>> {
    ok(json!({"name": user.name, "role": user.role, "via_token": user.via_token}))
}

async fn login(
    State(state): State<Arc<AppState>>,
    Json(body): Json<LoginBody>,
) -> ApiResult<Response> {
    if let Err(secs) = state.login_throttle_check(&body.username) {
        return Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            format!("too many failed attempts, retry in {secs}s"),
        ));
    }
    let user = match state.storage.get_user_by_name(&body.username)? {
        Some(u) => u,
        None => {
            // Burn a PBKDF2 verify so unknown usernames don't return
            // measurably faster than wrong passwords (enumeration).
            let _ = auth::verify_password(&body.password, auth::DUMMY_PASSWORD_HASH);
            state.login_failed(&body.username);
            return Err(ApiError::new(
                StatusCode::UNAUTHORIZED,
                "invalid credentials",
            ));
        }
    };
    if !auth::verify_password(&body.password, &user.password_hash) {
        state.login_failed(&body.username);
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "invalid credentials",
        ));
    }
    state.login_succeeded(&body.username);
    let token = auth::new_token("xrs");
    let hash = auth::token_hash(&token);
    let expires = crate::model::now() + (state.config.session_hours as i64) * 3600;
    state.storage.create_session(&hash, user.id, expires)?;
    state.audit(Some(0), &user.username, "auth.login", "session created");

    let secure = if state.secure_cookies() {
        "; Secure"
    } else {
        ""
    };
    let cookie = format!(
        "{SESSION_COOKIE}={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={}{}",
        state.config.session_hours * 3600,
        secure
    );
    Ok((
        StatusCode::OK,
        [(header::SET_COOKIE, cookie)],
        Json(json!({"ok": true, "user": user.username, "role": user.role})),
    )
        .into_response())
}

async fn logout(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    headers: axum::http::HeaderMap,
) -> ApiResult<Json<Value>> {
    if let Some(cookie) = headers.get(header::COOKIE).and_then(|c| c.to_str().ok()) {
        for kv in cookie.split(';') {
            let kv = kv.trim();
            if let Some(v) = kv.strip_prefix(&format!("{SESSION_COOKIE}=")) {
                let _ = state.storage.delete_session(&auth::token_hash(v));
            }
        }
    }
    state.audit(None, &user.name, "auth.logout", "");
    ok(json!({"ok": true}))
}

// ---- CAs ----

async fn list_cas(State(state): State<Arc<AppState>>, _user: AuthUser) -> ApiResult<Json<Value>> {
    let cas = state.storage.list_cas()?;
    Ok(Json(
        json!({"cas": cas.iter().map(|c| ca_json(&state, c)).collect::<Vec<_>>()}),
    ))
}

#[derive(Deserialize)]
struct CreateCaBody {
    handle: String,
    name: Option<String>,
    parent_kind: Option<String>,
    parent_ca_id: Option<i64>,
    repo_rsync_base: Option<String>,
    repo_https_base: Option<String>,
}

async fn create_ca(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Json(body): Json<CreateCaBody>,
) -> ApiResult<Json<Value>> {
    let kind = body
        .parent_kind
        .as_deref()
        .and_then(crate::model::ParentKind::parse);
    let new = crate::ca::NewCa {
        handle: body.handle.clone(),
        name: body.name.unwrap_or_else(|| body.handle.clone()),
        repo_rsync_base: body.repo_rsync_base,
        repo_https_base: body.repo_https_base,
        parent_kind: kind,
        parent_ca_id: body.parent_ca_id,
    };
    let ca = crate::ca::create_ca(&state, &new)?;
    state.audit(Some(ca.id), &user.name, "ca.create", &ca.handle);
    ok(ca_json(&state, &ca))
}

async fn get_ca(
    State(state): State<Arc<AppState>>,
    _user: AuthUser,
    Path(handle): Path<String>,
) -> ApiResult<Json<Value>> {
    let ca = state.ca_by_handle(&handle)?;
    let children = state.storage.list_children(ca.id)?;
    let mut v = ca_json(&state, &ca);
    v["children"] = json!(children
        .iter()
        .map(|c| ca_json(&state, c))
        .collect::<Vec<_>>());
    Ok(Json(v))
}

async fn delete_ca(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(handle): Path<String>,
) -> ApiResult<Json<Value>> {
    if !user.is_admin() {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "admin required"));
    }
    let ca = state.ca_by_handle(&handle)?;
    crate::ca::delete_ca(&state, ca.id, &user.name)?;
    ok(json!({"ok": true}))
}

#[derive(Deserialize)]
struct StatusBody {
    status: String,
}

async fn set_status(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(handle): Path<String>,
    Json(body): Json<StatusBody>,
) -> ApiResult<Json<Value>> {
    let status = crate::model::CaStatus::parse(&body.status)
        .ok_or_else(|| ApiError::new(StatusCode::BAD_REQUEST, "invalid status"))?;
    let ca = state.ca_by_handle(&handle)?;
    let ca = crate::ca::set_status(&state, ca.id, status, &user.name)?;
    ok(ca_json(&state, &ca))
}

#[derive(Deserialize)]
struct BootstrapBody {
    resources: crate::model::Resources,
}

async fn bootstrap(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(handle): Path<String>,
    Json(body): Json<BootstrapBody>,
) -> ApiResult<Json<Value>> {
    let ca = state.ca_by_handle(&handle)?;
    let ca = crate::ca::bootstrap_self_signed(&state, ca.id, &body.resources)?;
    state.audit(Some(ca.id), &user.name, "ca.bootstrap", "self-signed TA");
    // Kick a publish right away.
    let _ = crate::publish::republish(&state, ca.id);
    ok(ca_json(&state, &ca))
}

/// Force an immediate repository republish (objects + RRDP + remote sync).
async fn publish_now(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(handle): Path<String>,
) -> ApiResult<Json<Value>> {
    let ca = state.ca_by_handle(&handle)?;
    crate::publish::republish(&state, ca.id)?;
    state.audit(Some(ca.id), &user.name, "ca.publish", "manual republish");
    ok(json!({"published": true}))
}

// ---- delegation portal (admin-managed capability link) ----

fn delegate_json(state: &Arc<AppState>, ca: &crate::model::Ca) -> Value {
    let tok = crate::ca::exchange_server::delegation_token(state, ca.id).unwrap_or_default();
    json!({
        "enabled": !tok.is_empty(),
        "token": tok,
        "portal_path": format!("/ui/delegate/{}?key={}", ca.handle, tok),
    })
}

async fn get_delegate(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(handle): Path<String>,
) -> ApiResult<Json<Value>> {
    if !user.is_admin() {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "admin required"));
    }
    let ca = state.ca_by_handle(&handle)?;
    ok(delegate_json(&state, &ca))
}

async fn set_delegate(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(handle): Path<String>,
) -> ApiResult<Json<Value>> {
    if !user.is_admin() {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "admin required"));
    }
    let ca = state.ca_by_handle(&handle)?;
    crate::ca::exchange_server::set_delegation_token(&state, ca.id)?;
    state.audit(Some(ca.id), &user.name, "delegate.token", "generated");
    ok(delegate_json(&state, &ca))
}

async fn delete_delegate(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(handle): Path<String>,
) -> ApiResult<Json<Value>> {
    if !user.is_admin() {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "admin required"));
    }
    let ca = state.ca_by_handle(&handle)?;
    crate::ca::exchange_server::clear_delegation_token(&state, ca.id)?;
    state.audit(Some(ca.id), &user.name, "delegate.token", "revoked");
    ok(delegate_json(&state, &ca))
}

async fn rebootstrap(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(handle): Path<String>,
    Json(body): Json<BootstrapBody>,
) -> ApiResult<Json<Value>> {
    let ca = state.ca_by_handle(&handle)?;
    let ca = crate::ca::rebootstrap_ta(&state, ca.id, &body.resources, &user.name)?;
    let _ = crate::publish::republish(&state, ca.id);
    ok(ca_json(&state, &ca))
}

#[derive(Deserialize)]
struct ReparentBody {
    parent_kind: String,
    parent_ca_id: Option<i64>,
    service_uri: Option<String>,
    requested_resources: Option<crate::model::Resources>,
}

/// Move a CA to a different parent (new local parent, manual RFC 8183
/// exchange, or RFC 6492 provisioning endpoint). Best-effort revokes the
/// certificate at the previous provisioning parent first.
async fn reparent(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(handle): Path<String>,
    Json(body): Json<ReparentBody>,
) -> ApiResult<Json<Value>> {
    let ca = state.ca_by_handle(&handle)?;
    let kind = crate::model::ParentKind::parse(&body.parent_kind)
        .ok_or_else(|| Error::BadRequest(format!("unknown parent_kind {:?}", body.parent_kind)))?;
    let spec = crate::ca::ReparentSpec {
        parent_kind: kind,
        parent_ca_id: body.parent_ca_id,
        service_uri: body.service_uri,
        requested: body.requested_resources,
    };
    let ca = crate::ca::reparent_ca(&state, ca.id, &spec, &user.name).await?;
    let _ = crate::publish::republish(&state, ca.id);
    ok(ca_json(&state, &ca))
}

#[derive(Deserialize)]
struct ExchangeBody {
    requested_resources: crate::model::Resources,
    service_uri: Option<String>,
}

async fn start_exchange(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(handle): Path<String>,
    Json(body): Json<ExchangeBody>,
) -> ApiResult<Json<Value>> {
    let ca = state.ca_by_handle(&handle)?;
    if let Some(uri) = &body.service_uri {
        crate::ca::exchange::set_service_uri(&state, ca.id, uri)?;
    }
    let ca = crate::ca::prepare_exchange(&state, ca.id, &body.requested_resources)?;
    state.audit(
        Some(ca.id),
        &user.name,
        "exchange.start",
        ca.parent_kind.map(|k| k.as_str()).unwrap_or(""),
    );
    ok(exchange_payload(&state, ca.id)?)
}

async fn exchange_info(
    State(state): State<Arc<AppState>>,
    _user: AuthUser,
    Path(handle): Path<String>,
) -> ApiResult<Json<Value>> {
    let ca = state.ca_by_handle(&handle)?;
    ok(exchange_payload(&state, ca.id)?)
}

fn exchange_payload(state: &Arc<AppState>, ca_id: i64) -> ApiResult<Value> {
    Ok(crate::ca::exchange::exchange_info(state, ca_id)?)
}

async fn child_request(
    State(state): State<Arc<AppState>>,
    _user: AuthUser,
    Path(handle): Path<String>,
) -> ApiResult<Response> {
    let ca = state.ca_by_handle(&handle)?;
    let xml = crate::ca::exchange::child_request_xml(&state, ca.id)?;
    Ok(([(header::CONTENT_TYPE, "application/xml")], xml).into_response())
}

#[derive(Deserialize)]
struct ParentResponseBody {
    xml: String,
}

async fn parent_response(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(handle): Path<String>,
    Json(body): Json<ParentResponseBody>,
) -> ApiResult<Json<Value>> {
    let ca = state.ca_by_handle(&handle)?;
    let ca = crate::ca::exchange::import_parent_response(&state, ca.id, &body.xml, &user.name)?;
    ok(ca_json(&state, &ca))
}

async fn download_csr(
    State(state): State<Arc<AppState>>,
    _user: AuthUser,
    Path(handle): Path<String>,
) -> ApiResult<Response> {
    let ca = state.ca_by_handle(&handle)?;
    let der = crate::ca::exchange::csr_der(&state, ca.id)?;
    Ok(([(header::CONTENT_TYPE, "application/pkcs10")], der).into_response())
}

#[derive(Deserialize)]
struct ImportCertBody {
    cert: String,
}

async fn import_cert(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(handle): Path<String>,
    Json(body): Json<ImportCertBody>,
) -> ApiResult<Json<Value>> {
    let ca = state.ca_by_handle(&handle)?;
    let der = decode_cert_input(&body.cert)?;
    let ca = crate::ca::exchange::import_cert(&state, ca.id, der, &user.name)?;
    let _ = crate::publish::republish(&state, ca.id);
    ok(ca_json(&state, &ca))
}

#[derive(Deserialize)]
struct ServiceUriBody {
    service_uri: String,
}

async fn set_service_uri(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(handle): Path<String>,
    Json(body): Json<ServiceUriBody>,
) -> ApiResult<Json<Value>> {
    let ca = state.ca_by_handle(&handle)?;
    crate::ca::exchange::set_service_uri(&state, ca.id, &body.service_uri)?;
    state.audit(
        Some(ca.id),
        &user.name,
        "exchange.service_uri",
        &body.service_uri,
    );
    ok(exchange_payload(&state, ca.id)?)
}

#[derive(Deserialize)]
struct ProvIssueBody {
    class_name: Option<String>,
}

async fn prov_list(
    State(state): State<Arc<AppState>>,
    _user: AuthUser,
    Path(handle): Path<String>,
) -> ApiResult<Json<Value>> {
    let ca = state.ca_by_handle(&handle)?;
    let classes = crate::ca::exchange::provisioning_list(&state, ca.id).await?;
    ok(json!({"classes": classes}))
}

async fn prov_issue(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(handle): Path<String>,
    Json(body): Json<ProvIssueBody>,
) -> ApiResult<Json<Value>> {
    let ca = state.ca_by_handle(&handle)?;
    let ca =
        crate::ca::exchange::provisioning_issue(&state, ca.id, body.class_name, &user.name).await?;
    let _ = crate::publish::republish(&state, ca.id);
    ok(ca_json(&state, &ca))
}

async fn prov_revoke(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(handle): Path<String>,
    Json(body): Json<ProvIssueBody>,
) -> ApiResult<Json<Value>> {
    let ca = state.ca_by_handle(&handle)?;
    let ca = crate::ca::exchange::provisioning_revoke(&state, ca.id, body.class_name, &user.name)
        .await?;
    let _ = crate::publish::republish(&state, ca.id);
    ok(ca_json(&state, &ca))
}

// ---- parent-side exchange ----

#[derive(Deserialize)]
struct ChildRequestBody {
    xml: String,
}

/// Submit a remote child's RFC 8183 `child_request`; returns our
/// `parent_response` XML.
async fn submit_child_request(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(handle): Path<String>,
    Json(body): Json<ChildRequestBody>,
) -> ApiResult<Json<Value>> {
    let ca = state.ca_by_handle(&handle)?;
    let req =
        crate::ca::exchange_server::handle_child_request(&state, ca.id, &body.xml, &user.name)?;
    let xml = req
        .parent_response_xml
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .unwrap_or_default();
    Ok(Json(json!({
        "request_id": req.id,
        "parent_response_xml": xml,
    })))
}

async fn list_exchange_requests(
    State(state): State<Arc<AppState>>,
    _user: AuthUser,
    Path(handle): Path<String>,
    Query(q): Query<std::collections::HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    let ca = state.ca_by_handle(&handle)?;
    let status = q.get("status").map(String::as_str);
    let reqs = crate::ca::exchange_server::list_requests(&state, ca.id, status)?;
    Ok(Json(json!({
        "requests": reqs.iter().map(exchange_request_json).collect::<Vec<_>>()
    })))
}

fn exchange_request_json(r: &crate::storage::ExchangeRequest) -> Value {
    let resources = r
        .requested_resources
        .as_deref()
        .and_then(|s| serde_json::from_str::<Value>(s).ok());
    json!({
        "id": r.id,
        "child_handle": r.child_handle,
        "status": r.status,
        "has_cert": r.cert_der.is_some(),
        "cert_serial": r.cert_serial,
        "requested_resources": resources,
        "has_parent_response": r.parent_response_xml.is_some(),
        "created_at": r.created_at,
        "updated_at": r.updated_at,
    })
}

/// Download the stored RFC 8183 parent_response XML for a request.
async fn exchange_request_response(
    State(state): State<Arc<AppState>>,
    _user: AuthUser,
    Path(id): Path<i64>,
) -> ApiResult<Response> {
    let req = state
        .storage
        .get_exchange_request(id)?
        .ok_or_else(|| Error::NotFound(format!("request {id} not found")))?;
    let xml = req
        .parent_response_xml
        .ok_or_else(|| Error::NotFound("no parent response stored".into()))?;
    Ok(([(header::CONTENT_TYPE, "application/xml")], xml).into_response())
}

/// Download the issued child certificate (DER).
async fn exchange_request_cert(
    State(state): State<Arc<AppState>>,
    _user: AuthUser,
    Path(id): Path<i64>,
) -> ApiResult<Response> {
    let req = state
        .storage
        .get_exchange_request(id)?
        .ok_or_else(|| Error::NotFound(format!("request {id} not found")))?;
    let der = req
        .cert_der
        .ok_or_else(|| Error::NotFound("no certificate issued yet".into()))?;
    Ok(([(header::CONTENT_TYPE, "application/pkix-cert")], der).into_response())
}

async fn reject_exchange_request(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let req = crate::ca::exchange_server::reject_request(&state, id, &user.name)?;
    ok(exchange_request_json(&req))
}

#[derive(Deserialize)]
struct IssueRequestBody {
    /// base64-encoded DER CSR from the child.
    csr_b64: String,
    /// Resources to allocate to the child.
    resources: crate::model::Resources,
}

/// Issue a certificate for an exchange request (manual RFC 8183 flow).
/// Returns the issued certificate as base64 DER.
async fn issue_exchange_request(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(id): Path<i64>,
    Json(body): Json<IssueRequestBody>,
) -> ApiResult<Json<Value>> {
    use base64::Engine;
    let csr_der = base64::engine::general_purpose::STANDARD
        .decode(body.csr_b64.trim())
        .map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "csr_b64 is not valid base64"))?;
    let der = crate::ca::exchange_server::issue_request_cert(
        &state,
        id,
        &csr_der,
        &body.resources,
        &user.name,
    )?;
    let _ = crate::publish::republish(&state, {
        let req = state
            .storage
            .get_exchange_request(id)?
            .ok_or_else(|| Error::NotFound("request gone".into()))?;
        req.parent_ca_id
    });
    Ok(Json(json!({
        "cert_b64": base64::engine::general_purpose::STANDARD.encode(&der),
    })))
}

/// RFC 6492 provisioning endpoint — authenticated by the CMS signature,
/// not by session/token.
async fn provisioning_endpoint(
    State(state): State<Arc<AppState>>,
    Path(handle): Path<String>,
    body: axum::body::Bytes,
) -> Response {
    match crate::ca::exchange_server::handle_provisioning(&state, &handle, &body).await {
        Ok(bytes) => ([(header::CONTENT_TYPE, "application/cms")], bytes).into_response(),
        Err(e) => {
            let status = match &e {
                Error::Unauthorized(_) => StatusCode::UNAUTHORIZED,
                Error::BadRequest(_) => StatusCode::BAD_REQUEST,
                Error::NotFound(_) => StatusCode::NOT_FOUND,
                Error::Conflict(_) => StatusCode::CONFLICT,
                _ => StatusCode::INTERNAL_SERVER_ERROR,
            };
            (status, e.to_string()).into_response()
        }
    }
}

// ---- ROAs ----

async fn list_roas(
    State(state): State<Arc<AppState>>,
    _user: AuthUser,
    Path(handle): Path<String>,
) -> ApiResult<Json<Value>> {
    let ca = state.ca_by_handle(&handle)?;
    let roas = crate::ca::list_roas(&state, ca.id)?;
    Ok(Json(
        json!({"roas": roas.iter().map(roa_json).collect::<Vec<_>>()}),
    ))
}

#[derive(Deserialize)]
struct AddRoaBody {
    asn: u32,
    prefixes: Vec<crate::model::RoaPrefix>,
    comment: Option<String>,
}

async fn add_roa(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(handle): Path<String>,
    Json(body): Json<AddRoaBody>,
) -> ApiResult<Json<Value>> {
    let ca = state.ca_by_handle(&handle)?;
    let roa = crate::ca::add_roa(
        &state,
        ca.id,
        body.asn,
        body.prefixes,
        body.comment.as_deref().unwrap_or(""),
        &user.name,
    )?;
    ok(roa_json(&roa))
}

async fn delete_roa(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let roa = crate::ca::delete_roa(&state, id, &user.name)?;
    ok(roa_json(&roa))
}

// ---- ASPA ----

async fn list_aspas(
    State(state): State<Arc<AppState>>,
    _user: AuthUser,
    Path(handle): Path<String>,
) -> ApiResult<Json<Value>> {
    let ca = state.ca_by_handle(&handle)?;
    let aspas = crate::ca::list_aspas(&state, ca.id)?;
    Ok(Json(
        json!({"aspas": aspas.iter().map(aspa_json).collect::<Vec<_>>()}),
    ))
}

#[derive(Deserialize)]
struct AddAspaBody {
    customer_as: u32,
    providers: Vec<u32>,
    comment: Option<String>,
}

async fn add_aspa(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(handle): Path<String>,
    Json(body): Json<AddAspaBody>,
) -> ApiResult<Json<Value>> {
    let ca = state.ca_by_handle(&handle)?;
    let aspa = crate::ca::add_aspa(
        &state,
        ca.id,
        body.customer_as,
        body.providers,
        body.comment.as_deref().unwrap_or(""),
        &user.name,
    )?;
    ok(aspa_json(&aspa))
}

async fn delete_aspa(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let aspa = crate::ca::delete_aspa(&state, id, &user.name)?;
    ok(aspa_json(&aspa))
}

// ---- BGP ----

#[derive(Deserialize)]
struct LimitQuery {
    limit: Option<i64>,
}

async fn bgp_announcements(
    State(state): State<Arc<AppState>>,
    _user: AuthUser,
    Path(handle): Path<String>,
    Query(q): Query<LimitQuery>,
) -> ApiResult<Json<Value>> {
    let ca = state.ca_by_handle(&handle)?;
    let limit = q.limit.unwrap_or(500).clamp(1, 10_000);
    let anns = crate::bgp::announcements(&state, ca.id, limit)?;
    let rov = crate::bgp::rov_map(&state, &anns)?;
    let v: Vec<Value> = anns
        .iter()
        .map(|a| {
            json!({
                "id": a.id, "prefix": a.prefix, "as_path": a.as_path,
                "origin_asn": a.origin_asn, "peer": a.peer,
                "first_seen": a.first_seen, "last_seen": a.last_seen,
                "updates": a.updates,
                "rov": rov
                    .get(&(a.prefix.clone(), a.origin_asn))
                    .map(|r| r.as_str())
                    .unwrap_or("not-found"),
            })
        })
        .collect();
    Ok(Json(json!({"announcements": v})))
}

async fn bgp_suggestions(
    State(state): State<Arc<AppState>>,
    _user: AuthUser,
    Path(handle): Path<String>,
) -> ApiResult<Json<Value>> {
    let ca = state.ca_by_handle(&handle)?;
    let s = crate::bgp::suggestions(&state, ca.id)?;
    Ok(Json(json!({"suggestions": s})))
}

/// RPKI route-origin-validation check for a (prefix, origin ASN) pair.
/// `GET /api/v1/rov?prefix=192.0.2.0/24&asn=64496` → {"rov":"valid"}
#[derive(Deserialize)]
struct RovQuery {
    prefix: String,
    asn: u32,
}

async fn rov_check(
    State(state): State<Arc<AppState>>,
    _user: AuthUser,
    Query(q): Query<RovQuery>,
) -> ApiResult<Json<Value>> {
    let r = crate::bgp::rov(&state, &q.prefix, q.asn)?;
    Ok(Json(
        json!({"prefix": q.prefix, "asn": q.asn, "rov": r.as_str()}),
    ))
}

/// Aggregated BGP security report: ROV breakdown, top invalid origins,
/// coverage gaps, certificate expiry, collector liveness.
async fn security_report(
    State(state): State<Arc<AppState>>,
    _user: AuthUser,
) -> ApiResult<Json<Value>> {
    let r = crate::security::report(&state)?;
    Ok(Json(serde_json::to_value(&r).map_err(Error::from)?))
}

// ---- gitops config ----

/// Export the declarative config document (all CAs' ROAs/ASPAs).
async fn config_export(
    State(state): State<Arc<AppState>>,
    _user: AuthUser,
) -> ApiResult<Json<Value>> {
    let doc = crate::gitops::export(&state)?;
    Ok(Json(serde_json::to_value(&doc).map_err(Error::from)?))
}

#[derive(Deserialize)]
struct ConfigApplyBody {
    /// Full `xrouteguard-config` document (same shape as export output).
    doc: crate::gitops::ConfigDoc,
}

/// Apply a declarative config document (admin). Additive by default;
/// set `doc.prune = true` to also delete undeclared ROAs/ASPAs.
async fn config_apply(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Json(body): Json<ConfigApplyBody>,
) -> ApiResult<Json<Value>> {
    if !user.is_admin() {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "admin required"));
    }
    let rep = crate::gitops::apply(&state, &body.doc, &user.name)?;
    state.audit(None, &user.name, "gitops.apply", "config document applied");
    Ok(Json(serde_json::to_value(&rep).map_err(Error::from)?))
}

// ---- repo / audit / misc ----

async fn repo_objects(
    State(state): State<Arc<AppState>>,
    _user: AuthUser,
    Path(handle): Path<String>,
) -> ApiResult<Json<Value>> {
    let ca = state.ca_by_handle(&handle)?;
    let objs = state.storage.list_repo_objects(ca.id)?;
    let v: Vec<Value> = objs
        .iter()
        .map(|o| {
            json!({
                "uri": o.uri, "filename": o.filename, "kind": o.kind,
                "hash": hex::encode(&o.content_hash), "size": o.content.len(),
                "updated_at": o.updated_at,
            })
        })
        .collect();
    Ok(Json(json!({"objects": v})))
}

#[derive(Deserialize)]
struct AuditQuery {
    ca: Option<String>,
    limit: Option<i64>,
}

async fn list_audit(
    State(state): State<Arc<AppState>>,
    _user: AuthUser,
    Query(q): Query<AuditQuery>,
) -> ApiResult<Json<Value>> {
    let (ca_id, entries) = match &q.ca {
        Some(h) => {
            let ca = state.ca_by_handle(h)?;
            (
                Some(ca.id),
                crate::audit::for_ca(
                    &state.storage,
                    ca.id,
                    q.limit.unwrap_or(200).clamp(1, 10_000),
                )?,
            )
        }
        None => (
            None,
            crate::audit::recent(&state.storage, q.limit.unwrap_or(200).clamp(1, 10_000))?,
        ),
    };
    let _ = ca_id;
    Ok(Json(
        json!({"entries": entries.iter().map(audit_json).collect::<Vec<_>>()}),
    ))
}

async fn ca_audit(
    State(state): State<Arc<AppState>>,
    _user: AuthUser,
    Path(handle): Path<String>,
) -> ApiResult<Json<Value>> {
    let ca = state.ca_by_handle(&handle)?;
    let entries = crate::audit::for_ca(&state.storage, ca.id, 500)?;
    Ok(Json(
        json!({"entries": entries.iter().map(audit_json).collect::<Vec<_>>()}),
    ))
}

/// Username charset: keeps audit logs and session names clean.
pub(crate) fn valid_username(u: &str) -> bool {
    !u.is_empty()
        && u.len() <= 64
        && u.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '@' | '-'))
}

// ---- users ----

async fn list_users(State(state): State<Arc<AppState>>, user: AuthUser) -> ApiResult<Json<Value>> {
    if !user.is_admin() {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "admin required"));
    }
    let users = state.storage.list_users()?;
    let v: Vec<Value> = users
        .iter()
        .map(|u| {
            json!({
                "id": u.id, "username": u.username, "role": u.role, "created_at": u.created_at,
            })
        })
        .collect();
    Ok(Json(json!({"users": v})))
}

#[derive(Deserialize)]
struct CreateUserBody {
    username: String,
    password: String,
    role: Option<String>,
}

async fn create_user(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Json(body): Json<CreateUserBody>,
) -> ApiResult<Json<Value>> {
    if !user.is_admin() {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "admin required"));
    }
    if body.username.is_empty() || body.password.len() < 8 {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "username required, password >= 8 chars",
        ));
    }
    if !valid_username(&body.username) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "username must be 1-64 chars of [a-zA-Z0-9_.@-]",
        ));
    }
    let hash = auth::hash_password(&body.password);
    let role = body.role.unwrap_or_else(|| "user".into());
    if !matches!(role.as_str(), "admin" | "user") {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "role must be admin or user",
        ));
    }
    let id = state.storage.insert_user(&body.username, &hash, &role)?;
    state.audit(None, &user.name, "user.create", &body.username);
    ok(json!({"id": id, "username": body.username, "role": role}))
}

async fn delete_user(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    if !user.is_admin() {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "admin required"));
    }
    // Refuse to delete yourself or the last remaining admin.
    if let Ok(Some(me)) = state.storage.get_user_by_name(&user.name) {
        if me.id == id {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "cannot delete your own account",
            ));
        }
    }
    let admins = state
        .storage
        .list_users()?
        .iter()
        .filter(|u| u.role == "admin")
        .count();
    if let Some(target) = state.storage.list_users()?.into_iter().find(|u| u.id == id) {
        if target.role == "admin" && admins <= 1 {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "cannot delete the last admin user",
            ));
        }
    }
    state.storage.delete_user(id)?;
    state.audit(None, &user.name, "user.delete", &id.to_string());
    ok(json!({"ok": true}))
}

#[derive(Deserialize)]
struct ChangePasswordBody {
    /// Required when changing your own password (admins resetting other
    /// users may omit it).
    current_password: Option<String>,
    new_password: String,
}

/// Change a user's password. Self-service changes always require the
/// current password (even for admins — prevents a hijacked session from
/// locking the owner out); admins may reset other users without it.
/// All sessions for the user are invalidated on success.
async fn change_password(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(id): Path<i64>,
    Json(body): Json<ChangePasswordBody>,
) -> ApiResult<Json<Value>> {
    if user.via_token {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "password changes require a session login",
        ));
    }
    let target = state
        .storage
        .get_user(id)?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "user not found"))?;
    let me = state
        .storage
        .get_user_by_name(&user.name)?
        .ok_or_else(|| ApiError::new(StatusCode::UNAUTHORIZED, "unknown user"))?;
    let is_self = me.id == id;
    if !is_self && !user.is_admin() {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "admin required"));
    }
    if body.new_password.len() < 8 {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "new password must be >= 8 chars",
        ));
    }
    if is_self {
        let current = body.current_password.as_deref().unwrap_or("");
        if !auth::verify_password(current, &target.password_hash) {
            return Err(ApiError::new(
                StatusCode::UNAUTHORIZED,
                "current password incorrect",
            ));
        }
    }
    let hash = auth::hash_password(&body.new_password);
    state.storage.update_user_password(id, &hash)?;
    state.audit(
        None,
        &user.name,
        "user.password",
        &format!("changed password for {}", target.username),
    );
    ok(json!({"ok": true}))
}

// ---- tokens ----

async fn list_tokens(State(state): State<Arc<AppState>>, user: AuthUser) -> ApiResult<Json<Value>> {
    if !user.is_admin() {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "admin required"));
    }
    let tokens = state.storage.list_tokens()?;
    let v: Vec<Value> = tokens
        .iter()
        .map(|t| {
            json!({
                "id": t.id, "name": t.name, "role": t.role,
                "created_at": t.created_at,
                "last_used": t.last_used, "prefix": t.prefix,
            })
        })
        .collect();
    Ok(Json(json!({"tokens": v})))
}

#[derive(Deserialize)]
struct CreateTokenBody {
    name: String,
    /// `admin` or `user`; defaults to `admin` for backwards compatibility.
    role: Option<String>,
}

async fn create_token(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Json(body): Json<CreateTokenBody>,
) -> ApiResult<Json<Value>> {
    if !user.is_admin() {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "admin required"));
    }
    let role = body.role.unwrap_or_else(|| "admin".into());
    if !matches!(role.as_str(), "admin" | "user") {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "role must be admin or user",
        ));
    }
    let token = auth::new_token("xrg");
    let hash = auth::token_hash(&token);
    let id = state.storage.insert_token(&body.name, &hash, &role)?;
    state.audit(None, &user.name, "token.create", &body.name);
    // Token shown once.
    ok(json!({"id": id, "name": body.name, "role": role, "token": token}))
}

async fn revoke_token(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    if !user.is_admin() {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "admin required"));
    }
    state.storage.revoke_token(id)?;
    state.audit(None, &user.name, "token.revoke", &id.to_string());
    ok(json!({"ok": true}))
}

// ---- backups / notifications / stats ----

async fn list_backups(
    State(state): State<Arc<AppState>>,
    _user: AuthUser,
) -> ApiResult<Json<Value>> {
    let backups = state.storage.list_backups(100)?;
    let v: Vec<Value> = backups
        .iter()
        .map(|b| {
            json!({
                "id": b.id, "ts": b.ts, "destination": b.destination,
                "location": b.location, "size_bytes": b.size_bytes,
                "encrypted": b.encrypted, "status": b.status, "error": b.error,
            })
        })
        .collect();
    Ok(Json(json!({"backups": v})))
}

async fn run_backup(State(state): State<Arc<AppState>>, user: AuthUser) -> ApiResult<Json<Value>> {
    if !user.is_admin() {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "admin required"));
    }
    let done = crate::backup::run_backup(&state).await?;
    state.audit(None, &user.name, "backup.run", &done.join(","));
    ok(json!({"ok": true, "destinations": done}))
}

async fn list_notifications(
    State(state): State<Arc<AppState>>,
    _user: AuthUser,
) -> ApiResult<Json<Value>> {
    let rows = state.storage.recent_notifications(100)?;
    let v: Vec<Value> = rows
        .iter()
        .map(|n| {
            json!({
                "id": n.id, "ts": n.ts, "kind": n.kind, "ca_id": n.ca_id,
                "payload": serde_json::from_str::<Value>(&n.payload_json).unwrap_or(Value::Null),
                "delivered": n.delivered,
            })
        })
        .collect();
    Ok(Json(json!({"notifications": v})))
}

async fn download_backup(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(id): Path<i64>,
) -> ApiResult<Response> {
    if !user.is_admin() {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "admin required"));
    }
    let row = state
        .storage
        .get_backup(id)?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "backup not found"))?;
    let bytes = crate::backup::fetch_backup(&state, &row).await?;
    let fname = format!(
        "xrouteguard-backup-{}.{}",
        row.ts,
        if row.location.ends_with(".xenc") {
            "xenc"
        } else {
            "tar.gz"
        }
    );
    Ok((
        [
            (header::CONTENT_TYPE, "application/gzip".to_string()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{fname}\""),
            ),
        ],
        bytes,
    )
        .into_response())
}

async fn test_notification(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
) -> ApiResult<Json<Value>> {
    state.notify(
        "test.ping",
        None,
        json!({"message": "test notification", "by": user.name}),
    );
    state.audit(None, &user.name, "notification.test", "");
    ok(json!({"ok": true, "message": "test notification queued"}))
}

async fn download_ca_cert(
    State(state): State<Arc<AppState>>,
    _user: AuthUser,
    Path(handle): Path<String>,
) -> ApiResult<Response> {
    let ca = state.ca_by_handle(&handle)?;
    let der = ca
        .cert_der
        .clone()
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "CA has no certificate"))?;
    Ok((
        [
            (header::CONTENT_TYPE, "application/pkix-cert".to_string()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{}.cer\"", ca.handle),
            ),
        ],
        der,
    )
        .into_response())
}

async fn version(_user: AuthUser) -> ApiResult<Json<Value>> {
    Ok(Json(crate::version::detail()))
}

const OPENAPI_YAML: &str = include_str!("../../openapi.yaml");

async fn openapi_spec() -> Response {
    (
        [(
            header::CONTENT_TYPE,
            "application/yaml; charset=utf-8".to_string(),
        )],
        OPENAPI_YAML,
    )
        .into_response()
}

/// Interactive API docs (Scalar UI, loads the spec from this server).
async fn api_docs() -> Response {
    let html = r##"<!DOCTYPE html>
<html><head><title>xRouteGuard API docs</title>
<meta charset="utf-8"/><meta name="viewport" content="width=device-width, initial-scale=1"/>
</head><body>
<script id="api-reference" data-url="/api/v1/openapi.yaml"></script>
<script src="https://cdn.jsdelivr.net/npm/@scalar/api-reference"></script>
</body></html>"##;
    ([(header::CONTENT_TYPE, "text/html; charset=utf-8")], html).into_response()
}

async fn stats(State(state): State<Arc<AppState>>, _user: AuthUser) -> ApiResult<Json<Value>> {
    let cas = state.storage.list_cas()?;
    let mut roas = 0i64;
    let mut aspas = 0i64;
    let mut anns = 0i64;
    for ca in &cas {
        roas += state.storage.list_roas(ca.id)?.len() as i64;
        aspas += state.storage.list_aspas(ca.id)?.len() as i64;
        anns += state.storage.count_announcements(ca.id)?;
    }
    ok(json!({
        "cas": cas.len(),
        "active_cas": cas.iter().filter(|c| c.status == crate::model::CaStatus::Active).count(),
        "roas": roas,
        "aspas": aspas,
        "bgp_announcements": anns,
        "users": state.storage.list_users()?.len(),
        "publish_targets": crate::publish::remote::target_status(&state),
        "uptime_secs": crate::model::now() - state.started_at,
    }))
}

// ---- helpers ----

#[derive(Deserialize)]
struct LoginBody {
    username: String,
    password: String,
}

/// Decode a certificate provided as PEM or base64-DER.
fn decode_cert_input(input: &str) -> ApiResult<Vec<u8>> {
    use base64::Engine;
    let s = input.trim();
    if s.starts_with("-----BEGIN") {
        // PEM → DER
        let b64: String = s
            .lines()
            .filter(|l| !l.starts_with("-----"))
            .collect::<Vec<_>>()
            .join("");
        base64::engine::general_purpose::STANDARD
            .decode(b64)
            .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, format!("bad PEM: {e}")))
    } else {
        base64::engine::general_purpose::STANDARD
            .decode(s)
            .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, format!("bad base64 cert: {e}")))
    }
}
