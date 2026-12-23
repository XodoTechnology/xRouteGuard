//! UI page handlers — server-rendered via Askama templates.

use askama::Template;
use axum::extract::{Form, FromRequestParts, Path, Query, State};
use axum::http::request::Parts;
use axum::http::{header, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::Router;
use serde::Deserialize;
use std::sync::Arc;

use crate::api::{auth, AuthUser};
use crate::app::AppState;

// ================= auth =================

/// Session-authenticated UI user (API tokens are rejected → login redirect).
pub struct UiUser(pub AuthUser);

impl FromRequestParts<Arc<AppState>> for UiUser {
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, Self::Rejection> {
        match AuthUser::from_request_parts(parts, state).await {
            Ok(u) if !u.via_token => Ok(UiUser(u)),
            _ => Err(Redirect::to("/ui/login?err=authentication%20required").into_response()),
        }
    }
}

#[derive(Deserialize)]
pub struct Flash {
    pub msg: Option<String>,
    pub err: Option<String>,
}

impl Flash {
    fn msg(&self) -> String {
        self.msg.clone().unwrap_or_default()
    }
    fn err(&self) -> String {
        self.err.clone().unwrap_or_default()
    }
}

/// Percent-encode for redirect query params.
fn enc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn redir(path: &str) -> Redirect {
    Redirect::to(path)
}

fn redir_msg(path: &str, msg: &str) -> Redirect {
    Redirect::to(&format!("{path}?msg={}", enc(msg)))
}

fn redir_err(path: &str, err: &str) -> Redirect {
    Redirect::to(&format!("{path}?err={}", enc(err)))
}

/// Trigger an immediate republish in the background (dirty flag remains set
/// on failure so the loop retries).
fn kick_publish(state: &Arc<AppState>, ca_id: i64) {
    let st = state.clone();
    tokio::task::spawn_blocking(move || {
        if let Err(e) = crate::publish::republish(&st, ca_id) {
            tracing::warn!("background republish ca {ca_id} failed: {e}");
        }
    });
}

// ================= view models =================

struct CaRow {
    handle: String,
    name: String,
    status: String,
    parent_kind: String,
    manifest_number: i64,
    rrdp_serial: i64,
    updated: String,
}

impl CaRow {
    fn from_ca(c: &crate::model::Ca) -> Self {
        CaRow {
            handle: c.handle.clone(),
            name: c.name.clone(),
            status: c.status.as_str().to_string(),
            parent_kind: c
                .parent_kind
                .map(|k| k.as_str())
                .unwrap_or("none")
                .to_string(),
            manifest_number: c.manifest_number,
            rrdp_serial: c.rrdp_serial,
            updated: fmt_ts(c.updated_at),
        }
    }
}

struct CaView {
    handle: String,
    name: String,
    status: String,
    parent_kind: String,
    parent_handle: String,
    has_cert: bool,
    cert_expires: String,
    manifest_number: i64,
    rrdp_serial: i64,
    rrdp_snapshot_serial: i64,
    dirty: bool,
    updated: String,
    res_asn: String,
    res_v4: String,
    res_v6: String,
    has_resources: bool,
    req_asn: String,
    req_v4: String,
    req_v6: String,
    has_requested: bool,
    repo_rsync_base: String,
    repo_https_base: String,
    notify_uri: String,
}

struct CaMini {
    id: i64,
    handle: String,
    name: String,
    status: String,
    /// Compact allocation summary, e.g. "AS×2 v4×1 v6×0".
    resources: String,
}

fn res_counts(r: Option<&crate::model::Resources>) -> String {
    match r {
        Some(res) if !res.is_empty() => format!(
            "AS×{} v4×{} v6×{}",
            res.asn.len(),
            res.ipv4.len(),
            res.ipv6.len()
        ),
        _ => String::new(),
    }
}

struct RoaView {
    id: i64,
    asn: u32,
    prefixes: Vec<PfxView>,
    comment: String,
    created: String,
}

struct PfxView {
    prefix: String,
    max_length: String,
}

struct AspaView {
    id: i64,
    customer_as: u32,
    providers: String,
    comment: String,
    created: String,
}

struct ExView {
    has_id_cert: bool,
    has_child_request: bool,
    has_parent_response: bool,
    has_parent_id_cert: bool,
    csr_ready: bool,
    last_error: String,
    service_uri: String,
    parent_handle: String,
    /// Summary of the previous parent recorded by a re-parent operation.
    prev_parent: String,
}

struct ReqView {
    id: i64,
    child_handle: String,
    status: String,
    badge: String,
    has_cert: bool,
    cert_serial: String,
    resources: String,
    created: String,
    has_parent_response: bool,
}

struct ObjView {
    filename: String,
    kind: String,
    hash: String,
    size: usize,
    uri: String,
    updated: String,
}

struct SuggView {
    prefix: String,
    asn: u32,
    max_length: String,
    seen: i64,
    last_seen: String,
    covered: bool,
    rov: String,
}

struct AnnView {
    prefix: String,
    origin_asn: u32,
    as_path: String,
    peer: String,
    last_seen: String,
    updates: i64,
    rov: String,
    withdrawn: bool,
}

struct AuditView {
    ts: String,
    user: String,
    action: String,
    details: String,
}

struct AuditRow {
    ts: String,
    user: String,
    ca_handle: String,
    action: String,
    details: String,
}

struct UserView {
    id: i64,
    username: String,
    role: String,
    created: String,
}
struct TokenView {
    id: i64,
    name: String,
    prefix: String,
    created: String,
    last_used: String,
}
struct BackupView {
    id: i64,
    ts: String,
    destination: String,
    location: String,
    size: String,
    encrypted: bool,
    status: String,
    error: String,
}
struct NotifView {
    ts: String,
    kind: String,
    ca_handle: String,
    payload: String,
}

// ================= embedded fonts (IRRd3 design system) =================

const INTER_WOFF2: &[u8] = include_bytes!("../../assets/fonts/inter.woff2");
const JETBRAINS_WOFF2: &[u8] = include_bytes!("../../assets/fonts/jetbrains-mono.woff2");
const APP_JS: &[u8] = include_bytes!("../../assets/app.js");

async fn font_inter() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "font/woff2")], INTER_WOFF2)
}

async fn font_jetbrains() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "font/woff2")], JETBRAINS_WOFF2)
}

/// UI JavaScript — external file so the CSP stays strict (no inline
/// scripts or handlers allowed).
async fn app_js() -> impl IntoResponse {
    (
        [
            (
                header::CONTENT_TYPE,
                "application/javascript; charset=utf-8",
            ),
            (header::CACHE_CONTROL, "public, max-age=3600"),
        ],
        APP_JS,
    )
}

// ================= templates =================

#[derive(Template)]
#[template(path = "login.html")]
struct LoginPage {
    err: String,
    msg: String,
    version: String,
}

#[derive(Template)]
#[template(path = "dashboard.html")]
struct DashboardPage<'a> {
    user: &'a str,
    avatar: String,
    admin: bool,
    msg: String,
    err: String,
    version: String,
    cas_total: usize,
    cas_active: usize,
    roas_total: usize,
    aspas_total: usize,
    pending_requests: usize,
    anns_total: i64,
    uptime: String,
    repo_base: String,
    cas: Vec<CaRow>,
}

#[derive(Template)]
#[template(path = "cas.html")]
struct CasPage<'a> {
    user: &'a str,
    avatar: String,
    admin: bool,
    msg: String,
    err: String,
    version: String,
    show_new: bool,
    cas: Vec<CaRow>,
}

#[derive(Template)]
#[template(path = "ca.html")]
struct CaPage<'a> {
    user: &'a str,
    avatar: String,
    admin: bool,
    msg: String,
    err: String,
    version: String,
    tab: String,
    ca: CaView,
    children: Vec<CaMini>,
    cas_options: Vec<CaMini>,
    roas: Vec<RoaView>,
    aspas: Vec<AspaView>,
    ex: ExView,
    delegate_url: String,
    requests: Vec<ReqView>,
    objects: Vec<ObjView>,
    suggestions: Vec<SuggView>,
    announcements: Vec<AnnView>,
    rov_valid: usize,
    rov_invalid: usize,
    rov_unknown: usize,
    audit: Vec<AuditView>,
}

#[derive(Template)]
#[template(path = "audit.html")]
struct AuditPage<'a> {
    user: &'a str,
    avatar: String,
    admin: bool,
    msg: String,
    err: String,
    version: String,
    entries: Vec<AuditRow>,
}

#[derive(Template)]
#[template(path = "admin.html")]
struct AdminPage<'a> {
    user: &'a str,
    avatar: String,
    admin: bool,
    msg: String,
    err: String,
    version: String,
    users: Vec<UserView>,
    tokens: Vec<TokenView>,
    backups: Vec<BackupView>,
    notifications: Vec<NotifView>,
    new_token: String,
}

#[derive(Template)]
#[template(path = "help.html")]
struct HelpPage<'a> {
    user: &'a str,
    avatar: String,
    admin: bool,
    msg: String,
    err: String,
    version: String,
}

#[derive(Template)]
#[template(path = "account.html")]
struct AccountPage<'a> {
    user: &'a str,
    avatar: String,
    admin: bool,
    msg: String,
    err: String,
    version: String,
    username: &'a str,
    role: &'a str,
}

#[derive(Template)]
#[template(path = "security.html")]
struct SecurityPage<'a> {
    user: &'a str,
    avatar: String,
    admin: bool,
    msg: String,
    err: String,
    version: String,
    bgp_enabled: bool,
    last_update: String,
    anns_total: i64,
    anns_withdrawn: i64,
    cas_active: usize,
    roas_total: usize,
    aspas_total: usize,
    rov_valid: usize,
    rov_invalid: usize,
    rov_not_found: usize,
    invalid: Vec<SecInvalidRow>,
    uncovered: Vec<SecUncoveredRow>,
    expiring: Vec<SecExpRow>,
}

struct SecInvalidRow {
    ca: String,
    prefix: String,
    asn: u32,
    paths: usize,
    updates: i64,
    last_seen: String,
}

struct SecUncoveredRow {
    ca: String,
    prefix: String,
    asn: u32,
    updates: i64,
    last_seen: String,
}

struct SecExpRow {
    handle: String,
    days_left: i64,
    not_after: String,
}

// ================= helpers =================

fn fmt_ts(ts: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp(ts)
        .map(|t| {
            t.format(&time::format_description::well_known::Rfc3339)
                .unwrap_or_else(|_| ts.to_string())
        })
        .unwrap_or_else(|_| ts.to_string())
}

fn fmt_dur(secs: i64) -> String {
    let d = secs.max(0);
    let (days, rem) = (d / 86400, d % 86400);
    let (hours, mins) = (rem / 3600, (rem % 3600) / 60);
    if days > 0 {
        format!("{days}d {hours}h")
    } else if hours > 0 {
        format!("{hours}h {mins}m")
    } else {
        format!("{mins}m")
    }
}

fn join_res(r: Option<&crate::model::Resources>) -> (String, String, String, bool) {
    match r {
        Some(res) if !res.is_empty() => (
            res.asn.join(", "),
            res.ipv4.join(", "),
            res.ipv6.join(", "),
            true,
        ),
        _ => (String::new(), String::new(), String::new(), false),
    }
}

fn parse_csv(s: &str) -> Vec<String> {
    s.split([',', '\n'])
        .map(|x| x.trim().to_string())
        .filter(|x| !x.is_empty())
        .collect()
}

/// Uppercase first character of the username for the sidebar avatar.
fn avatar(name: &str) -> String {
    name.chars()
        .next()
        .map(|c| c.to_uppercase().collect())
        .unwrap_or_else(|| "?".into())
}

fn render<T: Template>(t: &T) -> Html<String> {
    match t.render() {
        Ok(s) => Html(s),
        Err(e) => {
            tracing::error!("template render failed: {e}");
            Html(format!("<h1>template error</h1><pre>{e}</pre>"))
        }
    }
}

/// Human-readable cert expiry, e.g. "2027-06-01 (in 162d)" or "expired".
fn cert_expiry(ca: &crate::model::Ca) -> String {
    let Some(der) = &ca.cert_der else {
        return String::new();
    };
    let Ok(cert) = crate::ca::cert::parse_cert(der) else {
        return String::new();
    };
    let not_after: chrono::DateTime<chrono::Utc> = cert.validity().not_after().into();
    let days = (not_after.timestamp() - crate::model::now()) / 86_400;
    let date = not_after.format("%Y-%m-%d").to_string();
    if days < 0 {
        format!("{date} (expired {}d ago)", -days)
    } else {
        format!("{date} (in {days}d)")
    }
}

fn ca_view(ca: &crate::model::Ca) -> CaView {
    let (ra, r4, r6, hr) = join_res(ca.resources.as_ref());
    let (qa, q4, q6, hq) = join_res(ca.requested_resources.as_ref());
    CaView {
        handle: ca.handle.clone(),
        name: ca.name.clone(),
        status: ca.status.as_str().to_string(),
        parent_kind: ca
            .parent_kind
            .map(|k| k.as_str())
            .unwrap_or("none")
            .to_string(),
        parent_handle: String::new(),
        has_cert: ca.cert_der.is_some(),
        cert_expires: cert_expiry(ca),
        manifest_number: ca.manifest_number,
        rrdp_serial: ca.rrdp_serial,
        rrdp_snapshot_serial: ca.rrdp_snapshot_serial,
        dirty: ca.dirty,
        updated: fmt_ts(ca.updated_at),
        res_asn: ra,
        res_v4: r4,
        res_v6: r6,
        has_resources: hr,
        req_asn: qa,
        req_v4: q4,
        req_v6: q6,
        has_requested: hq,
        repo_rsync_base: ca.repo_rsync_base.clone(),
        repo_https_base: ca.repo_https_base.clone(),
        notify_uri: ca.notify_uri.clone().unwrap_or_default(),
    }
}

fn ex_view(state: &Arc<AppState>, ca_id: i64) -> ExView {
    let j = crate::ca::exchange::exchange_info(state, ca_id).unwrap_or(serde_json::Value::Null);
    let s = |k: &str| j.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
    let b = |k: &str| j.get(k).and_then(|v| v.as_bool()).unwrap_or(false);
    ExView {
        has_id_cert: b("has_id_cert"),
        has_child_request: !s("child_request_xml").is_empty(),
        has_parent_response: b("has_parent_response"),
        has_parent_id_cert: b("has_parent_id_cert"),
        csr_ready: b("csr_ready"),
        last_error: s("last_error"),
        service_uri: s("service_uri"),
        parent_handle: s("parent_handle"),
        prev_parent: s("prev_parent"),
    }
}

/// Public delegation URL for a CA, or "" when no token has been issued.
/// `base` is the request's scheme://host so the link is directly shareable.
fn delegate_link(state: &Arc<AppState>, ca: &crate::model::Ca, base: &str) -> String {
    match crate::ca::exchange_server::delegation_token(state, ca.id) {
        Some(tok) if !tok.is_empty() => format!("{}{}", base, delegate_path(ca, &tok)),
        _ => String::new(),
    }
}

fn delegate_path(ca: &crate::model::Ca, tok: &str) -> String {
    format!("/ui/delegate/{}?key={}", ca.handle, tok)
}

/// scheme://host from request headers (honours X-Forwarded-Proto for TLS
/// terminators). Falls back to a relative path when Host is absent.
fn req_base(headers: &axum::http::HeaderMap) -> String {
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if host.is_empty() {
        return String::new();
    }
    let proto = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("http");
    format!("{proto}://{host}")
}

// ================= router =================

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/ui/static/fonts/inter.woff2", get(font_inter))
        .route("/ui/static/fonts/jetbrains-mono.woff2", get(font_jetbrains))
        .route("/ui/static/app.js", get(app_js))
        .route("/ui/login", get(login_page).post(login_submit))
        .route("/ui/logout", post(logout))
        .route("/ui", get(dashboard))
        .route("/ui/", get(dashboard))
        .route("/ui/cas", get(cas_page).post(create_ca_form))
        .route("/ui/cas/new", get(cas_new))
        .route("/ui/cas/{handle}", get(ca_page))
        .route("/ui/cas/{handle}/bootstrap", post(bootstrap_form))
        .route("/ui/cas/{handle}/rebootstrap", post(rebootstrap_form))
        .route("/ui/cas/{handle}/reparent", post(reparent_form))
        .route("/ui/cas/{handle}/status", post(status_form))
        .route("/ui/cas/{handle}/publish", post(publish_now_form))
        .route("/ui/cas/{handle}/delete", post(delete_ca_form))
        .route("/ui/cas/{handle}/exchange/start", post(exchange_start))
        .route(
            "/ui/cas/{handle}/exchange/child-request",
            get(download_child_request),
        )
        .route("/ui/cas/{handle}/exchange/csr", get(download_csr))
        .route(
            "/ui/cas/{handle}/exchange/response",
            post(exchange_response),
        )
        .route("/ui/cas/{handle}/exchange/cert", post(exchange_cert))
        .route(
            "/ui/cas/{handle}/exchange/service-uri",
            post(service_uri_form),
        )
        .route("/ui/cas/{handle}/exchange/issue", post(prov_issue_form))
        .route(
            "/ui/cas/{handle}/exchange/requests",
            post(submit_child_request_form),
        )
        .route(
            "/ui/exchange-requests/{id}/reject",
            post(reject_request_form),
        )
        .route("/ui/exchange-requests/{id}/issue", post(issue_request_form))
        .route("/ui/cas/{handle}/roas", post(add_roa_form))
        .route("/ui/roas/{id}/delete", post(delete_roa_form))
        .route("/ui/cas/{handle}/aspas", post(add_aspa_form))
        .route("/ui/aspas/{id}/delete", post(delete_aspa_form))
        .route("/ui/audit", get(audit_page))
        .route("/ui/security", get(security_page))
        .route("/ui/account", get(account_page))
        .route("/ui/account/password", post(change_own_password_form))
        .route("/ui/admin", get(admin_page))
        .route("/ui/help", get(help_page))
        .route("/ui/admin/users", post(create_user_form))
        .route("/ui/admin/users/{id}/delete", post(delete_user_form))
        .route(
            "/ui/admin/users/{id}/password",
            post(admin_reset_password_form),
        )
        .route("/ui/admin/tokens", post(create_token_form))
        .route("/ui/admin/tokens/{id}/revoke", post(revoke_token_form))
        .route("/ui/admin/backups/run", post(run_backup_form))
        .route("/ui/backups/{id}/download", get(download_backup_form))
        .route("/ui/admin/notifications/test", post(test_notification_form))
        // Delegation portal — public, gated by per-CA capability key.
        .route(
            "/ui/delegate/{handle}",
            get(delegate_page).post(delegate_submit),
        )
        .route("/ui/cas/{handle}/delegate/token", post(delegate_token_form))
        .route(
            "/ui/cas/{handle}/delegate/revoke",
            post(delegate_revoke_form),
        )
        .layer(tower_http::trace::TraceLayer::new_for_http())
}

// ================= auth pages =================

async fn login_page(Query(f): Query<Flash>) -> Html<String> {
    render(&LoginPage {
        err: f.err(),
        msg: f.msg(),
        version: crate::version::display(),
    })
}

#[derive(Deserialize)]
struct LoginForm {
    username: String,
    password: String,
}

async fn login_submit(State(state): State<Arc<AppState>>, Form(form): Form<LoginForm>) -> Response {
    let fail = |m: &str| Redirect::to(&format!("/ui/login?err={}", enc(m))).into_response();
    if state.login_throttle_check(&form.username).is_err() {
        return fail("too many failed attempts, try again later");
    }
    let Some(user) = state
        .storage
        .get_user_by_name(&form.username)
        .ok()
        .flatten()
    else {
        // Burn a PBKDF2 verify so unknown usernames don't return
        // measurably faster than wrong passwords (enumeration).
        let _ = auth::verify_password(&form.password, auth::DUMMY_PASSWORD_HASH);
        state.login_failed(&form.username);
        return fail("invalid credentials");
    };
    if !auth::verify_password(&form.password, &user.password_hash) {
        state.login_failed(&form.username);
        return fail("invalid credentials");
    }
    state.login_succeeded(&form.username);
    let token = auth::new_token("xrs");
    let hash = auth::token_hash(&token);
    let expires = crate::model::now() + (state.config.session_hours as i64) * 3600;
    if state
        .storage
        .create_session(&hash, user.id, expires)
        .is_err()
    {
        return fail("session creation failed");
    }
    let secure = if state.secure_cookies() {
        "; Secure"
    } else {
        ""
    };
    let cookie = format!(
        "{}={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={}{}",
        crate::api::SESSION_COOKIE,
        state.config.session_hours * 3600,
        secure,
    );
    (
        [(axum::http::header::SET_COOKIE, cookie)],
        Redirect::to("/ui/"),
    )
        .into_response()
}

async fn logout(
    State(state): State<Arc<AppState>>,
    user: UiUser,
    headers: axum::http::HeaderMap,
) -> Response {
    if let Some(cookie) = headers
        .get(axum::http::header::COOKIE)
        .and_then(|c| c.to_str().ok())
    {
        for kv in cookie.split(';') {
            let kv = kv.trim();
            if let Some(v) = kv.strip_prefix(&format!("{}=", crate::api::SESSION_COOKIE)) {
                let _ = state.storage.delete_session(&auth::token_hash(v));
            }
        }
    }
    state.audit(None, &user.0.name, "auth.logout", "");
    (
        [(
            axum::http::header::SET_COOKIE,
            format!(
                "{}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0{}",
                crate::api::SESSION_COOKIE,
                if state.secure_cookies() {
                    "; Secure"
                } else {
                    ""
                },
            ),
        )],
        Redirect::to("/ui/login"),
    )
        .into_response()
}

// ================= dashboard =================

async fn dashboard(
    State(state): State<Arc<AppState>>,
    user: UiUser,
    Query(f): Query<Flash>,
) -> Html<String> {
    let cas = state.storage.list_cas().unwrap_or_default();
    let mut roas = 0usize;
    let mut aspas = 0usize;
    let mut anns = 0i64;
    let mut pending = 0usize;
    for ca in &cas {
        roas += state.storage.list_roas(ca.id).map(|v| v.len()).unwrap_or(0);
        aspas += state
            .storage
            .list_aspas(ca.id)
            .map(|v| v.len())
            .unwrap_or(0);
        anns += state.storage.count_announcements(ca.id).unwrap_or(0);
        pending += state
            .storage
            .list_exchange_requests(ca.id, Some("pending"))
            .map(|v| v.len())
            .unwrap_or(0);
    }
    let cas_active = cas
        .iter()
        .filter(|c| c.status == crate::model::CaStatus::Active)
        .count();
    render(&DashboardPage {
        user: &user.0.name,
        avatar: avatar(&user.0.name),
        admin: user.0.is_admin(),
        msg: f.msg(),
        err: f.err(),
        version: crate::version::display(),
        cas_total: cas.len(),
        cas_active,
        roas_total: roas,
        aspas_total: aspas,
        pending_requests: pending,
        anns_total: anns,
        uptime: fmt_dur(crate::model::now() - state.started_at),
        repo_base: state.config.repo_https_base.clone(),
        cas: cas.iter().map(CaRow::from_ca).collect(),
    })
}

// ================= CAs =================

async fn cas_page(
    State(state): State<Arc<AppState>>,
    user: UiUser,
    Query(q): Query<CasQuery>,
) -> Html<String> {
    let cas = state.storage.list_cas().unwrap_or_default();
    render(&CasPage {
        user: &user.0.name,
        avatar: avatar(&user.0.name),
        admin: user.0.is_admin(),
        msg: q.flash.msg(),
        err: q.flash.err(),
        version: crate::version::display(),
        show_new: q.new.is_some(),
        cas: cas.iter().map(CaRow::from_ca).collect(),
    })
}

#[derive(Deserialize)]
struct CasQuery {
    #[serde(flatten)]
    flash: Flash,
    new: Option<String>,
}

async fn cas_new(user: UiUser) -> Redirect {
    let _ = user;
    redir("/ui/cas?new=1")
}

#[derive(Deserialize)]
struct CreateCaForm {
    handle: String,
    name: Option<String>,
    parent_kind: Option<String>,
    parent_ca_id: Option<String>,
}

async fn create_ca_form(
    State(state): State<Arc<AppState>>,
    user: UiUser,
    Form(form): Form<CreateCaForm>,
) -> Response {
    let back = "/ui/cas";
    let kind = form
        .parent_kind
        .as_deref()
        .and_then(crate::model::ParentKind::parse);
    let parent_ca_id = form
        .parent_ca_id
        .as_deref()
        .and_then(|s| s.trim().parse::<i64>().ok());
    let new = crate::ca::NewCa {
        handle: form.handle.trim().to_string(),
        name: form
            .name
            .clone()
            .unwrap_or_else(|| form.handle.trim().to_string()),
        repo_rsync_base: None,
        repo_https_base: None,
        parent_kind: kind,
        parent_ca_id,
    };
    match crate::ca::create_ca(&state, &new) {
        Ok(ca) => {
            state.audit(Some(ca.id), &user.0.name, "ca.create", &ca.handle);
            redir_msg(
                &format!("/ui/cas/{}?tab=exchange", ca.handle),
                "CA created — configure exchange or bootstrap below",
            )
            .into_response()
        }
        Err(e) => redir_err(back, &e.to_string()).into_response(),
    }
}

// ================= CA detail =================

#[derive(Deserialize)]
struct CaQuery {
    #[serde(flatten)]
    flash: Flash,
    tab: Option<String>,
}

async fn ca_page(
    State(state): State<Arc<AppState>>,
    user: UiUser,
    Path(handle): Path<String>,
    Query(q): Query<CaQuery>,
    headers: axum::http::HeaderMap,
) -> Response {
    let ca = match state.ca_by_handle(&handle) {
        Ok(c) => c,
        Err(e) => return redir_err("/ui/cas", &e.to_string()).into_response(),
    };
    let tab = q.tab.unwrap_or_else(|| "overview".into());
    let mini = |c: &crate::model::Ca| CaMini {
        id: c.id,
        handle: c.handle.clone(),
        name: c.name.clone(),
        status: c.status.as_str().to_string(),
        resources: res_counts(c.resources.as_ref()),
    };
    let children: Vec<CaMini> = state
        .storage
        .list_children(ca.id)
        .unwrap_or_default()
        .iter()
        .map(&mini)
        .collect();
    // Candidate parents for the re-parent form: every other active CA.
    let cas_options: Vec<CaMini> = state
        .storage
        .list_cas()
        .unwrap_or_default()
        .iter()
        .filter(|c| c.id != ca.id && c.status == crate::model::CaStatus::Active)
        .map(&mini)
        .collect();
    let mut ca_v = ca_view(&ca);
    if let Some(pid) = ca.parent_ca_id {
        ca_v.parent_handle = state
            .ca_by_id(pid)
            .map(|p| p.handle)
            .unwrap_or_else(|_| format!("#{pid}"));
    }

    let roas = state
        .storage
        .list_roas(ca.id)
        .unwrap_or_default()
        .iter()
        .map(|r| RoaView {
            id: r.id,
            asn: r.asn,
            prefixes: r
                .prefixes
                .iter()
                .map(|p| PfxView {
                    prefix: p.prefix.clone(),
                    max_length: p.max_length.map(|m| m.to_string()).unwrap_or_default(),
                })
                .collect(),
            comment: r.comment.clone(),
            created: fmt_ts(r.created_at),
        })
        .collect();

    let aspas = state
        .storage
        .list_aspas(ca.id)
        .unwrap_or_default()
        .iter()
        .map(|a| AspaView {
            id: a.id,
            customer_as: a.customer_as,
            providers: a
                .providers
                .iter()
                .map(|p| format!("AS{p}"))
                .collect::<Vec<_>>()
                .join(", "),
            comment: a.comment.clone(),
            created: fmt_ts(a.created_at),
        })
        .collect();

    let objects = state
        .storage
        .list_repo_objects(ca.id)
        .unwrap_or_default()
        .iter()
        .map(|o| ObjView {
            filename: o.filename.clone(),
            kind: o.kind.clone(),
            hash: hex::encode(&o.content_hash[..8.min(o.content_hash.len())]),
            size: o.content.len(),
            uri: o.uri.clone(),
            updated: fmt_ts(o.updated_at),
        })
        .collect();

    let raw_anns = crate::bgp::announcements(&state, ca.id, 100).unwrap_or_default();
    let suggs = crate::bgp::suggestions(&state, ca.id).unwrap_or_default();

    // One ROA-index build for both tables.
    let mut pairs: Vec<(String, u32)> = raw_anns
        .iter()
        .map(|a| (a.prefix.clone(), a.origin_asn))
        .collect();
    pairs.extend(suggs.iter().map(|s| (s.prefix.clone(), s.asn)));
    let rov = crate::bgp::rov_pairs(&state, &pairs).unwrap_or_default();

    let suggestions = suggs
        .iter()
        .map(|s| {
            let r = rov
                .get(&(s.prefix.clone(), s.asn))
                .copied()
                .unwrap_or(crate::bgp::Rov::NotFound);
            SuggView {
                prefix: s.prefix.clone(),
                asn: s.asn,
                max_length: s.max_length.map(|m| m.to_string()).unwrap_or_default(),
                seen: s.seen,
                last_seen: fmt_ts(s.last_seen),
                // Already authorized by *some* CA's ROA → nothing to do.
                covered: s.covered || r == crate::bgp::Rov::Valid,
                rov: r.as_str().to_string(),
            }
        })
        .collect();

    let announcements: Vec<AnnView> = raw_anns
        .iter()
        .map(|a| AnnView {
            prefix: a.prefix.clone(),
            origin_asn: a.origin_asn,
            as_path: a.as_path.clone(),
            peer: a.peer.clone(),
            last_seen: fmt_ts(a.last_seen),
            updates: a.updates,
            rov: rov
                .get(&(a.prefix.clone(), a.origin_asn))
                .copied()
                .unwrap_or(crate::bgp::Rov::NotFound)
                .as_str()
                .to_string(),
            // Most recent event for this prefix was a withdrawal.
            withdrawn: a.last_withdrawn > 0 && a.last_withdrawn >= a.last_seen,
        })
        .collect();

    let rov_valid = announcements.iter().filter(|a| a.rov == "valid").count();
    let rov_invalid = announcements.iter().filter(|a| a.rov == "invalid").count();
    let rov_unknown = announcements.len() - rov_valid - rov_invalid;

    let audit = crate::audit::for_ca(&state.storage, ca.id, 100)
        .unwrap_or_default()
        .iter()
        .map(|a| AuditView {
            ts: fmt_ts(a.ts),
            user: a.user.clone(),
            action: a.action.clone(),
            details: a.details.clone(),
        })
        .collect();

    let requests = crate::ca::exchange_server::list_requests(&state, ca.id, None)
        .unwrap_or_default()
        .iter()
        .map(|r| {
            let res = r
                .requested_resources
                .as_deref()
                .and_then(|s| serde_json::from_str::<crate::model::Resources>(s).ok());
            let (a, v4, v6, _) = join_res(res.as_ref());
            let mut parts = Vec::new();
            if !a.is_empty() {
                parts.push(format!("AS: {a}"));
            }
            if !v4.is_empty() {
                parts.push(format!("v4: {v4}"));
            }
            if !v6.is_empty() {
                parts.push(format!("v6: {v6}"));
            }
            ReqView {
                id: r.id,
                child_handle: r.child_handle.clone(),
                status: r.status.clone(),
                badge: match r.status.as_str() {
                    "issued" => "b-active",
                    "rejected" | "revoked" => "b-suspended",
                    _ => "b-pending_parent",
                }
                .to_string(),
                has_cert: r.cert_der.is_some(),
                cert_serial: r.cert_serial.clone().unwrap_or_default(),
                resources: parts.join("; "),
                created: fmt_ts(r.created_at),
                has_parent_response: r.parent_response_xml.is_some(),
            }
        })
        .collect();

    render(&CaPage {
        user: &user.0.name,
        avatar: avatar(&user.0.name),
        admin: user.0.is_admin(),
        msg: q.flash.msg(),
        err: q.flash.err(),
        version: crate::version::display(),
        tab,
        ca: ca_v,
        children,
        cas_options,
        roas,
        aspas,
        ex: ex_view(&state, ca.id),
        delegate_url: delegate_link(&state, &ca, &req_base(&headers)),
        requests,
        objects,
        suggestions,
        announcements,
        rov_valid,
        rov_invalid,
        rov_unknown,
        audit,
    })
    .into_response()
}

#[derive(Deserialize)]
struct BootstrapForm {
    asn: String,
    ipv4: String,
    ipv6: String,
}

async fn bootstrap_form(
    State(state): State<Arc<AppState>>,
    _user: UiUser,
    Path(handle): Path<String>,
    Form(form): Form<BootstrapForm>,
) -> Response {
    let back = format!("/ui/cas/{handle}?tab=exchange");
    let ca = match state.ca_by_handle(&handle) {
        Ok(c) => c,
        Err(e) => return redir_err("/ui/cas", &e.to_string()).into_response(),
    };
    let res = crate::model::Resources {
        asn: parse_csv(&form.asn),
        ipv4: parse_csv(&form.ipv4),
        ipv6: parse_csv(&form.ipv6),
    };
    if res.is_empty() {
        return redir_err(&back, "provide at least one resource").into_response();
    }
    match crate::ca::bootstrap_self_signed(&state, ca.id, &res) {
        Ok(_) => {
            kick_publish(&state, ca.id);
            redir_msg(&back, "trust anchor bootstrapped; publishing").into_response()
        }
        Err(e) => redir_err(&back, &e.to_string()).into_response(),
    }
}

async fn rebootstrap_form(
    State(state): State<Arc<AppState>>,
    user: UiUser,
    Path(handle): Path<String>,
    Form(form): Form<BootstrapForm>,
) -> Response {
    let back = format!("/ui/cas/{handle}");
    let ca = match state.ca_by_handle(&handle) {
        Ok(c) => c,
        Err(e) => return redir_err("/ui/cas", &e.to_string()).into_response(),
    };
    let res = crate::model::Resources {
        asn: parse_csv(&form.asn),
        ipv4: parse_csv(&form.ipv4),
        ipv6: parse_csv(&form.ipv6),
    };
    if res.is_empty() {
        return redir_err(&back, "provide at least one resource").into_response();
    }
    match crate::ca::rebootstrap_ta(&state, ca.id, &res, &user.0.name) {
        Ok(_) => {
            kick_publish(&state, ca.id);
            redir_msg(&back, "trust anchor re-issued with new resources").into_response()
        }
        Err(e) => redir_err(&back, &e.to_string()).into_response(),
    }
}

#[derive(Deserialize)]
struct StatusForm {
    status: String,
}

async fn status_form(
    State(state): State<Arc<AppState>>,
    user: UiUser,
    Path(handle): Path<String>,
    Form(form): Form<StatusForm>,
) -> Response {
    let back = format!("/ui/cas/{handle}");
    let Some(status) = crate::model::CaStatus::parse(&form.status) else {
        return redir_err(&back, "invalid status").into_response();
    };
    let ca = match state.ca_by_handle(&handle) {
        Ok(c) => c,
        Err(e) => return redir_err("/ui/cas", &e.to_string()).into_response(),
    };
    match crate::ca::set_status(&state, ca.id, status, &user.0.name) {
        Ok(_) => redir_msg(&back, &format!("status → {}", status.as_str())).into_response(),
        Err(e) => redir_err(&back, &e.to_string()).into_response(),
    }
}

/// Manual republish trigger (the dirty-flag loop also republishes, this
/// forces an immediate snapshot + remote sync).
async fn publish_now_form(
    State(state): State<Arc<AppState>>,
    _user: UiUser,
    Path(handle): Path<String>,
) -> Response {
    let back = format!("/ui/cas/{handle}");
    let ca = match state.ca_by_handle(&handle) {
        Ok(c) => c,
        Err(e) => return redir_err("/ui/cas", &e.to_string()).into_response(),
    };
    match crate::publish::republish(&state, ca.id) {
        Ok(_) => redir_msg(&back, "repository republished").into_response(),
        Err(e) => redir_err(&back, &format!("publish failed: {e}")).into_response(),
    }
}

async fn delete_ca_form(
    State(state): State<Arc<AppState>>,
    user: UiUser,
    Path(handle): Path<String>,
) -> Response {
    if !user.0.is_admin() {
        return redir_err("/ui/cas", "admin required").into_response();
    }
    let ca = match state.ca_by_handle(&handle) {
        Ok(c) => c,
        Err(e) => return redir_err("/ui/cas", &e.to_string()).into_response(),
    };
    match crate::ca::delete_ca(&state, ca.id, &user.0.name) {
        Ok(()) => redir_msg("/ui/cas", "CA deleted").into_response(),
        Err(e) => redir_err(&format!("/ui/cas/{handle}"), &e.to_string()).into_response(),
    }
}

// ================= exchange =================

async fn exchange_start(
    State(state): State<Arc<AppState>>,
    _user: UiUser,
    Path(handle): Path<String>,
) -> Response {
    let back = format!("/ui/cas/{handle}?tab=exchange");
    let ca = match state.ca_by_handle(&handle) {
        Ok(c) => c,
        Err(e) => return redir_err("/ui/cas", &e.to_string()).into_response(),
    };
    let empty = crate::model::Resources::default();
    match crate::ca::prepare_exchange(&state, ca.id, &empty) {
        Ok(_) => {
            kick_publish(&state, ca.id);
            redir_msg(&back, "exchange prepared").into_response()
        }
        Err(e) => redir_err(&back, &e.to_string()).into_response(),
    }
}

async fn download_child_request(
    State(state): State<Arc<AppState>>,
    _user: UiUser,
    Path(handle): Path<String>,
) -> Response {
    let ca = match state.ca_by_handle(&handle) {
        Ok(c) => c,
        Err(e) => return redir_err("/ui/cas", &e.to_string()).into_response(),
    };
    match crate::ca::exchange::child_request_xml(&state, ca.id) {
        Ok(xml) => ([(axum::http::header::CONTENT_TYPE, "application/xml")], xml).into_response(),
        Err(e) => {
            redir_err(&format!("/ui/cas/{handle}?tab=exchange"), &e.to_string()).into_response()
        }
    }
}

async fn download_csr(
    State(state): State<Arc<AppState>>,
    _user: UiUser,
    Path(handle): Path<String>,
) -> Response {
    let ca = match state.ca_by_handle(&handle) {
        Ok(c) => c,
        Err(e) => return redir_err("/ui/cas", &e.to_string()).into_response(),
    };
    match crate::ca::exchange::csr_der(&state, ca.id) {
        Ok(der) => (
            [(axum::http::header::CONTENT_TYPE, "application/pkcs10")],
            der,
        )
            .into_response(),
        Err(e) => {
            redir_err(&format!("/ui/cas/{handle}?tab=exchange"), &e.to_string()).into_response()
        }
    }
}

#[derive(Deserialize)]
struct XmlForm {
    xml: String,
}

async fn exchange_response(
    State(state): State<Arc<AppState>>,
    user: UiUser,
    Path(handle): Path<String>,
    Form(form): Form<XmlForm>,
) -> Response {
    let back = format!("/ui/cas/{handle}?tab=exchange");
    let ca = match state.ca_by_handle(&handle) {
        Ok(c) => c,
        Err(e) => return redir_err("/ui/cas", &e.to_string()).into_response(),
    };
    match crate::ca::exchange::import_parent_response(&state, ca.id, &form.xml, &user.0.name) {
        Ok(_) => redir_msg(&back, "parent response imported; CSR generated").into_response(),
        Err(e) => redir_err(&back, &e.to_string()).into_response(),
    }
}

#[derive(Deserialize)]
struct CertForm {
    cert: String,
}

async fn exchange_cert(
    State(state): State<Arc<AppState>>,
    user: UiUser,
    Path(handle): Path<String>,
    Form(form): Form<CertForm>,
) -> Response {
    let back = format!("/ui/cas/{handle}?tab=exchange");
    let ca = match state.ca_by_handle(&handle) {
        Ok(c) => c,
        Err(e) => return redir_err("/ui/cas", &e.to_string()).into_response(),
    };
    let der = match decode_cert(&form.cert) {
        Ok(d) => d,
        Err(e) => return redir_err(&back, &e).into_response(),
    };
    match crate::ca::exchange::import_cert(&state, ca.id, der, &user.0.name) {
        Ok(_) => {
            kick_publish(&state, ca.id);
            redir_msg(&back, "certificate imported; CA active").into_response()
        }
        Err(e) => redir_err(&back, &e.to_string()).into_response(),
    }
}

fn decode_cert(input: &str) -> std::result::Result<Vec<u8>, String> {
    use base64::Engine;
    let s = input.trim();
    if s.starts_with("-----BEGIN") {
        let b64: String = s
            .lines()
            .filter(|l| !l.starts_with("-----"))
            .collect::<String>();
        base64::engine::general_purpose::STANDARD
            .decode(b64)
            .map_err(|e| format!("bad PEM: {e}"))
    } else {
        base64::engine::general_purpose::STANDARD
            .decode(s)
            .map_err(|e| format!("bad base64: {e}"))
    }
}

#[derive(Deserialize)]
struct ServiceUriForm {
    service_uri: String,
}

#[derive(Deserialize)]
struct ReparentForm {
    parent_kind: String,
    parent_ca_id: String,
    service_uri: String,
    asn: String,
    ipv4: String,
    ipv6: String,
}

async fn reparent_form(
    State(state): State<Arc<AppState>>,
    user: UiUser,
    Path(handle): Path<String>,
    Form(form): Form<ReparentForm>,
) -> Response {
    let back = format!("/ui/cas/{handle}?tab=exchange");
    let ca = match state.ca_by_handle(&handle) {
        Ok(c) => c,
        Err(e) => return redir_err("/ui/cas", &e.to_string()).into_response(),
    };
    let kind = match crate::model::ParentKind::parse(form.parent_kind.trim()) {
        Some(k) => k,
        None => return redir_err(&back, "unknown parent kind").into_response(),
    };
    let parent_ca_id = form.parent_ca_id.trim().parse::<i64>().ok();
    let requested = crate::model::Resources {
        asn: parse_csv(&form.asn),
        ipv4: parse_csv(&form.ipv4),
        ipv6: parse_csv(&form.ipv6),
    };
    let spec = crate::ca::ReparentSpec {
        parent_kind: kind,
        parent_ca_id,
        service_uri: if form.service_uri.trim().is_empty() {
            None
        } else {
            Some(form.service_uri.trim().to_string())
        },
        requested: if requested.is_empty() {
            None
        } else {
            Some(requested)
        },
    };
    match crate::ca::reparent_ca(&state, ca.id, &spec, &user.0.name).await {
        Ok(_) => {
            kick_publish(&state, ca.id);
            redir_msg(&back, "re-parented; exchange restarted").into_response()
        }
        Err(e) => redir_err(&back, &e.to_string()).into_response(),
    }
}

async fn service_uri_form(
    State(state): State<Arc<AppState>>,
    _user: UiUser,
    Path(handle): Path<String>,
    Form(form): Form<ServiceUriForm>,
) -> Response {
    let back = format!("/ui/cas/{handle}?tab=exchange");
    let ca = match state.ca_by_handle(&handle) {
        Ok(c) => c,
        Err(e) => return redir_err("/ui/cas", &e.to_string()).into_response(),
    };
    match crate::ca::exchange::set_service_uri(&state, ca.id, form.service_uri.trim()) {
        Ok(()) => redir_msg(&back, "service URI saved").into_response(),
        Err(e) => redir_err(&back, &e.to_string()).into_response(),
    }
}

async fn prov_issue_form(
    State(state): State<Arc<AppState>>,
    user: UiUser,
    Path(handle): Path<String>,
) -> Response {
    let back = format!("/ui/cas/{handle}?tab=exchange");
    let ca = match state.ca_by_handle(&handle) {
        Ok(c) => c,
        Err(e) => return redir_err("/ui/cas", &e.to_string()).into_response(),
    };
    match crate::ca::exchange::provisioning_issue(&state, ca.id, None, &user.0.name).await {
        Ok(_) => {
            kick_publish(&state, ca.id);
            redir_msg(&back, "certificate issued by parent").into_response()
        }
        Err(e) => redir_err(&back, &e.to_string()).into_response(),
    }
}

// ---- parent-side exchange (this CA as parent) ----

async fn submit_child_request_form(
    State(state): State<Arc<AppState>>,
    user: UiUser,
    Path(handle): Path<String>,
    Form(form): Form<XmlForm>,
) -> Response {
    let back = format!("/ui/cas/{handle}?tab=exchange");
    let ca = match state.ca_by_handle(&handle) {
        Ok(c) => c,
        Err(e) => return redir_err("/ui/cas", &e.to_string()).into_response(),
    };
    match crate::ca::exchange_server::handle_child_request(&state, ca.id, &form.xml, &user.0.name) {
        Ok(req) => redir_msg(
            &back,
            &format!(
                "child request #{} from {} accepted — parent_response ready",
                req.id, req.child_handle
            ),
        )
        .into_response(),
        Err(e) => redir_err(&back, &e.to_string()).into_response(),
    }
}

#[derive(Deserialize)]
struct RejectReqForm {
    back: Option<String>,
}

async fn reject_request_form(
    State(state): State<Arc<AppState>>,
    user: UiUser,
    Path(id): Path<i64>,
    Form(form): Form<RejectReqForm>,
) -> Response {
    let back = form.back.clone().unwrap_or_else(|| "/ui/cas".to_string());
    match crate::ca::exchange_server::reject_request(&state, id, &user.0.name) {
        Ok(_) => redir_msg(&back, "request rejected").into_response(),
        Err(e) => redir_err(&back, &e.to_string()).into_response(),
    }
}

#[derive(Deserialize)]
struct IssueReqForm {
    csr: String,
    asn: String,
    ipv4: String,
    ipv6: String,
    back: Option<String>,
}

async fn issue_request_form(
    State(state): State<Arc<AppState>>,
    user: UiUser,
    Path(id): Path<i64>,
    Form(form): Form<IssueReqForm>,
) -> Response {
    let back = form.back.clone().unwrap_or_else(|| "/ui/cas".to_string());
    let res = crate::model::Resources {
        asn: parse_csv(&form.asn),
        ipv4: parse_csv(&form.ipv4),
        ipv6: parse_csv(&form.ipv6),
    };
    if res.is_empty() {
        return redir_err(&back, "provide at least one resource to allocate").into_response();
    }
    let der = match decode_cert(&form.csr) {
        Ok(d) => d,
        Err(e) => return redir_err(&back, &e).into_response(),
    };
    match crate::ca::exchange_server::issue_request_cert(&state, id, &der, &res, &user.0.name) {
        Ok(_) => {
            kick_publish_parent(&state, id);
            redir_msg(&back, "certificate issued; published to repository").into_response()
        }
        Err(e) => redir_err(&back, &e.to_string()).into_response(),
    }
}

/// Mark the parent CA dirty after an exchange issuance.
fn kick_publish_parent(state: &Arc<AppState>, request_id: i64) {
    if let Ok(Some(req)) = state.storage.get_exchange_request(request_id) {
        state.mark_dirty(req.parent_ca_id);
    }
}

// ================= ROAs =================

#[derive(Deserialize)]
struct AddRoaForm {
    asn: String,
    prefixes: String,
    comment: Option<String>,
}

async fn add_roa_form(
    State(state): State<Arc<AppState>>,
    user: UiUser,
    Path(handle): Path<String>,
    Form(form): Form<AddRoaForm>,
) -> Response {
    let back = format!("/ui/cas/{handle}?tab=roas");
    let ca = match state.ca_by_handle(&handle) {
        Ok(c) => c,
        Err(e) => return redir_err("/ui/cas", &e.to_string()).into_response(),
    };
    let Ok(asn) = form.asn.trim().parse::<u32>() else {
        return redir_err(&back, "invalid ASN").into_response();
    };
    let mut prefixes = Vec::new();
    for line in form.prefixes.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let mut it = line.split_whitespace();
        let p = it.next().unwrap_or("");
        let ml = it.next().and_then(|m| m.parse::<u8>().ok());
        if crate::model::parse_prefix(p).is_err() {
            return redir_err(&back, &format!("invalid prefix {p:?}")).into_response();
        }
        prefixes.push(crate::model::RoaPrefix {
            prefix: p.to_string(),
            max_length: ml,
        });
    }
    if prefixes.is_empty() {
        return redir_err(&back, "no prefixes given").into_response();
    }
    match crate::ca::add_roa(
        &state,
        ca.id,
        asn,
        prefixes,
        form.comment.as_deref().unwrap_or(""),
        &user.0.name,
    ) {
        Ok(_) => {
            kick_publish(&state, ca.id);
            redir_msg(&back, "ROA added").into_response()
        }
        Err(e) => redir_err(&back, &e.to_string()).into_response(),
    }
}

async fn delete_roa_form(
    State(state): State<Arc<AppState>>,
    user: UiUser,
    Path(id): Path<i64>,
) -> Response {
    match crate::ca::delete_roa(&state, id, &user.0.name) {
        Ok(r) => {
            kick_publish(&state, r.ca_id);
            let handle = state
                .ca_by_id(r.ca_id)
                .map(|c| c.handle)
                .unwrap_or_default();
            redir_msg(&format!("/ui/cas/{handle}?tab=roas"), "ROA deleted").into_response()
        }
        Err(e) => redir_err("/ui/cas", &e.to_string()).into_response(),
    }
}

#[derive(Deserialize)]
struct AddAspaForm {
    customer_as: String,
    providers: String,
    comment: Option<String>,
}

async fn add_aspa_form(
    State(state): State<Arc<AppState>>,
    user: UiUser,
    Path(handle): Path<String>,
    Form(form): Form<AddAspaForm>,
) -> Response {
    let back = format!("/ui/cas/{handle}?tab=aspas");
    let ca = match state.ca_by_handle(&handle) {
        Ok(c) => c,
        Err(e) => return redir_err("/ui/cas", &e.to_string()).into_response(),
    };
    let Ok(customer_as) = form.customer_as.trim().parse::<u32>() else {
        return redir_err(&back, "invalid customer ASN").into_response();
    };
    let mut providers = Vec::new();
    for tok in form.providers.split([',', ' ', '\n']) {
        let tok = tok.trim().trim_start_matches("AS").trim();
        if tok.is_empty() {
            continue;
        }
        match tok.parse::<u32>() {
            Ok(a) => providers.push(a),
            Err(_) => {
                return redir_err(&back, &format!("invalid provider AS {tok:?}")).into_response()
            }
        }
    }
    if providers.is_empty() {
        return redir_err(&back, "no provider ASes given").into_response();
    }
    match crate::ca::add_aspa(
        &state,
        ca.id,
        customer_as,
        providers,
        form.comment.as_deref().unwrap_or(""),
        &user.0.name,
    ) {
        Ok(_) => {
            kick_publish(&state, ca.id);
            redir_msg(&back, "ASPA added").into_response()
        }
        Err(e) => redir_err(&back, &e.to_string()).into_response(),
    }
}

async fn delete_aspa_form(
    State(state): State<Arc<AppState>>,
    user: UiUser,
    Path(id): Path<i64>,
) -> Response {
    match crate::ca::delete_aspa(&state, id, &user.0.name) {
        Ok(a) => {
            kick_publish(&state, a.ca_id);
            let handle = state
                .ca_by_id(a.ca_id)
                .map(|c| c.handle)
                .unwrap_or_default();
            redir_msg(&format!("/ui/cas/{handle}?tab=aspas"), "ASPA deleted").into_response()
        }
        Err(e) => redir_err("/ui/cas", &e.to_string()).into_response(),
    }
}

// ================= audit =================

async fn audit_page(
    State(state): State<Arc<AppState>>,
    user: UiUser,
    Query(f): Query<Flash>,
) -> Html<String> {
    let entries = crate::audit::recent(&state.storage, 300).unwrap_or_default();
    let cas: std::collections::HashMap<i64, String> = state
        .storage
        .list_cas()
        .unwrap_or_default()
        .into_iter()
        .map(|c| (c.id, c.handle))
        .collect();
    render(&AuditPage {
        user: &user.0.name,
        avatar: avatar(&user.0.name),
        admin: user.0.is_admin(),
        msg: f.msg(),
        err: f.err(),
        version: crate::version::display(),
        entries: entries
            .iter()
            .map(|a| AuditRow {
                ts: fmt_ts(a.ts),
                user: a.user.clone(),
                ca_handle: a
                    .ca_id
                    .and_then(|id| cas.get(&id).cloned())
                    .unwrap_or_default(),
                action: a.action.clone(),
                details: a.details.clone(),
            })
            .collect(),
    })
}

// ================= admin =================

fn require_admin(user: &UiUser) -> bool {
    user.0.is_admin()
}

async fn admin_page(
    State(state): State<Arc<AppState>>,
    user: UiUser,
    Query(q): Query<AdminQuery>,
) -> Response {
    if !require_admin(&user) {
        return redir_err("/ui/", "admin required").into_response();
    }
    let users = state
        .storage
        .list_users()
        .unwrap_or_default()
        .iter()
        .map(|u| UserView {
            id: u.id,
            username: u.username.clone(),
            role: u.role.clone(),
            created: fmt_ts(u.created_at),
        })
        .collect();
    let tokens = state
        .storage
        .list_tokens()
        .unwrap_or_default()
        .iter()
        .map(|t| TokenView {
            id: t.id,
            name: t.name.clone(),
            prefix: t.prefix.clone(),
            created: fmt_ts(t.created_at),
            last_used: t.last_used.map(fmt_ts).unwrap_or_else(|| "never".into()),
        })
        .collect();
    let backups = state
        .storage
        .list_backups(50)
        .unwrap_or_default()
        .iter()
        .map(|b| BackupView {
            id: b.id,
            ts: fmt_ts(b.ts),
            destination: b.destination.clone(),
            location: b.location.clone(),
            size: fmt_size(b.size_bytes),
            encrypted: b.encrypted,
            status: b.status.clone(),
            error: b.error.clone().unwrap_or_default(),
        })
        .collect();
    let cas: std::collections::HashMap<i64, String> = state
        .storage
        .list_cas()
        .unwrap_or_default()
        .into_iter()
        .map(|c| (c.id, c.handle))
        .collect();
    let notifications = state
        .storage
        .recent_notifications(50)
        .unwrap_or_default()
        .iter()
        .map(|n| NotifView {
            ts: fmt_ts(n.ts),
            kind: n.kind.clone(),
            ca_handle: n
                .ca_id
                .and_then(|id| cas.get(&id).cloned())
                .unwrap_or_default(),
            payload: n.payload_json.chars().take(160).collect(),
        })
        .collect();
    render(&AdminPage {
        user: &user.0.name,
        avatar: avatar(&user.0.name),
        admin: true,
        msg: q.flash.msg(),
        err: q.flash.err(),
        version: crate::version::display(),
        users,
        tokens,
        backups,
        notifications,
        new_token: q.token.unwrap_or_default(),
    })
    .into_response()
}

async fn help_page(
    State(_state): State<Arc<AppState>>,
    user: UiUser,
    Query(q): Query<AdminQuery>,
) -> Response {
    render(&HelpPage {
        user: &user.0.name,
        avatar: avatar(&user.0.name),
        admin: user.0.is_admin(),
        msg: q.flash.msg(),
        err: q.flash.err(),
        version: crate::version::display(),
    })
    .into_response()
}

// ================= security =================

async fn security_page(
    State(state): State<Arc<AppState>>,
    user: UiUser,
    Query(q): Query<AdminQuery>,
) -> Response {
    let r = match crate::security::report(&state) {
        Ok(r) => r,
        Err(e) => return redir_err("/ui/", &e.to_string()).into_response(),
    };
    let now = crate::model::now();
    render(&SecurityPage {
        user: &user.0.name,
        avatar: avatar(&user.0.name),
        admin: user.0.is_admin(),
        msg: q.flash.msg(),
        err: q.flash.err(),
        version: crate::version::display(),
        bgp_enabled: r.bgp_enabled,
        last_update: if r.last_update > 0 {
            format!("{} ago", fmt_dur(now - r.last_update))
        } else {
            "never".to_string()
        },
        anns_total: r.totals.announcements,
        anns_withdrawn: r.totals.withdrawn,
        cas_active: r.totals.active_cas,
        roas_total: r.totals.roas,
        aspas_total: r.totals.aspas,
        rov_valid: r.rov.valid,
        rov_invalid: r.rov.invalid,
        rov_not_found: r.rov.not_found,
        invalid: r
            .invalid
            .iter()
            .map(|i| SecInvalidRow {
                ca: i.ca_handle.clone(),
                prefix: i.prefix.clone(),
                asn: i.origin_asn,
                paths: i.paths,
                updates: i.updates,
                last_seen: fmt_ts(i.last_seen),
            })
            .collect(),
        uncovered: r
            .uncovered
            .iter()
            .map(|u| SecUncoveredRow {
                ca: u.ca_handle.clone(),
                prefix: u.prefix.clone(),
                asn: u.origin_asn,
                updates: u.updates,
                last_seen: fmt_ts(u.last_seen),
            })
            .collect(),
        expiring: r
            .expiring
            .iter()
            .map(|e| SecExpRow {
                handle: e.handle.clone(),
                days_left: e.days_left,
                not_after: e.not_after.clone(),
            })
            .collect(),
    })
    .into_response()
}

// ================= delegation portal (public, key-gated) =================

#[derive(Template)]
#[template(path = "delegate.html")]
struct DelegatePage {
    handle: String,
    key: String,
    done: bool,
    error: String,
    version: String,
}

/// Public form: paste an RFC 8183 `child_request` XML. The `key` query
/// parameter is the per-CA capability token — wrong/missing keys get a
/// plain 404 so CA existence isn't revealed.
async fn delegate_page(
    State(state): State<Arc<AppState>>,
    Path(handle): Path<String>,
    Query(q): Query<DelegateQuery>,
) -> Response {
    let Some(ca) = crate::ca::exchange_server::delegation_parent(&state, &handle, &q.key) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    render(&DelegatePage {
        handle: ca.handle.clone(),
        key: q.key,
        done: false,
        error: String::new(),
        version: crate::version::display(),
    })
    .into_response()
}

#[derive(Deserialize)]
struct DelegateQuery {
    key: String,
}

#[derive(Deserialize)]
struct DelegateForm {
    key: String,
    child_request: String,
}

async fn delegate_submit(
    State(state): State<Arc<AppState>>,
    Path(handle): Path<String>,
    Form(form): Form<DelegateForm>,
) -> Response {
    let page = |done: bool, error: String| {
        render(&DelegatePage {
            handle: handle.clone(),
            key: form.key.clone(),
            done,
            error,
            version: crate::version::display(),
        })
        .into_response()
    };
    let Some(ca) = crate::ca::exchange_server::delegation_parent(&state, &handle, &form.key) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    // Same throttle bucket style as logins: 5 bad submissions locks for
    // 5 minutes (key-guessing protection).
    let bucket = format!("delegate:{handle}");
    if state.login_throttle_check(&bucket).is_err() {
        return page(false, "too many attempts, try again later".into());
    }
    let xml = form.child_request.trim();
    if xml.is_empty() || xml.len() > 256 * 1024 {
        state.login_failed(&bucket);
        return page(false, "paste the child_request XML (max 256 KiB)".into());
    }
    match crate::ca::exchange_server::handle_child_request(&state, ca.id, xml, "delegate-portal") {
        Ok(req) => {
            state.login_succeeded(&bucket);
            state.audit(
                Some(ca.id),
                "delegate-portal",
                "exchange.child_request",
                &format!("request #{} via delegation link", req.id),
            );
            page(true, String::new())
        }
        Err(e) => {
            state.login_failed(&bucket);
            page(false, e.to_string())
        }
    }
}

// ---- admin: delegation token management ----

async fn delegate_token_form(
    State(state): State<Arc<AppState>>,
    user: UiUser,
    Path(handle): Path<String>,
) -> Response {
    if !require_admin(&user) {
        return redir_err(&format!("/ui/cas/{handle}"), "admin required").into_response();
    }
    let Ok(ca) = state.ca_by_handle(&handle) else {
        return redir_err("/ui/cas", "CA not found").into_response();
    };
    match crate::ca::exchange_server::set_delegation_token(&state, ca.id) {
        Ok(_) => {
            state.audit(Some(ca.id), &user.0.name, "delegate.token", "generated");
            redir_msg(
                &format!("/ui/cas/{handle}?tab=exchange"),
                "delegation link ready",
            )
            .into_response()
        }
        Err(e) => redir_err(&format!("/ui/cas/{handle}"), &e.to_string()).into_response(),
    }
}

async fn delegate_revoke_form(
    State(state): State<Arc<AppState>>,
    user: UiUser,
    Path(handle): Path<String>,
) -> Response {
    if !require_admin(&user) {
        return redir_err(&format!("/ui/cas/{handle}"), "admin required").into_response();
    }
    if let Ok(ca) = state.ca_by_handle(&handle) {
        let _ = crate::ca::exchange_server::clear_delegation_token(&state, ca.id);
        state.audit(Some(ca.id), &user.0.name, "delegate.token", "revoked");
    }
    redir_msg(
        &format!("/ui/cas/{handle}?tab=exchange"),
        "delegation link revoked",
    )
    .into_response()
}

#[derive(Deserialize)]
struct AdminQuery {
    #[serde(flatten)]
    flash: Flash,
    token: Option<String>,
}

fn fmt_size(bytes: i64) -> String {
    let b = bytes.max(0) as f64;
    if b >= 1_048_576.0 {
        format!("{:.1} MiB", b / 1_048_576.0)
    } else if b >= 1024.0 {
        format!("{:.1} KiB", b / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

#[derive(Deserialize)]
struct UserForm {
    username: String,
    password: String,
    role: Option<String>,
}

async fn create_user_form(
    State(state): State<Arc<AppState>>,
    user: UiUser,
    Form(form): Form<UserForm>,
) -> Response {
    let back = "/ui/admin";
    if !require_admin(&user) {
        return redir_err(back, "admin required").into_response();
    }
    if form.username.trim().is_empty() || form.password.len() < 8 {
        return redir_err(back, "username required, password ≥ 8 chars").into_response();
    }
    if !crate::api::valid_username(form.username.trim()) {
        return redir_err(back, "username must be 1-64 chars of [a-zA-Z0-9_.@-]").into_response();
    }
    let role = form.role.unwrap_or_else(|| "user".into());
    if !matches!(role.as_str(), "admin" | "user") {
        return redir_err(back, "role must be admin or user").into_response();
    }
    let hash = auth::hash_password(&form.password);
    match state
        .storage
        .insert_user(form.username.trim(), &hash, &role)
    {
        Ok(_) => {
            state.audit(None, &user.0.name, "user.create", form.username.trim());
            redir_msg(back, "user created").into_response()
        }
        Err(e) => redir_err(back, &e.to_string()).into_response(),
    }
}

// ================= account =================

async fn account_page(
    State(_state): State<Arc<AppState>>,
    user: UiUser,
    Query(q): Query<AdminQuery>,
) -> Response {
    render(&AccountPage {
        user: &user.0.name,
        avatar: avatar(&user.0.name),
        admin: user.0.is_admin(),
        msg: q.flash.msg(),
        err: q.flash.err(),
        version: crate::version::display(),
        username: &user.0.name,
        role: &user.0.role,
    })
    .into_response()
}

#[derive(Deserialize)]
struct PasswordForm {
    current_password: String,
    new_password: String,
    confirm_password: String,
}

/// Self-service password change — always requires the current password,
/// and invalidates the user's other sessions on success.
async fn change_own_password_form(
    State(state): State<Arc<AppState>>,
    user: UiUser,
    Form(form): Form<PasswordForm>,
) -> Response {
    let back = "/ui/account";
    if user.0.via_token || form.new_password != form.confirm_password {
        return redir_err(back, "passwords do not match").into_response();
    }
    if form.new_password.len() < 8 {
        return redir_err(back, "new password must be ≥ 8 chars").into_response();
    }
    let me = match state.storage.get_user_by_name(&user.0.name) {
        Ok(Some(u)) => u,
        _ => return redir_err(back, "unknown user").into_response(),
    };
    if !auth::verify_password(&form.current_password, &me.password_hash) {
        return redir_err(back, "current password incorrect").into_response();
    }
    let hash = auth::hash_password(&form.new_password);
    let _ = state.storage.update_user_password(me.id, &hash);
    state.audit(None, &user.0.name, "user.password", "self-service change");
    // Sessions were just invalidated — including this one. Send the user
    // back to login with a notice instead of a broken redirect.
    Redirect::to(&format!(
        "/ui/login?msg={}",
        enc("password changed — please log in again")
    ))
    .into_response()
}

/// Admin resets another user's password (no current password needed).
async fn admin_reset_password_form(
    State(state): State<Arc<AppState>>,
    user: UiUser,
    Path(id): Path<i64>,
    Form(form): Form<AdminPasswordForm>,
) -> Response {
    let back = "/ui/admin";
    if !require_admin(&user) {
        return redir_err(back, "admin required").into_response();
    }
    if form.new_password.len() < 8 {
        return redir_err(back, "new password must be ≥ 8 chars").into_response();
    }
    let hash = auth::hash_password(&form.new_password);
    match state.storage.update_user_password(id, &hash) {
        Ok(true) => {
            state.audit(
                None,
                &user.0.name,
                "user.password",
                &format!("admin reset id={id}"),
            );
            redir_msg(back, "password reset").into_response()
        }
        Ok(false) => redir_err(back, "user not found").into_response(),
        Err(e) => redir_err(back, &e.to_string()).into_response(),
    }
}

#[derive(Deserialize)]
struct AdminPasswordForm {
    new_password: String,
}

async fn delete_user_form(
    State(state): State<Arc<AppState>>,
    user: UiUser,
    Path(id): Path<i64>,
) -> Response {
    if !require_admin(&user) {
        return redir_err("/ui/admin", "admin required").into_response();
    }
    // Refuse self-delete and deleting the last admin (same as the API).
    if let Ok(Some(me)) = state.storage.get_user_by_name(&user.0.name) {
        if me.id == id {
            return redir_err("/ui/admin", "cannot delete your own account").into_response();
        }
    }
    let users = state.storage.list_users().unwrap_or_default();
    let admins = users.iter().filter(|u| u.role == "admin").count();
    if let Some(t) = users.iter().find(|u| u.id == id) {
        if t.role == "admin" && admins <= 1 {
            return redir_err("/ui/admin", "cannot delete the last admin user").into_response();
        }
    }
    let _ = state.storage.delete_user(id);
    state.audit(None, &user.0.name, "user.delete", &id.to_string());
    redir_msg("/ui/admin", "user deleted").into_response()
}

#[derive(Deserialize)]
struct TokenForm {
    name: String,
    role: Option<String>,
}

async fn create_token_form(
    State(state): State<Arc<AppState>>,
    user: UiUser,
    Form(form): Form<TokenForm>,
) -> Response {
    let back = "/ui/admin";
    if !require_admin(&user) {
        return redir_err(back, "admin required").into_response();
    }
    let role = form.role.unwrap_or_else(|| "admin".into());
    if !matches!(role.as_str(), "admin" | "user") {
        return redir_err(back, "role must be admin or user").into_response();
    }
    let token = auth::new_token("xrg");
    let hash = auth::token_hash(&token);
    match state.storage.insert_token(form.name.trim(), &hash, &role) {
        Ok(_) => {
            state.audit(None, &user.0.name, "token.create", form.name.trim());
            // Token shown once via redirect.
            Redirect::to(&format!("/ui/admin?token={}", enc(&token))).into_response()
        }
        Err(e) => redir_err(back, &e.to_string()).into_response(),
    }
}

async fn revoke_token_form(
    State(state): State<Arc<AppState>>,
    user: UiUser,
    Path(id): Path<i64>,
) -> Response {
    if !require_admin(&user) {
        return redir_err("/ui/admin", "admin required").into_response();
    }
    let _ = state.storage.revoke_token(id);
    state.audit(None, &user.0.name, "token.revoke", &id.to_string());
    redir_msg("/ui/admin", "token revoked").into_response()
}

async fn run_backup_form(State(state): State<Arc<AppState>>, user: UiUser) -> Response {
    if !require_admin(&user) {
        return redir_err("/ui/admin", "admin required").into_response();
    }
    match crate::backup::run_backup(&state).await {
        Ok(done) => {
            state.audit(None, &user.0.name, "backup.run", &done.join(","));
            redir_msg("/ui/admin", "backup completed").into_response()
        }
        Err(e) => redir_err("/ui/admin", &e.to_string()).into_response(),
    }
}

async fn download_backup_form(Path(id): Path<i64>) -> Response {
    Redirect::to(&format!("/api/v1/backups/{id}/download")).into_response()
}

async fn test_notification_form(State(state): State<Arc<AppState>>, user: UiUser) -> Response {
    if !require_admin(&user) {
        return redir_err("/ui/admin", "admin required").into_response();
    }
    state.notify(
        "test.ping",
        None,
        serde_json::json!({"message": "test notification", "by": user.0.name}),
    );
    state.audit(None, &user.0.name, "notification.test", "");
    redir_msg("/ui/admin", "test notification queued").into_response()
}
