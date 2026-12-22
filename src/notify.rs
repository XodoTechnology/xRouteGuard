//! Outbound notifications: persists events and delivers them to the
//! configured webhook URL.

use crate::app::AppState;
use std::sync::Arc;
use std::time::Duration;

/// Deliver a single notification row to the webhook (if configured).
/// Marks the row delivered on 2xx.
pub async fn deliver(state: &Arc<AppState>, id: i64, kind: &str, payload: &str) {
    let Some(url) = state.config.notify.webhook_url.clone() else {
        // No webhook: just mark delivered so it doesn't pile up.
        let _ = state.storage.mark_notification_delivered(id);
        return;
    };

    let body = serde_json::json!({
        "kind": kind,
        "payload": serde_json::from_str::<serde_json::Value>(payload)
            .unwrap_or_else(|_| serde_json::Value::String(payload.to_string())),
        "ts": crate::model::now(),
    });

    // http_strict refuses redirects: a webhook URL that 3xxs to an
    // internal address must not bypass the operator's intent.
    let mut req = state.http_strict.post(&url).json(&body);
    if let Some(tok) = &state.config.notify.webhook_token {
        req = req.bearer_auth(tok);
    }
    match tokio::time::timeout(Duration::from_secs(15), req.send()).await {
        Ok(Ok(resp)) if resp.status().is_success() => {
            let _ = state.storage.mark_notification_delivered(id);
        }
        Ok(Ok(resp)) => {
            tracing::warn!("webhook {} returned {}", url, resp.status());
        }
        Ok(Err(e)) => {
            tracing::warn!("webhook delivery failed: {e}");
        }
        Err(_) => {
            tracing::warn!("webhook delivery timed out");
        }
    }
}

/// Background loop: drain undelivered notifications every few seconds,
/// plus an hourly certificate-expiry sweep.
pub async fn run(state: Arc<AppState>) {
    let mut interval = tokio::time::interval(Duration::from_secs(5));
    let mut last_expiry_sweep = 0i64;
    loop {
        interval.tick().await;
        let rows = match state.storage.undelivered_notifications(50) {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!("notification poll failed: {e}");
                continue;
            }
        };
        for n in rows {
            deliver(&state, n.id, &n.kind, &n.payload_json).await;
        }

        // Hourly cert expiry sweep + expired-session cleanup.
        let now = crate::model::now();
        if now - last_expiry_sweep >= 3600 {
            last_expiry_sweep = now;
            expiry_sweep(&state);
            if let Err(e) = state.storage.delete_expired_sessions() {
                tracing::warn!("session cleanup failed: {e}");
            }
        }
    }
}

/// Warn once per certificate when it enters the configured expiry window.
fn expiry_sweep(state: &Arc<AppState>) {
    use sha2::{Digest, Sha256};
    let warn_days = state.config.notify.cert_expiry_warn_days as i64;
    if warn_days <= 0 {
        return;
    }
    let cas = match state.storage.list_cas() {
        Ok(c) => c,
        Err(_) => return,
    };
    let now = crate::model::now();
    for ca in cas {
        if ca.status != crate::model::CaStatus::Active {
            continue;
        }
        let Some(der) = &ca.cert_der else { continue };
        let Ok(cert) = crate::ca::cert::parse_cert(der) else {
            continue;
        };
        let not_after: chrono::DateTime<chrono::Utc> = cert.validity().not_after().into();
        let days_left = (not_after.timestamp() - now) / 86_400;
        if days_left > warn_days {
            continue;
        }
        // Dedup: warn once per certificate (fingerprint of the DER).
        let fp = hex::encode(&Sha256::digest(der)[..16]);
        let key = format!("expiry_warned:{}", ca.id);
        if state.storage.get_setting(&key).ok().flatten().as_deref() == Some(fp.as_str()) {
            continue;
        }
        let _ = state.storage.set_setting(&key, &fp);
        state.notify(
            "ca.expiring",
            Some(ca.id),
            serde_json::json!({
                "handle": ca.handle,
                "days_left": days_left,
                "not_after": not_after.to_rfc3339(),
            }),
        );
        tracing::warn!(
            "CA {} certificate expires in {} day(s)",
            ca.handle,
            days_left
        );
    }
}
