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

    let mut req = state.http.post(&url).json(&body);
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

/// Background loop: drain undelivered notifications every few seconds.
pub async fn run(state: Arc<AppState>) {
    let mut interval = tokio::time::interval(Duration::from_secs(5));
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
    }
}
