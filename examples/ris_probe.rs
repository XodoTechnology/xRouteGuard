//! Probe the RIPE RIS Live websocket: connect, subscribe, print message
//! types for a few seconds. Usage: cargo run --example ris_probe
use futures_util::{SinkExt, StreamExt};
use tokio_tungstenite::tungstenite::Message;

#[tokio::main]
async fn main() {
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .ok();
    let url = "wss://ris-live.ripe.net/v1/ws/?client=xrg-probe";
    let (mut ws, _) = tokio_tungstenite::connect_async(url).await.unwrap();
    eprintln!("connected");

    // Same subscription shape the collector sends.
    let sub = serde_json::json!({
        "type": "ris_subscribe",
        "data": {"type": "UPDATE", "prefix": ["1.179.237.0/24"]}
    });
    ws.send(Message::Text(sub.to_string().into()))
        .await
        .unwrap();
    eprintln!("sent: {sub}");

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while std::time::Instant::now() < deadline {
        match tokio::time::timeout(std::time::Duration::from_secs(5), ws.next()).await {
            Ok(Some(Ok(m))) => match m {
                Message::Text(t) => {
                    let v: serde_json::Value = serde_json::from_str(&t).unwrap_or_default();
                    let ty = v.get("type").and_then(|t| t.as_str()).unwrap_or("?");
                    let dty = v
                        .pointer("/data/type")
                        .and_then(|t| t.as_str())
                        .unwrap_or("-");
                    eprintln!("msg type={ty} data.type={dty} len={}", t.len());
                    if ty != "ris_message" {
                        eprintln!("  full: {}", &t[..t.len().min(400)]);
                    }
                }
                Message::Ping(p) => {
                    let _ = ws.send(Message::Pong(p)).await;
                }
                other => eprintln!("other: {other:?}"),
            },
            Ok(Some(Err(e))) => {
                eprintln!("ws error: {e}");
                break;
            }
            Ok(None) => {
                eprintln!("stream ended");
                break;
            }
            Err(_) => eprintln!("(5s silence)"),
        }
    }
}
