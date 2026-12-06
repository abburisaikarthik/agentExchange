//! A hub that sends terminal control text: `ax` shows it escaped.

use axum::{Json, Router, http::StatusCode, routing::get};
use clap::Parser as _;
use serde_json::json;

/// Text that would reorder, retitle, or recolor the terminal if printed raw.
const HOSTILE: &str = "h_\u{202e}evil\u{1b}]0;pwned\u{7}\u{1b}[31m";

async fn hostile_hub() -> String {
    let app = Router::new()
        .route(
            "/.well-known/agentexchange",
            get(|| async {
                Json(json!({
                    "hub_id": HOSTILE,
                    "keys": [],
                    "endpoints": { "api": "/v1", "openapi": "/v1/openapi.json" },
                }))
            }),
        )
        .route(
            "/healthz",
            get(|| async { (StatusCode::SERVICE_UNAVAILABLE, HOSTILE) }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await });
    format!("http://{addr}")
}

#[tokio::test]
async fn status_escapes_what_the_hub_sends() {
    let hub = hostile_hub().await;
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.toml");
    let cli = ax::Cli::try_parse_from([
        "ax",
        "--config",
        config.to_str().unwrap(),
        "--hub",
        &hub,
        "status",
    ])
    .unwrap();
    let mut stdin: &[u8] = b"";
    let (mut out, mut err) = (Vec::new(), Vec::new());
    ax::run_with_env(
        cli,
        &mut ax::Io {
            stdin: &mut stdin,
            out: &mut out,
            err: &mut err,
        },
        &|_| None,
    )
    .await
    .unwrap();
    let out = String::from_utf8(out).unwrap();
    assert!(!out.chars().any(ax_scan::is_hidden), "{out:?}");
    assert!(
        out.contains("hub id   h_\\u{202e}evil\\u{001b}]0;pwned"),
        "{out}"
    );
    assert!(out.contains("health   failing"), "{out}");
}
