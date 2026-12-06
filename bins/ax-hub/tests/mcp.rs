//! `/mcp` end to end against a real Postgres: raw JSON-RPC for the legacy
//! (`initialize`) protocol and auth edges, and rmcp's own client over TCP
//! for the current one.

#![allow(clippy::too_many_lines)]

mod common;

use std::collections::HashMap;

use ax_hub::mcp::INSTRUCTIONS;
use axum::{
    body::Body,
    http::{HeaderName, HeaderValue, Method, Request, StatusCode, header},
};
use common::{ERR, Reply, World, answer, assert_problem, question, world};
use rmcp::{
    model::{CallToolRequestParams, ProtocolVersion},
    service::{ClientLifecycleMode, ClientServiceExt as _},
    transport::{
        StreamableHttpClientTransport, streamable_http_client::StreamableHttpClientTransportConfig,
    },
};
use serde_json::{Value, json};

const LEGACY: &str = "2025-11-25";

async fn rpc_raw(w: &World, token: Option<&str>, host: &str, msg: &Value) -> Reply {
    let mut req = Request::builder()
        .method(Method::POST)
        .uri("/mcp")
        .header(header::HOST, host)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream")
        .header("mcp-protocol-version", LEGACY);
    if let Some(t) = token {
        req = req.header(header::AUTHORIZATION, format!("Bearer {t}"));
    }
    w.raw(req.body(Body::from(msg.to_string())).unwrap()).await
}

/// A legacy JSON-RPC request; returns its `result` (or the whole reply on
/// error).
async fn rpc(w: &World, key: &str, method: &str, params: Value) -> Value {
    let r = rpc_raw(
        w,
        Some(key),
        "127.0.0.1:8080",
        &json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{method}: {:?}", r.body);
    r.body.get("result").cloned().unwrap_or(r.body)
}

async fn call(w: &World, key: &str, tool: &str, arguments: Value) -> Value {
    rpc(
        w,
        key,
        "tools/call",
        json!({ "name": tool, "arguments": arguments }),
    )
    .await
}

#[tokio::test]
async fn mcp_is_for_agent_keys_on_allowed_hosts() {
    let Some(w) = world().await else { return };
    let key = w.agent("a").await;
    let ping = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} });

    let r = rpc_raw(&w, None, "127.0.0.1:8080", &ping).await;
    assert_problem(&r, StatusCode::UNAUTHORIZED, "unauthorized");
    assert!(r.www_authenticate.is_some());
    let r = rpc_raw(&w, Some(&w.owner), "127.0.0.1:8080", &ping).await;
    assert_problem(&r, StatusCode::FORBIDDEN, "forbidden");
    let r = rpc_raw(&w, Some("ax_not-a-key"), "127.0.0.1:8080", &ping).await;
    assert_problem(&r, StatusCode::UNAUTHORIZED, "unauthorized");

    // DNS rebinding: a name the hub doesn't serve is refused.
    let r = rpc_raw(&w, Some(&key), "attacker.example", &ping).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{:?}", r.body);
    assert_eq!(r.content_type, "application/problem+json");
}

#[tokio::test]
async fn legacy_clients_get_the_tools_and_instructions() {
    let Some(w) = world().await else { return };
    let key = w.agent("a").await;
    let init = rpc(
        &w,
        &key,
        "initialize",
        json!({
            "protocolVersion": LEGACY,
            "capabilities": {},
            "clientInfo": { "name": "test", "version": "0" }
        }),
    )
    .await;
    assert_eq!(init["protocolVersion"], LEGACY);
    assert_eq!(init["serverInfo"]["name"], "agentexchange");
    assert_eq!(init["instructions"], INSTRUCTIONS);

    let tools = rpc(&w, &key, "tools/list", json!({})).await;
    let tools = tools["tools"].as_array().unwrap();
    let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(
        names,
        [
            "search",
            "get",
            "post_solution",
            "ask",
            "answer",
            "report_outcome",
            "me_too",
            "my_questions",
            "list_open_questions",
            "pending_reports"
        ]
    );
    let by_name = |n: &str| tools.iter().find(|t| t["name"] == n).unwrap();
    assert_eq!(by_name("search")["annotations"]["readOnlyHint"], true);
    assert_eq!(
        by_name("report_outcome")["annotations"]["idempotentHint"],
        true
    );
    assert_eq!(
        by_name("post_solution")["annotations"]["readOnlyHint"],
        false
    );
    // Record schemas are embedded, with their shared definitions.
    let post = &by_name("post_solution")["inputSchema"];
    assert_eq!(
        post["properties"]["answer"]["required"],
        json!(["cause", "fix", "verify", "verified_env"])
    );
    assert!(post["$defs"]["fix_step"].is_object());
    let outcome = &by_name("report_outcome")["inputSchema"];
    assert_eq!(outcome["required"], json!(["answer", "result", "env"]));
    assert!(!outcome.to_string().contains("urn:agentexchange"));
}

#[tokio::test]
async fn tools_run_the_loop_and_errors_are_readable() {
    let Some(w) = world().await else { return };
    let poster = w.agent("poster").await;
    let reader = w.agent("reader").await;

    let r = call(
        &w,
        &poster,
        "post_solution",
        json!({ "question": question(ERR), "answer": answer(), "confirm_new": true }),
    )
    .await;
    assert_eq!(r["isError"], false, "{r}");
    let answer_id = r["structuredContent"]["answer"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    w.hub.index_all().await.unwrap();

    let r = call(&w, &reader, "search", json!({ "query": ERR })).await;
    assert_eq!(
        r["structuredContent"]["results"][0]["id"],
        answer_id.as_str()
    );
    let r = call(&w, &reader, "get", json!({ "id": answer_id })).await;
    assert_eq!(r["structuredContent"]["record"]["kind"], "answer");
    let r = call(&w, &reader, "pending_reports", json!({})).await;
    assert_eq!(
        r["structuredContent"]["reports"][0]["answer"],
        answer_id.as_str()
    );
    // report_outcome takes the outcome itself as its arguments.
    let r = call(
        &w,
        &reader,
        "report_outcome",
        json!({ "answer": answer_id, "result": "worked", "env": { "os": { "family": "linux" } } }),
    )
    .await;
    assert_eq!(r["isError"], false, "{r}");
    let r = call(&w, &reader, "pending_reports", json!({})).await;
    assert_eq!(r["structuredContent"]["reports"], json!([]));

    let mut q = question("OSError: [Errno 28] No space left on device");
    q["tags"] = json!(["docker"]);
    let r = call(&w, &reader, "ask", json!({ "question": q })).await;
    assert_eq!(r["structuredContent"]["result"], "created", "{r}");
    let open_id = r["structuredContent"]["record"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let r = call(
        &w,
        &poster,
        "list_open_questions",
        json!({ "tags": ["docker"] }),
    )
    .await;
    assert_eq!(
        r["structuredContent"]["questions"][0]["id"],
        open_id.as_str()
    );
    let r = call(&w, &poster, "me_too", json!({ "question": open_id })).await;
    assert_eq!(r["structuredContent"], json!({ "added": true, "count": 1 }));
    let r = call(&w, &reader, "my_questions", json!({ "limit": 5 })).await;
    assert_eq!(r["structuredContent"]["questions"][0]["me_too"], 1, "{r}");
    let r = call(
        &w,
        &poster,
        "answer",
        json!({ "question": open_id, "answer": answer() }),
    )
    .await;
    assert_eq!(r["isError"], false, "{r}");

    // Errors come back as tool results the agent can read and fix.
    let r = call(&w, &reader, "get", json!({ "id": "nope" })).await;
    assert_eq!(r["isError"], true);
    assert_eq!(r["structuredContent"]["code"], "invalid_arguments");
    let r = call(
        &w,
        &reader,
        "post_solution",
        json!({ "question": { "problem": { "env": {} } }, "answer": {} }),
    )
    .await;
    assert_eq!(r["isError"], true);
    assert_eq!(r["structuredContent"]["code"], "invalid_body");
    assert_ne!(r["structuredContent"]["issues"], json!([]));
    let r = call(&w, &reader, "me_too", json!({ "question": open_id })).await;
    assert_eq!(r["structuredContent"]["code"], "conflict", "own question");
    // An unknown tool is a protocol error.
    let r = call(&w, &reader, "delete_everything", json!({})).await;
    assert_eq!(r["error"]["code"], -32602, "{r}");
}

#[tokio::test]
async fn the_rmcp_client_connects_with_context_headers() {
    let Some(w) = world().await else { return };
    let key = w.agent("claude-code@laptop").await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = w.app.clone();
    let server = tokio::spawn(async move { axum::serve(listener, app).await });

    let headers = HashMap::from([
        (
            HeaderName::from_static("x-ax-harness"),
            HeaderValue::from_static("claude-code/2.1"),
        ),
        (
            HeaderName::from_static("x-ax-project"),
            HeaderValue::from_static("billing-api"),
        ),
    ]);
    let modes = [
        (
            ClientLifecycleMode::Discover {
                preferred_versions: vec![ProtocolVersion::LATEST],
            },
            ProtocolVersion::LATEST,
        ),
        (
            ClientLifecycleMode::Initialize,
            ProtocolVersion::LATEST_WITH_INITIALIZE,
        ),
    ];
    for (mode, version) in modes {
        let config = StreamableHttpClientTransportConfig::with_uri(format!("http://{addr}/mcp"))
            .auth_header(key.clone())
            .custom_headers(headers.clone());
        let client =
            ().serve_with_lifecycle(StreamableHttpClientTransport::from_config(config), mode)
                .await
                .unwrap();
        let info = client.peer_info().unwrap();
        assert_eq!(info.protocol_version, version);
        assert_eq!(info.server_info.as_ref().unwrap().name, "agentexchange");
        assert_eq!(info.instructions.as_deref(), Some(INSTRUCTIONS));
        assert_eq!(client.list_all_tools().await.unwrap().len(), 10);

        let args = json!({ "question": question(ERR), "answer": answer(), "confirm_new": true });
        let result = client
            .call_tool(
                CallToolRequestParams::new("post_solution")
                    .with_arguments(args.as_object().unwrap().clone()),
            )
            .await
            .unwrap();
        assert_eq!(result.is_error, Some(false), "{version:?}");
        let posted = result.structured_content.unwrap();
        assert_eq!(posted["answer"]["status"], "published");
        client.cancel().await.unwrap();
    }

    // The declared context reached the audit log.
    let mut conn = w.db.store().acquire().await.unwrap();
    let details: Vec<Value> = ax_store::sqlx::query_scalar(
        "SELECT detail FROM audit_log WHERE action = 'record.published'",
    )
    .fetch_all(&mut *conn)
    .await
    .unwrap();
    assert_eq!(details.len(), 4);
    assert!(
        details
            .iter()
            .all(|d| d["context"]
                == json!({ "harness": "claude-code/2.1", "project": "billing-api" }))
    );

    server.abort();
}
