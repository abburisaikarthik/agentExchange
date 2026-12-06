//! `ax mcp stdio` as a real process: JSON-RPC on its standard input and
//! output, forwarded to a fake hub's `/mcp` with the key and context
//! headers.

use std::{process::Stdio, sync::Arc, time::Duration};

use axum::http::request::Parts;
use rmcp::{
    ErrorData, RoleServer, ServerHandler,
    model::{
        CallToolRequestParams, CallToolResponse, CallToolResult, Implementation, ListToolsResult,
        PaginatedRequestParams, ServerCapabilities, ServerConfig, Tool,
    },
    service::RequestContext,
    transport::streamable_http_server::{
        StreamableHttpServerConfig, StreamableHttpService, session::never::NeverSessionManager,
    },
};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader, Lines},
    process::{ChildStdout, Command},
};

const WAIT: Duration = Duration::from_secs(30);

/// A hub with one tool that echoes the headers it was called with.
#[derive(Clone)]
struct FakeHub;

impl ServerHandler for FakeHub {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new("fake-hub", "1"))
            .with_instructions("FAKE INSTRUCTIONS")
    }

    fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> impl Future<Output = Result<ListToolsResult, ErrorData>> + Send + '_ {
        let schema = json!({ "type": "object" });
        let Value::Object(schema) = schema else {
            unreachable!()
        };
        std::future::ready(Ok(ListToolsResult::with_all_items(vec![Tool::new(
            "whoami",
            "Echo the request headers.",
            Arc::new(schema),
        )])))
    }

    fn call_tool(
        &self,
        _request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> impl Future<Output = Result<CallToolResponse, ErrorData>> + Send + '_ {
        let parts = context.extensions.get::<Parts>();
        let header = |name: &str| {
            parts
                .and_then(|p| p.headers.get(name))
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .to_owned()
        };
        std::future::ready(Ok(CallToolResult::structured(json!({
            "authorization": header("authorization"),
            "model": header("x-ax-model"),
            "project": header("x-ax-project"),
        }))
        .into()))
    }
}

async fn fake_hub() -> String {
    let service = StreamableHttpService::new(
        || Ok(FakeHub),
        Arc::new(NeverSessionManager::default()),
        StreamableHttpServerConfig::default()
            .with_legacy_session_mode(false)
            .with_json_response(true),
    );
    let app = axum::Router::new().nest_service("/mcp", service);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await });
    format!("http://{addr}")
}

fn ax() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ax"));
    for var in [
        "AX_HUB",
        "AX_KEY",
        "AX_OWNER_TOKEN",
        "AX_MODEL",
        "AX_HARNESS",
        "AX_PROJECT",
    ] {
        cmd.env_remove(var);
    }
    // A config file that doesn't exist: nothing saved is used.
    cmd.env(
        "AX_CONFIG",
        std::env::temp_dir().join("ax-stdio-test-none.toml"),
    )
    .kill_on_drop(true);
    cmd
}

async fn next(lines: &mut Lines<BufReader<ChildStdout>>) -> Value {
    let line = tokio::time::timeout(WAIT, lines.next_line())
        .await
        .expect("the bridge answers in time")
        .unwrap()
        .expect("the bridge is still running");
    serde_json::from_str(&line).unwrap()
}

#[tokio::test]
async fn the_bridge_serves_the_hub_over_real_stdio() {
    let hub = fake_hub().await;
    let mut child = ax()
        .args(["mcp", "stdio", "--hub", &hub, "--project", "billing-api"])
        .env("AX_KEY", "ax_testkey")
        .env("AX_MODEL", "claude-opus-5-5")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let mut send = async |msg: Value| {
        stdin
            .write_all(format!("{msg}\n").as_bytes())
            .await
            .unwrap();
        stdin.flush().await.unwrap();
    };

    send(
        json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-06-18", "capabilities": {},
        "clientInfo": { "name": "test", "version": "0" } } }),
    )
    .await;
    let init = next(&mut lines).await;
    assert_eq!(init["result"]["serverInfo"]["name"], "fake-hub", "{init}");
    assert_eq!(init["result"]["instructions"], "FAKE INSTRUCTIONS");
    send(json!({ "jsonrpc": "2.0", "method": "notifications/initialized" })).await;

    send(json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" })).await;
    let tools = next(&mut lines).await;
    assert_eq!(tools["result"]["tools"][0]["name"], "whoami", "{tools}");

    send(json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/call",
        "params": { "name": "whoami", "arguments": {} } }))
    .await;
    let called = next(&mut lines).await;
    assert_eq!(
        called["result"]["structuredContent"],
        json!({
            "authorization": "Bearer ax_testkey",
            "model": "claude-opus-5-5",
            "project": "billing-api",
        }),
        "{called}"
    );

    // End of input ends the bridge cleanly.
    drop(send);
    drop(stdin);
    let status = tokio::time::timeout(WAIT, child.wait())
        .await
        .expect("the bridge exits")
        .unwrap();
    assert!(status.success(), "{status:?}");
}

#[tokio::test]
async fn the_bridge_needs_an_agent_key() {
    for (key, expected) in [(None, "set AX_KEY"), (Some("axo_owner"), "owner token")] {
        let mut cmd = ax();
        cmd.args(["mcp", "stdio", "--hub", "http://127.0.0.1:9"]);
        if let Some(key) = key {
            cmd.env("AX_KEY", key);
        }
        let out = tokio::time::timeout(WAIT, cmd.output())
            .await
            .unwrap()
            .unwrap();
        assert!(!out.status.success());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains(expected), "{stderr}");
        assert!(out.stdout.is_empty(), "stdout carries only MCP messages");
    }
}
