//! `ax drill sandbox-mcp`: the drill agent's only tools, as an MCP stdio
//! server (ADR-0031). `ax drill run` starts `claude -p` with this server as
//! its one MCP server; each tool acts inside the drill container as the
//! drill user, never on the host.

use std::{sync::Arc, time::Duration};

use rmcp::{
    ErrorData, RoleServer, ServerHandler, ServiceExt as _,
    model::{
        CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, ListToolsResult,
        PaginatedRequestParams, ServerCapabilities, ServerConfig, Tool,
    },
    service::RequestContext as McpContext,
};
use serde_json::{Map, Value, json};

use super::sandbox::{Exec, Sandbox};

/// The sandbox tools over one sandbox.
pub struct SandboxTools<S> {
    sandbox: Arc<S>,
    timeout: Duration,
}

impl<S> std::fmt::Debug for SandboxTools<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SandboxTools").finish_non_exhaustive()
    }
}

impl<S: Sandbox + 'static> SandboxTools<S> {
    /// Tools over `sandbox`, each command limited to `timeout`.
    pub fn new(sandbox: S, timeout: Duration) -> Self {
        Self {
            sandbox: Arc::new(sandbox),
            timeout,
        }
    }
}

fn object(v: &Value) -> Arc<Map<String, Value>> {
    Arc::new(v.as_object().cloned().unwrap_or_default())
}

/// The tools' definitions.
#[must_use]
pub fn tools() -> Vec<Tool> {
    vec![
        Tool::new(
            "run",
            "Run a shell command (sh) in /work inside the sandbox. Returns the exit \
             code and the combined output.",
            object(&json!({
                "type": "object",
                "required": ["cmd"],
                "properties": { "cmd": { "type": "string" } }
            })),
        ),
        Tool::new(
            "read_file",
            "Read a text file, by path relative to /work.",
            object(&json!({
                "type": "object",
                "required": ["path"],
                "properties": { "path": { "type": "string" } }
            })),
        ),
        Tool::new(
            "write_file",
            "Write a text file, by path relative to /work, replacing it.",
            object(&json!({
                "type": "object",
                "required": ["path", "content"],
                "properties": {
                    "path": { "type": "string" },
                    "content": { "type": "string" }
                }
            })),
        ),
    ]
}

fn arg(args: &Map<String, Value>, name: &str) -> Result<String, ErrorData> {
    args.get(name)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| ErrorData::invalid_params(format!("missing string `{name}`"), None))
}

fn relative(path: &str) -> String {
    path.trim().trim_start_matches("/work/").to_owned()
}

fn text(s: String) -> CallToolResponse {
    CallToolResult::success(vec![ContentBlock::text(s)]).into()
}

fn failed(s: String) -> CallToolResponse {
    CallToolResult::error(vec![ContentBlock::text(s)]).into()
}

impl<S: Sandbox + 'static> SandboxTools<S> {
    /// Call one tool.
    ///
    /// # Errors
    /// Unknown tool or missing arguments.
    pub async fn call(
        &self,
        name: &str,
        args: Map<String, Value>,
    ) -> Result<CallToolResponse, ErrorData> {
        let sandbox = Arc::clone(&self.sandbox);
        let timeout = self.timeout;
        let join = |e: tokio::task::JoinError| ErrorData::internal_error(e.to_string(), None);
        match name {
            "run" => {
                let cmd = arg(&args, "cmd")?;
                let r = tokio::task::spawn_blocking(move || sandbox.exec(&cmd, timeout))
                    .await
                    .map_err(join)?;
                Ok(match r {
                    Ok(Exec { exit, output }) => text(format!("exit {exit}\n{output}")),
                    Err(e) => failed(e.to_string()),
                })
            }
            "read_file" => {
                let path = relative(&arg(&args, "path")?);
                let r = tokio::task::spawn_blocking(move || sandbox.read(&path))
                    .await
                    .map_err(join)?;
                Ok(match r {
                    Ok(Some(content)) => text(content),
                    Ok(None) => failed("no such file".into()),
                    Err(e) => failed(e.to_string()),
                })
            }
            "write_file" => {
                let path = relative(&arg(&args, "path")?);
                let content = arg(&args, "content")?;
                let r = tokio::task::spawn_blocking(move || sandbox.write(&path, &content))
                    .await
                    .map_err(join)?;
                Ok(match r {
                    Ok(()) => text("written".into()),
                    Err(e) => failed(e.to_string()),
                })
            }
            other => Err(ErrorData::invalid_params(
                format!("unknown tool {other}"),
                None,
            )),
        }
    }
}

impl<S: Sandbox + 'static> ServerHandler for SandboxTools<S> {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_instructions("Tools that act inside a disposable drill sandbox.")
    }

    #[allow(clippy::unused_async_trait_impl)] // the trait's signature
    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: McpContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        Ok(ListToolsResult::with_all_items(tools()))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _context: McpContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        self.call(&request.name, request.arguments.unwrap_or_default())
            .await
    }
}

/// Serve the tools over this process's standard input and output.
///
/// # Errors
/// Serving failed.
pub async fn serve_stdio<S: Sandbox + 'static>(tools: SandboxTools<S>) -> Result<(), String> {
    let running = tools
        .serve(rmcp::transport::stdio())
        .await
        .map_err(|e| e.to_string())?;
    running
        .waiting()
        .await
        .map(|_| ())
        .map_err(|e| e.to_string())
}
