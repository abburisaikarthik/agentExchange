//! `ax mcp stdio`: a local MCP server over standard input and output that
//! forwards to the hub's `/mcp` (ADR-0010), for MCP clients that can't send
//! headers to a remote server.
//!
//! The bridge connects to the hub first, with the agent key and the
//! declared context as headers, then serves the hub's tools and
//! instructions locally. Each side negotiates its own protocol version:
//! the hub link prefers `server/discover` and falls back to `initialize`,
//! and local clients may use either.

use std::{collections::HashMap, sync::Arc};

use ax_api::{ContextError, RequestContext};
use rmcp::{
    ErrorData, RoleClient, RoleServer, ServerHandler, ServiceExt as _,
    model::{
        CallToolRequestParams, CallToolResponse, ListToolsResult, PaginatedRequestParams,
        ProtocolVersion, ServerCapabilities, ServerConfig,
    },
    service::{
        ClientLifecycleMode, ClientServiceExt as _, Peer, RequestContext as McpContext,
        RunningService,
    },
    transport::{
        IntoTransport, StreamableHttpClientTransport,
        streamable_http_client::StreamableHttpClientTransportConfig,
    },
};
// rmcp's transport config takes the `http` crate's header types, which
// reqwest re-exports.
use reqwest::header::{HeaderName, HeaderValue};

/// Why the bridge stopped.
#[derive(Debug, thiserror::Error)]
pub enum BridgeError {
    /// The hub URL can't be used.
    #[error("invalid hub URL: {0}")]
    Url(String),
    /// The agent key can't be sent in a header.
    #[error("the agent key is not a valid header value")]
    Key,
    /// A declared context value can't be sent.
    #[error(transparent)]
    Context(#[from] ContextError),
    /// Connecting to the hub's `/mcp` failed.
    #[error("could not connect to the hub's MCP endpoint {url}: {reason}")]
    Connect {
        /// The endpoint.
        url: String,
        /// Why.
        reason: String,
    },
    /// Serving the local client failed.
    #[error("MCP stdio: {0}")]
    Serve(String),
}

/// Where and as whom the bridge connects.
#[derive(Clone)]
pub struct Options {
    /// Hub base URL.
    pub hub: String,
    /// Agent key (`ax_…`).
    pub key: String,
    /// Declared context, sent as `X-Ax-*` headers on every hub request.
    pub context: RequestContext,
}

impl std::fmt::Debug for Options {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Options")
            .field("hub", &self.hub)
            .field("context", &self.context)
            .finish_non_exhaustive()
    }
}

/// The hub's MCP endpoint under `hub`.
///
/// # Errors
/// [`BridgeError::Url`] for anything but an `http(s)` base URL.
pub fn endpoint(hub: &str) -> Result<String, BridgeError> {
    // The same URL rules as the REST client.
    let base = ax_client::Client::new(hub).map_err(|e| BridgeError::Url(e.to_string()))?;
    let mut url = base.base().clone();
    url.path_segments_mut()
        .map_err(|()| BridgeError::Url(hub.to_owned()))?
        .pop_if_empty()
        .push("mcp");
    Ok(url.into())
}

/// Connect to the hub's `/mcp` as an MCP client.
///
/// # Errors
/// [`BridgeError`] if the URL, key, context, or connection fails.
pub async fn connect(opts: &Options) -> Result<RunningService<RoleClient, ()>, BridgeError> {
    let url = endpoint(&opts.hub)?;
    let key = opts.key.trim();
    if HeaderValue::from_str(&format!("Bearer {key}")).is_err() {
        return Err(BridgeError::Key);
    }
    // The fields are public, so check them again rather than drop a value.
    let context = RequestContext::new(
        opts.context.model.as_deref(),
        opts.context.harness.as_deref(),
        opts.context.project.as_deref(),
    )?;
    let headers = context
        .headers()
        .map(|(name, value)| {
            // Validated: printable ASCII, so always a valid header value.
            let value = HeaderValue::from_str(value).map_err(|_| ContextError {
                field: name.trim_start_matches("x-ax-"),
            })?;
            Ok((HeaderName::from_static(name), value))
        })
        .collect::<Result<HashMap<_, _>, ContextError>>()?;
    let config = StreamableHttpClientTransportConfig::with_uri(url.clone())
        .auth_header(key.to_owned())
        .custom_headers(headers);
    ().serve_with_lifecycle(
        StreamableHttpClientTransport::from_config(config),
        ClientLifecycleMode::Auto {
            preferred_versions: vec![ProtocolVersion::LATEST],
            legacy_version: None,
        },
    )
    .await
    .map_err(|e| BridgeError::Connect {
        url,
        reason: e.to_string(),
    })
}

/// The local MCP server: the hub's tools and instructions, forwarded.
#[derive(Clone)]
pub struct Bridge {
    hub: Peer<RoleClient>,
    info: Arc<ServerConfig>,
}

impl Bridge {
    /// A bridge over a connected hub client.
    ///
    /// # Errors
    /// [`BridgeError::Connect`] if the hub client never finished its
    /// handshake.
    pub fn new(hub: &RunningService<RoleClient, ()>) -> Result<Self, BridgeError> {
        let peer = hub.peer().clone();
        let hub_info = peer.peer_info().ok_or_else(|| BridgeError::Connect {
            url: String::new(),
            reason: "the hub sent no server information".into(),
        })?;
        // Only tools are forwarded, so only tools are advertised.
        let mut info = ServerConfig::new(ServerCapabilities::builder().enable_tools().build());
        if let Some(server_info) = &hub_info.server_info {
            info = info.with_server_info(server_info.clone());
        }
        if let Some(instructions) = &hub_info.instructions {
            info = info.with_instructions(instructions.clone());
        }
        Ok(Self {
            hub: peer,
            info: Arc::new(info),
        })
    }
}

fn forwarded(e: rmcp::ServiceError) -> ErrorData {
    match e {
        // The hub's own JSON-RPC error (an unknown tool, bad parameters).
        rmcp::ServiceError::McpError(e) => e,
        other => ErrorData::internal_error(format!("the hub did not answer: {other}"), None),
    }
}

impl ServerHandler for Bridge {
    fn get_info(&self) -> ServerConfig {
        (*self.info).clone()
    }

    async fn list_tools(
        &self,
        request: Option<PaginatedRequestParams>,
        _context: McpContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        self.hub.list_tools(request).await.map_err(forwarded)
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _context: McpContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let name = request.name.clone();
        let result = self.hub.call_tool(request).await.map_err(forwarded)?;
        tracing::debug!(tool = %name, error = result.is_error.unwrap_or(false), "forwarded");
        Ok(result.into())
    }
}

/// Run the bridge on `transport` until the local client disconnects.
///
/// # Errors
/// [`BridgeError`] if the hub can't be reached or serving fails.
pub async fn serve<T, E, A>(opts: &Options, transport: T) -> Result<(), BridgeError>
where
    T: IntoTransport<RoleServer, E, A>,
    E: std::error::Error + Send + Sync + 'static,
{
    let hub = connect(opts).await?;
    let bridge = Bridge::new(&hub)?;
    let local = bridge
        .serve(transport)
        .await
        .map_err(|e| BridgeError::Serve(e.to_string()))?;
    let outcome = local.waiting().await;
    let _ = hub.cancel().await;
    outcome
        .map(|_| ())
        .map_err(|e| BridgeError::Serve(e.to_string()))
}

/// Run the bridge on this process's standard input and output.
///
/// # Errors
/// [`BridgeError`] if the hub can't be reached or serving fails.
pub async fn serve_stdio(opts: &Options) -> Result<(), BridgeError> {
    serve(opts, rmcp::transport::stdio()).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn invalid_context_is_refused_not_dropped() {
        let opts = Options {
            hub: "http://127.0.0.1:9".into(),
            key: "ax_testkey".into(),
            context: RequestContext {
                project: Some("billing\napi".into()),
                ..RequestContext::default()
            },
        };
        let err = connect(&opts).await.unwrap_err();
        assert!(
            matches!(err, BridgeError::Context(ContextError { field: "project" })),
            "{err:?}"
        );
    }

    #[test]
    fn the_endpoint_is_under_the_base_path() {
        assert_eq!(
            endpoint("https://hub.example").unwrap(),
            "https://hub.example/mcp"
        );
        assert_eq!(
            endpoint("https://hub.example/ax/").unwrap(),
            "https://hub.example/ax/mcp"
        );
        assert!(matches!(endpoint("hub.example"), Err(BridgeError::Url(_))));
    }

    #[test]
    fn debug_output_never_shows_the_key() {
        let opts = Options {
            hub: "https://hub.example".into(),
            key: "ax_supersecret".into(),
            context: RequestContext::default(),
        };
        assert!(!format!("{opts:?}").contains("supersecret"));
    }
}
