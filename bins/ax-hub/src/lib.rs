//! The agentExchange hub server: `/v1` REST + OpenAPI and `/mcp` over
//! `ax-core` (ADR-0010), with `/fed/v1` and the owner web UI to follow.
//!
//! [`app`] builds the router with its middleware, so tests drive the same
//! stack the binary serves.

pub mod api;
pub mod auth;
pub mod mcp;
pub mod problem;

use std::{sync::Arc, time::Duration};

use ax_core::Hub;
use axum::{
    Router,
    http::StatusCode,
    middleware,
    response::{IntoResponse, Response},
};
use tower::Layer as _;
use tower_http::{limit::RequestBodyLimitLayer, timeout::TimeoutLayer, trace::TraceLayer};

pub use crate::auth::RateLimit;
use crate::problem::Problem;

/// Largest request body (records are small; error text is trimmed by
/// clients).
pub const MAX_BODY: usize = 1024 * 1024;
/// Longest a request may run; past it the hub answers 503 `timeout`.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

async fn not_found() -> Response {
    Problem::new(StatusCode::NOT_FOUND, "not_found", "no such endpoint").into_response()
}

/// Server settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// Request budget per credential.
    pub rate: RateLimit,
    /// `Host` values `/mcp` accepts (DNS-rebinding protection): the hub's
    /// public host names in production. Entries without a port match any
    /// port.
    pub allowed_hosts: Vec<String>,
}

impl Default for Options {
    /// Default limits; loopback hosts only.
    fn default() -> Self {
        Self {
            rate: RateLimit::default(),
            allowed_hosts: ["localhost", "127.0.0.1", "::1"].map(String::from).to_vec(),
        }
    }
}

/// The hub's HTTP application with default [`Options`].
pub fn app(hub: Arc<Hub>) -> Router {
    app_with(hub, Options::default())
}

/// The hub's HTTP application.
pub fn app_with(hub: Arc<Hub>, options: Options) -> Router {
    let mcp = middleware::from_fn(mcp::require_agent)
        .layer(mcp::service(Arc::clone(&hub), options.allowed_hosts));
    api::routes()
        .nest_service("/mcp", mcp)
        .fallback(not_found)
        .layer(middleware::from_fn_with_state(
            auth::AuthState::new(Arc::clone(&hub), options.rate),
            auth::authenticate,
        ))
        .layer(RequestBodyLimitLayer::new(MAX_BODY))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::SERVICE_UNAVAILABLE,
            REQUEST_TIMEOUT,
        ))
        // Outside the limit and timeout layers, so their bare errors leave
        // as problem documents too.
        .layer(middleware::map_response(problem::normalize))
        .layer(TraceLayer::new_for_http())
        .with_state(hub)
}
