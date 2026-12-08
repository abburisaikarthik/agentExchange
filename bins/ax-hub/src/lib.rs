//! The agentExchange hub server: `/v1` REST + OpenAPI and `/mcp` over
//! `ax-core` (ADR-0010), owner sign-in (ADR-0025), the owner web UI
//! (ADR-0026), and `/fed/v1` for peer hubs over `ax-fed` (ADR-0028).
//!
//! [`app`] builds the router with its middleware, so tests drive the same
//! stack the binary serves.

pub mod api;
pub mod auth;
pub mod fed;
pub mod mcp;
pub mod problem;
pub mod telemetry;
pub mod web;

use std::{path::PathBuf, sync::Arc, time::Duration};

use ax_core::{Hub, OutboundTargets};
use ax_fed::{Federation, PullTiming, Url};
use axum::{
    Extension, Router,
    extract::{DefaultBodyLimit, Request},
    http::{HeaderName, StatusCode},
    middleware,
};
use tower::Layer as _;
use tower_http::{limit::RequestBodyLimitLayer, timeout::TimeoutLayer, trace::TraceLayer};

pub use crate::auth::RateLimit;

/// Largest request body (records are small; error text is trimmed by
/// clients).
pub const MAX_BODY: usize = 1024 * 1024;
/// Longest a request may run; past it the hub answers 503 `timeout`.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Largest body of an import ([`ax_api::MAX_IMPORT_BYTES`]).
pub const MAX_BULK_BODY: usize = ax_api::MAX_IMPORT_BYTES;
/// Longest an export or import may take: to answer, and for an export
/// also to stream its body (see [`BulkLimits`]).
pub const BULK_TIMEOUT: Duration = Duration::from_mins(15);

/// How long exports and imports wait on a slow client. Both hold a slot
/// that other transfers wait for (and an export a database connection),
/// so a client that stops reading or sending loses it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BulkLimits {
    /// Longest an export waits on a client that stopped reading, and an
    /// import on one that stopped sending.
    pub stall: Duration,
    /// Slowest an upload may arrive, in bytes per second, once the first
    /// `stall` has passed. Stops a client from holding an import slot by
    /// sending a byte now and then.
    pub min_upload_rate: u64,
    /// Slowest an export may be read, in bytes per second, once its pages
    /// have waited on the client for `stall` in all. Stops a client from
    /// holding an export slot, a database connection, and a snapshot by
    /// taking each page just inside `stall`.
    pub min_download_rate: u64,
}

impl Default for BulkLimits {
    /// One minute; 128 KiB/s each way (a 64 MiB file in under ten
    /// minutes).
    fn default() -> Self {
        Self {
            stall: Duration::from_mins(1),
            min_upload_rate: 128 * 1024,
            min_download_rate: 128 * 1024,
        }
    }
}

/// Federation settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FedOptions {
    /// The hub's public base URL, which peers sign their requests to. If
    /// absent, `http://` and the request's `Host` (fine on loopback; set
    /// it behind TLS or a proxy).
    pub public_url: Option<Url>,
    /// Request budget per peer hub on `/fed/v1`.
    pub rate: RateLimit,
    /// Which peer URLs are allowed (`Public`: `https://`, public
    /// addresses only).
    pub targets: OutboundTargets,
    /// Pull timing (owner-triggered pulls; the worker is run separately).
    pub timing: PullTiming,
}

impl Default for FedOptions {
    /// No public URL; 120 requests a minute per peer with bursts of 30;
    /// public peer URLs only.
    fn default() -> Self {
        Self {
            public_url: None,
            rate: RateLimit {
                per_minute: std::num::NonZeroU32::new(120).expect("non-zero"),
                burst: std::num::NonZeroU32::new(30).expect("non-zero"),
            },
            targets: OutboundTargets::Public,
            timing: PullTiming::default(),
        }
    }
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
    /// Limits on slow exports and imports.
    pub bulk: BulkLimits,
    /// Federation.
    pub federation: FedOptions,
    /// Request budget per client address on the unauthenticated sign-in
    /// endpoints (ADR-0025).
    pub sign_in_rate: RateLimit,
    /// A header a trusted proxy sets to the client's address (its rightmost
    /// value is used); the TCP peer if `None`.
    pub client_ip_header: Option<HeaderName>,
    /// The built web UI, if installed.
    pub web_dir: Option<PathBuf>,
    /// Instruments for request and MCP metrics.
    pub metrics: telemetry::Metrics,
}

impl Default for Options {
    /// Default limits; loopback hosts only; no web UI; instruments from
    /// the global meter provider.
    fn default() -> Self {
        Self {
            rate: RateLimit::default(),
            allowed_hosts: ["localhost", "127.0.0.1", "::1"].map(String::from).to_vec(),
            bulk: BulkLimits::default(),
            federation: FedOptions::default(),
            sign_in_rate: RateLimit {
                per_minute: std::num::NonZeroU32::new(60).expect("non-zero"),
                burst: std::num::NonZeroU32::new(20).expect("non-zero"),
            },
            client_ip_header: None,
            web_dir: None,
            metrics: telemetry::Metrics::global(),
        }
    }
}

/// The hub's HTTP application with default [`Options`].
pub fn app(hub: Arc<Hub>) -> Router {
    app_with(hub, Options::default())
}

/// The hub's HTTP application.
///
/// # Panics
/// If `options.web_dir` has no `index.html` (check it with
/// [`web::WebUi::new`] first), or the HTTP client for peers can't be built
/// (no TLS backend).
pub fn app_with(hub: Arc<Hub>, options: Options) -> Router {
    let fed = Federation::new(
        Arc::clone(&hub),
        options.federation.targets,
        options.federation.timing,
    )
    .expect("the HTTP client for peers builds");
    app_with_federation(hub, Arc::new(fed), options)
}

/// The hub's HTTP application over `fed` (shared with the pull worker).
///
/// # Panics
/// If `options.web_dir` has no `index.html`.
pub fn app_with_federation(hub: Arc<Hub>, fed: Arc<Federation>, options: Options) -> Router {
    let fed_state = fed::FedState::new(
        Arc::clone(&fed),
        options.federation.public_url,
        options.federation.rate,
    );
    let ui = options
        .web_dir
        .as_deref()
        .map(|dir| web::WebUi::new(dir).unwrap_or_else(|e| panic!("web UI directory: {e}")));
    let metrics = options.metrics;
    let mcp = middleware::from_fn(mcp::require_agent).layer(mcp::service(
        Arc::clone(&hub),
        options.allowed_hosts,
        metrics.clone(),
    ));
    let bulk = api::bulk_routes()
        .layer(Extension(options.bulk))
        .layer(DefaultBodyLimit::disable())
        .layer(RequestBodyLimitLayer::new(MAX_BULK_BODY))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::SERVICE_UNAVAILABLE,
            BULK_TIMEOUT,
        ));
    let sign_in = api::sign_in_routes().route_layer(middleware::from_fn_with_state(
        auth::AuthLimiter::new(options.sign_in_rate),
        auth::limit_sign_in,
    ));
    api::routes()
        .merge(sign_in)
        .layer(Extension(fed))
        .layer(Extension(fed_state))
        .nest_service("/mcp", mcp)
        .layer(RequestBodyLimitLayer::new(MAX_BODY))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::SERVICE_UNAVAILABLE,
            REQUEST_TIMEOUT,
        ))
        .merge(bulk)
        .fallback(move |req: Request| web::fallback(ui.clone(), req))
        // Authentication runs before any body is read, so an unknown token
        // can't make the hub buffer an import.
        .layer(middleware::from_fn_with_state(
            auth::AuthState::new(Arc::clone(&hub), options.rate),
            auth::authenticate,
        ))
        .layer(Extension(auth::ClientIpSource(options.client_ip_header)))
        // Outside the limit and timeout layers, so their bare errors leave
        // as problem documents too.
        .layer(middleware::map_response(problem::normalize))
        .layer(middleware::from_fn(web::security_headers))
        .layer(
            TraceLayer::new_for_http()
                .make_span_with(telemetry::request_span)
                .on_response(telemetry::record_response),
        )
        // Outermost: it sees the matched route and the final status.
        .layer(middleware::from_fn_with_state(
            metrics,
            telemetry::record_http,
        ))
        .with_state(hub)
}
