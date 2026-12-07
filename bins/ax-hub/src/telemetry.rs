//! Metrics and request spans over OpenTelemetry (ADR-0034).
//!
//! [`Metrics`] holds the hub's instruments. They come from a meter that is
//! a no-op until `ax-hub serve` installs an OTLP exporter (when
//! `OTEL_EXPORTER_OTLP_ENDPOINT` is set), so the library, its tests, and a
//! hub without a collector pay almost nothing.
//!
//! Every label has a small, fixed set of values: the matched route (never
//! the request's path, which holds IDs and device codes), the method, the
//! status code, and an MCP tool's name from the hub's own list. Request
//! spans carry the same fields and nothing from the URI, headers, or body.

use std::{
    borrow::Cow,
    fmt,
    sync::Arc,
    time::{Duration, Instant},
};

use ax_core::Hub;
use ax_store::Store;
use axum::{
    extract::{MatchedPath, Request, State},
    http::Method,
    middleware::Next,
    response::Response,
};
use opentelemetry::{
    KeyValue, global,
    metrics::{Gauge, Histogram, Meter},
};
use tracing::Span;

/// The instrumentation scope of every instrument.
pub const SCOPE: &str = "ax-hub";

/// Bucket boundaries for durations in seconds: fine below the search
/// target (150 ms) and the hook budget (500 ms), coarse above.
const DURATION_BUCKETS: [f64; 16] = [
    0.005, 0.01, 0.025, 0.05, 0.075, 0.1, 0.15, 0.2, 0.3, 0.5, 0.75, 1.0, 2.5, 5.0, 10.0, 30.0,
];

/// The route label for requests no route matched (the web UI's files and
/// unknown paths).
const OTHER_ROUTE: &str = "other";

/// The hub's instruments. Cheap to clone.
#[derive(Clone)]
pub struct Metrics(Arc<Instruments>);

struct Instruments {
    http_duration: Histogram<f64>,
    mcp_duration: Histogram<f64>,
    records: Gauge<i64>,
    embedding_backlog: Gauge<i64>,
    quarantine_pending: Gauge<i64>,
    outbox_pending: Gauge<i64>,
    webhook_deliveries: Gauge<i64>,
    peers_failing: Gauge<i64>,
    db_connections: Gauge<i64>,
    db_connections_max: Gauge<i64>,
    integrity_last_run: Gauge<i64>,
    integrity_last_result: Gauge<i64>,
    integrity_revisions: Gauge<i64>,
    integrity_duration: Gauge<f64>,
}

impl Metrics {
    /// Instruments from `meter`.
    #[must_use]
    pub fn new(meter: &Meter) -> Self {
        let duration = |name: &'static str, description: &'static str| {
            meter
                .f64_histogram(name)
                .with_unit("s")
                .with_description(description)
                .with_boundaries(DURATION_BUCKETS.to_vec())
                .build()
        };
        let gauge = |name: &'static str, unit: &'static str, description: &'static str| {
            meter
                .i64_gauge(name)
                .with_unit(unit)
                .with_description(description)
                .build()
        };
        Self(Arc::new(Instruments {
            http_duration: duration(
                "http.server.request.duration",
                "Time to answer an HTTP request (until the response head).",
            ),
            mcp_duration: duration("ax.mcp.tool.duration", "Time to run an MCP tool call."),
            records: gauge("ax.records", "{record}", "Records by status."),
            embedding_backlog: gauge(
                "ax.embedding.backlog",
                "{document}",
                "Search documents waiting for an embedding.",
            ),
            quarantine_pending: gauge(
                "ax.quarantine.pending",
                "{revision}",
                "Quarantined revisions waiting for the owner.",
            ),
            outbox_pending: gauge(
                "ax.outbox.pending",
                "{event}",
                "Events not yet handed to webhooks.",
            ),
            webhook_deliveries: gauge(
                "ax.webhook.deliveries",
                "{delivery}",
                "Webhook deliveries retrying or given up, by state.",
            ),
            peers_failing: gauge(
                "ax.peers.failing",
                "{peer}",
                "Enabled peer hubs whose last pull failed.",
            ),
            db_connections: gauge(
                "ax.db.connections",
                "{connection}",
                "Open database connections, by state (idle or used).",
            ),
            db_connections_max: gauge(
                "ax.db.connections.max",
                "{connection}",
                "The connection pool's size limit.",
            ),
            integrity_last_run: gauge(
                "ax.integrity.last_run.timestamp",
                "s",
                "When the last integrity check finished (Unix time).",
            ),
            integrity_last_result: gauge(
                "ax.integrity.last_result",
                "{result}",
                "1 if the last integrity check verified everything, else 0.",
            ),
            integrity_revisions: gauge(
                "ax.integrity.revisions",
                "{revision}",
                "Revisions the last integrity check read, by state (verified, unverifiable, failed).",
            ),
            integrity_duration: meter
                .f64_gauge("ax.integrity.duration")
                .with_unit("s")
                .with_description("How long the last integrity check took.")
                .build(),
        }))
    }

    /// Instruments from the global meter provider (a no-op unless one was
    /// installed first).
    #[must_use]
    pub fn global() -> Self {
        Self::new(&global::meter(SCOPE))
    }

    /// Record an MCP tool call. `tool` must be one of the hub's tool names.
    pub fn mcp_tool(&self, tool: &str, outcome: Outcome, elapsed: Duration) {
        self.0.mcp_duration.record(
            elapsed.as_secs_f64(),
            &[
                KeyValue::new("ax.mcp.tool", tool.to_owned()),
                KeyValue::new("ax.outcome", outcome.as_str()),
            ],
        );
    }

    /// Record one reading of the hub's state.
    pub fn record_state(&self, s: &ax_store::stats::Snapshot, store: &Store) {
        let i = &self.0;
        for status in ["published", "quarantined", "rejected", "deleted"] {
            let n = s
                .records
                .iter()
                .find(|(st, _)| st == status)
                .map_or(0, |(_, n)| *n);
            i.records
                .record(n, &[KeyValue::new("ax.record.status", status)]);
        }
        i.embedding_backlog.record(s.embedding_backlog, &[]);
        i.quarantine_pending.record(s.quarantine_pending, &[]);
        i.outbox_pending.record(s.outbox_pending, &[]);
        i.webhook_deliveries.record(
            s.webhook_retrying,
            &[KeyValue::new("ax.webhook.delivery.state", "retrying")],
        );
        i.webhook_deliveries.record(
            s.webhook_failed,
            &[KeyValue::new("ax.webhook.delivery.state", "failed")],
        );
        i.peers_failing.record(s.peers_failing, &[]);
        let pool = store.pool();
        let size = i64::from(pool.size());
        let idle = i64::try_from(pool.num_idle()).unwrap_or(i64::MAX);
        i.db_connections
            .record(idle, &[KeyValue::new("ax.db.connection.state", "idle")]);
        i.db_connections.record(
            (size - idle).max(0),
            &[KeyValue::new("ax.db.connection.state", "used")],
        );
        i.db_connections_max
            .record(i64::from(pool.options().get_max_connections()), &[]);
    }

    /// Record a finished integrity check (ADR-0035).
    pub fn record_integrity(&self, r: &ax_core::integrity::IntegrityReport) {
        let i = &self.0;
        let n = |v: u64| i64::try_from(v).unwrap_or(i64::MAX);
        for (state, count) in [
            ("verified", r.verified),
            ("unverifiable", r.unverifiable),
            ("failed", r.failed),
        ] {
            i.integrity_revisions
                .record(n(count), &[KeyValue::new("ax.integrity.state", state)]);
        }
        i.integrity_last_result.record(i64::from(r.ok), &[]);
        i.integrity_duration.record(r.seconds, &[]);
        i.integrity_last_run
            .record(time::OffsetDateTime::now_utc().unix_timestamp(), &[]);
    }
}

impl Default for Metrics {
    /// [`Metrics::global`].
    fn default() -> Self {
        Self::global()
    }
}

impl fmt::Debug for Metrics {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Metrics")
    }
}

impl PartialEq for Metrics {
    /// The same instruments.
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for Metrics {}

/// How a call ended, by the status its problem document would carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// It succeeded.
    Ok,
    /// The caller's fault (4xx).
    ClientError,
    /// The hub's fault (5xx).
    ServerError,
}

impl Outcome {
    /// The outcome of a call that answered HTTP `status`.
    #[must_use]
    pub const fn of_status(status: u16) -> Self {
        match status {
            500.. => Self::ServerError,
            400..=499 => Self::ClientError,
            _ => Self::Ok,
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::ClientError => "client_error",
            Self::ServerError => "server_error",
        }
    }
}

/// The route label: the matched route, `/mcp` for anything under it, or
/// `other`.
fn route(req: &Request) -> Cow<'static, str> {
    match req
        .extensions()
        .get::<MatchedPath>()
        .map(MatchedPath::as_str)
    {
        None => Cow::Borrowed(OTHER_ROUTE),
        Some(p) if p == "/mcp" || p.starts_with("/mcp/") => Cow::Borrowed("/mcp"),
        Some(p) => Cow::Owned(p.to_owned()),
    }
}

/// The method label: the standard methods, or `_OTHER`.
fn method(m: &Method) -> &'static str {
    match *m {
        Method::GET => "GET",
        Method::POST => "POST",
        Method::PUT => "PUT",
        Method::PATCH => "PATCH",
        Method::DELETE => "DELETE",
        Method::HEAD => "HEAD",
        Method::OPTIONS => "OPTIONS",
        _ => "_OTHER",
    }
}

/// Middleware: time each request by method, matched route, and status.
/// Add it with `Router::layer`, outermost, so it sees the matched route
/// and the final status.
pub async fn record_http(State(metrics): State<Metrics>, req: Request, next: Next) -> Response {
    let (method, route) = (method(req.method()), route(&req));
    let started = Instant::now();
    let response = next.run(req).await;
    metrics.0.http_duration.record(
        started.elapsed().as_secs_f64(),
        &[
            KeyValue::new("http.request.method", method),
            KeyValue::new("http.route", route),
            KeyValue::new(
                "http.response.status_code",
                i64::from(response.status().as_u16()),
            ),
        ],
    );
    response
}

/// The span of a request (for `TraceLayer::make_span_with`): method and
/// matched route only. Health checks run every few seconds and would bury
/// real traces, so their span is debug-level and not exported at the
/// default filter; they are still counted in the request metrics.
pub fn request_span(req: &Request) -> Span {
    let (method, route) = (method(req.method()), route(req));
    macro_rules! span {
        ($level:ident) => {
            tracing::$level!(
                "request",
                otel.name = %format_args!("{method} {route}"),
                otel.kind = "server",
                http.request.method = method,
                http.route = %route,
                http.response.status_code = tracing::field::Empty,
                otel.status_code = tracing::field::Empty,
            )
        };
    }
    if route == "/healthz" {
        span!(debug_span)
    } else {
        span!(info_span)
    }
}

/// Record the response on the request's span (for
/// `TraceLayer::on_response`).
pub fn record_response(response: &Response, _latency: Duration, span: &Span) {
    let status = response.status();
    span.record("http.response.status_code", status.as_u16());
    if status.is_server_error() {
        span.record("otel.status_code", "ERROR");
    }
}

/// Read the hub's state every `every` and record it, until `stop`.
pub async fn run_state_gauges(
    hub: Arc<Hub>,
    store: Store,
    metrics: Metrics,
    every: Duration,
    stop: impl Future<Output = ()>,
) {
    let model = hub.embedder().model_id().to_owned();
    let mut ticks = tokio::time::interval(every);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    tokio::pin!(stop);
    loop {
        tokio::select! {
            () = &mut stop => return,
            _ = ticks.tick() => {}
        }
        let reading = async {
            let mut conn = store.acquire().await?;
            ax_store::stats::snapshot(&mut conn, &model).await
        };
        match reading.await {
            Ok(s) => metrics.record_state(&s, &store),
            Err(e) => tracing::warn!(error = %e, "could not read the hub's state for metrics"),
        }
    }
}
