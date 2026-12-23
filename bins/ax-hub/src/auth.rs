//! Authentication shared by `/v1` and `/mcp` (ADR-0010, ADR-0013,
//! ADR-0025).
//!
//! The middleware resolves a bearer token, or else the owner's browser
//! session cookie, to a [`Principal`] and stores it in the request
//! extensions. Handlers ask for [`AgentAuth`], [`OwnerAuth`], or
//! [`FreshOwner`]; an agent key can never reach an owner endpoint, and an
//! owner credential can never act as an agent. A state-changing request
//! made with the session cookie must carry the hub's own `Origin`.
//!
//! Each credential also gets a request budget (the threat model's per-key
//! rate limits), checked after authentication so unknown tokens never take
//! a slot.

use std::{
    net::{IpAddr, SocketAddr},
    num::NonZeroU32,
    sync::Arc,
};

use ax_api::{HARNESS_HEADER, MODEL_HEADER, PROJECT_HEADER};
use ax_core::{Caller, ClientInfo, Hub, OwnerCaller, RequestContext};
use ax_crypto::{TokenKind, parse_token, token_hash};
use axum::{
    extract::{ConnectInfo, FromRequestParts, Request, State},
    http::{HeaderName, HeaderValue, Method, StatusCode, header, request::Parts},
    middleware::Next,
    response::{IntoResponse, Response},
};
use governor::{
    DefaultKeyedRateLimiter, Quota, RateLimiter,
    clock::{Clock as _, DefaultClock},
};

use crate::problem::Problem;

/// The owner's browser session cookie. `__Host-` makes browsers insist on
/// `Secure`, `Path=/`, and no `Domain`, so no other host can set it.
pub const SESSION_COOKIE: &str = "__Host-ax_session";

/// Who is calling.
#[derive(Debug, Clone)]
pub enum Principal {
    /// An agent install, by its API key.
    Agent(Caller),
    /// An owner, by an owner token or a browser session.
    Owner(OwnerCaller),
}

/// Request budget per credential: a sustained rate and a burst.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimit {
    /// Sustained requests per minute.
    pub per_minute: NonZeroU32,
    /// Requests allowed at once before the sustained rate applies.
    pub burst: NonZeroU32,
}

impl Default for RateLimit {
    /// 600 a minute with bursts of 60: far above what an agent's hooks and
    /// tools send, low enough to stop a runaway loop.
    fn default() -> Self {
        Self {
            per_minute: NonZeroU32::new(600).expect("non-zero"),
            burst: NonZeroU32::new(60).expect("non-zero"),
        }
    }
}

/// State of the auth middleware.
pub struct AuthState {
    hub: Arc<Hub>,
    /// Keyed by the token hash, so each agent key and owner token has its
    /// own budget.
    limiter: DefaultKeyedRateLimiter<[u8; 32]>,
}

impl AuthState {
    /// Middleware state over `hub` with `limit` per credential.
    #[must_use]
    pub fn new(hub: Arc<Hub>, limit: RateLimit) -> Arc<Self> {
        let quota = Quota::per_minute(limit.per_minute).allow_burst(limit.burst);
        Arc::new(Self {
            hub,
            limiter: RateLimiter::keyed(quota),
        })
    }
}

/// The bearer token in `Authorization`, if the header is present. `Err`
/// when it is present but not a bearer credential.
fn bearer(req: &Request) -> Option<Result<&str, ()>> {
    let value = req.headers().get(header::AUTHORIZATION)?;
    let Ok(value) = value.to_str() else {
        return Some(Err(()));
    };
    Some(match value.split_once(' ') {
        Some((scheme, token)) if scheme.eq_ignore_ascii_case("bearer") => Ok(token.trim()),
        _ => Err(()),
    })
}

/// The session cookie's value, if the request carries one.
fn session_cookie(req: &Request) -> Option<String> {
    req.headers()
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|pair| {
            let (name, value) = pair.trim().split_once('=')?;
            (name == SESSION_COOKIE).then(|| value.trim().to_owned())
        })
}

/// Whether `method` can change state (so a cookie-authenticated request
/// needs the hub's `Origin`).
fn changes_state(method: &Method) -> bool {
    !matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS)
}

/// Whether the request's `Origin` is exactly `origin`.
pub fn origin_is(headers: &axum::http::HeaderMap, origin: &str) -> bool {
    headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|o| o == origin)
}

fn cross_origin(origin: &str) -> Response {
    Problem::forbidden(&format!(
        "a request made with the session cookie must come from the hub's own pages, at {origin}"
    ))
    .into_response()
}

/// Resolve the bearer token, if any, or else the session cookie. A request
/// without either passes through anonymous (public endpoints); a request
/// with a bad bearer token is refused here, never treated as anonymous. A
/// stale session cookie is ignored, so the sign-in pages still work.
pub async fn authenticate(
    State(state): State<Arc<AuthState>>,
    mut req: Request,
    next: Next,
) -> Response {
    let token = match bearer(&req) {
        None => {
            return match session_cookie(&req) {
                Some(cookie) => with_session(&state, req, next, &cookie).await,
                None => next.run(req).await,
            };
        }
        Some(Err(())) => {
            return Problem::unauthorized("use Authorization: Bearer <ax_… or axo_… token>")
                .into_response();
        }
        Some(Ok(t)) => t.to_owned(),
    };
    let hash = token_hash(&token);
    let resolved = match parse_token(&token) {
        Some(TokenKind::Agent) => state
            .hub
            .authenticate(&hash)
            .await
            .map(|c| c.map(Principal::Agent)),
        Some(TokenKind::Owner) => state
            .hub
            .authenticate_owner(&hash)
            .await
            .map(|o| o.map(Principal::Owner)),
        Some(TokenKind::Refresh) => {
            return Problem::unauthorized(
                "a refresh token can't call the API; trade it for an owner token at \
                 POST /v1/auth/token/refresh",
            )
            .into_response();
        }
        Some(_) | None => Ok(None),
    };
    match resolved {
        Ok(Some(mut p)) => {
            if let Err(not_until) = state.limiter.check_key(&hash) {
                let wait = not_until.wait_time_from(DefaultClock::default().now());
                return too_many_requests(wait.as_secs() + 1);
            }
            if let Principal::Agent(caller) = &mut p {
                match context(&req) {
                    Ok(c) => caller.context = c,
                    Err(problem) => return problem.into_response(),
                }
            }
            req.extensions_mut().insert(p);
            next.run(req).await
        }
        Ok(None) => Problem::unauthorized("unknown, revoked, or expired token").into_response(),
        Err(e) => Problem::from(e).into_response(),
    }
}

async fn with_session(state: &AuthState, mut req: Request, next: Next, cookie: &str) -> Response {
    let owner = match state.hub.authenticate_session(cookie).await {
        Ok(Some(owner)) => owner,
        Ok(None) => return next.run(req).await,
        Err(e) => return Problem::from(e).into_response(),
    };
    let origin = state.hub.auth_settings().origin();
    if changes_state(req.method()) && !origin_is(req.headers(), origin) {
        return cross_origin(origin);
    }
    let hash = token_hash(cookie);
    if let Err(not_until) = state.limiter.check_key(&hash) {
        let wait = not_until.wait_time_from(DefaultClock::default().now());
        return too_many_requests(wait.as_secs() + 1);
    }
    req.extensions_mut().insert(Principal::Owner(owner));
    next.run(req).await
}

fn context(req: &Request) -> Result<RequestContext, Problem> {
    let get = |name: &str| -> Result<Option<&str>, Problem> {
        req.headers()
            .get(name)
            .map(|v| {
                v.to_str().map_err(|_| {
                    Problem::new(
                        StatusCode::BAD_REQUEST,
                        "bad_request",
                        format!("{name} must be printable ASCII"),
                    )
                })
            })
            .transpose()
    };
    RequestContext::new(
        get(MODEL_HEADER)?,
        get(HARNESS_HEADER)?,
        get(PROJECT_HEADER)?,
    )
    .map_err(|e| Problem::new(StatusCode::BAD_REQUEST, "bad_request", e.to_string()))
}

fn too_many_requests(retry_after_secs: u64) -> Response {
    let mut res = Problem::new(
        StatusCode::TOO_MANY_REQUESTS,
        "rate_limited",
        format!("request budget for this credential is spent; retry in {retry_after_secs}s"),
    )
    .into_response();
    res.headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from(retry_after_secs));
    res
}

/// An authenticated agent.
#[derive(Debug, Clone)]
pub struct AgentAuth(pub Caller);

impl<S: Send + Sync> FromRequestParts<S> for AgentAuth {
    type Rejection = Problem;

    fn from_request_parts(
        parts: &mut Parts,
        _: &S,
    ) -> impl Future<Output = Result<Self, Self::Rejection>> + Send {
        std::future::ready(match parts.extensions.get::<Principal>() {
            Some(Principal::Agent(c)) => Ok(Self(c.clone())),
            Some(Principal::Owner(_)) => Err(Problem::forbidden(
                "this endpoint is for agents; call it with an agent key (ax_…)",
            )),
            None => Err(Problem::unauthorized("missing bearer token")),
        })
    }
}

/// An authenticated owner.
#[derive(Debug, Clone)]
pub struct OwnerAuth(pub OwnerCaller);

impl<S: Send + Sync> FromRequestParts<S> for OwnerAuth {
    type Rejection = Problem;

    fn from_request_parts(
        parts: &mut Parts,
        _: &S,
    ) -> impl Future<Output = Result<Self, Self::Rejection>> + Send {
        std::future::ready(match parts.extensions.get::<Principal>() {
            Some(Principal::Owner(o)) => Ok(Self(o.clone())),
            Some(Principal::Agent(_)) => Err(Problem::forbidden(
                "agent keys can never perform owner actions; use an owner token (axo_…)",
            )),
            None => Err(Problem::unauthorized(
                "sign in, or send an owner token (axo_…) as a bearer token",
            )),
        })
    }
}

/// An authenticated owner that may mint keys, approve sign-ins, and
/// change peers: a bearer owner token, or a browser session whose last
/// passkey check is under 5 minutes old (ADR-0025). Otherwise 403
/// `reauth_required`, and the web UI asks for the passkey again.
#[derive(Debug, Clone)]
pub struct FreshOwner(pub OwnerCaller);

impl<S: Send + Sync> FromRequestParts<S> for FreshOwner {
    type Rejection = Problem;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let OwnerAuth(owner) = OwnerAuth::from_request_parts(parts, state).await?;
        owner
            .require_fresh()
            .map_err(Problem::from)
            .map(|()| Self(owner))
    }
}

/// Where the client's address comes from: the TCP peer, or the rightmost
/// value of a header a trusted proxy sets (`--client-ip-header`).
#[derive(Debug, Clone, Default)]
pub struct ClientIpSource(pub Option<HeaderName>);

/// What the hub saw of the client: its address and user agent.
#[derive(Debug, Clone)]
pub struct Client(pub ClientInfo);

impl<S: Send + Sync> FromRequestParts<S> for Client {
    type Rejection = std::convert::Infallible;

    fn from_request_parts(
        parts: &mut Parts,
        _: &S,
    ) -> impl Future<Output = Result<Self, Self::Rejection>> + Send {
        let ip = client_ip(&parts.headers, &parts.extensions);
        let ua = parts
            .headers
            .get(header::USER_AGENT)
            .and_then(|v| v.to_str().ok());
        std::future::ready(Ok(Self(ClientInfo::new(ip.as_deref(), ua))))
    }
}

/// The client's address as [`ClientIpSource`] says to find it.
#[must_use]
pub fn client_ip(
    headers: &axum::http::HeaderMap,
    extensions: &axum::http::Extensions,
) -> Option<String> {
    let from_header = extensions
        .get::<ClientIpSource>()
        .and_then(|s| s.0.as_ref())
        .map(|name| {
            headers
                .get_all(name)
                .iter()
                .filter_map(|v| v.to_str().ok())
                .flat_map(|v| v.split(','))
                .map(str::trim)
                .rfind(|v| !v.is_empty())
                .and_then(|v| v.parse::<IpAddr>().ok())
        });
    match from_header {
        // A configured header that is missing or garbled names no one: a
        // request that skipped the proxy.
        Some(ip) => ip.map(|ip| ip.to_string()),
        None => extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ConnectInfo(addr)| addr.ip().to_string()),
    }
}

/// The per-address budget of the unauthenticated sign-in endpoints
/// (`/v1/auth/*`), so nobody can fill the challenge or device-code tables.
pub struct AuthLimiter {
    limiter: DefaultKeyedRateLimiter<String>,
}

impl AuthLimiter {
    /// A budget of `limit` per client address.
    #[must_use]
    pub fn new(limit: RateLimit) -> Arc<Self> {
        let quota = Quota::per_minute(limit.per_minute).allow_burst(limit.burst);
        Arc::new(Self {
            limiter: RateLimiter::keyed(quota),
        })
    }
}

/// Spend one of the client address's sign-in budget.
pub async fn limit_sign_in(
    State(state): State<Arc<AuthLimiter>>,
    req: Request,
    next: Next,
) -> Response {
    let key = client_ip(req.headers(), req.extensions()).unwrap_or_default();
    if let Err(not_until) = state.limiter.check_key(&key) {
        let wait = not_until.wait_time_from(DefaultClock::default().now());
        return too_many_requests(wait.as_secs() + 1);
    }
    next.run(req).await
}
