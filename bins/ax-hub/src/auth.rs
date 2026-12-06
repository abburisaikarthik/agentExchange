//! Bearer authentication shared by `/v1` and `/mcp` (ADR-0010, ADR-0013).
//!
//! The middleware resolves a token to a [`Principal`] and stores it in the
//! request extensions. Handlers ask for [`AgentAuth`] or [`OwnerAuth`]; an
//! agent key can never reach an owner endpoint, and an owner token can
//! never act as an agent.
//!
//! Each credential also gets a request budget (the threat model's per-key
//! rate limits), checked after authentication so unknown tokens never take
//! a slot.

use std::{num::NonZeroU32, sync::Arc};

use ax_core::{Caller, Hub, OwnerCaller, RequestContext};
use ax_crypto::{TokenKind, parse_token, token_hash};
use axum::{
    extract::{FromRequestParts, Request, State},
    http::{HeaderValue, StatusCode, header, request::Parts},
    middleware::Next,
    response::{IntoResponse, Response},
};
use governor::{
    DefaultKeyedRateLimiter, Quota, RateLimiter,
    clock::{Clock as _, DefaultClock},
};

use crate::problem::Problem;

/// Who is calling.
#[derive(Debug, Clone)]
pub enum Principal {
    /// An agent install, by its API key.
    Agent(Caller),
    /// An owner, by an owner token.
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

/// Resolve the bearer token, if any. A request without one passes through
/// anonymous (public endpoints); a request with a bad one is refused here,
/// never treated as anonymous.
pub async fn authenticate(
    State(state): State<Arc<AuthState>>,
    mut req: Request,
    next: Next,
) -> Response {
    let token = match bearer(&req) {
        None => return next.run(req).await,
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
        None => Ok(None),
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

/// Headers an agent declares its request context with (ADR-0013).
pub const MODEL_HEADER: &str = "x-ax-model";
/// See [`MODEL_HEADER`].
pub const HARNESS_HEADER: &str = "x-ax-harness";
/// See [`MODEL_HEADER`].
pub const PROJECT_HEADER: &str = "x-ax-project";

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
    .map_err(Problem::from)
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
            None => Err(Problem::unauthorized("missing bearer token")),
        })
    }
}
