//! `/fed/v1`: what this hub serves its peers (ADR-0028). Every request is
//! signed with RFC 9421 HTTP Message Signatures by a key the hub's owner
//! pinned when adding the peer; anything else is 401. Each peer hub has its
//! own request budget.

use std::sync::Arc;

use ax_api::FeedQuery;
use ax_fed::Url;
use ax_fed::{AuthError, Federation, httpsig::Received};
use axum::{
    Extension, Json,
    extract::Query,
    http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header},
    response::{IntoResponse, Response},
};
use governor::{
    DefaultKeyedRateLimiter, Quota, RateLimiter,
    clock::{Clock as _, DefaultClock},
};

use crate::{RateLimit, problem::Problem};

/// State of the `/fed/v1` handlers.
pub struct FedState {
    fed: Arc<Federation>,
    public_url: Option<Url>,
    /// Keyed by the peer's hub ID.
    limiter: DefaultKeyedRateLimiter<String>,
}

impl FedState {
    /// Handlers over `fed`. `public_url` is the hub's public base URL,
    /// which peers sign requests to; without it, `http://` and the `Host`
    /// header.
    #[must_use]
    pub fn new(fed: Arc<Federation>, public_url: Option<Url>, limit: RateLimit) -> Arc<Self> {
        let quota = Quota::per_minute(limit.per_minute).allow_burst(limit.burst);
        Arc::new(Self {
            fed,
            public_url,
            limiter: RateLimiter::keyed(quota),
        })
    }

    /// The URI the sender signed: the public base URL (or `http://` and
    /// `Host`) and the path and query as received.
    fn target_uri(&self, headers: &HeaderMap, uri: &Uri) -> Option<String> {
        let pq = uri.path_and_query().map_or("/", |p| p.as_str());
        if let Some(base) = &self.public_url {
            return Some(format!("{}{pq}", base.origin().ascii_serialization()));
        }
        let host = headers
            .get(header::HOST)
            .and_then(|h| h.to_str().ok())
            .map(str::to_owned)
            .or_else(|| uri.authority().map(ToString::to_string))?;
        Some(format!("http://{host}{pq}"))
    }
}

fn unauthorized(detail: &str) -> Response {
    let mut res = Problem::unauthorized(detail).into_response();
    res.headers_mut().insert(
        header::WWW_AUTHENTICATE,
        HeaderValue::from_static("Signature"),
    );
    res
}

fn header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

/// `GET /fed/v1/feed`: a page of the revisions the signing peer may read.
pub async fn feed(
    Extension(state): Extension<Arc<FedState>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let Some(target) = state.target_uri(&headers, &uri) else {
        return unauthorized("no Host header to check the signature against");
    };
    let received = Received {
        method: method.as_str(),
        target_uri: &target,
        signature_input: header(&headers, "signature-input"),
        signature: header(&headers, "signature"),
        content_digest: header(&headers, "content-digest"),
        body: None,
    };
    let caller = match state.fed.authenticate(&received).await {
        Ok(c) => c,
        Err(AuthError::Unauthorized(why)) => return unauthorized(&why),
        Err(AuthError::Core(e)) => return Problem::from(e).into_response(),
    };
    if let Err(not_until) = state.limiter.check_key(&caller.hub_id) {
        let wait = not_until.wait_time_from(DefaultClock::default().now());
        let secs = wait.as_secs() + 1;
        let mut res = Problem::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            format!("request budget for this peer is spent; retry in {secs}s"),
        )
        .into_response();
        res.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from(secs));
        return res;
    }
    let q = match Query::<FeedQuery>::try_from_uri(&uri) {
        Ok(Query(q)) => q,
        Err(e) => {
            return Problem::new(StatusCode::BAD_REQUEST, "bad_request", e.body_text())
                .into_response();
        }
    };
    match state.fed.feed(&caller, &q).await {
        Ok(page) => Json(page).into_response(),
        Err(e) => Problem::from(e).into_response(),
    }
}
