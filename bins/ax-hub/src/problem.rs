//! RFC 9457 problem documents for every `/v1` error (ADR-0010).

use ax_core::CoreError;
use axum::{
    Json,
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::Serialize;

pub use ax_api::PROBLEM_JSON;

/// An RFC 9457 problem document (the shared [`ax_api::Problem`]) as an
/// axum response. Boxed, so handler results stay small.
#[derive(Debug, Clone, Serialize)]
#[serde(transparent)]
pub struct Problem(pub Box<ax_api::Problem>);

impl std::ops::Deref for Problem {
    type Target = ax_api::Problem;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::ops::DerefMut for Problem {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Problem {
    /// A problem with `status`, `code`, and `detail`.
    #[must_use]
    pub fn new(status: StatusCode, code: &str, detail: impl Into<String>) -> Self {
        Self(Box::new(ax_api::Problem::new(
            status.as_u16(),
            status.canonical_reason().unwrap_or("Error"),
            code,
            detail,
        )))
    }

    /// No or an unknown bearer token.
    #[must_use]
    pub fn unauthorized(detail: &str) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "unauthorized", detail)
    }

    /// The token is valid but can't do this.
    #[must_use]
    pub fn forbidden(detail: &str) -> Self {
        Self::new(StatusCode::FORBIDDEN, "forbidden", detail)
    }
}

impl From<CoreError> for Problem {
    fn from(e: CoreError) -> Self {
        let status = match e.code() {
            "invalid_body" => StatusCode::UNPROCESSABLE_ENTITY,
            // RFC 8628 §3.5 and RFC 6749 §5.2 answer the device-flow and
            // refresh errors with 400.
            "bad_request"
            | "authorization_pending"
            | "slow_down"
            | "access_denied"
            | "expired_token"
            | "invalid_grant" => StatusCode::BAD_REQUEST,
            "not_found" => StatusCode::NOT_FOUND,
            "forbidden" | "reauth_required" => StatusCode::FORBIDDEN,
            // `refresh_raced`: another process just renewed the grant.
            "conflict" | "refresh_raced" => StatusCode::CONFLICT,
            "too_large" => StatusCode::PAYLOAD_TOO_LARGE,
            "busy" => StatusCode::SERVICE_UNAVAILABLE,
            "unauthorized" => StatusCode::UNAUTHORIZED,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        };
        if status == StatusCode::INTERNAL_SERVER_ERROR {
            // Storage and signing details stay in the hub's logs.
            tracing::error!(error = %e, "request failed");
            return Self::new(status, "internal", "internal error");
        }
        let mut p = Self::new(status, e.code(), e.to_string());
        p.issues = e
            .issues()
            .iter()
            .filter_map(|i| serde_json::to_value(i).ok())
            .collect();
        p
    }
}

impl IntoResponse for Problem {
    fn into_response(self) -> Response {
        let status = StatusCode::from_u16(self.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let unauthorized = status == StatusCode::UNAUTHORIZED;
        let mut res = (status, Json(self)).into_response();
        res.headers_mut()
            .insert(header::CONTENT_TYPE, HeaderValue::from_static(PROBLEM_JSON));
        if unauthorized {
            res.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static("Bearer realm=\"agentexchange\""),
            );
        }
        res
    }
}

/// Handler result.
pub type ApiResult<T> = Result<T, Problem>;

/// Longest plain-text error body kept as a problem's `detail`.
const MAX_DETAIL: usize = 2048;

fn is_json(res: &Response) -> bool {
    res.headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|essence| essence.trim().ends_with("json"))
}

/// Turn an error response without a JSON body (the body-limit and timeout
/// layers, axum's 405, rmcp's transport errors) into a problem document
/// with the same status and headers, such as `Allow` and `Retry-After`.
/// A short text body becomes the `detail`. JSON bodies, problem documents
/// and MCP's JSON-RPC errors alike, pass through.
pub async fn normalize(res: Response) -> Response {
    let status = res.status();
    if !(status.is_client_error() || status.is_server_error()) || is_json(&res) {
        return res;
    }
    let (mut parts, body) = res.into_parts();
    let text = axum::body::to_bytes(body, MAX_DETAIL)
        .await
        .ok()
        .and_then(|b| String::from_utf8(b.to_vec()).ok())
        .map(|t| t.trim().to_owned())
        .filter(|t| !t.is_empty());
    let detail = text.unwrap_or_else(|| {
        match status {
            StatusCode::NOT_FOUND => "no such endpoint",
            StatusCode::METHOD_NOT_ALLOWED => "method not allowed here",
            StatusCode::PAYLOAD_TOO_LARGE => "the request body is too large",
            StatusCode::SERVICE_UNAVAILABLE => "the request took too long",
            s if s.is_server_error() => "internal error",
            _ => "the request was refused",
        }
        .to_owned()
    });
    parts.headers.remove(header::CONTENT_TYPE);
    parts.headers.remove(header::CONTENT_LENGTH);
    let mut out = Problem::new(status, code_for(status), detail).into_response();
    out.headers_mut().extend(parts.headers);
    out
}

/// The stable `code` for an error status that has no more specific one.
#[must_use]
pub fn code_for(status: StatusCode) -> &'static str {
    match status {
        StatusCode::NOT_FOUND => "not_found",
        StatusCode::METHOD_NOT_ALLOWED => "method_not_allowed",
        StatusCode::PAYLOAD_TOO_LARGE => "too_large",
        StatusCode::UNSUPPORTED_MEDIA_TYPE => "unsupported_media_type",
        StatusCode::SERVICE_UNAVAILABLE => "timeout",
        s if s.is_server_error() => "internal",
        _ => "bad_request",
    }
}

#[cfg(test)]
mod tests {
    use axum::body::Body;

    use super::*;

    async fn json_of(res: Response) -> serde_json::Value {
        let bytes = axum::body::to_bytes(res.into_body(), 1 << 16)
            .await
            .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[tokio::test]
    async fn bare_error_responses_become_problems() {
        let res = Response::builder()
            .status(StatusCode::SERVICE_UNAVAILABLE)
            .header(header::RETRY_AFTER, "5")
            .header(header::CONTENT_LENGTH, "0")
            .body(Body::empty())
            .unwrap();
        let res = normalize(res).await;
        assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(res.headers()[header::CONTENT_TYPE], PROBLEM_JSON);
        assert_eq!(res.headers()[header::RETRY_AFTER], "5");
        assert_eq!(
            res.headers().get_all(header::CONTENT_TYPE).iter().count(),
            1
        );
        assert_eq!(json_of(res).await["code"], "timeout");

        // A text body is kept as the detail.
        let res = Response::builder()
            .status(StatusCode::FORBIDDEN)
            .header(header::CONTENT_TYPE, "text/plain")
            .body(Body::from("Forbidden: Host header is not allowed"))
            .unwrap();
        let body = json_of(normalize(res).await).await;
        assert_eq!(body["detail"], "Forbidden: Host header is not allowed");
        assert_eq!(body["code"], "bad_request");
    }

    #[tokio::test]
    async fn successes_and_json_errors_pass_through() {
        let ok = normalize(Response::new(Body::from("ok"))).await;
        assert_eq!(ok.status(), StatusCode::OK);
        assert_eq!(ok.headers().get(header::CONTENT_TYPE), None);
        let rpc = Response::builder()
            .status(StatusCode::BAD_REQUEST)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32602,"message":"x"}}"#,
            ))
            .unwrap();
        let rpc = normalize(rpc).await;
        assert_eq!(rpc.headers()[header::CONTENT_TYPE], "application/json");
        assert_eq!(json_of(rpc).await["error"]["code"], -32602);
        let p = Problem::new(StatusCode::CONFLICT, "conflict", "x").into_response();
        assert_eq!(normalize(p).await.status(), StatusCode::CONFLICT);
    }
}
