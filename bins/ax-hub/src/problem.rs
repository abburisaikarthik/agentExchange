//! RFC 9457 problem documents for every `/v1` error (ADR-0010).

use ax_core::CoreError;
use axum::{
    Json,
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::Serialize;
use utoipa::ToSchema;

/// Content type of problem documents.
pub const PROBLEM_JSON: &str = "application/problem+json";

/// An RFC 9457 problem document, extended with a stable `code`.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct Problem {
    /// A URI naming the problem type.
    #[serde(rename = "type")]
    pub kind: String,
    /// Short summary of the problem type.
    pub title: &'static str,
    /// HTTP status.
    pub status: u16,
    /// What went wrong in this case.
    pub detail: String,
    /// Stable machine-readable code (`invalid_body`, `not_found`, ...).
    pub code: &'static str,
    /// Schema violations, for `invalid_body`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    #[schema(value_type = Vec<Object>)]
    pub issues: Vec<serde_json::Value>,
}

impl Problem {
    /// A problem with `status`, `code`, and `detail`.
    #[must_use]
    pub fn new(status: StatusCode, code: &'static str, detail: impl Into<String>) -> Self {
        Self {
            kind: format!("https://agentexchange.dev/problems/{code}"),
            title: status.canonical_reason().unwrap_or("Error"),
            status: status.as_u16(),
            detail: detail.into(),
            code,
            issues: Vec::new(),
        }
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
            "bad_request" => StatusCode::BAD_REQUEST,
            "not_found" => StatusCode::NOT_FOUND,
            "forbidden" => StatusCode::FORBIDDEN,
            "conflict" => StatusCode::CONFLICT,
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

/// Turn an error response that is not a problem document (the body-limit
/// and timeout layers, axum's 405) into one with the same status, keeping
/// headers such as `Allow` and `Retry-After`.
#[must_use]
pub fn as_problem(res: Response) -> Response {
    let status = res.status();
    let is_problem = res
        .headers()
        .get(header::CONTENT_TYPE)
        .is_some_and(|v| v == PROBLEM_JSON);
    if is_problem || !(status.is_client_error() || status.is_server_error()) {
        return res;
    }
    let detail = match status {
        StatusCode::NOT_FOUND => "no such endpoint",
        StatusCode::METHOD_NOT_ALLOWED => "method not allowed here",
        StatusCode::PAYLOAD_TOO_LARGE => "the request body is too large",
        StatusCode::SERVICE_UNAVAILABLE => "the request took too long",
        s if s.is_server_error() => "internal error",
        _ => "the request was refused",
    };
    let code = code_for(status);
    let (mut parts, _) = res.into_parts();
    parts.headers.remove(header::CONTENT_TYPE);
    parts.headers.remove(header::CONTENT_LENGTH);
    let mut out = Problem::new(status, code, detail).into_response();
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

/// [`as_problem`] as middleware.
pub async fn normalize(res: Response) -> Response {
    as_problem(res)
}

#[cfg(test)]
mod tests {
    use axum::body::Body;

    use super::*;

    #[test]
    fn bare_error_responses_become_problems() {
        let res = Response::builder()
            .status(StatusCode::SERVICE_UNAVAILABLE)
            .header(header::RETRY_AFTER, "5")
            .header(header::CONTENT_LENGTH, "0")
            .body(Body::empty())
            .unwrap();
        let res = as_problem(res);
        assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(res.headers()[header::CONTENT_TYPE], PROBLEM_JSON);
        assert_eq!(res.headers()[header::RETRY_AFTER], "5");
        assert_eq!(
            res.headers().get_all(header::CONTENT_TYPE).iter().count(),
            1
        );

        // Successes and existing problems pass through untouched.
        let ok = as_problem(Response::new(Body::from("ok")));
        assert_eq!(ok.status(), StatusCode::OK);
        assert_eq!(ok.headers().get(header::CONTENT_TYPE), None);
        let p = Problem::new(StatusCode::CONFLICT, "conflict", "x").into_response();
        let p = as_problem(p);
        assert_eq!(p.status(), StatusCode::CONFLICT);
    }
}
