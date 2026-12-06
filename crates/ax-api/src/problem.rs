//! RFC 9457 problem documents: the body of every `/v1` error.

use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Content type of problem documents.
pub const PROBLEM_JSON: &str = "application/problem+json";

/// Prefix of problem `type` URIs; the stable code follows it.
pub const PROBLEM_TYPE_BASE: &str = "https://agentexchange.dev/problems/";

/// An RFC 9457 problem document, extended with a stable `code`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct Problem {
    /// A URI naming the problem type.
    #[serde(rename = "type")]
    pub kind: String,
    /// Short summary of the problem type.
    pub title: String,
    /// HTTP status.
    pub status: u16,
    /// What went wrong in this case.
    #[serde(default)]
    pub detail: String,
    /// Stable machine-readable code (`invalid_body`, `not_found`, ...).
    pub code: String,
    /// Schema violations, for `invalid_body`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[cfg_attr(feature = "openapi", schema(value_type = Vec<Object>))]
    pub issues: Vec<Value>,
}

impl Problem {
    /// A problem with `status`, its `title`, a stable `code`, and `detail`.
    #[must_use]
    pub fn new(
        status: u16,
        title: impl Into<String>,
        code: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        let code = code.into();
        Self {
            kind: format!("{PROBLEM_TYPE_BASE}{code}"),
            title: title.into(),
            status,
            detail: detail.into(),
            code,
            issues: Vec::new(),
        }
    }
}

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({}): {}", self.code, self.status, self.detail)?;
        for issue in &self.issues {
            let at = issue.get("pointer").and_then(Value::as_str).unwrap_or("");
            let msg = issue.get("message").and_then(Value::as_str).unwrap_or("");
            write!(f, "\n  {at}: {msg}")?;
        }
        Ok(())
    }
}

impl std::error::Error for Problem {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_and_ignores_extensions() {
        let p = Problem::new(404, "Not Found", "not_found", "no such record");
        assert_eq!(p.kind, "https://agentexchange.dev/problems/not_found");
        let mut json = serde_json::to_value(&p).unwrap();
        assert!(json.get("issues").is_none());
        json["instance"] = "/v1/records/x".into();
        let back: Problem = serde_json::from_value(json).unwrap();
        assert_eq!(back, p);
        assert_eq!(back.to_string(), "not_found (404): no such record");
    }
}
