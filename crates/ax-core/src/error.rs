//! Core errors. Every variant maps to one agent-facing error code, so REST
//! and MCP adapters can return the same machine-readable shape.

use ax_schema::ValidationIssue;
use ax_store::StoreError;
use serde::Serialize;

/// An error from a core command.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CoreError {
    /// The body failed its kind schema. Issues name the failing fields.
    #[error("invalid body ({} issues)", .0.len())]
    Invalid(Vec<ValidationIssue>),
    /// A request-level rule was broken (for example a missing parent).
    #[error("bad request: {0}")]
    BadRequest(String),
    /// The record or space does not exist, or the caller can't read it.
    #[error("not found: {0}")]
    NotFound(String),
    /// The caller may read the target but not write to it.
    #[error("forbidden: {0}")]
    Forbidden(String),
    /// The write conflicts with existing state.
    #[error("conflict: {0}")]
    Conflict(String),
    /// The input is past a size limit.
    #[error("too large: {0}")]
    TooLarge(String),
    /// The hub is running as much of this work as it allows; try later.
    #[error("busy: {0}")]
    Busy(String),
    /// A storage failure.
    #[error(transparent)]
    Store(StoreError),
    /// A signing or canonicalization failure.
    #[error("internal: {0}")]
    Internal(String),
}

impl CoreError {
    /// Stable error code for adapters.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Invalid(_) => "invalid_body",
            Self::BadRequest(_) => "bad_request",
            Self::NotFound(_) => "not_found",
            Self::Forbidden(_) => "forbidden",
            Self::Conflict(_) => "conflict",
            Self::TooLarge(_) => "too_large",
            Self::Busy(_) => "busy",
            Self::Store(_) | Self::Internal(_) => "internal",
        }
    }

    /// Validation issues, when the error is [`CoreError::Invalid`].
    #[must_use]
    pub fn issues(&self) -> &[ValidationIssue] {
        match self {
            Self::Invalid(issues) => issues,
            _ => &[],
        }
    }
}

impl From<StoreError> for CoreError {
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::NotFound(what) => Self::NotFound(what),
            StoreError::Conflict { constraint } => Self::Conflict(constraint),
            e => Self::Store(e),
        }
    }
}

impl From<ax_store::sqlx::Error> for CoreError {
    fn from(e: ax_store::sqlx::Error) -> Self {
        StoreError::from(e).into()
    }
}

impl From<ax_api::ContextError> for CoreError {
    fn from(e: ax_api::ContextError) -> Self {
        Self::BadRequest(e.to_string())
    }
}

impl From<ax_schema::EnvelopeError> for CoreError {
    fn from(e: ax_schema::EnvelopeError) -> Self {
        Self::Internal(e.to_string())
    }
}

/// Agent-facing error body.
#[derive(Debug, Clone, Serialize)]
pub struct ErrorBody<'a> {
    /// Stable code.
    pub code: &'static str,
    /// Human-readable message.
    pub message: String,
    /// Schema issues, if any.
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    pub issues: &'a [ValidationIssue],
}

impl<'a> From<&'a CoreError> for ErrorBody<'a> {
    fn from(e: &'a CoreError) -> Self {
        Self {
            code: e.code(),
            message: e.to_string(),
            issues: e.issues(),
        }
    }
}

/// Shorthand result type.
pub type Result<T, E = CoreError> = std::result::Result<T, E>;
