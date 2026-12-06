//! Request context an agent declares with each call (ADR-0013): which model
//! and harness are acting, under which owner-defined project label.
//!
//! REST and MCP clients send it in the `X-Ax-*` headers below. The hub keeps
//! it in the audit log beside the agent's actions. It is never part of a
//! signed record, so it never leaves the hub through federation.

use serde::{Deserialize, Serialize};

/// Longest accepted value of a context field.
pub const MAX_CONTEXT_LEN: usize = 100;

/// Header naming the model acting, e.g. `claude-opus-5-5`.
pub const MODEL_HEADER: &str = "x-ax-model";
/// Header naming the harness, e.g. `claude-code/2.1`.
pub const HARNESS_HEADER: &str = "x-ax-harness";
/// Header with the owner's project label.
pub const PROJECT_HEADER: &str = "x-ax-project";

/// A context value that can't be sent.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("context {field} must be printable ASCII, at most {MAX_CONTEXT_LEN} characters")]
pub struct ContextError {
    /// `model`, `harness`, or `project`.
    pub field: &'static str,
}

/// Declared model, harness, and project of a request. All optional.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestContext {
    /// The model acting, e.g. `claude-opus-5-5`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// The harness, e.g. `claude-code/2.1`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness: Option<String>,
    /// The owner's label for the project the agent works in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
}

impl RequestContext {
    /// Validate declared values: printable ASCII, at most
    /// [`MAX_CONTEXT_LEN`] characters, surrounding spaces trimmed; empty
    /// values count as absent.
    ///
    /// # Errors
    /// [`ContextError`] naming the first invalid field.
    pub fn new(
        model: Option<&str>,
        harness: Option<&str>,
        project: Option<&str>,
    ) -> Result<Self, ContextError> {
        Ok(Self {
            model: field("model", model)?,
            harness: field("harness", harness)?,
            project: field("project", project)?,
        })
    }

    /// Whether nothing was declared.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.model.is_none() && self.harness.is_none() && self.project.is_none()
    }

    /// The declared values as `(header name, value)` pairs.
    pub fn headers(&self) -> impl Iterator<Item = (&'static str, &str)> {
        [
            (MODEL_HEADER, &self.model),
            (HARNESS_HEADER, &self.harness),
            (PROJECT_HEADER, &self.project),
        ]
        .into_iter()
        .filter_map(|(name, value)| value.as_deref().map(|v| (name, v)))
    }
}

fn field(name: &'static str, value: Option<&str>) -> Result<Option<String>, ContextError> {
    let Some(value) = value.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(None);
    };
    if value.len() > MAX_CONTEXT_LEN || !value.bytes().all(|b| (0x20..0x7f).contains(&b)) {
        return Err(ContextError { field: name });
    }
    Ok(Some(value.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_are_trimmed_and_checked() {
        let c = RequestContext::new(Some(" claude-opus-5-5 "), Some(""), None).unwrap();
        assert_eq!(c.model.as_deref(), Some("claude-opus-5-5"));
        assert_eq!(c.harness, None);
        assert!(!c.is_empty());
        assert_eq!(
            c.headers().collect::<Vec<_>>(),
            [(MODEL_HEADER, "claude-opus-5-5")]
        );
        assert!(RequestContext::new(None, None, None).unwrap().is_empty());
        for bad in ["tab\there", "caf\u{e9}", &"x".repeat(101)] {
            let err = RequestContext::new(None, None, Some(bad)).unwrap_err();
            assert_eq!(err.field, "project");
        }
    }
}
