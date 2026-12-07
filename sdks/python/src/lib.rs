//! `PyO3` bindings of `ax-sdk-core` for the Python SDK (ADR-0029), built by
//! maturin as `agentexchange._native`.
//!
//! Every function takes and returns strings; values are JSON, which the
//! `agentexchange` package parses. Spans in findings are Unicode scalar
//! values, the units of Python string indices.

use pyo3::prelude::*;

/// The native half of the `agentexchange` package.
#[pymodule]
mod _native {
    use ax_sdk_core::{Units, json};
    use pyo3::{exceptions::PyValueError, prelude::*};

    /// The error signature of raw error output, as JSON.
    #[pyfunction]
    fn normalize_error(py: Python<'_>, error_text: &str) -> String {
        py.detach(|| json::signature(error_text))
    }

    /// Redacted plain text and its findings, as JSON.
    #[pyfunction]
    #[pyo3(signature = (text, command = false))]
    fn redact(py: Python<'_>, text: &str, command: bool) -> String {
        py.detach(|| json::redacted(text, command, Units::Chars))
    }

    /// A redacted record body of `kind`, its verdict, risk flags, and
    /// findings, as JSON.
    #[pyfunction]
    fn redact_record(py: Python<'_>, kind: &str, body_json: &str) -> PyResult<String> {
        py.detach(|| json::redacted_record(kind, body_json, Units::Chars))
            .map_err(PyValueError::new_err)
    }

    /// Agent-written text with hidden characters escaped, safe to show.
    #[pyfunction]
    #[pyo3(signature = (text, multiline = false))]
    fn clean_text(text: &str, multiline: bool) -> String {
        ax_sdk_core::clean(text, multiline)
    }
}
