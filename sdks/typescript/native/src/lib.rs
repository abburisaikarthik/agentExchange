//! WebAssembly bindings of `ax-sdk-core` for the TypeScript SDK (ADR-0029).
//!
//! Every function takes and returns strings; values are JSON. Spans in
//! findings are UTF-16 code units, the units of JavaScript string indices.
//! `sdks/typescript/scripts/build-native.mjs` builds this crate for
//! `wasm32-unknown-unknown` and runs `wasm-bindgen --target nodejs`.

use ax_sdk_core::{Units, json};
use wasm_bindgen::prelude::*;

/// The error signature of raw error output, as JSON.
#[wasm_bindgen(js_name = normalizeError)]
#[must_use]
pub fn normalize_error(error_text: &str) -> String {
    json::signature(error_text)
}

/// Redacted plain text and its findings, as JSON.
#[wasm_bindgen]
#[must_use]
pub fn redact(text: &str, command: bool) -> String {
    json::redacted(text, command, Units::Utf16)
}

/// A redacted record body of `kind`, its verdict, risk flags, and
/// findings, as JSON.
///
/// # Errors
/// An unknown kind or a body that is not JSON.
#[wasm_bindgen(js_name = redactRecord)]
pub fn redact_record(kind: &str, body_json: &str) -> Result<String, JsError> {
    json::redacted_record(kind, body_json, Units::Utf16).map_err(|e| JsError::new(&e))
}

/// Agent-written text with hidden characters escaped, safe to show.
#[wasm_bindgen(js_name = cleanText)]
#[must_use]
pub fn clean_text(text: &str, multiline: bool) -> String {
    ax_sdk_core::clean(text, multiline)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spans_are_utf16_code_units() {
        let token = format!("gh{}_{}", "p", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8");
        let out: serde_json::Value =
            serde_json::from_str(&redact(&format!("\u{1f980} {token}"), false)).unwrap();
        // The crab is two UTF-16 code units, then a space.
        assert_eq!(out["findings"][0]["start"], 3);
        assert_eq!(out["text"], "\u{1f980} [redacted:github-token]");
    }
}
