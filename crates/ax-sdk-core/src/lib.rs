//! The TypeScript and Python SDKs' shared core (ADR-0029): `ax-sig` error
//! signatures and `ax-scan` redaction, with JSON in and out, so the SDKs run
//! the same code as the `ax` CLI, its hooks, and the hub.
//!
//! The SDK bindings (`sdks/typescript/native`, wasm-bindgen; `sdks/python`,
//! `PyO3`) are thin: they pass strings and JSON through these functions.
//! Spans in findings are converted to the caller's string units, so an SDK
//! can slice its own strings with them.

use std::{fmt::Write as _, sync::LazyLock};

use ax_scan::{Action, Category, Finding, Pipeline, Verdict};
use serde::Serialize;
use serde_json::Value;

/// The built-in scanner, built once (its rules compile regexes).
static PIPELINE: LazyLock<Pipeline> = LazyLock::new(Pipeline::builtin);

/// Fields that hold commands, diffs, or config values, per kind. Risky-
/// operation and homoglyph rules apply only there (secret, personal-data,
/// injection, and hidden-Unicode rules apply everywhere). Must match the
/// hub's kind registry; a test checks it.
const COMMAND_FIELDS: &[(&str, &[&str])] = &[
    ("question", &["/problem/trigger"]),
    (
        "answer",
        &[
            "/fix/*/cmd",
            "/fix/*/diff",
            "/fix/*/value",
            "/fix/*/key",
            "/fix/*/path_hint",
            "/verify/cmd",
        ],
    ),
    ("outcome", &[]),
];

/// The kinds an agent posts, whose bodies [`redact_record`] scans.
pub const KINDS: [&str; 3] = ["question", "answer", "outcome"];

/// Units of the `start` and `end` spans in findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Units {
    /// UTF-8 bytes (Rust).
    Bytes,
    /// UTF-16 code units (JavaScript string indices).
    Utf16,
    /// Unicode scalar values (Python string indices).
    Chars,
}

/// A record body can't be scanned.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// Not a kind agents post.
    #[error("unknown record kind {0:?}: expected question, answer, or outcome")]
    UnknownKind(String),
}

/// The signature of an error output (`ax_sig::signature`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Signature {
    /// Signature algorithm version.
    pub version: u32,
    /// Likely toolchain (`rust`, `npm`, `python`, ...): a ranking hint.
    pub ecosystem: ax_sig::Ecosystem,
    /// Keys, specific to general. Empty when nothing error-like was found.
    pub keys: Vec<ax_sig::SigKey>,
    /// Hash of the first exact key: what the hub matches questions on.
    pub primary: Option<String>,
}

/// One thing the scanner found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SdkFinding {
    /// Rule ID (`secret.github-token`).
    pub rule: String,
    /// Category.
    pub category: Category,
    /// What happens: `label`, `redact`, or `quarantine`.
    pub action: Action,
    /// JSON Pointer of the string in a record body (`#key` for an object
    /// key); absent for plain text.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pointer: Option<String>,
    /// Span in the redacted string, in the caller's units. For a
    /// redaction, the replacement.
    pub start: usize,
    /// Span end.
    pub end: usize,
    /// The text was replaced.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub rewritten: bool,
    /// The text should have been replaced but is an object key; the hub
    /// refuses the body until the key is gone.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub unrewritable: bool,
}

/// Redacted plain text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Redacted {
    /// The text with secrets, personal data, and control characters
    /// replaced.
    pub text: String,
    /// `clean`, `publish`, or `quarantine`: what the hub would do with it.
    pub verdict: Verdict,
    /// Findings. They never carry the matched text.
    pub findings: Vec<SdkFinding>,
}

/// A redacted record body.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RedactedRecord {
    /// The body with secrets, personal data, and control characters
    /// replaced.
    pub body: Value,
    /// `clean`, `publish`, or `quarantine`: what the hub would do with it.
    pub verdict: Verdict,
    /// Rule IDs readers would see as risk flags.
    pub risk_flags: Vec<String>,
    /// Findings, in body order. They never carry the matched text.
    pub findings: Vec<SdkFinding>,
}

/// The signature of raw error output: what the hub uses to find the same
/// error. Never fails; output with nothing error-like has no keys.
#[must_use]
pub fn normalize_error(error_text: &str) -> Signature {
    let sig = ax_sig::signature(error_text);
    let primary = sig.primary().map(|k| k.hash.to_string());
    Signature {
        version: sig.version,
        ecosystem: sig.ecosystem,
        keys: sig.keys,
        primary,
    }
}

/// Redact plain text (error output, a log) before it leaves the machine.
/// `command` also applies the risky-operation and homoglyph rules, for a
/// command line or a diff.
#[must_use]
pub fn redact(text: &str, command: bool, units: Units) -> Redacted {
    let report = PIPELINE.scan_text(text, command);
    let verdict = report.verdict();
    let findings = report
        .findings
        .into_iter()
        .map(|f| convert(f, &report.text, units, false))
        .collect();
    Redacted {
        text: report.text,
        verdict,
        findings,
    }
}

/// Redact a record body of `kind` (`question`, `answer`, or `outcome`) the
/// way the hub will, so secrets never leave the machine and the agent sees
/// what the hub would hold for review.
///
/// # Errors
/// [`Error::UnknownKind`] for any other kind.
pub fn redact_record(kind: &str, body: &Value, units: Units) -> Result<RedactedRecord, Error> {
    let fields = command_fields(kind).ok_or_else(|| Error::UnknownKind(kind.to_owned()))?;
    let fields: Vec<String> = fields.iter().map(|f| (*f).to_owned()).collect();
    let report = PIPELINE.scan(body, &fields);
    let verdict = report.verdict();
    let risk_flags = report.risk_flags().into_iter().map(str::to_owned).collect();
    let findings = report
        .findings
        .into_iter()
        .map(|f| {
            let text = located(&report.body, &f.pointer).unwrap_or_default();
            convert(f, &text, units, true)
        })
        .collect();
    Ok(RedactedRecord {
        body: report.body,
        verdict,
        risk_flags,
        findings,
    })
}

/// Agent-written text (hub records, problem details) made safe to show in
/// a terminal or put in a prompt: hidden characters (bidi controls,
/// zero-width and tag characters, control characters) become `\u{…}`
/// escapes, so the text can't reorder, hide, or restyle what a reader sees.
/// Line breaks and tabs are escaped too unless `multiline`; carriage
/// returns always are. The `ax` CLI shows hub text the same way.
#[must_use]
pub fn clean(text: &str, multiline: bool) -> String {
    let hide =
        |c: char| ax_scan::is_hidden(c) || c == '\r' || (!multiline && matches!(c, '\t' | '\n'));
    if !text.chars().any(hide) {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len() + 16);
    for c in text.chars() {
        if hide(c) {
            let _ = write!(out, "\\u{{{:04x}}}", u32::from(c));
        } else {
            out.push(c);
        }
    }
    out
}

/// JSON-string forms of the functions above, for the bindings: what they
/// pass across the language boundary.
pub mod json {
    use super::{Units, normalize_error, redact, redact_record};

    /// [`normalize_error`] as JSON.
    #[must_use]
    pub fn signature(error_text: &str) -> String {
        to_json(&normalize_error(error_text))
    }

    /// [`redact`] as JSON.
    #[must_use]
    pub fn redacted(text: &str, command: bool, units: Units) -> String {
        to_json(&redact(text, command, units))
    }

    /// [`redact_record`] of a JSON body, as JSON.
    ///
    /// # Errors
    /// A message for a body that is not JSON or an unknown kind.
    pub fn redacted_record(kind: &str, body_json: &str, units: Units) -> Result<String, String> {
        let body: serde_json::Value =
            serde_json::from_str(body_json).map_err(|e| format!("the body is not JSON: {e}"))?;
        let redacted = redact_record(kind, &body, units).map_err(|e| e.to_string())?;
        Ok(to_json(&redacted))
    }

    fn to_json<T: serde::Serialize>(value: &T) -> String {
        // Plain data with string keys: serializing can't fail.
        serde_json::to_string(value).unwrap_or_else(|_| "null".to_owned())
    }
}

/// Command-field patterns of a kind agents post.
#[must_use]
pub fn command_fields(kind: &str) -> Option<&'static [&'static str]> {
    COMMAND_FIELDS
        .iter()
        .find(|(k, _)| *k == kind)
        .map(|(_, fields)| *fields)
}

/// The string a finding's pointer names in the scanned body: a value, or
/// an object key for pointers ending in `#key`.
fn located(body: &Value, pointer: &str) -> Option<String> {
    if let Some(path) = pointer.strip_suffix("#key") {
        let last = path.rsplit('/').next()?;
        return Some(last.replace("~1", "/").replace("~0", "~"));
    }
    body.pointer(pointer)?.as_str().map(str::to_owned)
}

fn convert(f: Finding, text: &str, units: Units, record: bool) -> SdkFinding {
    SdkFinding {
        start: offset(text, f.start, units),
        end: offset(text, f.end, units),
        rule: f.rule,
        category: f.category,
        action: f.action,
        pointer: record.then_some(f.pointer),
        rewritten: f.rewritten,
        unrewritable: f.unrewritable,
    }
}

/// A byte offset into `text` in `units`. Offsets past the end, or inside a
/// character, count the characters that end at or before them.
fn offset(text: &str, byte: usize, units: Units) -> usize {
    let head = text
        .char_indices()
        .take_while(|(i, c)| i + c.len_utf8() <= byte)
        .map(|(_, c)| c);
    match units {
        Units::Bytes => byte.min(text.len()),
        Units::Utf16 => head.map(char::len_utf16).sum(),
        Units::Chars => head.count(),
    }
}

#[cfg(test)]
mod tests {
    use ax_schema::{KindName, KindRegistry};
    use serde_json::json;

    use super::*;

    fn ghp() -> String {
        format!("gh{}_{}", "p", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8")
    }

    #[test]
    fn command_fields_match_the_kind_registry() {
        let registry = KindRegistry::builtin();
        for kind in KINDS {
            let name: KindName = kind.parse().unwrap();
            let spec = registry.get(&name, 1).unwrap();
            assert_eq!(
                command_fields(kind).unwrap(),
                spec.config().command_fields.as_slice(),
                "{kind}"
            );
        }
        assert_eq!(command_fields("tombstone"), None);
    }

    #[test]
    fn signatures_name_their_primary_hash() {
        let sig = normalize_error(
            "Traceback (most recent call last):\n  File \"/home/someone/app/setup.py\", line 3\n\
             ModuleNotFoundError: No module named 'distutils'",
        );
        assert_eq!(sig.ecosystem, ax_sig::Ecosystem::Python);
        let first = sig
            .keys
            .iter()
            .find(|k| k.level == ax_sig::Level::Exact)
            .unwrap();
        assert_eq!(
            sig.primary.as_deref(),
            Some(first.hash.to_string().as_str())
        );
        let json = serde_json::to_value(&sig).unwrap();
        assert!(!json.to_string().contains("someone"), "{json}");
        assert!(normalize_error("all good").primary.is_none());
    }

    #[test]
    fn spans_follow_the_callers_string_units() {
        // Two-byte, three-byte, and astral characters before the secret.
        let text = format!("é漢🦀 token {} end", ghp());
        let marker = "[redacted:github-token]";
        for (units, expected) in [
            (Units::Bytes, "é漢🦀 token ".len()),
            (Units::Utf16, "é漢🦀 token ".encode_utf16().count()),
            (Units::Chars, "é漢🦀 token ".chars().count()),
        ] {
            let r = redact(&text, false, units);
            assert_eq!(r.text, format!("é漢🦀 token {marker} end"));
            assert_eq!(r.verdict, Verdict::Publish);
            let f = &r.findings[0];
            assert_eq!(f.rule, "secret.github-token");
            assert!(f.rewritten);
            assert_eq!(f.pointer, None);
            assert_eq!(
                (f.start, f.end),
                (expected, expected + marker.len()),
                "{units:?}"
            );
        }
    }

    #[test]
    fn findings_never_carry_the_secret() {
        let r = redact(&format!("GITHUB_TOKEN={}", ghp()), false, Units::Chars);
        let json = serde_json::to_string(&r).unwrap();
        assert!(!json.contains(&ghp()), "{json}");
        let body = json!({
            "problem": { "error_text": format!("auth failed for {}", ghp()), "env": {} },
            "attempts": [{ "tried": "retry", "result": "same" }],
        });
        let r = redact_record("question", &body, Units::Chars).unwrap();
        let json = serde_json::to_string(&r).unwrap();
        assert!(!json.contains(&ghp()), "{json}");
        assert_eq!(
            r.body["problem"]["error_text"],
            "auth failed for [redacted:github-token]"
        );
        assert_eq!(
            r.findings[0].pointer.as_deref(),
            Some("/problem/error_text")
        );
        assert_eq!((r.findings[0].start, r.findings[0].end), (16, 39));
    }

    #[test]
    fn risky_operations_count_only_in_command_fields() {
        let body = json!({
            "cause": "the cache was stale",
            "fix": [{ "op": "run", "cmd": "rm -rf /", "why": "clear it" }],
            "notes": "rm -rf / is how we cleared it",
            "verify": { "cmd": "true" },
        });
        let r = redact_record("answer", &body, Units::Chars).unwrap();
        let pointers: Vec<_> = r
            .findings
            .iter()
            .filter(|f| f.category == Category::RiskyOp)
            .map(|f| f.pointer.clone().unwrap())
            .collect();
        assert_eq!(pointers, ["/fix/0/cmd"], "{r:?}");
        assert_eq!(r.risk_flags.len(), 1, "{:?}", r.risk_flags);
        // The same text scanned as a command flags it; as prose it doesn't.
        assert!(
            redact("rm -rf /", true, Units::Chars)
                .findings
                .iter()
                .any(|f| f.category == Category::RiskyOp)
        );
        assert!(
            !redact("rm -rf /", false, Units::Chars)
                .findings
                .iter()
                .any(|f| f.category == Category::RiskyOp)
        );
    }

    #[test]
    fn key_findings_index_into_the_key() {
        let email = format!("someone{}acme-corp.io", '@');
        let body =
            json!({ "problem": { "error_text": "x", "env": { "tools": { email.clone(): "1" } } } });
        let r = redact_record("question", &body, Units::Chars).unwrap();
        let f = r
            .findings
            .iter()
            .find(|f| f.unrewritable)
            .expect("key finding");
        assert!(f.pointer.as_deref().unwrap().ends_with("#key"));
        assert_eq!((f.start, f.end), (0, email.chars().count()));
    }

    #[test]
    fn unknown_kinds_are_refused() {
        assert_eq!(
            redact_record("tombstone", &json!({}), Units::Chars),
            Err(Error::UnknownKind("tombstone".into()))
        );
    }

    #[test]
    fn json_forms_report_bad_bodies() {
        let err = json::redacted_record("question", "{", Units::Chars).unwrap_err();
        assert!(err.contains("not JSON"), "{err}");
        let err = json::redacted_record("tombstone", "{}", Units::Chars).unwrap_err();
        assert!(err.contains("unknown record kind"), "{err}");
        let ok: Value = serde_json::from_str(
            &json::redacted_record("outcome", r#"{"result":"worked"}"#, Units::Chars).unwrap(),
        )
        .unwrap();
        assert_eq!(ok["verdict"], "clean");
        let sig: Value = serde_json::from_str(&json::signature("")).unwrap();
        assert_eq!(sig["primary"], Value::Null);
    }

    #[test]
    fn clean_escapes_hidden_characters() {
        let text = "ok\u{202e}evil\u{200b}\r\n\tnext\u{1b}[31m";
        assert_eq!(
            clean(text, false),
            "ok\\u{202e}evil\\u{200b}\\u{000d}\\u{000a}\\u{0009}next\\u{001b}[31m"
        );
        assert_eq!(
            clean(text, true),
            "ok\\u{202e}evil\\u{200b}\\u{000d}\n\tnext\\u{001b}[31m"
        );
        assert_eq!(clean("plain \u{1f980} text", false), "plain \u{1f980} text");
    }

    #[test]
    fn offsets_inside_a_character_round_down() {
        assert_eq!(offset("é", 1, Units::Chars), 0);
        assert_eq!(offset("é", 2, Units::Utf16), 1);
        assert_eq!(offset("ab", 9, Units::Chars), 2);
        assert_eq!(offset("ab", 9, Units::Bytes), 2);
    }
}
