//! The secret and injection scanner (`ax-scan`) on plain text, as hooks
//! and the SDKs run it before anything leaves the machine. Must never
//! panic, and redaction must be complete: scanning the redacted text again
//! changes nothing more.
#![no_main]

use std::sync::LazyLock;

use ax_scan::Pipeline;
use libfuzzer_sys::fuzz_target;

static SCANNER: LazyLock<Pipeline> = LazyLock::new(Pipeline::builtin);

fuzz_target!(|input: (bool, &str)| {
    let (command, text) = input;
    let once = SCANNER.scan_text(text, command);
    for f in &once.findings {
        assert!(
            f.start <= f.end && f.end <= once.text.len(),
            "finding span outside the output"
        );
        assert!(once.text.is_char_boundary(f.start) && once.text.is_char_boundary(f.end));
    }
    let twice = SCANNER.scan_text(&once.text, command);
    assert_eq!(once.text, twice.text, "redaction is not idempotent");
});
