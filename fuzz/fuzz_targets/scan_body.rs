//! The scanner on whole record bodies (any JSON an agent can post). Must
//! never panic, and its rewritten body must scan clean of rewrites.
#![no_main]

use std::sync::LazyLock;

use ax_scan::Pipeline;
use libfuzzer_sys::fuzz_target;
use serde_json::Value;

static SCANNER: LazyLock<Pipeline> = LazyLock::new(Pipeline::builtin);

fuzz_target!(|data: &[u8]| {
    let Ok(body) = serde_json::from_slice::<Value>(data) else {
        return;
    };
    let commands = ["/fix/0/cmd".to_owned(), "/verify/cmd".to_owned()];
    let once = SCANNER.scan(&body, &commands);
    let twice = SCANNER.scan(&once.body, &commands);
    assert_eq!(once.body, twice.body, "body redaction is not idempotent");
});
