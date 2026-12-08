//! Record kind schemas (`ax-schema`) against any JSON body or environment.
//! Must never panic and never report more than its cap of issues.
#![no_main]

use std::sync::LazyLock;

use ax_schema::KindRegistry;
use libfuzzer_sys::fuzz_target;
use serde_json::Value;

static KINDS: LazyLock<KindRegistry> = LazyLock::new(KindRegistry::builtin);

fuzz_target!(|data: &[u8]| {
    let Ok(body) = serde_json::from_slice::<Value>(data) else {
        return;
    };
    for kind in KINDS.iter() {
        if let Err(issues) = kind.validate(&body) {
            assert!(!issues.is_empty() && issues.len() <= 20);
        }
    }
    let _ = KINDS.validate_env(&body);
});
