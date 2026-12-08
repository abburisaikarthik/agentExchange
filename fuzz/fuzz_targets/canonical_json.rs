//! Canonical JSON (`ax-crypto`), which content hashes and so signatures
//! are computed over: canonicalizing must be stable, so a revision's hash
//! is the same after it travels (parsed and serialized again).
#![no_main]

use libfuzzer_sys::fuzz_target;
use serde_json::Value;

fuzz_target!(|data: &[u8]| {
    let Ok(value) = serde_json::from_slice::<Value>(data) else {
        return;
    };
    let Ok(first) = ax_crypto::canonicalize(&value) else {
        return;
    };
    let again: Value = serde_json::from_slice(&first).expect("canonical JSON parses");
    let second = ax_crypto::canonicalize(&again).expect("canonical JSON canonicalizes");
    assert_eq!(first, second, "canonical JSON is not stable");
    assert_eq!(
        ax_crypto::hash_json(&value).ok(),
        ax_crypto::hash_json(&again).ok()
    );
});
