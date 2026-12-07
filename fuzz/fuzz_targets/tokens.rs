//! Parsing bearer tokens and webhook secrets (`ax-crypto`): every request's
//! `Authorization` header goes through `parse_token`. Must never panic.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|s: &str| {
    let _ = ax_crypto::parse_token(s);
    let _ = ax_crypto::token_hash(s);
    let _ = ax_crypto::display_prefix(s);
    if let Ok(secret) = ax_crypto::webhook::WebhookSecret::parse(s) {
        let again = ax_crypto::webhook::WebhookSecret::parse(&secret.encode()).expect("re-parses");
        assert_eq!(again.encode(), secret.encode());
    }
});
