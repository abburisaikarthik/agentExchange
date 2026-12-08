//! Verifying a signed revision from a peer's feed or an export file
//! (`ax_core::verify_revision`): untrusted JSON against a pinned key. Must
//! never panic, and must never accept a revision this key didn't sign
//! (the fuzzer has no way to forge an Ed25519 signature).
#![no_main]

use std::sync::LazyLock;

use ax_core::{TrustedKeys, verify_revision};
use ax_crypto::SigningKey;
use ax_store::identity::HubKey;
use libfuzzer_sys::fuzz_target;
use serde_json::Value;
use time::OffsetDateTime;

static KEYS: LazyLock<TrustedKeys> = LazyLock::new(|| {
    let key = SigningKey::from_secret_bytes(&[7; 32]);
    let public = key.public_key();
    TrustedKeys::pinned(
        public.hub_id(),
        vec![HubKey {
            key_id: key.key_id(),
            public_key: public,
            identity: true,
            valid_from: OffsetDateTime::UNIX_EPOCH,
            valid_to: None,
            revoked_at: None,
        }],
    )
});

fuzz_target!(|data: &[u8]| {
    let Ok(raw) = serde_json::from_slice::<Value>(data) else {
        return;
    };
    assert!(
        verify_revision(&raw, &KEYS).is_err(),
        "accepted an unsigned revision"
    );
});
