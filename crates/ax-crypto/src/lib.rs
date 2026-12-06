//! Cryptographic primitives for agentExchange records (`fed/v1`, section 2 and 3).
//!
//! - [`canonicalize`]: RFC 8785 JSON Canonicalization Scheme (JCS).
//! - [`ContentHash`]: `sha256:<hex>` over the canonical form.
//! - [`SigningKey`] / [`PublicKey`]: Ed25519 hub keys, with [`KeyId`] and [`HubId`]
//!   derived from the public key.
//! - [`RevisionSignature`]: Ed25519 over `"axrev1\n" + content_hash`, so a hub key
//!   signature on a revision can never be confused with any other use of the key.
//! - [`Token`]: agent API keys (`ax_…`) and owner tokens (`axo_…`), stored as
//!   BLAKE3 hashes.
//! - [`webhook`]: Standard Webhooks signatures and derived webhook secrets.

mod encoding;
mod hash;
mod ids;
mod keys;
mod token;
pub mod webhook;

pub use hash::{ContentHash, canonicalize, hash_json};
pub use ids::{HubId, KeyId};
pub use keys::{PublicKey, RevisionSignature, SigningKey};
pub use token::{Token, TokenKind, display_prefix, parse_token, token_hash};

/// Errors from this crate.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The value could not be put in RFC 8785 canonical form.
    #[error("cannot canonicalize JSON: {0}")]
    Canonicalize(String),
    /// A textual identifier, hash, key, or signature has the wrong format.
    #[error("malformed {what}: {reason}")]
    Malformed {
        /// What was being parsed.
        what: &'static str,
        /// Why it was rejected.
        reason: &'static str,
    },
    /// The signature does not verify against the key and content hash.
    #[error("signature verification failed")]
    BadSignature,
    /// The operating system's random source failed.
    #[error("random source unavailable")]
    Rng,
}

/// Result alias for this crate.
pub type Result<T, E = Error> = std::result::Result<T, E>;
