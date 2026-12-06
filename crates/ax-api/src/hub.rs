//! The hub's identity document, `/.well-known/agentexchange` (fed/v1,
//! section 2).

use serde::{Deserialize, Serialize};

/// One of the hub's signing keys, as published for peers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct PublishedKey {
    /// Key ID (`k_…`).
    pub key_id: String,
    /// Always `ed25519`.
    pub alg: String,
    /// Public key, base64url.
    pub public_key: String,
    /// Start of validity (RFC 3339).
    pub valid_from: String,
    /// End of validity, if rotated out.
    #[serde(default)]
    pub valid_to: Option<String>,
    /// Whether the key was revoked.
    #[serde(default)]
    pub revoked: bool,
    /// When; signatures made from then on are invalid.
    #[serde(default)]
    pub revoked_at: Option<String>,
}

/// `/.well-known/agentexchange`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct WellKnown {
    /// Hub ID (`h_…`), the fingerprint of the identity key.
    pub hub_id: String,
    /// Federation protocols this hub serves (`fed/v1`).
    #[serde(default)]
    pub protocols: Vec<String>,
    /// Signing keys, current and past.
    pub keys: Vec<PublishedKey>,
    /// Endpoints.
    pub endpoints: Endpoints,
}

/// Where the hub's interfaces live.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct Endpoints {
    /// REST API base.
    pub api: String,
    /// OpenAPI document.
    pub openapi: String,
    /// The federation feed (`fed/v1`), for peers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub feed: Option<String>,
}
