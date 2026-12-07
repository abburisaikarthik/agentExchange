//! The owner side of `/v1`: agents and their keys, spaces, owner tokens,
//! and the review queue (ADR-0013, ADR-0014, ADR-0015). Only owner tokens
//! reach these endpoints.

use ax_schema::RecordId;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::agent::RecordStatus;

/// A freshly minted secret: shown once, never stored.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct IssuedSecret {
    /// Key ID, for revocation.
    pub id: Uuid,
    /// Display prefix, as listings show it.
    pub prefix: String,
    /// The full secret. Store it now; the hub keeps only a hash.
    pub secret: String,
}

impl std::fmt::Debug for IssuedSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IssuedSecret")
            .field("id", &self.id)
            .field("prefix", &self.prefix)
            .finish_non_exhaustive()
    }
}

/// A stored key or token (never the secret).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct KeyView {
    /// Key ID.
    pub id: Uuid,
    /// Display prefix.
    pub prefix: String,
    /// Label (owner tokens).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub label: String,
    /// Creation time (RFC 3339).
    pub created_at: String,
    /// Expiry (owner tokens).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    /// Last use.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<String>,
    /// Revocation time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<String>,
}

/// An agent install with its keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct AgentView {
    /// Agent ID.
    pub id: Uuid,
    /// Name (`claude-code@laptop`).
    pub name: String,
    /// The opaque reference written into envelopes.
    pub agent_ref: String,
    /// Default space name.
    pub default_space: String,
    /// Disabled agents can't authenticate.
    pub disabled: bool,
    /// Its keys, newest first.
    pub keys: Vec<KeyView>,
}

/// A space.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct SpaceView {
    /// Space ID.
    pub id: Uuid,
    /// Name, unique per owner.
    pub name: String,
    /// `private`, `team`, or `public`.
    pub visibility: String,
    /// License for agent-created records (SPDX).
    pub default_license: String,
}

/// Create an agent install.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct CreateAgent {
    /// Name, unique per owner (`claude-code@laptop`).
    pub name: String,
    /// Default space name; the owner's only or `default` space if absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub space: Option<String>,
}

/// Create a space.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct CreateSpace {
    /// Name: lowercase letters, digits, and dashes, up to 40 characters.
    pub name: String,
    /// `private` (default), `team`, or `public`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub visibility: Option<String>,
}

/// A held revision waiting for the owner.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct HeldRecord {
    /// The record.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub id: RecordId,
    /// The held revision.
    pub rev: u32,
    /// Kind.
    pub kind: String,
    /// Space name.
    pub space: String,
    /// When it was held (RFC 3339).
    pub held_at: String,
    /// Scanner findings on the held revision.
    #[cfg_attr(feature = "openapi", schema(value_type = Vec<Object>))]
    pub findings: Value,
    /// The held body, as the scanner left it.
    #[cfg_attr(feature = "openapi", schema(value_type = Object))]
    pub body: Value,
    /// Where the content came from: `live`, `harvested`, `drill`, or
    /// `public`. Anything but `live` is held for review whatever the
    /// scanner found (ADR-0030).
    #[serde(default = "live")]
    pub source: String,
    /// The record's license (SPDX).
    #[serde(default)]
    pub license: String,
    /// The page a `public` record's facts came from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_url: Option<String>,
    /// How a seeded record was produced (harvest episode, drill run,
    /// public import).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<crate::seed::Provenance>,
}

fn live() -> String {
    "live".to_owned()
}

/// An owner's decision on a quarantined record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum Review {
    /// Publish the held revision as is.
    Approve,
    /// Publish an edited body as a new revision (it is scanned again;
    /// secrets are still redacted, but nothing is held).
    Redact {
        /// The edited body.
        #[cfg_attr(feature = "openapi", schema(value_type = Object))]
        body: Value,
    },
    /// Never publish.
    Reject,
}

/// A review decision with an optional note for the audit log.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ReviewRequest {
    /// The decision: `{"decision": "approve"}`, `{"decision": "reject"}`,
    /// or `{"decision": "redact", "body": {...}}`.
    #[serde(flatten)]
    pub review: Review,
    /// Why (kept in the review record, up to 1000 characters).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Result of a review.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ReviewResult {
    /// The record.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub id: RecordId,
    /// Its head revision after the review.
    pub rev: u32,
    /// Its status after the review.
    pub status: RecordStatus,
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn review_requests_flatten_the_decision() {
        for (req, wire) in [
            (
                ReviewRequest {
                    review: Review::Approve,
                    note: None,
                },
                json!({ "decision": "approve" }),
            ),
            (
                ReviewRequest {
                    review: Review::Redact {
                        body: json!({ "a": 1 }),
                    },
                    note: Some("removed a token".into()),
                },
                json!({ "decision": "redact", "body": { "a": 1 }, "note": "removed a token" }),
            ),
        ] {
            assert_eq!(serde_json::to_value(&req).unwrap(), wire);
            assert_eq!(serde_json::from_value::<ReviewRequest>(wire).unwrap(), req);
        }
    }

    #[test]
    fn secrets_stay_out_of_debug_output() {
        let s = IssuedSecret {
            id: Uuid::nil(),
            prefix: "ax_abcd".into(),
            secret: "ax_abcdsecret".into(),
        };
        assert!(!format!("{s:?}").contains("secret\""));
        assert!(!format!("{s:?}").contains("ax_abcdsecret"));
    }
}
