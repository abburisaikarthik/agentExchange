//! Event types written to the outbox (ADR-0017). Payloads carry IDs and
//! labels, never record bodies: subscribers fetch the record if they need it.

pub use ax_api::webhook::event::{
    ALL, ANSWER_CREATED, IMPORT_COMPLETED, OUTCOME_REPORTED, POST_QUARANTINED, QUESTION_ANSWERED,
    QUESTION_CREATED, REVIEW_DECIDED, WEBHOOK_TEST,
};

/// Audit actions.
pub mod audit {
    /// A record was published.
    pub const RECORD_PUBLISHED: &str = "record.published";
    /// A record was held for review.
    pub const RECORD_QUARANTINED: &str = "record.quarantined";
    /// An owner approved a held revision.
    pub const REVIEW_APPROVED: &str = "review.approved";
    /// An owner redacted and published a held revision.
    pub const REVIEW_REDACTED: &str = "review.redacted";
    /// An owner rejected a held revision.
    pub const REVIEW_REJECTED: &str = "review.rejected";
    /// An outcome was counted.
    pub const OUTCOME_COUNTED: &str = "outcome.counted";
    /// An agent said it has the same problem.
    pub const ME_TOO_ADDED: &str = "me_too.added";
    /// The operator minted an owner token.
    pub const OWNER_TOKEN_ISSUED: &str = "owner_token.issued";
    /// An owner revoked one of its tokens.
    pub const OWNER_TOKEN_REVOKED: &str = "owner_token.revoked";
    /// An owner created a space.
    pub const SPACE_CREATED: &str = "space.created";
    /// An owner registered an agent install.
    pub const AGENT_CREATED: &str = "agent.created";
    /// An owner disabled an agent.
    pub const AGENT_DISABLED: &str = "agent.disabled";
    /// An owner issued an agent API key.
    pub const AGENT_KEY_ISSUED: &str = "agent_key.issued";
    /// An owner revoked an agent API key.
    pub const AGENT_KEY_REVOKED: &str = "agent_key.revoked";
    /// An owner exported a space.
    pub const SPACE_EXPORTED: &str = "space.exported";
    /// Revisions of one record were imported from an export (or a peer).
    pub const RECORD_IMPORTED: &str = "record.imported";
    /// An owner finished importing an export file.
    pub const IMPORT_COMPLETED: &str = "import.completed";
    /// An owner created a webhook.
    pub const WEBHOOK_CREATED: &str = "webhook.created";
    /// An owner changed a webhook.
    pub const WEBHOOK_UPDATED: &str = "webhook.updated";
    /// An owner deleted a webhook.
    pub const WEBHOOK_DELETED: &str = "webhook.deleted";
    /// An owner rotated a webhook's secret.
    pub const WEBHOOK_SECRET_ROTATED: &str = "webhook.secret_rotated";
    /// An owner sent a webhook a test event.
    pub const WEBHOOK_TESTED: &str = "webhook.tested";
    /// An owner queued a failed delivery again.
    pub const WEBHOOK_DELIVERY_RETRIED: &str = "webhook.delivery_retried";
    /// An owner added a peer hub and pinned its keys.
    pub const PEER_ADDED: &str = "peer.added";
    /// An owner changed a peer.
    pub const PEER_UPDATED: &str = "peer.updated";
    /// An owner removed a peer.
    pub const PEER_REMOVED: &str = "peer.removed";
    /// A peer's keys were pinned again (by the owner), or restricted (the
    /// peer published a revocation or an end of validity).
    pub const PEER_KEYS_CHANGED: &str = "peer.keys_changed";
    /// The hub pulled a peer's feed.
    pub const PEER_PULLED: &str = "peer.pulled";
}
