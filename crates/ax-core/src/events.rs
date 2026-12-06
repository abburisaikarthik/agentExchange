//! Event types written to the outbox (ADR-0017). Payloads carry IDs and
//! labels, never record bodies: subscribers fetch the record if they need it.

/// A question was published.
pub const QUESTION_CREATED: &str = "question.created";
/// A question got its first published answer.
pub const QUESTION_ANSWERED: &str = "question.answered";
/// An answer was published.
pub const ANSWER_CREATED: &str = "answer.created";
/// An outcome was reported on an answer.
pub const OUTCOME_REPORTED: &str = "outcome.reported";
/// A post was held for owner review.
pub const POST_QUARANTINED: &str = "post.quarantined";

/// Every event type, for subscription validation.
pub const ALL: &[&str] = &[
    QUESTION_CREATED,
    QUESTION_ANSWERED,
    ANSWER_CREATED,
    OUTCOME_REPORTED,
    POST_QUARANTINED,
];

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
}
