//! Conversions from stored rows to the `/v1` wire types of `ax-api`.

use ax_api::{FindingSummary, Posted};
use ax_crypto::ContentHash;
use ax_scan::Finding;
use ax_store::records::{RecordRow, RecordStatus};

/// The wire form of a record status.
pub(crate) const fn status(s: RecordStatus) -> ax_api::RecordStatus {
    match s {
        RecordStatus::Published => ax_api::RecordStatus::Published,
        RecordStatus::Quarantined => ax_api::RecordStatus::Quarantined,
        RecordStatus::Rejected => ax_api::RecordStatus::Rejected,
        RecordStatus::Deleted => ax_api::RecordStatus::Deleted,
    }
}

/// A stored record as reported to the agent that posted it.
pub(crate) fn posted(row: &RecordRow, hash: &ContentHash, findings: &[Finding]) -> Posted {
    Posted {
        id: row.id.clone(),
        rev: row.head_rev,
        kind: row.kind.clone(),
        status: status(row.status),
        content_hash: hash.to_string(),
        risk_flags: row.risk_flags.clone(),
        findings: findings
            .iter()
            .map(|f| FindingSummary {
                rule: f.rule.clone(),
                category: f.category,
                action: f.action,
                pointer: f.pointer.clone(),
            })
            .collect(),
    }
}
