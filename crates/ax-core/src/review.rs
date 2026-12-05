//! Owner review of quarantined revisions (ADR-0015): approve, redact, or
//! reject.

use ax_schema::{Envelope, KindName, RecordId, Timestamp, UnsignedEnvelope};
use ax_store::{
    audit::{self, ActorKind, NewEntry},
    identity,
    quarantine::{self, Decision},
    records::{self, RecordRow, RecordStatus},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{CoreError, Hub, Result, events, pipeline::Prepared};

/// An owner's decision on a quarantined record.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum Review {
    /// Publish the held revision as is.
    Approve,
    /// Publish an edited body as a new revision (it is scanned again;
    /// secrets are still redacted, but nothing is held).
    Redact {
        /// The edited body.
        body: Value,
    },
    /// Never publish.
    Reject,
}

/// Result of a review.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReviewResult {
    /// The record.
    pub id: RecordId,
    /// Its head revision after the review.
    pub rev: u32,
    /// Its status after the review.
    pub status: RecordStatus,
}

impl Hub {
    /// Decide on a quarantined record in one of the owner's spaces.
    ///
    /// # Errors
    /// [`CoreError::NotFound`] if the record is not in the owner's spaces;
    /// [`CoreError::Conflict`] if it is not quarantined;
    /// [`CoreError::Invalid`] if a redacted body fails its schema.
    pub async fn review(
        &self,
        owner_id: Uuid,
        id: &RecordId,
        review: Review,
        note: Option<&str>,
    ) -> Result<ReviewResult> {
        let mut tx = self.store.begin().await?;
        let row = records::get_for_update(&mut tx, id).await?;
        let space = identity::get_space(&mut tx, row.space_id).await?;
        if space.owner_id != owner_id {
            return Err(CoreError::NotFound(format!("record {id}")));
        }
        if row.status != RecordStatus::Quarantined {
            return Err(CoreError::Conflict(format!(
                "record {id} is {}",
                row.status
            )));
        }
        let held_rev = row.head_rev;
        let actor = owner_id.to_string();
        let (decision, action) = match &review {
            Review::Approve => (Decision::Approved, events::audit::REVIEW_APPROVED),
            Review::Redact { .. } => (Decision::Redacted, events::audit::REVIEW_REDACTED),
            Review::Reject => (Decision::Rejected, events::audit::REVIEW_REJECTED),
        };
        quarantine::decide(&mut tx, id, held_rev, decision, owner_id, note).await?;

        let row = match review {
            Review::Reject => {
                records::set_status(&mut tx, id, RecordStatus::Rejected).await?;
                records::get(&mut tx, id).await?
            }
            Review::Approve => {
                let head = records::head(&mut tx, id).await?;
                let body = head.envelope.get("body").cloned().unwrap_or(Value::Null);
                refuse_unredacted(&self.prepare(&kind_of(&row)?, &body)?, "approve")?;
                records::set_status(&mut tx, id, RecordStatus::Published).await?;
                let row = records::get(&mut tx, id).await?;
                self.on_published(&mut tx, &row, &body, true).await?;
                row
            }
            Review::Redact { body } => {
                let prepared = self.prepare(&kind_of(&row)?, &body)?;
                refuse_unredacted(&prepared, "redact")?;
                self.check_parent(&mut tx, &prepared, row.parent_id.as_ref())
                    .await?;
                let head = records::head(&mut tx, id).await?;
                // The author verified the fix and verify steps they wrote,
                // in the environment they reported; if the reviewer changed
                // any of these, that run no longer counts.
                let verified_unchanged = ["fix", "verify", "verified_env"].iter().all(|field| {
                    head.envelope.get("body").and_then(|b| b.get(field)) == prepared.body.get(field)
                });
                let prev: Envelope = serde_json::from_value(head.envelope)
                    .map_err(|e| CoreError::Internal(format!("stored envelope: {e}")))?;
                let envelope = UnsignedEnvelope {
                    rev: held_rev + 1,
                    kind_version: prepared.kind_version,
                    created_at: Timestamp::now(),
                    prev_hash: Some(prev.content_hash),
                    body: prepared.body.clone(),
                    ..prev.unsigned
                }
                .seal(&self.key)?;
                let findings = serde_json::to_value(&prepared.findings)
                    .map_err(|e| CoreError::Internal(e.to_string()))?;
                let row = records::append(
                    &mut tx,
                    &envelope,
                    &envelope.to_json(),
                    &findings,
                    RecordStatus::Published,
                    &prepared.risk_flags,
                )
                .await?;
                records::replace_signature_keys(&mut tx, id, &prepared.sig_keys).await?;
                self.on_published(&mut tx, &row, &prepared.body, verified_unchanged)
                    .await?;
                row
            }
        };
        audit::append(
            &mut tx,
            NewEntry {
                actor_kind: ActorKind::Owner,
                actor_id: &actor,
                action,
                target: Some(&id.to_string()),
                detail: &json!({ "rev": held_rev, "new_rev": row.head_rev, "note": note.is_some() }),
            },
        )
        .await?;
        tx.commit().await?;
        self.signal_indexer();
        Ok(ReviewResult {
            id: row.id,
            rev: row.head_rev,
            status: row.status,
        })
    }
}

fn kind_of(row: &RecordRow) -> Result<KindName> {
    row.kind
        .parse()
        .map_err(|e: ax_schema::IdError| CoreError::Internal(e.to_string()))
}

/// Object keys can't be rewritten in place, so publishing a key the scanner
/// would redact or clean leaks it; the owner must remove those keys with a
/// redaction.
fn refuse_unredacted(prepared: &Prepared, action: &str) -> Result<()> {
    let keys = prepared.unrewritable();
    if keys.is_empty() {
        return Ok(());
    }
    Err(CoreError::BadRequest(format!(
        "cannot {action}: object keys hold secrets, personal data, or hidden characters that can't be rewritten ({}); redact with those keys removed",
        keys.join(", ")
    )))
}
