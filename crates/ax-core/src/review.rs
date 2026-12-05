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
use utoipa::ToSchema;
use uuid::Uuid;

use crate::{
    CoreError, Hub, Result, events,
    pipeline::{Prepared, rewrote_verified, same_verified},
};

/// An owner's decision on a quarantined record.
#[derive(Debug, Clone, PartialEq, Deserialize, ToSchema)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum Review {
    /// Publish the held revision as is.
    Approve,
    /// Publish an edited body as a new revision (it is scanned again;
    /// secrets are still redacted, but nothing is held).
    Redact {
        /// The edited body.
        #[schema(value_type = Object)]
        body: Value,
    },
    /// Never publish.
    Reject,
}

/// Result of a review.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct ReviewResult {
    /// The record.
    #[schema(value_type = String)]
    pub id: RecordId,
    /// Its head revision after the review.
    pub rev: u32,
    /// Its status after the review.
    #[schema(value_type = String)]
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
            Review::Approve => self.approve_held(&mut tx, id, &row).await?,
            Review::Redact { body } => {
                let prepared = self.prepare(&kind_of(&row)?, &body)?;
                refuse_unredacted(&prepared, "redact")?;
                self.check_parent(&mut tx, &prepared, row.parent_id.as_ref())
                    .await?;
                require_published_parent(&mut tx, &row).await?;
                let head = records::head(&mut tx, id).await?;
                // The author verified the fix and verify steps they wrote,
                // in the environment they reported; if the reviewer changed
                // any of these, that run no longer counts.
                let held_body = head.envelope.get("body").cloned().unwrap_or(Value::Null);
                let verified_unchanged = same_verified(&held_body, &prepared.body)
                    && !rewrote_verified(&stored_findings(&head.findings)?)
                    && !rewrote_verified(&prepared.findings);
                let prev: Envelope = serde_json::from_value(head.envelope)
                    .map_err(|e| CoreError::Internal(format!("stored envelope: {e}")))?;
                let envelope = UnsignedEnvelope {
                    rev: held_rev + 1,
                    kind_version: prepared.kind_version,
                    created_at: Timestamp::now(),
                    prev_hash: Some(prev.content_hash),
                    body: prepared.body.clone(),
                    ..prev.unsigned
                };
                let envelope = self.seal_checked(&mut tx, envelope).await?;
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

    /// Publish a held record as stored, after re-checking it with the
    /// current scanner and its parent.
    async fn approve_held(
        &self,
        conn: &mut ax_store::sqlx::PgConnection,
        id: &RecordId,
        row: &RecordRow,
    ) -> Result<RecordRow> {
        let head = records::head(&mut *conn, id).await?;
        let body = head.envelope.get("body").cloned().unwrap_or(Value::Null);
        let rescanned = self.prepare(&kind_of(row)?, &body)?;
        refuse_unredacted(&rescanned, "approve")?;
        // The scanner may have learned new rules since the post was
        // held; never publish text it would now rewrite.
        if rescanned.body != body {
            return Err(CoreError::BadRequest(
                "cannot approve: the current scanner would redact parts of this record; redact it instead"
                    .into(),
            ));
        }
        // Nor publish without risk flags the owner hasn't seen. Revisions
        // are immutable, so the new findings arrive with a redaction.
        let stored = stored_findings(&head.findings)?;
        let unseen = unseen_rules(&stored, &rescanned.findings);
        if !unseen.is_empty() {
            return Err(CoreError::BadRequest(format!(
                "cannot approve: the current scanner flags {} that the held scan did not; review the flags and redact (the body may stay as is) to publish with them",
                unseen.join(", ")
            )));
        }
        require_published_parent(&mut *conn, row).await?;
        records::set_status(&mut *conn, id, RecordStatus::Published).await?;
        let row = records::get(&mut *conn, id).await?;
        let credit = !rewrote_verified(&stored);
        self.on_published(&mut *conn, &row, &body, credit).await?;
        Ok(row)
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

/// Rules the rescan found at a field the stored scan never flagged them at.
fn unseen_rules<'a>(
    stored: &[ax_scan::Finding],
    rescanned: &'a [ax_scan::Finding],
) -> Vec<&'a str> {
    let mut rules: Vec<&str> = rescanned
        .iter()
        .filter(|f| {
            !stored
                .iter()
                .any(|s| s.rule == f.rule && s.pointer == f.pointer)
        })
        .map(|f| f.rule.as_str())
        .collect();
    rules.sort_unstable();
    rules.dedup();
    rules
}

fn stored_findings(raw: &Value) -> Result<Vec<ax_scan::Finding>> {
    serde_json::from_value(raw.clone())
        .map_err(|e| CoreError::Internal(format!("stored findings: {e}")))
}

/// A child record (an answer) goes public only after its parent.
async fn require_published_parent(
    conn: &mut ax_store::sqlx::PgConnection,
    row: &RecordRow,
) -> Result<()> {
    if let Some(parent) = &row.parent_id {
        let parent_row = records::get(conn, parent).await?;
        if parent_row.status != RecordStatus::Published {
            return Err(CoreError::Conflict(format!(
                "review {parent} first: its {} is not published",
                parent_row.kind
            )));
        }
    }
    Ok(())
}
