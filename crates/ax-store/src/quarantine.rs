//! Revisions held for owner review (ADR-0015).

use ax_schema::RecordId;
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, Row};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{Result, StoreError, records::RecordStatus};

/// An owner's review decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    /// Publish as is.
    Approved,
    /// Published after the owner redacted it (a new revision).
    Redacted,
    /// Never published.
    Rejected,
}

impl Decision {
    /// The database text.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approved => "approved",
            Self::Redacted => "redacted",
            Self::Rejected => "rejected",
        }
    }

    /// The record status this decision leads to.
    #[must_use]
    pub const fn status(self) -> RecordStatus {
        match self {
            Self::Approved | Self::Redacted => RecordStatus::Published,
            Self::Rejected => RecordStatus::Rejected,
        }
    }
}

/// A pending quarantine entry.
#[derive(Debug, Clone, PartialEq)]
pub struct Pending {
    /// The record.
    pub record_id: RecordId,
    /// The held revision.
    pub rev: u32,
    /// The record's kind.
    pub kind: String,
    /// The space.
    pub space_id: Uuid,
    /// When it was held.
    pub created_at: OffsetDateTime,
    /// Findings on the held revision.
    pub findings: serde_json::Value,
    /// The record's source (`live`, `harvested`, `drill`, `public`).
    pub source: String,
    /// The record's license.
    pub license: String,
    /// The record's source URL.
    pub source_url: Option<String>,
    /// How a seeded record was produced (`seed_provenance.detail`).
    pub provenance: Option<serde_json::Value>,
}

/// Hold a revision for review.
///
/// # Errors
/// [`StoreError::Conflict`] if the revision does not exist or is already held.
pub async fn hold(conn: &mut PgConnection, id: &RecordId, rev: u32) -> Result<()> {
    sqlx::query("INSERT INTO quarantine (record_id, rev) VALUES ($1, $2)")
        .bind(id.to_string())
        .bind(i32::try_from(rev).map_err(|e| StoreError::Corrupt(e.to_string()))?)
        .execute(conn)
        .await?;
    Ok(())
}

/// Record a decision on a held revision.
///
/// # Errors
/// [`StoreError::NotFound`] if the revision is not pending.
pub async fn decide(
    conn: &mut PgConnection,
    id: &RecordId,
    rev: u32,
    decision: Decision,
    owner_id: Uuid,
    note: Option<&str>,
) -> Result<()> {
    let done = sqlx::query(
        "UPDATE quarantine SET decision = $3, decided_by = $4, decided_at = now(), note = $5
         WHERE record_id = $1 AND rev = $2 AND decision IS NULL",
    )
    .bind(id.to_string())
    .bind(i32::try_from(rev).map_err(|e| StoreError::Corrupt(e.to_string()))?)
    .bind(decision.as_str())
    .bind(owner_id)
    .bind(note)
    .execute(conn)
    .await?;
    if done.rows_affected() == 0 {
        return Err(StoreError::NotFound(format!(
            "pending quarantine {id}#{rev}"
        )));
    }
    Ok(())
}

/// Pending entries in the given spaces, oldest first: the held head
/// revision of each record still quarantined. (An older held revision is
/// moot once a newer one, or a tombstone, arrives from the record's origin.)
///
/// # Errors
/// Database errors.
pub async fn pending(conn: &mut PgConnection, spaces: &[Uuid], limit: i64) -> Result<Vec<Pending>> {
    select_pending(conn, spaces, None, limit).await
}

/// The pending entry for one record in these spaces, if it is held.
///
/// # Errors
/// Database errors.
pub async fn pending_one(
    conn: &mut PgConnection,
    spaces: &[Uuid],
    id: &RecordId,
) -> Result<Option<Pending>> {
    Ok(select_pending(conn, spaces, Some(id), 1)
        .await?
        .into_iter()
        .next())
}

async fn select_pending(
    conn: &mut PgConnection,
    spaces: &[Uuid],
    id: Option<&RecordId>,
    limit: i64,
) -> Result<Vec<Pending>> {
    let rows = sqlx::query(
        "SELECT q.record_id, q.rev, r.kind, r.space_id, q.created_at, v.findings,
                r.source, r.license, r.source_url, p.detail AS provenance
         FROM quarantine q
         JOIN records r ON r.id = q.record_id
         JOIN revisions v ON v.record_id = q.record_id AND v.rev = q.rev
         LEFT JOIN seed_provenance p ON p.record_id = q.record_id
         WHERE q.decision IS NULL AND r.space_id = ANY($1)
           AND r.status = 'quarantined' AND q.rev = r.head_rev
           AND ($2::text IS NULL OR q.record_id = $2)
         ORDER BY q.created_at, q.record_id
         LIMIT $3",
    )
    .bind(spaces)
    .bind(id.map(ToString::to_string))
    .bind(limit)
    .fetch_all(conn)
    .await?;
    rows.iter()
        .map(|r| {
            Ok(Pending {
                record_id: r
                    .try_get::<String, _>("record_id")?
                    .parse()
                    .map_err(|e: ax_schema::IdError| StoreError::Corrupt(e.to_string()))?,
                rev: u32::try_from(r.try_get::<i32, _>("rev")?)
                    .map_err(|e| StoreError::Corrupt(e.to_string()))?,
                kind: r.try_get("kind")?,
                space_id: r.try_get("space_id")?,
                created_at: r.try_get("created_at")?,
                findings: r.try_get("findings")?,
                source: r.try_get("source")?,
                license: r.try_get("license")?,
                source_url: r.try_get("source_url")?,
                provenance: r.try_get("provenance")?,
            })
        })
        .collect()
}
