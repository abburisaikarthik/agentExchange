//! Provenance of seeded records (`ax harvest`, `ax drill`, `ax ingest`;
//! ADR-0029).

use ax_schema::RecordId;
use sqlx::{PgConnection, Row};
use uuid::Uuid;

use crate::{Result, StoreError};

/// A new provenance row for a seeded answer.
#[derive(Debug, Clone, Copy)]
pub struct NewSeed<'a> {
    /// The seeded answer.
    pub record_id: &'a RecordId,
    /// The owner who seeded it.
    pub owner_id: Uuid,
    /// The seed's idempotency key.
    pub key: &'a str,
    /// `harvested`, `drill`, or `public`.
    pub source: &'a str,
    /// The provenance document.
    pub detail: &'a serde_json::Value,
}

/// Record how a seeded answer was produced.
///
/// # Errors
/// [`StoreError::Conflict`] if the owner already used the key.
pub async fn insert(conn: &mut PgConnection, seed: NewSeed<'_>) -> Result<()> {
    sqlx::query(
        "INSERT INTO seed_provenance (record_id, owner_id, seed_key, source, detail)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(seed.record_id.to_string())
    .bind(seed.owner_id)
    .bind(seed.key)
    .bind(seed.source)
    .bind(seed.detail)
    .execute(conn)
    .await?;
    Ok(())
}

/// The answer an owner already seeded under `key`, if any.
///
/// # Errors
/// Database errors.
pub async fn by_key(
    conn: &mut PgConnection,
    owner_id: Uuid,
    key: &str,
) -> Result<Option<RecordId>> {
    let row =
        sqlx::query("SELECT record_id FROM seed_provenance WHERE owner_id = $1 AND seed_key = $2")
            .bind(owner_id)
            .bind(key)
            .fetch_optional(conn)
            .await?;
    row.map(|r| {
        r.try_get::<String, _>("record_id")?
            .parse()
            .map_err(|e: ax_schema::IdError| StoreError::Corrupt(e.to_string()))
    })
    .transpose()
}

/// Serialize seeds of one key: two concurrent sends of the same key wait
/// for each other instead of both storing a record.
///
/// # Errors
/// Database errors.
pub async fn lock_key(conn: &mut PgConnection, owner_id: Uuid, key: &str) -> Result<()> {
    use sha2::Digest as _;
    let digest = sha2::Sha256::digest(format!("seed\0{owner_id}\0{key}").as_bytes());
    let lock = i64::from_be_bytes(digest[..8].try_into().unwrap_or_default());
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(lock)
        .execute(conn)
        .await?;
    Ok(())
}
