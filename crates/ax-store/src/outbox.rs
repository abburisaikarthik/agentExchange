//! Transactional event outbox. Events are written in the same transaction as
//! the change they describe and delivered later (webhooks, M3).

use serde_json::Value;
use sqlx::{PgConnection, Row};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::Result;

/// An event to enqueue.
#[derive(Debug, Clone, Copy)]
pub struct NewEvent<'a> {
    /// Event type, `noun.verb` (for example `question.created`).
    pub event_type: &'a str,
    /// The owner whose subscribers receive it.
    pub owner_id: Uuid,
    /// The record it is about, if any.
    pub record_id: Option<&'a str>,
    /// Event payload.
    pub payload: &'a Value,
}

/// A stored event.
#[derive(Debug, Clone, PartialEq)]
pub struct Event {
    /// Outbox position.
    pub id: i64,
    /// Globally unique event ID (webhook idempotency key).
    pub event_id: Uuid,
    /// Event type.
    pub event_type: String,
    /// Owner.
    pub owner_id: Uuid,
    /// Record, if any.
    pub record_id: Option<String>,
    /// Payload.
    pub payload: Value,
    /// When it was enqueued.
    pub created_at: OffsetDateTime,
}

/// Enqueue an event. Returns its event ID.
///
/// # Errors
/// Database errors, including a malformed event type.
pub async fn enqueue(conn: &mut PgConnection, e: NewEvent<'_>) -> Result<Uuid> {
    let event_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO events_outbox (event_id, type, owner_id, record_id, payload)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(event_id)
    .bind(e.event_type)
    .bind(e.owner_id)
    .bind(e.record_id)
    .bind(e.payload)
    .execute(conn)
    .await?;
    Ok(event_id)
}

/// Undispatched events after `after_id`, oldest first. Rows are locked with
/// `SKIP LOCKED`, so concurrent dispatchers inside transactions never take
/// the same event.
///
/// # Errors
/// Database errors.
pub async fn claim_undispatched(
    conn: &mut PgConnection,
    after_id: i64,
    limit: i64,
) -> Result<Vec<Event>> {
    let rows = sqlx::query(
        "SELECT id, event_id, type, owner_id, record_id, payload, created_at
         FROM events_outbox
         WHERE dispatched_at IS NULL AND id > $1
         ORDER BY id LIMIT $2
         FOR UPDATE SKIP LOCKED",
    )
    .bind(after_id)
    .bind(limit)
    .fetch_all(conn)
    .await?;
    rows.iter()
        .map(|r| {
            Ok(Event {
                id: r.try_get("id")?,
                event_id: r.try_get("event_id")?,
                event_type: r.try_get("type")?,
                owner_id: r.try_get("owner_id")?,
                record_id: r.try_get("record_id")?,
                payload: r.try_get("payload")?,
                created_at: r.try_get("created_at")?,
            })
        })
        .collect()
}

/// Mark events dispatched.
///
/// # Errors
/// Database errors.
pub async fn mark_dispatched(conn: &mut PgConnection, ids: &[i64]) -> Result<()> {
    sqlx::query(
        "UPDATE events_outbox SET dispatched_at = now() WHERE id = ANY($1) AND dispatched_at IS NULL",
    )
    .bind(ids)
    .execute(conn)
    .await?;
    Ok(())
}
