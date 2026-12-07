//! Counts for the hub's operational gauges (ADR-0034): what is waiting,
//! failing, or held back. Cheap enough to run every minute: each count
//! uses an index or a small table, except the embedding backlog, which
//! joins `search_docs` to `embeddings` like the indexer does.

use sqlx::{PgConnection, Row as _};

use crate::Result;

/// One reading of the counts.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Snapshot {
    /// Records by status (`published`, `quarantined`, `rejected`,
    /// `deleted`); statuses with no records are absent.
    pub records: Vec<(String, i64)>,
    /// Search documents with no current embedding for the model: the
    /// indexer's backlog.
    pub embedding_backlog: i64,
    /// Quarantined revisions waiting for the owner's decision.
    pub quarantine_pending: i64,
    /// Events not yet handed to webhooks.
    pub outbox_pending: i64,
    /// Webhook deliveries waiting for a retry after a failed attempt.
    pub webhook_retrying: i64,
    /// Webhook deliveries that gave up.
    pub webhook_failed: i64,
    /// Enabled peers whose last pull failed.
    pub peers_failing: i64,
}

/// Read the counts, for embeddings of `model_id`.
///
/// # Errors
/// Database errors.
pub async fn snapshot(conn: &mut PgConnection, model_id: &str) -> Result<Snapshot> {
    let row = sqlx::query(
        "SELECT
           (SELECT count(*) FROM search_docs d
              LEFT JOIN embeddings e ON e.record_id = d.record_id AND e.model_id = $1
              WHERE e.record_id IS NULL OR e.content_hash <> d.content_hash) AS embedding_backlog,
           (SELECT count(*) FROM quarantine WHERE decision IS NULL) AS quarantine_pending,
           (SELECT count(*) FROM events_outbox WHERE dispatched_at IS NULL) AS outbox_pending,
           (SELECT count(*) FROM webhook_deliveries
              WHERE state = 'pending' AND attempts > 0) AS webhook_retrying,
           (SELECT count(*) FROM webhook_deliveries WHERE state = 'failed') AS webhook_failed,
           (SELECT count(*) FROM peers
              WHERE enabled AND consecutive_failures > 0) AS peers_failing",
    )
    .bind(model_id)
    .fetch_one(&mut *conn)
    .await?;
    let records =
        sqlx::query("SELECT status, count(*) AS n FROM records GROUP BY status ORDER BY status")
            .fetch_all(&mut *conn)
            .await?
            .iter()
            .map(|r| Ok((r.try_get("status")?, r.try_get("n")?)))
            .collect::<Result<_>>()?;
    Ok(Snapshot {
        records,
        embedding_backlog: row.try_get("embedding_backlog")?,
        quarantine_pending: row.try_get("quarantine_pending")?,
        outbox_pending: row.try_get("outbox_pending")?,
        webhook_retrying: row.try_get("webhook_retrying")?,
        webhook_failed: row.try_get("webhook_failed")?,
        peers_failing: row.try_get("peers_failing")?,
    })
}
