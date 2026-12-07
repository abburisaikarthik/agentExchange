//! Hash-chained, append-only audit log.
//!
//! `entry_hash = SHA-256(prev_hash || JCS(entry))`, where `entry` is
//! `{seq, at, actor: {kind, id}, action, target, detail}` and `at` is the
//! millisecond RFC 3339 form. The first entry's `prev_hash` is 32 zero
//! bytes. Appends serialize on a transaction-scoped advisory lock, so `seq`
//! is contiguous and the chain never forks; triggers reject edits.

use ax_schema::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, Row, postgres::PgRow};

use crate::{Result, StoreError};

/// Advisory lock key for audit appends (`"axaudit1"` as a big-endian i64).
const AUDIT_LOCK: i64 = 0x6178_6175_6469_7431;

/// Genesis `prev_hash`.
pub const GENESIS: [u8; 32] = [0; 32];

/// Who did something.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActorKind {
    /// An agent, by agent ID.
    Agent,
    /// An owner, by owner ID.
    Owner,
    /// The hub itself.
    System,
    /// A federation peer, by hub ID.
    Peer,
}

impl ActorKind {
    /// The database text.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Agent => "agent",
            Self::Owner => "owner",
            Self::System => "system",
            Self::Peer => "peer",
        }
    }

    fn parse(s: &str) -> Result<Self> {
        match s {
            "agent" => Ok(Self::Agent),
            "owner" => Ok(Self::Owner),
            "system" => Ok(Self::System),
            "peer" => Ok(Self::Peer),
            other => Err(StoreError::Corrupt(format!("actor kind {other}"))),
        }
    }
}

/// An entry to append.
#[derive(Debug, Clone, Copy)]
pub struct NewEntry<'a> {
    /// Actor kind.
    pub actor_kind: ActorKind,
    /// Actor ID.
    pub actor_id: &'a str,
    /// Action, `noun.verb` (for example `record.published`).
    pub action: &'a str,
    /// What it was done to.
    pub target: Option<&'a str>,
    /// Structured detail. Never record bodies or secrets.
    pub detail: &'a Value,
}

/// A stored entry.
#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    /// Position, from 1.
    pub seq: i64,
    /// Time.
    pub at: Timestamp,
    /// Actor kind.
    pub actor_kind: ActorKind,
    /// Actor ID.
    pub actor_id: String,
    /// Action.
    pub action: String,
    /// Target.
    pub target: Option<String>,
    /// Detail.
    pub detail: Value,
    /// Previous entry's hash.
    pub prev_hash: [u8; 32],
    /// This entry's hash.
    pub entry_hash: [u8; 32],
}

fn hash32(v: Vec<u8>) -> Result<[u8; 32]> {
    v.try_into()
        .map_err(|_| StoreError::Corrupt("audit hash is not 32 bytes".into()))
}

/// Compute an entry hash.
///
/// # Errors
/// [`StoreError::Corrupt`] if `detail` cannot be canonicalized.
#[allow(clippy::too_many_arguments)]
pub fn entry_hash(
    prev_hash: &[u8; 32],
    seq: i64,
    at: Timestamp,
    actor_kind: ActorKind,
    actor_id: &str,
    action: &str,
    target: Option<&str>,
    detail: &Value,
) -> Result<[u8; 32]> {
    let entry = json!({
        "seq": seq,
        "at": at,
        "actor": { "kind": actor_kind, "id": actor_id },
        "action": action,
        "target": target,
        "detail": detail,
    });
    let canonical =
        ax_crypto::canonicalize(&entry).map_err(|e| StoreError::Corrupt(e.to_string()))?;
    let mut h = Sha256::new();
    h.update(prev_hash);
    h.update(&canonical);
    Ok(h.finalize().into())
}

/// Append an entry. Call inside the transaction that makes the change, so
/// the entry commits with it.
///
/// # Errors
/// Database errors, or a malformed action.
pub async fn append(conn: &mut PgConnection, e: NewEntry<'_>) -> Result<Entry> {
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(AUDIT_LOCK)
        .execute(&mut *conn)
        .await?;
    let last = sqlx::query("SELECT seq, entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1")
        .fetch_optional(&mut *conn)
        .await?;
    let (seq, prev_hash) = match last {
        Some(row) => (
            row.try_get::<i64, _>("seq")? + 1,
            hash32(row.try_get("entry_hash")?)?,
        ),
        None => (1, GENESIS),
    };
    let at = Timestamp::now();
    let hash = entry_hash(
        &prev_hash,
        seq,
        at,
        e.actor_kind,
        e.actor_id,
        e.action,
        e.target,
        e.detail,
    )?;
    sqlx::query(
        "INSERT INTO audit_log
             (seq, at, actor_kind, actor_id, action, target, detail, prev_hash, entry_hash)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(seq)
    .bind(at.as_datetime())
    .bind(e.actor_kind.as_str())
    .bind(e.actor_id)
    .bind(e.action)
    .bind(e.target)
    .bind(e.detail)
    .bind(prev_hash.as_slice())
    .bind(hash.as_slice())
    .execute(conn)
    .await?;
    Ok(Entry {
        seq,
        at,
        actor_kind: e.actor_kind,
        actor_id: e.actor_id.to_owned(),
        action: e.action.to_owned(),
        target: e.target.map(str::to_owned),
        detail: e.detail.clone(),
        prev_hash,
        entry_hash: hash,
    })
}

fn entry_from_row(row: &PgRow) -> Result<Entry> {
    Ok(Entry {
        seq: row.try_get("seq")?,
        at: Timestamp::from_datetime(row.try_get("at")?),
        actor_kind: ActorKind::parse(&row.try_get::<String, _>("actor_kind")?)?,
        actor_id: row.try_get("actor_id")?,
        action: row.try_get("action")?,
        target: row.try_get("target")?,
        detail: row.try_get("detail")?,
        prev_hash: hash32(row.try_get("prev_hash")?)?,
        entry_hash: hash32(row.try_get("entry_hash")?)?,
    })
}

/// Entries with `seq > after`, oldest first.
///
/// # Errors
/// Database errors.
pub async fn list(conn: &mut PgConnection, after: i64, limit: i64) -> Result<Vec<Entry>> {
    let rows = sqlx::query(
        "SELECT seq, at, actor_kind, actor_id, action, target, detail, prev_hash, entry_hash
         FROM audit_log WHERE seq > $1 ORDER BY seq LIMIT $2",
    )
    .bind(after)
    .bind(limit)
    .fetch_all(conn)
    .await?;
    rows.iter().map(entry_from_row).collect()
}

/// The newest entry's sequence number and hash, as stored (not
/// recomputed; [`verify`] does that). `None` while the log is empty.
///
/// # Errors
/// Database errors, or a stored hash that isn't 32 bytes.
pub async fn head(conn: &mut PgConnection) -> Result<Option<(i64, [u8; 32])>> {
    let row = sqlx::query("SELECT seq, entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1")
        .fetch_optional(conn)
        .await?;
    row.map(|r| Ok((r.try_get("seq")?, hash32(r.try_get("entry_hash")?)?)))
        .transpose()
}

/// Walk the whole chain and recompute every hash. Returns the number of
/// entries and the head hash.
///
/// # Errors
/// [`StoreError::Corrupt`] naming the first entry that breaks the chain.
pub async fn verify(conn: &mut PgConnection) -> Result<(i64, [u8; 32])> {
    const PAGE: i64 = 1000;
    let mut prev = GENESIS;
    let mut expected_seq = 1;
    loop {
        let page = list(&mut *conn, expected_seq - 1, PAGE).await?;
        if page.is_empty() {
            return Ok((expected_seq - 1, prev));
        }
        for e in &page {
            if e.seq != expected_seq {
                return Err(StoreError::Corrupt(format!(
                    "audit gap: expected seq {expected_seq}, found {}",
                    e.seq
                )));
            }
            if e.prev_hash != prev {
                return Err(StoreError::Corrupt(format!(
                    "audit seq {}: prev_hash mismatch",
                    e.seq
                )));
            }
            let h = entry_hash(
                &prev,
                e.seq,
                e.at,
                e.actor_kind,
                &e.actor_id,
                &e.action,
                e.target.as_deref(),
                &e.detail,
            )?;
            if h != e.entry_hash {
                return Err(StoreError::Corrupt(format!(
                    "audit seq {}: entry_hash mismatch",
                    e.seq
                )));
            }
            prev = h;
            expected_seq += 1;
        }
    }
}
