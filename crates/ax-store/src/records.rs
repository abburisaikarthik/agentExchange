//! Records, their signed revisions, and the error-signature index.

use std::{fmt, str::FromStr};

use ax_crypto::ContentHash;
use ax_schema::{Envelope, RecordId, Source};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::{PgConnection, Row, postgres::PgRow};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{Result, StoreError, not_found};

macro_rules! text_enum {
    ($(#[$m:meta])* $name:ident { $($(#[$vm:meta])* $v:ident => $s:literal),+ $(,)? }) => {
        $(#[$m])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
        #[serde(rename_all = "snake_case")]
        pub enum $name { $($(#[$vm])* $v),+ }

        impl $name {
            /// The database text.
            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self { $(Self::$v => $s),+ }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl FromStr for $name {
            type Err = StoreError;

            fn from_str(s: &str) -> Result<Self> {
                match s {
                    $($s => Ok(Self::$v),)+
                    other => Err(StoreError::Corrupt(format!(
                        concat!(stringify!($name), " {}"), other
                    ))),
                }
            }
        }
    };
}

text_enum!(
    /// Where a record stands.
    RecordStatus {
        /// Visible to readers of its space.
        Published => "published",
        /// Held for owner review.
        Quarantined => "quarantined",
        /// Rejected in review; kept for the audit trail, never served.
        Rejected => "rejected",
        /// Tombstoned.
        Deleted => "deleted",
    }
);

text_enum!(
    /// Whether a question has a published answer.
    QuestionState {
        /// No published answer yet.
        Open => "open",
        /// At least one published answer.
        Answered => "answered",
    }
);

text_enum!(
    /// Signature key level (mirrors `ax_sig::Level`).
    SigLevel {
        /// Normalized line.
        Exact => "exact",
        /// Shape (quoted values and identifiers abstracted).
        Shape => "shape",
    }
);

/// One row of `records`.
#[derive(Debug, Clone, PartialEq)]
pub struct RecordRow {
    /// Record ID.
    pub id: RecordId,
    /// Kind name.
    pub kind: String,
    /// Kind version of the head revision.
    pub kind_version: u32,
    /// The space it lives in.
    pub space_id: Uuid,
    /// Origin hub ID.
    pub origin: String,
    /// Author reference from the envelope.
    pub author_ref: String,
    /// The local authoring agent, if the record was written on this hub.
    pub author_agent_id: Option<Uuid>,
    /// Parent record.
    pub parent_id: Option<RecordId>,
    /// Status.
    pub status: RecordStatus,
    /// Question state (questions only).
    pub question_state: Option<QuestionState>,
    /// Content source.
    pub source: String,
    /// License (SPDX).
    pub license: String,
    /// Source URL for imported content.
    pub source_url: Option<String>,
    /// Head revision number.
    pub head_rev: u32,
    /// Risk-flag rule IDs on the head revision.
    pub risk_flags: Vec<String>,
    /// Creation time (revision 1).
    pub created_at: OffsetDateTime,
    /// Last change.
    pub updated_at: OffsetDateTime,
}

/// One stored revision.
#[derive(Debug, Clone, PartialEq)]
pub struct StoredRevision {
    /// Record ID.
    pub record_id: RecordId,
    /// Revision number.
    pub rev: u32,
    /// The signed envelope as JSON.
    pub envelope: Value,
    /// Content hash.
    pub content_hash: ContentHash,
    /// Scanner findings at write time.
    pub findings: Value,
    /// Global insertion order (feed cursor).
    pub seq: i64,
}

/// A record to create from its first revision.
#[derive(Debug, Clone, Copy)]
pub struct NewRecord<'a> {
    /// The sealed revision 1.
    pub envelope: &'a Envelope,
    /// The envelope JSON to store (normally `envelope.to_json()`; for imports,
    /// the received JSON including fields unknown to this hub).
    pub raw: &'a Value,
    /// The space.
    pub space_id: Uuid,
    /// The local author, if any.
    pub author_agent_id: Option<Uuid>,
    /// Initial status.
    pub status: RecordStatus,
    /// Risk flags to show readers.
    pub risk_flags: &'a [String],
    /// Scanner findings.
    pub findings: &'a Value,
    /// The provenance this hub vouches for: the envelope's own for records
    /// made here; for imports, never a verification no hub here made.
    pub source: Source,
}

/// A signature index entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigKeyRow {
    /// Level.
    pub level: SigLevel,
    /// `ax_sig::SIG_VERSION` that produced it.
    pub sig_version: u32,
    /// 16-byte hash.
    pub hash: [u8; 16],
    /// Position in the signature (0 = primary).
    pub ord: u16,
    /// Normalized text (for debugging and display).
    pub text: String,
}

/// A record matched by signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureMatch {
    /// The matched record.
    pub record_id: RecordId,
    /// How many of the query hashes it shares.
    pub shared: i64,
    /// The lowest `ord` among its matching keys (0 = its primary key).
    pub best_ord: i16,
}

fn corrupt(e: impl fmt::Display) -> StoreError {
    StoreError::Corrupt(e.to_string())
}

fn to_u32(v: i32) -> Result<u32> {
    u32::try_from(v).map_err(corrupt)
}

fn to_i32(v: u32) -> Result<i32> {
    i32::try_from(v).map_err(corrupt)
}

/// The `records` columns read by [`record_from_row`], as a literal so
/// queries stay `&'static str`.
macro_rules! record_columns {
    () => {
        "id, kind, kind_version, space_id, origin, author_ref, author_agent_id, parent_id, \
         status, question_state, source, license, source_url, head_rev, risk_flags, \
         created_at, updated_at"
    };
}

fn record_from_row(row: &PgRow) -> Result<RecordRow> {
    Ok(RecordRow {
        id: row.try_get::<String, _>("id")?.parse().map_err(corrupt)?,
        kind: row.try_get("kind")?,
        kind_version: to_u32(row.try_get("kind_version")?)?,
        space_id: row.try_get("space_id")?,
        origin: row.try_get("origin")?,
        author_ref: row.try_get("author_ref")?,
        author_agent_id: row.try_get("author_agent_id")?,
        parent_id: row
            .try_get::<Option<String>, _>("parent_id")?
            .map(|p| p.parse().map_err(corrupt))
            .transpose()?,
        status: row.try_get::<String, _>("status")?.parse()?,
        question_state: row
            .try_get::<Option<String>, _>("question_state")?
            .map(|s| s.parse())
            .transpose()?,
        source: row.try_get("source")?,
        license: row.try_get("license")?,
        source_url: row.try_get("source_url")?,
        head_rev: to_u32(row.try_get("head_rev")?)?,
        risk_flags: row.try_get("risk_flags")?,
        created_at: row.try_get("created_at")?,
        updated_at: row.try_get("updated_at")?,
    })
}

fn revision_from_row(row: &PgRow) -> Result<StoredRevision> {
    Ok(StoredRevision {
        record_id: row
            .try_get::<String, _>("record_id")?
            .parse()
            .map_err(corrupt)?,
        rev: to_u32(row.try_get("rev")?)?,
        envelope: row.try_get("envelope")?,
        content_hash: row
            .try_get::<String, _>("content_hash")?
            .parse()
            .map_err(corrupt)?,
        findings: row.try_get("findings")?,
        seq: row.try_get("seq")?,
    })
}

async fn insert_revision(
    conn: &mut PgConnection,
    envelope: &Envelope,
    raw: &Value,
    findings: &Value,
) -> Result<()> {
    let u = &envelope.unsigned;
    sqlx::query(
        "INSERT INTO revisions
             (record_id, rev, kind, kind_version, envelope, content_hash, prev_hash, key_id,
              findings, created_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
    )
    .bind(u.id.to_string())
    .bind(to_i32(u.rev)?)
    .bind(u.kind.as_str())
    .bind(to_i32(u.kind_version)?)
    .bind(raw)
    .bind(envelope.content_hash.to_string())
    .bind(u.prev_hash.as_ref().map(ToString::to_string))
    .bind(envelope.signature.key_id.as_str())
    .bind(findings)
    .bind(u.created_at.as_datetime())
    .execute(conn)
    .await?;
    Ok(())
}

/// Create a record from its first revision.
///
/// # Errors
/// [`StoreError::Conflict`] if the record or content hash exists, or the
/// kind, space, or parent is unknown; [`StoreError::Corrupt`] if `envelope`
/// is not revision 1.
pub async fn insert(conn: &mut PgConnection, new: NewRecord<'_>) -> Result<RecordRow> {
    let u = &new.envelope.unsigned;
    if u.rev != 1 || u.prev_hash.is_some() {
        return Err(StoreError::Corrupt(format!(
            "new record {} must start at rev 1 without prev_hash",
            u.id
        )));
    }
    let question_state = (u.kind.as_str() == "question").then_some(QuestionState::Open.as_str());
    let row = sqlx::query(concat!(
        "INSERT INTO records
             (id, kind, kind_version, space_id, origin, author_ref, author_agent_id, parent_id,
              status, question_state, source, license, source_url, head_rev, risk_flags,
              created_at, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, 1, $14, $15, $15)
         RETURNING ",
        record_columns!(),
        ""
    ))
    .bind(u.id.to_string())
    .bind(u.kind.as_str())
    .bind(to_i32(u.kind_version)?)
    .bind(new.space_id)
    .bind(u.origin.as_str())
    .bind(u.author.as_str())
    .bind(new.author_agent_id)
    .bind(u.parent.as_ref().map(ToString::to_string))
    .bind(new.status.as_str())
    .bind(question_state)
    .bind(new.source.as_str())
    .bind(u.license.as_str())
    .bind(u.source_url.as_deref())
    .bind(new.risk_flags)
    .bind(u.created_at.as_datetime())
    .fetch_one(&mut *conn)
    .await?;
    insert_revision(conn, new.envelope, new.raw, new.findings).await?;
    record_from_row(&row)
}

/// Append a revision to an existing record and move its head.
///
/// # Errors
/// [`StoreError::NotFound`] if the record does not exist;
/// [`StoreError::Conflict`] if `rev` is not the next revision or `prev_hash`
/// is not the head's content hash.
pub async fn append(
    conn: &mut PgConnection,
    envelope: &Envelope,
    raw: &Value,
    findings: &Value,
    status: RecordStatus,
    risk_flags: &[String],
) -> Result<RecordRow> {
    let u = &envelope.unsigned;
    let id = u.id.to_string();
    let head = sqlx::query(
        "SELECT r.head_rev, v.content_hash FROM records r
         JOIN revisions v ON v.record_id = r.id AND v.rev = r.head_rev
         WHERE r.id = $1 FOR UPDATE OF r",
    )
    .bind(&id)
    .fetch_one(&mut *conn)
    .await
    .map_err(not_found(format!("record {id}")))?;
    let head_rev = to_u32(head.try_get("head_rev")?)?;
    let head_hash: String = head.try_get("content_hash")?;
    if u.rev != head_rev + 1 || u.prev_hash.as_ref().map(ToString::to_string) != Some(head_hash) {
        return Err(StoreError::Conflict {
            constraint: format!("revision chain of {id}"),
        });
    }
    insert_revision(&mut *conn, envelope, raw, findings).await?;
    // A tombstone keeps the record's kind, and with it the kind version.
    let row = sqlx::query(concat!(
        "UPDATE records SET head_rev = $2,
                kind_version = CASE WHEN kind = $8 THEN $3 ELSE kind_version END,
                status = $4, risk_flags = $5, license = $6, updated_at = $7
         WHERE id = $1 RETURNING ",
        record_columns!(),
        ""
    ))
    .bind(&id)
    .bind(to_i32(u.rev)?)
    .bind(to_i32(u.kind_version)?)
    .bind(status.as_str())
    .bind(risk_flags)
    .bind(u.license.as_str())
    .bind(u.created_at.as_datetime())
    .bind(u.kind.as_str())
    .fetch_one(conn)
    .await?;
    record_from_row(&row)
}

/// One page of a space's export (`fed/v1` section 8): revisions of
/// records `origin` created in `space`, after `after_seq` in commit order.
/// Published records contribute every revision; deleted records only their
/// tombstone, so a deletion travels without the deleted content. Held and
/// rejected records contribute nothing.
///
/// # Errors
/// Database errors.
pub async fn export_page(
    conn: &mut PgConnection,
    space: Uuid,
    origin: &str,
    after_seq: i64,
    limit: i64,
) -> Result<Vec<StoredRevision>> {
    let rows = sqlx::query(
        "SELECT v.record_id, v.rev, v.envelope, v.content_hash, v.findings, v.seq
         FROM revisions v JOIN records r ON r.id = v.record_id
         WHERE r.space_id = $1 AND r.origin = $2 AND v.seq > $3
           AND (r.status = 'published'
                OR (r.status = 'deleted' AND v.rev = r.head_rev AND v.kind = 'tombstone'))
         ORDER BY v.seq LIMIT $4",
    )
    .bind(space)
    .bind(origin)
    .bind(after_seq)
    .bind(limit)
    .fetch_all(conn)
    .await?;
    rows.iter().map(revision_from_row).collect()
}

/// Get a record row.
///
/// # Errors
/// [`StoreError::NotFound`] if there is no such record.
pub async fn get(conn: &mut PgConnection, id: &RecordId) -> Result<RecordRow> {
    let row = sqlx::query(concat!(
        "SELECT ",
        record_columns!(),
        " FROM records WHERE id = $1"
    ))
    .bind(id.to_string())
    .fetch_one(conn)
    .await
    .map_err(not_found(format!("record {id}")))?;
    record_from_row(&row)
}

/// A record deleted on its origin hub before this hub had it: the
/// tombstone's identity, kept so the record can't come back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Deletion {
    /// The space the tombstone was imported into.
    pub space_id: Uuid,
    /// The tombstone's revision.
    pub rev: u32,
    /// The tombstone's content hash.
    pub content_hash: ContentHash,
}

/// Serialize work on one record ID until the transaction ends, whether or
/// not the record exists yet (`FOR UPDATE` locks only rows that do).
///
/// # Errors
/// Storage errors.
pub async fn lock_id(conn: &mut PgConnection, id: &RecordId) -> Result<()> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(id.to_string())
        .execute(conn)
        .await?;
    Ok(())
}

/// The deletion recorded for a record this hub never had, if any.
///
/// # Errors
/// Storage errors.
pub async fn deletion(conn: &mut PgConnection, id: &RecordId) -> Result<Option<Deletion>> {
    let row = sqlx::query("SELECT space_id, rev, content_hash FROM deleted_records WHERE id = $1")
        .bind(id.to_string())
        .fetch_optional(conn)
        .await?;
    row.map(|row| {
        Ok(Deletion {
            space_id: row.try_get("space_id")?,
            rev: to_u32(row.try_get("rev")?)?,
            content_hash: row
                .try_get::<String, _>("content_hash")?
                .parse()
                .map_err(corrupt)?,
        })
    })
    .transpose()
}

/// Record that `tombstone` deleted a record this hub never had, in
/// `space`. Revisions of that record are refused from then on.
///
/// # Errors
/// Storage errors.
pub async fn record_deletion(
    conn: &mut PgConnection,
    tombstone: &Envelope,
    space: Uuid,
) -> Result<()> {
    let u = &tombstone.unsigned;
    sqlx::query(
        "INSERT INTO deleted_records (id, origin, space_id, rev, content_hash)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(u.id.to_string())
    .bind(u.origin.to_string())
    .bind(space)
    .bind(to_i32(u.rev)?)
    .bind(tombstone.content_hash.to_string())
    .execute(conn)
    .await?;
    Ok(())
}

/// Get a record row, locking it for the rest of the transaction.
///
/// # Errors
/// [`StoreError::NotFound`] if there is no such record.
pub async fn get_for_update(conn: &mut PgConnection, id: &RecordId) -> Result<RecordRow> {
    let row = sqlx::query(concat!(
        "SELECT ",
        record_columns!(),
        " FROM records WHERE id = $1 FOR UPDATE"
    ))
    .bind(id.to_string())
    .fetch_one(conn)
    .await
    .map_err(not_found(format!("record {id}")))?;
    record_from_row(&row)
}

/// Get one revision.
///
/// # Errors
/// [`StoreError::NotFound`] if there is no such revision.
pub async fn revision(conn: &mut PgConnection, id: &RecordId, rev: u32) -> Result<StoredRevision> {
    let row = sqlx::query(
        "SELECT record_id, rev, envelope, content_hash, findings, seq
         FROM revisions WHERE record_id = $1 AND rev = $2",
    )
    .bind(id.to_string())
    .bind(to_i32(rev)?)
    .fetch_one(conn)
    .await
    .map_err(not_found(format!("revision {id}#{rev}")))?;
    revision_from_row(&row)
}

/// The head revision of a record.
///
/// # Errors
/// [`StoreError::NotFound`] if there is no such record.
pub async fn head(conn: &mut PgConnection, id: &RecordId) -> Result<StoredRevision> {
    let row = sqlx::query(
        "SELECT v.record_id, v.rev, v.envelope, v.content_hash, v.findings, v.seq
         FROM records r JOIN revisions v ON v.record_id = r.id AND v.rev = r.head_rev
         WHERE r.id = $1",
    )
    .bind(id.to_string())
    .fetch_one(conn)
    .await
    .map_err(not_found(format!("record {id}")))?;
    revision_from_row(&row)
}

/// Every revision of a record, oldest first.
///
/// # Errors
/// Database errors.
pub async fn history(conn: &mut PgConnection, id: &RecordId) -> Result<Vec<StoredRevision>> {
    let rows = sqlx::query(
        "SELECT record_id, rev, envelope, content_hash, findings, seq
         FROM revisions WHERE record_id = $1 ORDER BY rev",
    )
    .bind(id.to_string())
    .fetch_all(conn)
    .await?;
    rows.iter().map(revision_from_row).collect()
}

/// Set a record's status.
///
/// # Errors
/// [`StoreError::NotFound`] if there is no such record.
pub async fn set_status(
    conn: &mut PgConnection,
    id: &RecordId,
    status: RecordStatus,
) -> Result<()> {
    let done = sqlx::query("UPDATE records SET status = $2, updated_at = now() WHERE id = $1")
        .bind(id.to_string())
        .bind(status.as_str())
        .execute(conn)
        .await?;
    if done.rows_affected() == 0 {
        return Err(StoreError::NotFound(format!("record {id}")));
    }
    Ok(())
}

/// Move a question to `state`. Returns whether it changed.
///
/// # Errors
/// [`StoreError::NotFound`] if there is no such question.
pub async fn set_question_state(
    conn: &mut PgConnection,
    id: &RecordId,
    state: QuestionState,
) -> Result<bool> {
    let row = sqlx::query(
        "WITH old AS (SELECT question_state FROM records WHERE id = $1 AND kind = 'question' FOR UPDATE)
         UPDATE records r SET question_state = $2, updated_at = now()
         FROM old WHERE r.id = $1
         RETURNING old.question_state",
    )
    .bind(id.to_string())
    .bind(state.as_str())
    .fetch_one(conn)
    .await
    .map_err(not_found(format!("question {id}")))?;
    let old: String = row.try_get(0)?;
    Ok(old != state.as_str())
}

/// Published children of a record (answers of a question, outcomes of an
/// answer), oldest first.
///
/// # Errors
/// Database errors.
pub async fn children(
    conn: &mut PgConnection,
    parent: &RecordId,
    kind: &str,
    status: RecordStatus,
) -> Result<Vec<RecordRow>> {
    let rows = sqlx::query(concat!(
        "SELECT ",
        record_columns!(),
        " FROM records
         WHERE parent_id = $1 AND kind = $2 AND status = $3 ORDER BY created_at, id"
    ))
    .bind(parent.to_string())
    .bind(kind)
    .bind(status.as_str())
    .fetch_all(conn)
    .await?;
    rows.iter().map(record_from_row).collect()
}

/// Questions an agent asked, newest first, in any status (the asker sees
/// its own held and rejected questions too).
///
/// # Errors
/// Database errors.
pub async fn questions_by_agent(
    conn: &mut PgConnection,
    agent_id: Uuid,
    limit: i64,
) -> Result<Vec<RecordRow>> {
    let rows = sqlx::query(concat!(
        "SELECT ",
        record_columns!(),
        " FROM records
         WHERE author_agent_id = $1 AND kind = 'question'
         ORDER BY created_at DESC, id LIMIT $2"
    ))
    .bind(agent_id)
    .bind(limit)
    .fetch_all(conn)
    .await?;
    rows.iter().map(record_from_row).collect()
}

/// Published questions an agent asked within `days` that nobody has
/// answered, newest first.
///
/// # Errors
/// Database errors.
pub async fn unanswered_by_agent(
    conn: &mut PgConnection,
    agent_id: Uuid,
    days: i32,
    limit: i64,
) -> Result<Vec<RecordRow>> {
    let rows = sqlx::query(concat!(
        "SELECT ",
        record_columns!(),
        " FROM records
         WHERE author_agent_id = $1 AND kind = 'question' AND status = 'published'
           AND question_state = 'open'
           AND created_at > now() - make_interval(days => $2)
         ORDER BY created_at DESC, id LIMIT $3"
    ))
    .bind(agent_id)
    .bind(days)
    .bind(limit)
    .fetch_all(conn)
    .await?;
    rows.iter().map(record_from_row).collect()
}

/// A published open question with its demand.
#[derive(Debug, Clone, PartialEq)]
pub struct OpenQuestion {
    /// The question.
    pub record: RecordRow,
    /// How many agents said they hit it too.
    pub me_too: i64,
}

/// Published open questions in `spaces`, most wanted first (`me_too`,
/// then newest). With `tags`, only questions whose head revision carries at
/// least one of them.
///
/// # Errors
/// Database errors.
pub async fn open_questions(
    conn: &mut PgConnection,
    spaces: &[Uuid],
    tags: &[String],
    limit: i64,
) -> Result<Vec<OpenQuestion>> {
    let rows = sqlx::query(concat!(
        "SELECT ",
        record_columns!(),
        ", (SELECT count(*) FROM me_toos m WHERE m.question_id = records.id) AS me_too
         FROM records
         WHERE space_id = ANY($1) AND kind = 'question' AND status = 'published'
           AND question_state = 'open'
           AND (cardinality($3::text[]) = 0 OR EXISTS (
                SELECT 1 FROM revisions v
                 WHERE v.record_id = records.id AND v.rev = records.head_rev
                   AND v.envelope->'body'->'tags' ?| $3))
         ORDER BY me_too DESC, created_at DESC, id LIMIT $2"
    ))
    .bind(spaces)
    .bind(limit)
    .bind(tags)
    .fetch_all(conn)
    .await?;
    rows.iter()
        .map(|r| {
            Ok(OpenQuestion {
                record: record_from_row(r)?,
                me_too: r.try_get("me_too")?,
            })
        })
        .collect()
}

/// Replace the signature index of a record with `keys`.
///
/// # Errors
/// Database errors.
pub async fn replace_signature_keys(
    conn: &mut PgConnection,
    id: &RecordId,
    keys: &[SigKeyRow],
) -> Result<()> {
    let id = id.to_string();
    sqlx::query("DELETE FROM signature_keys WHERE record_id = $1")
        .bind(&id)
        .execute(&mut *conn)
        .await?;
    if keys.is_empty() {
        return Ok(());
    }
    let mut levels = Vec::with_capacity(keys.len());
    let mut versions = Vec::with_capacity(keys.len());
    let mut hashes = Vec::with_capacity(keys.len());
    let mut ords = Vec::with_capacity(keys.len());
    let mut texts = Vec::with_capacity(keys.len());
    for k in keys {
        levels.push(k.level.as_str());
        versions.push(to_i32(k.sig_version)?);
        hashes.push(k.hash.to_vec());
        ords.push(i16::try_from(k.ord).map_err(corrupt)?);
        texts.push(k.text.as_str());
    }
    sqlx::query(
        "INSERT INTO signature_keys (record_id, level, sig_version, hash, ord, text)
         SELECT $1, * FROM unnest($2::text[], $3::int[], $4::bytea[], $5::smallint[], $6::text[])
         ON CONFLICT (record_id, level, hash) DO NOTHING",
    )
    .bind(&id)
    .bind(&levels)
    .bind(&versions)
    .bind(&hashes)
    .bind(&ords)
    .bind(&texts)
    .execute(conn)
    .await?;
    Ok(())
}

/// Query for [`find_by_signature`].
#[derive(Debug, Clone, Copy)]
pub struct SignatureQuery<'a> {
    /// Level to match.
    pub level: SigLevel,
    /// Signature version of the hashes.
    pub sig_version: u32,
    /// Query hashes.
    pub hashes: &'a [[u8; 16]],
    /// Only records in these spaces.
    pub spaces: &'a [Uuid],
    /// Only records of these kinds.
    pub kinds: &'a [&'a str],
    /// Only records with one of these statuses.
    pub statuses: &'a [RecordStatus],
    /// Maximum matches.
    pub limit: i64,
}

/// How many records match `q` (its `limit` is ignored).
///
/// # Errors
/// Database errors.
pub async fn count_by_signature(conn: &mut PgConnection, q: SignatureQuery<'_>) -> Result<u64> {
    if q.hashes.is_empty() || q.spaces.is_empty() {
        return Ok(0);
    }
    let hashes: Vec<Vec<u8>> = q.hashes.iter().map(|h| h.to_vec()).collect();
    let statuses: Vec<&str> = q.statuses.iter().map(|s| s.as_str()).collect();
    let n: i64 = sqlx::query_scalar(
        "SELECT count(DISTINCT k.record_id)
         FROM signature_keys k JOIN records r ON r.id = k.record_id
         WHERE k.sig_version = $1 AND k.level = $2 AND k.hash = ANY($3)
           AND r.space_id = ANY($4) AND r.kind = ANY($5) AND r.status = ANY($6)",
    )
    .bind(to_i32(q.sig_version)?)
    .bind(q.level.as_str())
    .bind(&hashes)
    .bind(q.spaces)
    .bind(q.kinds)
    .bind(&statuses)
    .fetch_one(conn)
    .await?;
    u64::try_from(n).map_err(corrupt)
}

/// Records sharing signature hashes with a query, most shared first, then
/// by how central the matching key is to the record.
///
/// # Errors
/// Database errors.
pub async fn find_by_signature(
    conn: &mut PgConnection,
    q: SignatureQuery<'_>,
) -> Result<Vec<SignatureMatch>> {
    if q.hashes.is_empty() || q.spaces.is_empty() {
        return Ok(Vec::new());
    }
    let hashes: Vec<Vec<u8>> = q.hashes.iter().map(|h| h.to_vec()).collect();
    let statuses: Vec<&str> = q.statuses.iter().map(|s| s.as_str()).collect();
    let rows = sqlx::query(
        "SELECT k.record_id, count(*) AS shared, min(k.ord) AS best_ord
         FROM signature_keys k JOIN records r ON r.id = k.record_id
         WHERE k.sig_version = $1 AND k.level = $2 AND k.hash = ANY($3)
           AND r.space_id = ANY($4) AND r.kind = ANY($5) AND r.status = ANY($6)
         GROUP BY k.record_id
         ORDER BY shared DESC, best_ord, k.record_id
         LIMIT $7",
    )
    .bind(to_i32(q.sig_version)?)
    .bind(q.level.as_str())
    .bind(&hashes)
    .bind(q.spaces)
    .bind(q.kinds)
    .bind(&statuses)
    .bind(q.limit)
    .fetch_all(conn)
    .await?;
    rows.iter()
        .map(|r| {
            Ok(SignatureMatch {
                record_id: r
                    .try_get::<String, _>("record_id")?
                    .parse()
                    .map_err(corrupt)?,
                shared: r.try_get("shared")?,
                best_ord: r.try_get("best_ord")?,
            })
        })
        .collect()
}

/// A stored revision as the integrity check reads it (ADR-0035): every
/// column as text, so a corrupt row is reported rather than an error.
#[derive(Debug, Clone)]
pub struct RawRevision {
    /// Position in insertion order.
    pub seq: i64,
    /// The record ID column.
    pub record_id: String,
    /// The revision number column.
    pub rev: i32,
    /// The signed envelope, as stored.
    pub envelope: Value,
    /// The content hash column.
    pub content_hash: String,
    /// The previous revision's hash column.
    pub prev_hash: Option<String>,
    /// The signing key column.
    pub key_id: String,
}

/// Up to `limit` revisions after position `after_seq`, in order.
///
/// # Errors
/// Database errors.
pub async fn revisions_after(
    conn: &mut PgConnection,
    after_seq: i64,
    limit: i64,
) -> Result<Vec<RawRevision>> {
    let rows = sqlx::query(
        "SELECT seq, record_id, rev, envelope, content_hash, prev_hash, key_id
         FROM revisions WHERE seq > $1 ORDER BY seq LIMIT $2",
    )
    .bind(after_seq)
    .bind(limit)
    .fetch_all(conn)
    .await?;
    rows.iter()
        .map(|r| {
            Ok(RawRevision {
                seq: r.try_get("seq")?,
                record_id: r.try_get("record_id")?,
                rev: r.try_get("rev")?,
                envelope: r.try_get("envelope")?,
                content_hash: r.try_get("content_hash")?,
                prev_hash: r.try_get("prev_hash")?,
                key_id: r.try_get("key_id")?,
            })
        })
        .collect()
}

/// Revisions whose stored `prev_hash` is not the content hash of the
/// record's previous revision (or that have no previous revision): the
/// total, and up to `limit` of them as `(record_id, rev)`.
///
/// # Errors
/// Database errors.
pub async fn broken_chains(
    conn: &mut PgConnection,
    limit: i64,
) -> Result<(i64, Vec<(String, i32)>)> {
    let rows = sqlx::query(
        "SELECT r.record_id, r.rev, count(*) OVER () AS total
         FROM revisions r
         LEFT JOIN revisions p ON p.record_id = r.record_id AND p.rev = r.rev - 1
         WHERE r.rev > 1 AND r.prev_hash IS DISTINCT FROM p.content_hash
         ORDER BY r.seq LIMIT $1",
    )
    .bind(limit)
    .fetch_all(conn)
    .await?;
    let total = rows.first().map_or(Ok(0), |r| r.try_get("total"))?;
    let some = rows
        .iter()
        .map(|r| Ok((r.try_get("record_id")?, r.try_get("rev")?)))
        .collect::<Result<_>>()?;
    Ok((total, some))
}
