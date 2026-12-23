//! Search documents, embeddings, and the lexical and vector passes
//! (ADR-0016). Ranking and fusion live in `ax-core`.
//!
//! Only published records under published questions are visible to the
//! passes, and a question's own document is visible only while it has no
//! published answer (afterwards its answers, which carry its text, stand
//! for it).

use std::fmt::Write as _;

use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::{AssertSqlSafe, PgConnection, Row};
use uuid::Uuid;

use crate::{Result, StoreError};

/// A search document to store.
#[derive(Debug, Clone, Copy)]
pub struct NewDoc<'a> {
    /// The record (question or answer).
    pub record_id: &'a str,
    /// Its question (itself for questions).
    pub question_id: &'a str,
    /// Space.
    pub space_id: Uuid,
    /// Kind.
    pub kind: &'a str,
    /// Text as written (embedded).
    pub content: &'a str,
    /// Text for the lexical index (content with identifiers expanded).
    pub lexical: &'a str,
    /// Environment facts for filtering.
    pub env: &'a Value,
}

/// A document whose embedding is missing or stale for a model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingDoc {
    /// The record.
    pub record_id: String,
    /// Text to embed.
    pub content: String,
    /// Hash of `content`.
    pub content_hash: [u8; 32],
}

/// One hit from a retrieval pass.
#[derive(Debug, Clone, PartialEq)]
pub struct PassHit {
    /// The record.
    pub record_id: String,
    /// Its question.
    pub question_id: String,
    /// Pass score (lexical rank or cosine similarity).
    pub score: f32,
}

/// SHA-256 of document text.
#[must_use]
pub fn content_hash(content: &str) -> [u8; 32] {
    Sha256::digest(content.as_bytes()).into()
}

/// Joins and filters shared by both passes; `$1` is the space list.
// The "question has a published answer" check is a LATERAL probe of
// `records_parent` per row. Written as NOT EXISTS, the planner may hash
// every published answer in the hub instead, on every search.
macro_rules! visible_from {
    ($docs:literal) => {
        concat!(
            " FROM ",
            $docs,
            " d
          JOIN records r ON r.id = d.record_id AND r.status = 'published'
          JOIN records q ON q.id = d.question_id AND q.status = 'published'
          LEFT JOIN LATERAL (
              SELECT 1 AS answered FROM records a
              WHERE d.kind = 'question' AND a.parent_id = d.question_id
                AND a.kind = 'answer' AND a.status = 'published'
              LIMIT 1) ans ON true
          WHERE d.space_id = ANY($1) AND ans.answered IS NULL"
        )
    };
}

macro_rules! visible {
    () => {
        visible_from!("search_docs")
    };
}

/// How many documents the lexical pass may match: it matches on the
/// query's rarest lexemes while their document counts add up to no more
/// than this (and always on the rarest one), then ranks by the whole query.
pub const LEXICAL_TERM_BUDGET: i64 = 2000;

/// The most documents the lexical pass ranks, for a query whose rarest
/// lexeme alone is in more documents than [`LEXICAL_TERM_BUDGET`].
pub const LEXICAL_CANDIDATES: i64 = 4000;

/// Lexemes in fewer documents than this are left out of `search_terms`
/// (and count as rare).
const TERM_MIN_DOCS: i32 = 5;

/// Insert or replace a document.
///
/// # Errors
/// Database errors.
pub async fn upsert_doc(conn: &mut PgConnection, doc: NewDoc<'_>) -> Result<()> {
    sqlx::query(
        "INSERT INTO search_docs (record_id, question_id, space_id, kind, content, tsv, content_hash, env)
         VALUES ($1, $2, $3, $4, $5, to_tsvector('english', $8), $6, $7)
         ON CONFLICT (record_id) DO UPDATE
             SET question_id = excluded.question_id, space_id = excluded.space_id,
                 kind = excluded.kind, content = excluded.content, tsv = excluded.tsv,
                 content_hash = excluded.content_hash, env = excluded.env, updated_at = now()",
    )
    .bind(doc.record_id)
    .bind(doc.question_id)
    .bind(doc.space_id)
    .bind(doc.kind)
    .bind(doc.content)
    .bind(content_hash(doc.content).as_slice())
    .bind(doc.env)
    .bind(doc.lexical)
    .execute(conn)
    .await?;
    Ok(())
}

/// Published records of `kinds` that have no search document (a database
/// from before search, or a lost index write), oldest first.
///
/// # Errors
/// Database errors.
pub async fn unindexed(conn: &mut PgConnection, kinds: &[&str], limit: i64) -> Result<Vec<String>> {
    let rows = sqlx::query(
        "SELECT r.id
         FROM records r
         LEFT JOIN search_docs d ON d.record_id = r.id
         WHERE d.record_id IS NULL AND r.status = 'published' AND r.kind = ANY($1)
         ORDER BY r.created_at, r.id
         LIMIT $2",
    )
    .bind(kinds)
    .bind(limit)
    .fetch_all(conn)
    .await?;
    rows.iter().map(|r| Ok(r.try_get("id")?)).collect()
}

/// Documents with no current embedding for `model_id`, oldest first.
///
/// # Errors
/// Database errors.
pub async fn pending_embeddings(
    conn: &mut PgConnection,
    model_id: &str,
    limit: i64,
) -> Result<Vec<PendingDoc>> {
    let rows = sqlx::query(
        "SELECT d.record_id, d.content, d.content_hash
         FROM search_docs d
         LEFT JOIN embeddings e ON e.record_id = d.record_id AND e.model_id = $1
         WHERE e.record_id IS NULL OR e.content_hash <> d.content_hash
         ORDER BY d.updated_at, d.record_id
         LIMIT $2",
    )
    .bind(model_id)
    .bind(limit)
    .fetch_all(conn)
    .await?;
    rows.iter()
        .map(|r| {
            let hash: Vec<u8> = r.try_get("content_hash")?;
            Ok(PendingDoc {
                record_id: r.try_get("record_id")?,
                content: r.try_get("content")?,
                content_hash: hash
                    .try_into()
                    .map_err(|_| StoreError::Corrupt("content hash length".into()))?,
            })
        })
        .collect()
}

fn vector_literal(v: &[f32]) -> String {
    let mut s = String::with_capacity(v.len() * 10 + 2);
    s.push('[');
    for (i, x) in v.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        let _ = write!(s, "{x}");
    }
    s.push(']');
    s
}

/// Store an embedding.
///
/// # Errors
/// Database errors.
pub async fn upsert_embedding(
    conn: &mut PgConnection,
    record_id: &str,
    model_id: &str,
    content_hash: &[u8; 32],
    embedding: &[f32],
) -> Result<()> {
    sqlx::query(
        "INSERT INTO embeddings (record_id, model_id, content_hash, embedding)
         VALUES ($1, $2, $3, $4::vector)
         ON CONFLICT (record_id, model_id) DO UPDATE
             SET content_hash = excluded.content_hash, embedding = excluded.embedding,
                 created_at = now()",
    )
    .bind(record_id)
    .bind(model_id)
    .bind(content_hash.as_slice())
    .bind(vector_literal(embedding))
    .execute(conn)
    .await?;
    Ok(())
}

fn check_model_id(model_id: &str) -> Result<()> {
    let ok = !model_id.is_empty()
        && model_id.len() <= 200
        && model_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.:".contains(&b));
    if ok {
        Ok(())
    } else {
        Err(StoreError::Corrupt(format!("bad model id {model_id:?}")))
    }
}

/// Create the HNSW index for a model if it doesn't exist. Run at startup,
/// outside a transaction that also writes documents.
///
/// # Errors
/// Database errors, or a model ID with characters outside `[A-Za-z0-9-_.:]`.
pub async fn ensure_vector_index(
    conn: &mut PgConnection,
    model_id: &str,
    dims: usize,
) -> Result<()> {
    check_model_id(model_id)?;
    let tag: String =
        Sha256::digest(model_id.as_bytes())[..6]
            .iter()
            .fold(String::new(), |mut s, b| {
                let _ = write!(s, "{b:02x}");
                s
            });
    // Safe to interpolate: `dims` is a number, `model_id` was checked above,
    // and `tag` is hex.
    let name = format!("embeddings_hnsw_{tag}_{dims}");
    // Check first: a hub running as the application role (ADR-0035) may
    // not create indexes, and `IF NOT EXISTS` checks ownership before
    // existence. `ax-hub migrate` creates it as the owner.
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM pg_indexes WHERE schemaname = current_schema() AND indexname = $1)",
    )
    .bind(&name)
    .fetch_one(&mut *conn)
    .await?;
    if exists {
        return Ok(());
    }
    let sql = format!(
        "CREATE INDEX IF NOT EXISTS {name} ON embeddings
         USING hnsw ((embedding::vector({dims})) vector_cosine_ops)
         WHERE model_id = '{model_id}'"
    );
    sqlx::query(AssertSqlSafe(sql)).execute(conn).await?;
    Ok(())
}

/// Lexical pass: English full-text search with OR semantics over the
/// query's lexemes (long error text never matches with AND).
///
/// OR over every lexeme of an error message matches most of a large hub
/// ("error", "file", "line"), and ranking all of that is slow. So documents
/// are matched on the query's rarest lexemes only, by `search_terms`, up to
/// [`LEXICAL_TERM_BUDGET`] documents (capped at [`LEXICAL_CANDIDATES`]),
/// and ranked by the whole query. A hub smaller than the budget matches on
/// every lexeme, as before.
///
/// # Errors
/// Database errors.
pub async fn lexical(
    conn: &mut PgConnection,
    spaces: &[Uuid],
    query: &str,
    limit: i64,
) -> Result<Vec<PassHit>> {
    // The kept lexemes are quoted for tsquery input: a quote doubled, a
    // backslash escaped. Not a cached prepared statement: after five runs
    // Postgres may switch to a generic plan, which can't see the tsquery and
    // scans every document instead of using the GIN index.
    let rows = sqlx::query(concat!(
        "WITH terms AS (
             SELECT w, coalesce(s.ndoc, 0)::bigint AS n
             FROM unnest(tsvector_to_array(to_tsvector('english', $2))) w
             LEFT JOIN search_terms s ON s.word = w
         ),
         kept AS (
             SELECT w FROM (
                 SELECT w, n, row_number() OVER (ORDER BY n, w) AS i,
                        sum(n) OVER (ORDER BY n, w) AS upto
                 FROM terms) t
             WHERE i = 1 OR upto <= $4
         ),
         tsq AS MATERIALIZED (
             SELECT (SELECT string_agg('''' || replace(replace(w, '\\', '\\\\'), '''', '''''') || '''', ' | ')
                     FROM kept)::tsquery AS m,
                    nullif(replace(plainto_tsquery('english', $2)::text, ' & ', ' | '), '')::tsquery AS q
         ),
         cands AS MATERIALIZED (
             SELECT d.* FROM search_docs d
             WHERE d.space_id = ANY($1) AND d.tsv @@ (SELECT m FROM tsq)
             LIMIT $5
         )
         SELECT d.record_id, d.question_id, ts_rank(d.tsv, (SELECT q FROM tsq), 1)::real AS score",
        visible_from!("cands"),
        " ORDER BY score DESC, d.record_id
          LIMIT $3"
    ))
    .bind(spaces)
    .bind(query)
    .bind(limit)
    .bind(LEXICAL_TERM_BUDGET)
    .bind(LEXICAL_CANDIDATES)
    .persistent(false)
    .fetch_all(conn)
    .await?;
    hits(&rows)
}

/// The number of search documents.
///
/// # Errors
/// Database errors.
pub async fn doc_count(conn: &mut PgConnection) -> Result<i64> {
    Ok(sqlx::query_scalar("SELECT count(*) FROM search_docs")
        .fetch_one(conn)
        .await?)
}

/// Rebuild `search_terms` from the documents (a full scan; seconds at a
/// million documents). Returns the number of documents.
///
/// # Errors
/// Database errors.
pub async fn refresh_terms(conn: &mut PgConnection) -> Result<i64> {
    let mut tx = sqlx::Connection::begin(conn).await?;
    sqlx::query("DELETE FROM search_terms")
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO search_terms (word, ndoc)
         SELECT word, ndoc FROM ts_stat('SELECT tsv FROM search_docs') WHERE ndoc >= $1",
    )
    .bind(TERM_MIN_DOCS)
    .execute(&mut *tx)
    .await?;
    let docs: i64 = sqlx::query_scalar("SELECT count(*) FROM search_docs")
        .fetch_one(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(docs)
}

/// Vector pass: nearest documents to `embedding` under `model_id`.
///
/// Uses the model's HNSW index with iterative scans, so filtering by space
/// still returns `limit` rows when enough exist. Relaxed-order scans can
/// return rows slightly out of distance order, and callers rank by
/// position, so the selected rows are sorted again by similarity (and
/// record ID). The inner ORDER BY must be the distance alone: a second
/// sort key keeps the planner off the index.
///
/// # Errors
/// Database errors.
pub async fn vector(
    conn: &mut PgConnection,
    spaces: &[Uuid],
    model_id: &str,
    embedding: &[f32],
    limit: i64,
) -> Result<Vec<PassHit>> {
    check_model_id(model_id)?;
    let dims = embedding.len();
    let sql = format!(
        "WITH nearest AS MATERIALIZED (
         SELECT d.record_id, d.question_id,
                (1 - (e.embedding::vector({dims}) <=> $2::vector({dims})))::real AS score
         FROM embeddings e
         JOIN search_docs d ON d.record_id = e.record_id
         JOIN records r ON r.id = d.record_id AND r.status = 'published'
         JOIN records q ON q.id = d.question_id AND q.status = 'published'
         LEFT JOIN LATERAL (
             SELECT 1 AS answered FROM records a
             WHERE d.kind = 'question' AND a.parent_id = d.question_id
               AND a.kind = 'answer' AND a.status = 'published'
             LIMIT 1) ans ON true
         WHERE d.space_id = ANY($1) AND e.model_id = $3 AND ans.answered IS NULL
         ORDER BY e.embedding::vector({dims}) <=> $2::vector({dims})
         LIMIT $4)
         SELECT record_id, question_id, score FROM nearest ORDER BY score DESC, record_id"
    );
    sqlx::query("SET LOCAL hnsw.iterative_scan = 'relaxed_order'")
        .execute(&mut *conn)
        .await?;
    let rows = sqlx::query(AssertSqlSafe(sql))
        .bind(spaces)
        .bind(vector_literal(embedding))
        .bind(model_id)
        .bind(limit)
        .fetch_all(conn)
        .await?;
    hits(&rows)
}

/// Cosine similarity of the given documents to `embedding` under
/// `model_id`, for documents the vector pass didn't return. A document
/// without a vector yet is left out.
///
/// # Errors
/// Database errors.
pub async fn similarities(
    conn: &mut PgConnection,
    model_id: &str,
    embedding: &[f32],
    record_ids: &[String],
) -> Result<Vec<(String, f32)>> {
    let dims = embedding.len();
    let sql = format!(
        "SELECT record_id, (1 - (embedding::vector({dims}) <=> $1::vector({dims})))::real AS score
         FROM embeddings WHERE model_id = $2 AND record_id = ANY($3)"
    );
    sqlx::query(AssertSqlSafe(sql))
        .bind(vector_literal(embedding))
        .bind(model_id)
        .bind(record_ids)
        .fetch_all(conn)
        .await?
        .iter()
        .map(|r| Ok((r.try_get("record_id")?, r.try_get("score")?)))
        .collect()
}

fn hits(rows: &[sqlx::postgres::PgRow]) -> Result<Vec<PassHit>> {
    rows.iter()
        .map(|r| {
            Ok(PassHit {
                record_id: r.try_get("record_id")?,
                question_id: r.try_get("question_id")?,
                score: r.try_get("score")?,
            })
        })
        .collect()
}

/// Visible documents under the given questions (signature-pass expansion):
/// a question's published answers, or the question itself while open.
///
/// # Errors
/// Database errors.
pub async fn docs_for_questions(
    conn: &mut PgConnection,
    spaces: &[Uuid],
    question_ids: &[String],
) -> Result<Vec<PassHit>> {
    let rows = sqlx::query(concat!(
        "SELECT d.record_id, d.question_id, 0::real AS score",
        visible!(),
        " AND d.question_id = ANY($2) ORDER BY d.question_id, d.record_id"
    ))
    .bind(spaces)
    .bind(question_ids)
    .fetch_all(conn)
    .await?;
    hits(&rows)
}

/// Facts the ranker needs about candidate documents.
#[derive(Debug, Clone, PartialEq)]
pub struct DocFacts {
    /// The record.
    pub record_id: String,
    /// Its question.
    pub question_id: String,
    /// Kind.
    pub kind: String,
    /// Environment facts.
    pub env: Value,
    /// Content source of the record.
    pub source: String,
    /// Risk flags.
    pub risk_flags: Vec<String>,
    /// Creation time.
    pub created_at: time::OffsetDateTime,
    /// `worked` reports.
    pub worked: i64,
    /// `failed` reports.
    pub failed: i64,
    /// `partial` reports.
    pub partial: i64,
    /// `worked` reports, weighted (reports from other hubs count by the
    /// importing owner's trust in them).
    pub worked_weight: f64,
    /// `failed` reports, weighted.
    pub failed_weight: f64,
    /// `partial` reports, weighted.
    pub partial_weight: f64,
}

/// Ranking facts for documents.
///
/// # Errors
/// Database errors.
pub async fn facts(conn: &mut PgConnection, record_ids: &[String]) -> Result<Vec<DocFacts>> {
    let rows = sqlx::query(
        "SELECT d.record_id, d.question_id, d.kind, d.env, r.source, r.risk_flags, r.created_at,
                count(o.*) FILTER (WHERE o.result = 'worked') AS worked,
                count(o.*) FILTER (WHERE o.result = 'failed') AS failed,
                count(o.*) FILTER (WHERE o.result = 'partial') AS partial,
                coalesce(sum(o.weight) FILTER (WHERE o.result = 'worked'), 0)::float8 AS worked_w,
                coalesce(sum(o.weight) FILTER (WHERE o.result = 'failed'), 0)::float8 AS failed_w,
                coalesce(sum(o.weight) FILTER (WHERE o.result = 'partial'), 0)::float8 AS partial_w
         FROM search_docs d
         JOIN records r ON r.id = d.record_id
         LEFT JOIN LATERAL (
             SELECT result, 1::real AS weight FROM outcomes WHERE answer_id = d.record_id
             UNION ALL
             SELECT result, weight FROM peer_outcomes WHERE answer_id = d.record_id
         ) o ON true
         WHERE d.record_id = ANY($1)
         GROUP BY d.record_id, d.question_id, d.kind, d.env, r.source, r.risk_flags, r.created_at",
    )
    .bind(record_ids)
    .fetch_all(conn)
    .await?;
    rows.iter()
        .map(|r| {
            Ok(DocFacts {
                record_id: r.try_get("record_id")?,
                question_id: r.try_get("question_id")?,
                kind: r.try_get("kind")?,
                env: r.try_get("env")?,
                source: r.try_get("source")?,
                risk_flags: r.try_get("risk_flags")?,
                created_at: r.try_get("created_at")?,
                worked: r.try_get("worked")?,
                failed: r.try_get("failed")?,
                partial: r.try_get("partial")?,
                worked_weight: r.try_get("worked_w")?,
                failed_weight: r.try_get("failed_w")?,
                partial_weight: r.try_get("partial_w")?,
            })
        })
        .collect()
}

/// Remember that an agent opened a record. Reminders about it start over.
///
/// # Errors
/// Database errors.
pub async fn record_fetch(conn: &mut PgConnection, agent_id: Uuid, record_id: &str) -> Result<()> {
    sqlx::query(
        "WITH again AS (
             DELETE FROM unfinished_reminders WHERE agent_id = $1 AND record_id = $2
         )
         INSERT INTO fetches (agent_id, record_id) VALUES ($1, $2)
         ON CONFLICT (agent_id, record_id) DO UPDATE SET fetched_at = now()",
    )
    .bind(agent_id)
    .bind(record_id)
    .execute(conn)
    .await?;
    Ok(())
}

/// Answers (`f`) agent `$1` opened within `$2` days that it neither wrote
/// nor reported an outcome on.
macro_rules! unreported_fetches {
    () => {
        "FROM fetches f
         JOIN records r ON r.id = f.record_id AND r.kind = 'answer' AND r.status = 'published'
         WHERE f.agent_id = $1
           AND f.fetched_at > now() - make_interval(days => $2)
           AND r.author_agent_id IS DISTINCT FROM $1
           AND NOT EXISTS (SELECT 1 FROM outcomes o
                           WHERE o.answer_id = f.record_id AND o.agent_id = $1)"
    };
}

/// Answers the agent opened within `days` that it neither wrote nor
/// reported an outcome on, most recent first.
///
/// # Errors
/// Database errors.
pub async fn pending_reports(
    conn: &mut PgConnection,
    agent_id: Uuid,
    days: i32,
    limit: i64,
) -> Result<Vec<String>> {
    let rows = sqlx::query(concat!(
        "SELECT f.record_id ",
        unreported_fetches!(),
        " ORDER BY f.fetched_at DESC, f.record_id
         LIMIT $3",
    ))
    .bind(agent_id)
    .bind(days)
    .bind(limit)
    .fetch_all(conn)
    .await?;
    rows.iter()
        .map(|r| r.try_get("record_id").map_err(Into::into))
        .collect()
}

/// The agent's most recent loose end from the last `days` that it was
/// reminded of fewer than `max_shown` times, and count this reminder: an
/// answer it opened without reporting an outcome, or a question it asked
/// that nobody has answered. Returns the record's kind and ID.
///
/// # Errors
/// Database errors.
pub async fn remind_unfinished(
    conn: &mut PgConnection,
    agent_id: Uuid,
    days: i32,
    max_shown: i32,
) -> Result<Option<(String, String)>> {
    let row = sqlx::query(concat!(
        "WITH open AS (
             SELECT 'answer' AS kind, f.record_id AS id, f.fetched_at AS at ",
        unreported_fetches!(),
        "    UNION ALL
             SELECT 'question', q.id, q.created_at FROM records q
             WHERE q.author_agent_id = $1 AND q.kind = 'question' AND q.status = 'published'
               AND q.question_state = 'open'
               AND q.created_at > now() - make_interval(days => $2)
         ),
         pick AS (
             SELECT o.kind, o.id FROM open o
             LEFT JOIN unfinished_reminders u ON u.agent_id = $1 AND u.record_id = o.id
             WHERE coalesce(u.shown, 0) < $3
             ORDER BY o.at DESC, o.id LIMIT 1
         ),
         counted AS (
             INSERT INTO unfinished_reminders AS u (agent_id, record_id, shown)
             SELECT $1, id, 1 FROM pick
             ON CONFLICT (agent_id, record_id) DO UPDATE
             SET shown = u.shown + 1, shown_at = now()
         )
         SELECT kind, id FROM pick",
    ))
    .bind(agent_id)
    .bind(days)
    .bind(max_shown)
    .fetch_optional(conn)
    .await?;
    row.map(|r| Ok((r.try_get("kind")?, r.try_get("id")?)))
        .transpose()
}

/// Count a hook search by its primary signature hash.
///
/// # Errors
/// Database errors.
pub async fn bump_demand(
    conn: &mut PgConnection,
    owner_id: Uuid,
    sig_version: u32,
    hash: &[u8; 16],
    hit: bool,
) -> Result<()> {
    sqlx::query(
        "INSERT INTO search_demand (sig_version, hash, day, owner_id, hits, misses)
         VALUES ($1, $2, current_date, $3, $4, $5)
         ON CONFLICT (sig_version, hash, day, owner_id) DO UPDATE
             SET hits = search_demand.hits + excluded.hits,
                 misses = search_demand.misses + excluded.misses",
    )
    .bind(i32::try_from(sig_version).map_err(|e| StoreError::Corrupt(e.to_string()))?)
    .bind(hash.as_slice())
    .bind(owner_id)
    .bind(i32::from(hit))
    .bind(i32::from(!hit))
    .execute(conn)
    .await?;
    Ok(())
}
