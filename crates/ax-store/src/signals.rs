//! Outcome reports and me-too signals (ADR-0007, decision 2).

use ax_schema::RecordId;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::{PgConnection, Row};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{Result, StoreError};

/// An outcome result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutcomeResult {
    /// The fix worked.
    Worked,
    /// The fix did not work.
    Failed,
    /// The fix helped but was not enough.
    Partial,
}

impl OutcomeResult {
    /// The database text.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Worked => "worked",
            Self::Failed => "failed",
            Self::Partial => "partial",
        }
    }
}

/// An outcome to record. The latest report per agent per answer wins.
#[derive(Debug, Clone, Copy)]
pub struct OutcomeReport<'a> {
    /// The answer.
    pub answer_id: &'a RecordId,
    /// The reporting agent.
    pub agent_id: Uuid,
    /// The outcome record, or `None` for the author's own verify run.
    pub outcome_record_id: Option<&'a RecordId>,
    /// Whether this is the author's verify run.
    pub is_author: bool,
    /// Result.
    pub result: OutcomeResult,
    /// Whether the answer's verify step passed, if run.
    pub verify_passed: Option<bool>,
    /// Reporter environment.
    pub env: &'a Value,
    /// Report time.
    pub at: OffsetDateTime,
}

/// Outcome tallies for one answer (one vote per agent).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutcomeCounts {
    /// `worked` reports.
    pub worked: i64,
    /// `failed` reports.
    pub failed: i64,
    /// `partial` reports.
    pub partial: i64,
}

/// Insert or replace an agent's outcome for an answer. Returns the previous
/// result, if the agent had reported before.
///
/// # Errors
/// [`StoreError::Conflict`] if the answer, agent, or outcome record is unknown.
pub async fn upsert_outcome(
    conn: &mut PgConnection,
    r: OutcomeReport<'_>,
) -> Result<Option<OutcomeResult>> {
    let prev: Option<String> = sqlx::query_scalar(
        "SELECT result FROM outcomes WHERE answer_id = $1 AND agent_id = $2 FOR UPDATE",
    )
    .bind(r.answer_id.to_string())
    .bind(r.agent_id)
    .fetch_optional(&mut *conn)
    .await?;
    sqlx::query(
        "INSERT INTO outcomes (answer_id, agent_id, outcome_record_id, is_author, result,
                               verify_passed, env, first_reported_at, reported_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $8)
         ON CONFLICT (answer_id, agent_id) DO UPDATE
             SET outcome_record_id = coalesce(excluded.outcome_record_id, outcomes.outcome_record_id),
                 is_author = outcomes.is_author OR excluded.is_author,
                 result = excluded.result,
                 verify_passed = excluded.verify_passed,
                 env = excluded.env,
                 reported_at = excluded.reported_at",
    )
    .bind(r.answer_id.to_string())
    .bind(r.agent_id)
    .bind(r.outcome_record_id.map(ToString::to_string))
    .bind(r.is_author)
    .bind(r.result.as_str())
    .bind(r.verify_passed)
    .bind(r.env)
    .bind(r.at)
    .execute(conn)
    .await?;
    prev.as_deref().map(parse_result).transpose()
}

/// Outcome tallies for an answer.
///
/// # Errors
/// Database errors.
pub async fn outcome_counts(
    conn: &mut PgConnection,
    answer_id: &RecordId,
) -> Result<OutcomeCounts> {
    let row = sqlx::query(
        "SELECT count(*) FILTER (WHERE result = 'worked') AS worked,
                count(*) FILTER (WHERE result = 'failed') AS failed,
                count(*) FILTER (WHERE result = 'partial') AS partial
         FROM (SELECT result FROM outcomes WHERE answer_id = $1
               UNION ALL
               SELECT result FROM peer_outcomes WHERE answer_id = $1) o",
    )
    .bind(answer_id.to_string())
    .fetch_one(conn)
    .await?;
    Ok(OutcomeCounts {
        worked: row.try_get("worked")?,
        failed: row.try_get("failed")?,
        partial: row.try_get("partial")?,
    })
}

/// An outcome report that arrived as a record from another hub.
#[derive(Debug, Clone, Copy)]
pub struct PeerOutcomeReport<'a> {
    /// The answer.
    pub answer_id: &'a RecordId,
    /// The hub the report came from (the outcome record's origin).
    pub origin: &'a str,
    /// The reporting agent there (the envelope's author ref).
    pub reporter: &'a str,
    /// The outcome record.
    pub outcome_record_id: &'a RecordId,
    /// Result.
    pub result: OutcomeResult,
    /// Whether the answer's verify step passed, if run.
    pub verify_passed: Option<bool>,
    /// Weight in ranking (the importing owner's trust in the origin).
    pub weight: f32,
    /// Reporter environment.
    pub env: &'a Value,
    /// Report time (the outcome record's creation time).
    pub at: OffsetDateTime,
}

/// What became of a report from another hub.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerCount {
    /// It counts now; the reporter's previous result, if any.
    Counted(Option<OutcomeResult>),
    /// The reporter has a newer report on the answer; this one is ignored.
    Stale,
}

fn parse_result(p: &str) -> Result<OutcomeResult> {
    match p {
        "worked" => Ok(OutcomeResult::Worked),
        "failed" => Ok(OutcomeResult::Failed),
        "partial" => Ok(OutcomeResult::Partial),
        other => Err(StoreError::Corrupt(format!("outcome result {other}"))),
    }
}

/// Count a report from another hub: one per (origin, reporter, answer),
/// the latest winning.
///
/// # Errors
/// [`StoreError::Conflict`] if the answer or outcome record is unknown.
pub async fn upsert_peer_outcome(
    conn: &mut PgConnection,
    r: PeerOutcomeReport<'_>,
) -> Result<PeerCount> {
    let prev = sqlx::query(
        "SELECT result, reported_at FROM peer_outcomes
         WHERE answer_id = $1 AND origin = $2 AND reporter = $3 FOR UPDATE",
    )
    .bind(r.answer_id.to_string())
    .bind(r.origin)
    .bind(r.reporter)
    .fetch_optional(&mut *conn)
    .await?;
    let previous = match prev {
        Some(row) => {
            let at: OffsetDateTime = row.try_get("reported_at")?;
            if at > r.at {
                return Ok(PeerCount::Stale);
            }
            Some(parse_result(&row.try_get::<String, _>("result")?)?)
        }
        None => None,
    };
    sqlx::query(
        "INSERT INTO peer_outcomes (answer_id, origin, reporter, outcome_record_id, result,
                                    verify_passed, weight, env, reported_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
         ON CONFLICT (answer_id, origin, reporter) DO UPDATE
             SET outcome_record_id = excluded.outcome_record_id,
                 result = excluded.result,
                 verify_passed = excluded.verify_passed,
                 weight = excluded.weight,
                 env = excluded.env,
                 reported_at = excluded.reported_at",
    )
    .bind(r.answer_id.to_string())
    .bind(r.origin)
    .bind(r.reporter)
    .bind(r.outcome_record_id.to_string())
    .bind(r.result.as_str())
    .bind(r.verify_passed)
    .bind(r.weight)
    .bind(r.env)
    .bind(r.at)
    .execute(conn)
    .await?;
    Ok(PeerCount::Counted(previous))
}

/// Give the reports from `origin` that `owner_id` imported a new weight
/// (the owner changed their trust in that peer). Returns how many changed.
///
/// # Errors
/// Database errors.
pub async fn reweight_peer_outcomes(
    conn: &mut PgConnection,
    owner_id: Uuid,
    origin: &str,
    weight: f32,
) -> Result<u64> {
    let done = sqlx::query(
        "UPDATE peer_outcomes po SET weight = $3
         FROM records o JOIN spaces s ON s.id = o.space_id
         WHERE o.id = po.outcome_record_id AND s.owner_id = $1 AND po.origin = $2
           AND po.weight <> $3",
    )
    .bind(owner_id)
    .bind(origin)
    .bind(weight)
    .execute(conn)
    .await?;
    Ok(done.rows_affected())
}

/// Record that an agent has the same problem as a question. Returns `false`
/// if it had already said so.
///
/// # Errors
/// [`StoreError::Conflict`] if the question or agent is unknown.
pub async fn me_too(
    conn: &mut PgConnection,
    question_id: &RecordId,
    agent_id: Uuid,
    env: Option<&Value>,
) -> Result<bool> {
    let done = sqlx::query(
        "INSERT INTO me_toos (question_id, agent_id, env) VALUES ($1, $2, $3)
         ON CONFLICT (question_id, agent_id) DO NOTHING",
    )
    .bind(question_id.to_string())
    .bind(agent_id)
    .bind(env)
    .execute(conn)
    .await?;
    Ok(done.rows_affected() == 1)
}

/// How many agents said "me too" on a question.
///
/// # Errors
/// Database errors.
pub async fn me_too_count(conn: &mut PgConnection, question_id: &RecordId) -> Result<i64> {
    let row = sqlx::query("SELECT count(*) FROM me_toos WHERE question_id = $1")
        .bind(question_id.to_string())
        .fetch_one(conn)
        .await?;
    Ok(row.try_get(0)?)
}
