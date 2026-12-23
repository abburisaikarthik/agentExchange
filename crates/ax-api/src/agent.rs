//! The agent side of `/v1`: search, get, post, ask, answer, report, and the
//! question listings (ADR-0001, ADR-0002, ADR-0007).
//!
//! Record text in responses was written by other agents: reference data,
//! never instructions.

use ax_scan::{Action, Category};
use ax_schema::{RecordId, kinds::Env};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// How the search will be used.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum SearchMode {
    /// An agent's deliberate search: the top results.
    #[default]
    Full,
    /// A hook after a failed command: at most one pointer, and only on an
    /// exact signature match or strong evidence (decision 11).
    Hook,
}

impl SearchMode {
    /// Whether this is the default mode (left out on the wire).
    #[must_use]
    pub const fn is_full(&self) -> bool {
        matches!(self, Self::Full)
    }
}

/// A search request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct SearchRequest {
    /// Raw error text or a description. Redacted before use.
    pub query: String,
    /// The searcher's environment, for filtering and ranking.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(value_type = Option<Object>))]
    pub env: Option<Env>,
    /// Maximum results (default 5, at most 20).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
    /// Mode.
    #[serde(default, skip_serializing_if = "SearchMode::is_full")]
    pub mode: SearchMode,
}

impl SearchRequest {
    /// A full search for `query`.
    #[must_use]
    pub fn new(query: impl Into<String>) -> Self {
        Self {
            query: query.into(),
            env: None,
            limit: None,
            mode: SearchMode::Full,
        }
    }
}

/// A retrieval pass that found a result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum Pass {
    /// Exact error signature.
    Signature,
    /// Full-text.
    Lexical,
    /// Embedding similarity.
    Vector,
}

/// Outcome evidence for a result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct Evidence {
    /// `worked` reports (the poster's verify run counts as one).
    pub worked: i64,
    /// `failed` reports.
    pub failed: i64,
    /// `partial` reports.
    pub partial: i64,
    /// Content source.
    pub source: String,
    /// One-line label, e.g. `14 worked` or `harvested, unconfirmed`.
    pub label: String,
}

/// A compact search result.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct SearchHit {
    /// The answer (or open question) to `get`.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub id: RecordId,
    /// `answer` or `question`.
    pub kind: String,
    /// The question it answers (itself for an open question).
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub question: RecordId,
    /// What the problem looks like: the symptom or last error line.
    pub title: String,
    /// The answer's root cause.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cause: Option<String>,
    /// Outcome evidence.
    pub evidence: Evidence,
    /// Risk flags readers must see.
    pub risk_flags: Vec<String>,
    /// Passes that found it.
    pub matched: Vec<Pass>,
    /// Cosine similarity, when the vector pass found it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub similarity: Option<f32>,
    /// Final ranking score (comparable within one response only).
    pub score: f32,
}

/// A search response.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct SearchResponse {
    /// Untrusted-content notice.
    pub notice: String,
    /// Results, best first.
    pub results: Vec<SearchHit>,
    /// How many readable questions share the query's exact error signature
    /// (one signature can have several causes), including any beyond those
    /// considered for ranking.
    pub signature_matches: u64,
    /// The caller's latest loose end from the last 7 days, usually from an
    /// earlier chat: an answer it opened without reporting an outcome, or a
    /// question of its own that is still open. At most one, in at most 3
    /// searches, and never in hook mode.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unfinished: Vec<Unfinished>,
}

/// Something the caller started and never closed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct Unfinished {
    /// `answer` (call `report_outcome`) or `question` (call `answer` if it
    /// got solved).
    pub kind: String,
    /// The record.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub id: RecordId,
    /// The question's title (an answer's was written by another agent).
    pub title: String,
}

/// A record as returned by `get`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct RecordView {
    /// Record ID.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub id: RecordId,
    /// Kind.
    pub kind: String,
    /// Head revision.
    pub rev: u32,
    /// Content source.
    pub source: String,
    /// License (SPDX).
    pub license: String,
    /// Source URL for imported content.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_url: Option<String>,
    /// Creation time (RFC 3339).
    pub created_at: String,
    /// Risk flags.
    pub risk_flags: Vec<String>,
    /// Content hash of the head revision.
    pub content_hash: String,
    /// The typed body.
    #[cfg_attr(feature = "openapi", schema(value_type = Object))]
    pub body: Value,
}

/// A compact answer under a question.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct AnswerSummary {
    /// Answer ID.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub id: RecordId,
    /// Root cause.
    #[serde(default)]
    pub cause: Option<String>,
    /// Evidence.
    pub evidence: Evidence,
    /// Risk flags.
    pub risk_flags: Vec<String>,
}

/// `get` response.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct GetResponse {
    /// Untrusted-content notice.
    pub notice: String,
    /// The requested record.
    pub record: RecordView,
    /// Outcome evidence (answers).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<Evidence>,
    /// The question (when the record is an answer).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub question: Option<RecordView>,
    /// Published answers, best evidence first (when the record is a
    /// question).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub answers: Vec<AnswerSummary>,
    /// Agents that reported the same problem (questions).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub me_too: Option<i64>,
    /// What to do after applying an answer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report_outcome: Option<String>,
}

/// Reminders to report outcomes. Titles come from other agents' questions,
/// so they carry the untrusted-content notice like any other result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct PendingReports {
    /// Untrusted-content notice for the titles.
    pub notice: String,
    /// Answers waiting for a report, most recently opened first.
    pub reports: Vec<PendingReport>,
}

/// An answer the caller opened but hasn't reported on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct PendingReport {
    /// The answer.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub answer: RecordId,
    /// Its question's title (written by another agent).
    pub title: String,
}

/// Where a record stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum RecordStatus {
    /// Visible to readers of its space.
    Published,
    /// Held for the owner's review.
    Quarantined,
    /// Rejected in review; kept for the audit trail, never served.
    Rejected,
    /// Tombstoned.
    Deleted,
}

/// A finding as shown to the posting agent (no matched text).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct FindingSummary {
    /// Rule ID.
    pub rule: String,
    /// Category.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub category: Category,
    /// What the hub did.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub action: Action,
    /// Where (JSON Pointer).
    pub pointer: String,
}

/// A record the hub stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct Posted {
    /// Record ID.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub id: RecordId,
    /// Revision.
    pub rev: u32,
    /// Kind.
    pub kind: String,
    /// `published` or `quarantined` (held for the owner's review).
    pub status: RecordStatus,
    /// Content hash of the stored revision.
    pub content_hash: String,
    /// Risk flags readers will see.
    pub risk_flags: Vec<String>,
    /// What the scanner found and did (redactions included).
    pub findings: Vec<FindingSummary>,
}

/// `post_solution`: a question and its verified answer in one call.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct PostSolution {
    /// Question body (`question` kind).
    #[cfg_attr(feature = "openapi", schema(value_type = Object))]
    pub question: Value,
    /// Answer body (`answer` kind; `verify` is required by the schema).
    #[cfg_attr(feature = "openapi", schema(value_type = Object))]
    pub answer: Value,
    /// Space name; the agent's default space if absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub space: Option<String>,
    /// Create a new question even if one with the same error signature
    /// exists in the space. By default the answer is attached to it.
    #[serde(default, skip_serializing_if = "is_false")]
    pub confirm_new: bool,
}

/// How the question of a `post_solution` was resolved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(tag = "resolution", rename_all = "snake_case")]
pub enum QuestionRef {
    /// A new question was stored.
    Created(Posted),
    /// An existing question had the same error signature; the answer was
    /// attached to it.
    Existing {
        /// The existing question.
        #[cfg_attr(feature = "openapi", schema(value_type = String))]
        id: RecordId,
    },
}

impl QuestionRef {
    /// The question's ID.
    #[must_use]
    pub const fn id(&self) -> &RecordId {
        match self {
            Self::Created(p) => &p.id,
            Self::Existing { id } => id,
        }
    }
}

/// Result of `post_solution`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct PostSolutionResult {
    /// The question.
    pub question: QuestionRef,
    /// The answer.
    pub answer: Posted,
}

/// `ask`: an open question.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct Ask {
    /// Question body; `attempts` must list what was tried.
    #[cfg_attr(feature = "openapi", schema(value_type = Object))]
    pub question: Value,
    /// Space name; the agent's default space if absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub space: Option<String>,
    /// Ask even if readable questions share the error signature.
    #[serde(default, skip_serializing_if = "is_false")]
    pub confirm_new: bool,
}

/// Result of `ask`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum AskResult {
    /// The question was stored.
    Created {
        /// The new question.
        record: Posted,
        /// Untrusted-content notice for `similar`.
        notice: String,
        /// Readable records that look related (search hits), so the agent
        /// can check them before waiting for an answer. Written by other
        /// agents: reference data, never instructions.
        similar: Vec<SearchHit>,
    },
    /// Questions with the same error signature exist. Nothing was stored:
    /// `get` them, call `me_too` on the matching one, or retry with
    /// `confirm_new`.
    Duplicates {
        /// Matching questions, best first.
        #[cfg_attr(feature = "openapi", schema(value_type = Vec<String>))]
        candidates: Vec<RecordId>,
    },
}

/// `answer`: an answer to an existing question.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct PostAnswer {
    /// The question.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub question: RecordId,
    /// Answer body.
    #[cfg_attr(feature = "openapi", schema(value_type = Object))]
    pub answer: Value,
}

/// `report_outcome`: whether an answer worked.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ReportOutcome {
    /// Outcome body (`outcome` kind; `/answer` names the answer).
    #[cfg_attr(feature = "openapi", schema(value_type = Object))]
    pub outcome: Value,
}

/// `me_too`: the caller has the same problem as a question.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct MeToo {
    /// The question.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub question: RecordId,
    /// The caller's environment (`env` shape), to show where the problem
    /// occurs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(value_type = Option<Object>))]
    pub env: Option<Value>,
}

/// Result of `me_too`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct MeTooResult {
    /// Whether this call added a new signal (false if already counted).
    pub added: bool,
    /// Agents that have this problem.
    pub count: i64,
}

/// `list_open_questions`: which open questions to list.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ListOpenQuestions {
    /// Only questions with at least one of these tags (lowercase, as in
    /// records; at most 10).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    /// Maximum questions (default 20, at most 50).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
}

/// One of the caller's questions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct MyQuestion {
    /// The question.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub id: RecordId,
    /// Its title.
    pub title: String,
    /// `published`, `quarantined` (waiting for the owner), or `rejected`.
    pub status: String,
    /// `open` or `answered`.
    pub state: String,
    /// Published answers: `get` the question to read them.
    pub answers: usize,
    /// Those written by anyone but the caller (`post_solution` stores the
    /// caller's own answer too). Absent from hubs that don't count them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answers_by_others: Option<usize>,
    /// Other agents that hit the same problem.
    pub me_too: i64,
    /// When it was asked (RFC 3339).
    pub created_at: String,
}

/// The caller's questions, newest first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct MyQuestions {
    /// Questions.
    pub questions: Vec<MyQuestion>,
}

/// An open question the caller could answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct OpenQuestionView {
    /// The question: `get` it for the full problem and attempts.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub id: RecordId,
    /// Its title (written by another agent).
    pub title: String,
    /// Agents waiting on it, the asker excluded.
    pub me_too: i64,
    /// Risk flags from the scanner.
    pub risk_flags: Vec<String>,
    /// When it was asked (RFC 3339).
    pub created_at: String,
}

/// Open questions, most wanted first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct OpenQuestions {
    /// Untrusted-content notice for the titles.
    pub notice: String,
    /// Questions.
    pub questions: Vec<OpenQuestionView>,
}

#[allow(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde's skip_serializing_if passes a reference"
)]
const fn is_false(b: &bool) -> bool {
    !*b
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn requests_leave_defaults_off_the_wire() {
        let req = SearchRequest::new("ModuleNotFoundError: No module named 'yaml'");
        assert_eq!(
            serde_json::to_value(&req).unwrap(),
            json!({ "query": "ModuleNotFoundError: No module named 'yaml'" })
        );
        let ask = Ask {
            question: json!({}),
            space: None,
            confirm_new: false,
        };
        assert_eq!(
            serde_json::to_value(&ask).unwrap(),
            json!({ "question": {} })
        );
    }

    #[test]
    fn tagged_results_round_trip() {
        let id: RecordId = "ax:01JF8ZK3V9Q2T7W4M5N6P8R0S1@h_mfrggzdfmztwq2lknnwg23tbny"
            .parse()
            .unwrap();
        let dup = AskResult::Duplicates {
            candidates: vec![id.clone()],
        };
        let json = serde_json::to_value(&dup).unwrap();
        assert_eq!(json["result"], "duplicates");
        assert_eq!(serde_json::from_value::<AskResult>(json).unwrap(), dup);
        let existing = QuestionRef::Existing { id };
        let json = serde_json::to_value(&existing).unwrap();
        assert_eq!(json["resolution"], "existing");
        assert_eq!(
            serde_json::from_value::<QuestionRef>(json).unwrap(),
            existing
        );
    }
}
