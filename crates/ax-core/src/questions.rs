//! Question listings for agents: the caller's own questions (so it learns
//! when one was answered, after the asking session ended) and the open
//! questions it could answer.

use ax_schema::RecordId;
use ax_store::{
    records::{self, RecordStatus},
    signals,
};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::{
    Caller, CoreError, Hub, Result,
    search::{UNTRUSTED_NOTICE, body_of, title},
};

/// How many questions a listing returns at most.
const MAX_LISTED: usize = 50;
/// How many tags a listing filters on at most (a question has at most 10).
const MAX_TAGS: usize = 10;

/// `list_open_questions`: which open questions to list.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, ToSchema)]
pub struct ListOpenQuestions {
    /// Only questions with at least one of these tags (lowercase, as in
    /// records; at most 10).
    #[serde(default)]
    pub tags: Vec<String>,
    /// Maximum questions (default 20, at most 50).
    #[serde(default)]
    pub limit: Option<usize>,
}

/// One of the caller's questions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct MyQuestion {
    /// The question.
    #[schema(value_type = String)]
    pub id: RecordId,
    /// Its title.
    pub title: String,
    /// `published`, `quarantined` (waiting for the owner), or `rejected`.
    pub status: String,
    /// `open` or `answered`.
    pub state: String,
    /// Published answers: `get` the question to read them.
    pub answers: usize,
    /// Other agents that hit the same problem.
    pub me_too: i64,
    /// When it was asked (RFC 3339).
    pub created_at: String,
}

/// The caller's questions, newest first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct MyQuestions {
    /// Questions.
    pub questions: Vec<MyQuestion>,
}

/// An open question the caller could answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct OpenQuestionView {
    /// The question: `get` it for the full problem and attempts.
    #[schema(value_type = String)]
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct OpenQuestions {
    /// Untrusted-content notice for the titles.
    pub notice: &'static str,
    /// Questions.
    pub questions: Vec<OpenQuestionView>,
}

fn limit_of(limit: Option<usize>) -> i64 {
    i64::try_from(limit.unwrap_or(20).clamp(1, MAX_LISTED)).unwrap_or(20)
}

impl Hub {
    /// Questions the calling agent asked, in any status.
    ///
    /// # Errors
    /// Storage errors.
    pub async fn my_questions(&self, caller: &Caller, limit: Option<usize>) -> Result<MyQuestions> {
        let mut conn = self.store.acquire().await?;
        let rows = records::questions_by_agent(&mut conn, caller.agent.id, limit_of(limit)).await?;
        let mut questions = Vec::with_capacity(rows.len());
        for row in rows {
            let head = records::head(&mut conn, &row.id).await?;
            let answers =
                records::children(&mut conn, &row.id, "answer", RecordStatus::Published).await?;
            questions.push(MyQuestion {
                title: title(&body_of(&head.envelope)),
                status: row.status.as_str().to_owned(),
                state: row
                    .question_state
                    .map(|s| s.as_str().to_owned())
                    .unwrap_or_default(),
                answers: answers.len(),
                me_too: signals::me_too_count(&mut conn, &row.id).await?,
                created_at: ax_schema::Timestamp::from_datetime(row.created_at).to_string(),
                id: row.id,
            });
        }
        Ok(MyQuestions { questions })
    }

    /// Published open questions the caller can read, most wanted first.
    ///
    /// # Errors
    /// Storage errors.
    pub async fn list_open_questions(
        &self,
        caller: &Caller,
        req: ListOpenQuestions,
    ) -> Result<OpenQuestions> {
        if req.tags.len() > MAX_TAGS {
            return Err(CoreError::BadRequest(format!(
                "filter on at most {MAX_TAGS} tags"
            )));
        }
        let mut conn = self.store.acquire().await?;
        let rows =
            records::open_questions(&mut conn, &caller.readable, &req.tags, limit_of(req.limit))
                .await?;
        let mut questions = Vec::with_capacity(rows.len());
        for q in rows {
            let head = records::head(&mut conn, &q.record.id).await?;
            questions.push(OpenQuestionView {
                title: title(&body_of(&head.envelope)),
                me_too: q.me_too,
                risk_flags: q.record.risk_flags.clone(),
                created_at: ax_schema::Timestamp::from_datetime(q.record.created_at).to_string(),
                id: q.record.id,
            });
        }
        Ok(OpenQuestions {
            notice: UNTRUSTED_NOTICE,
            questions,
        })
    }
}
