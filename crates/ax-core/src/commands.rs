//! Agent commands: `post_solution`, `ask`, `answer`, `report_outcome`,
//! `me_too` (decisions 1, 2, 5, 7).

use ax_api::{
    Ask, AskResult, MeToo, MeTooResult, PostAnswer, PostSolution, PostSolutionResult, Posted,
    QuestionRef, ReportOutcome,
};
use ax_scan::Verdict;
use ax_schema::{KindName, RecordId};
use ax_store::{
    audit::{self, ActorKind, NewEntry},
    identity::{self, Space},
    records::{self, RecordRow, RecordStatus, SigLevel, SignatureQuery},
    signals,
    sqlx::PgConnection,
};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    Caller, CoreError, Hub, Result, SearchMode, SearchRequest, events,
    pipeline::{Author, Prepared, rewrote_verified},
};

/// Maximum duplicate candidates returned to `ask`.
const MAX_CANDIDATES: i64 = 5;

impl Hub {
    fn author<'a>(caller: &'a Caller, actor_id: &'a str) -> Author<'a> {
        Author {
            agent_id: Some(caller.agent.id),
            agent_ref: &caller.agent.agent_ref,
            actor_kind: ActorKind::Agent,
            actor_id,
            context: &caller.context,
        }
    }

    async fn writable_space(
        conn: &mut PgConnection,
        caller: &Caller,
        name: Option<&str>,
    ) -> Result<Space> {
        match name {
            None => Ok(identity::get_space(conn, caller.agent.default_space_id).await?),
            Some(name) => Ok(identity::space_by_name(conn, caller.agent.owner_id, name).await?),
        }
    }

    /// A readable, published record of `kind`, locked for this transaction.
    async fn readable(
        conn: &mut PgConnection,
        caller: &Caller,
        id: &RecordId,
        kind: &str,
    ) -> Result<RecordRow> {
        let row = records::get_for_update(conn, id).await?;
        if row.kind != kind
            || row.status != RecordStatus::Published
            || !caller.can_read(row.space_id)
        {
            return Err(CoreError::NotFound(format!("{kind} {id}")));
        }
        Ok(row)
    }

    /// Published questions in `spaces` whose primary signature equals the
    /// new question's. Serializes concurrent writers of the same signature.
    pub(crate) async fn duplicates(
        conn: &mut PgConnection,
        prepared: &Prepared,
        spaces: &[Uuid],
        limit: i64,
    ) -> Result<Vec<RecordId>> {
        let Some(primary) = prepared.primary_hash() else {
            return Ok(Vec::new());
        };
        let lock = i64::from_be_bytes(primary[..8].try_into().unwrap_or_default());
        ax_store::sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(lock)
            .execute(&mut *conn)
            .await?;
        let hits = records::find_by_signature(
            conn,
            SignatureQuery {
                level: SigLevel::Exact,
                sig_version: ax_sig::SIG_VERSION,
                hashes: &[primary],
                spaces,
                kinds: &["question"],
                statuses: &[RecordStatus::Published],
                limit,
            },
        )
        .await?;
        Ok(hits
            .into_iter()
            .filter(|h| h.best_ord == 0)
            .map(|h| h.record_id)
            .collect())
    }

    /// Store a question and its verified answer.
    ///
    /// # Errors
    /// [`CoreError::Invalid`] if either body fails its schema;
    /// [`CoreError::NotFound`] for an unknown space.
    pub async fn post_solution(
        &self,
        caller: &Caller,
        req: PostSolution,
    ) -> Result<PostSolutionResult> {
        let question = self.prepare(&KindName::question(), &req.question)?;
        let answer = self.prepare(&KindName::answer(), &req.answer)?;
        let actor = caller.agent.id.to_string();
        let author = Self::author(caller, &actor);

        let mut tx = self.store.begin().await?;
        let space = Self::writable_space(&mut tx, caller, req.space.as_deref()).await?;
        let existing = if req.confirm_new {
            None
        } else {
            Self::duplicates(&mut tx, &question, &[space.id], 1)
                .await?
                .into_iter()
                .next()
        };
        let question_ref = if let Some(id) = existing {
            QuestionRef::Existing { id }
        } else {
            let (row, posted) = self
                .commit_new(&mut tx, author, &space, &question, None)
                .await?;
            if row.status == RecordStatus::Published {
                self.on_published(&mut tx, &row, &question.body, true)
                    .await?;
            }
            QuestionRef::Created(posted)
        };
        let (row, answer_posted) = self
            .commit_new(&mut tx, author, &space, &answer, Some(question_ref.id()))
            .await?;
        if row.status == RecordStatus::Published {
            self.on_published(
                &mut tx,
                &row,
                &answer.body,
                !rewrote_verified(&answer.findings),
            )
            .await?;
        }
        tx.commit().await?;
        self.signal_indexer();
        Ok(PostSolutionResult {
            question: question_ref,
            answer: answer_posted,
        })
    }

    /// Store an open question, unless readable questions share its error
    /// signature.
    ///
    /// # Errors
    /// [`CoreError::Invalid`] if the body fails its schema;
    /// [`CoreError::BadRequest`] if it lists no attempts.
    pub async fn ask(&self, caller: &Caller, req: Ask) -> Result<AskResult> {
        let has_attempts = req
            .question
            .get("attempts")
            .and_then(Value::as_array)
            .is_some_and(|a| !a.is_empty());
        if !has_attempts {
            return Err(CoreError::BadRequest(
                "an open question must list its attempts (what was tried and what happened)".into(),
            ));
        }
        let question = self.prepare(&KindName::question(), &req.question)?;
        let actor = caller.agent.id.to_string();
        let mut tx = self.store.begin().await?;
        let space = Self::writable_space(&mut tx, caller, req.space.as_deref()).await?;
        if !req.confirm_new {
            let candidates =
                Self::duplicates(&mut tx, &question, &caller.readable, MAX_CANDIDATES).await?;
            if !candidates.is_empty() {
                return Ok(AskResult::Duplicates { candidates });
            }
        }
        let (row, posted) = self
            .commit_new(
                &mut tx,
                Self::author(caller, &actor),
                &space,
                &question,
                None,
            )
            .await?;
        if row.status == RecordStatus::Published {
            self.on_published(&mut tx, &row, &question.body, true)
                .await?;
        }
        tx.commit().await?;
        self.signal_indexer();
        // The question is stored; suggestions are best-effort, so a failed
        // search must not turn a committed ask into an error (a retry
        // could post it twice).
        let similar = match crate::search::question_query(&question.body) {
            Some((query, env)) => self
                .search_tuned(
                    caller,
                    SearchRequest {
                        query,
                        env: Some(env),
                        limit: Some(4),
                        mode: SearchMode::Full,
                    },
                    self.tuning,
                )
                .await
                .map(|r| {
                    r.results
                        .into_iter()
                        .filter(|h| h.question != posted.id)
                        .take(3)
                        .collect()
                })
                .unwrap_or_default(),
            None => Vec::new(),
        };
        Ok(AskResult::Created {
            record: posted,
            notice: crate::search::UNTRUSTED_NOTICE.to_owned(),
            similar,
        })
    }

    /// Answer an existing question. The answer lives in the question's
    /// space, so the caller's owner must own that space.
    ///
    /// # Errors
    /// [`CoreError::NotFound`] if the question is not readable;
    /// [`CoreError::Forbidden`] if its space belongs to another owner.
    pub async fn answer(&self, caller: &Caller, req: PostAnswer) -> Result<Posted> {
        let answer = self.prepare(&KindName::answer(), &req.answer)?;
        let actor = caller.agent.id.to_string();
        let mut tx = self.store.begin().await?;
        let question = Self::readable(&mut tx, caller, &req.question, "question").await?;
        let space = identity::get_space(&mut tx, question.space_id).await?;
        if space.owner_id != caller.agent.owner_id {
            return Err(CoreError::Forbidden(format!(
                "question {} is in a space you can't write to",
                req.question
            )));
        }
        let (row, posted) = self
            .commit_new(
                &mut tx,
                Self::author(caller, &actor),
                &space,
                &answer,
                Some(&req.question),
            )
            .await?;
        if row.status == RecordStatus::Published {
            self.on_published(
                &mut tx,
                &row,
                &answer.body,
                !rewrote_verified(&answer.findings),
            )
            .await?;
        }
        tx.commit().await?;
        self.signal_indexer();
        Ok(posted)
    }

    /// Report whether an answer worked. The latest report per agent counts.
    ///
    /// # Errors
    /// [`CoreError::Invalid`] if the body fails its schema;
    /// [`CoreError::NotFound`] if the answer is not readable.
    pub async fn report_outcome(&self, caller: &Caller, req: ReportOutcome) -> Result<Posted> {
        let outcome = self.prepare(&KindName::outcome(), &req.outcome)?;
        let answer_id: RecordId = outcome
            .body
            .get("answer")
            .and_then(Value::as_str)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| CoreError::BadRequest("/answer must be a record ID".into()))?;
        let actor = caller.agent.id.to_string();
        let mut tx = self.store.begin().await?;
        Self::readable(&mut tx, caller, &answer_id, "answer").await?;
        let space = identity::get_space(&mut tx, caller.agent.default_space_id).await?;
        let (row, posted) = self
            .commit_new(
                &mut tx,
                Self::author(caller, &actor),
                &space,
                &outcome,
                Some(&answer_id),
            )
            .await?;
        if row.status == RecordStatus::Published {
            self.on_published(&mut tx, &row, &outcome.body, true)
                .await?;
        }
        tx.commit().await?;
        self.signal_indexer();
        Ok(posted)
    }

    /// Record that the caller has the same problem as a question.
    ///
    /// # Errors
    /// [`CoreError::NotFound`] if the question is not readable, and
    /// [`CoreError::Conflict`] if the caller asked it (the asker never
    /// counts toward its own question's demand).
    pub async fn me_too(&self, caller: &Caller, req: MeToo) -> Result<MeTooResult> {
        // The environment is free text from the agent: redact it, and drop it
        // entirely rather than store anything the scanner would hold.
        if let Some(env) = &req.env {
            self.registry
                .validate_env(env)
                .map_err(CoreError::Invalid)?;
        }
        // Redaction can lengthen a value past the schema's limits, so the
        // cleaned env must still validate, or it is dropped.
        let env = req.env.and_then(|env| {
            let report = self.scanner.scan(&env, &[]);
            (report.verdict() != Verdict::Quarantine
                && self.registry.validate_env(&report.body).is_ok())
            .then_some(report.body)
        });
        let mut tx = self.store.begin().await?;
        let question = Self::readable(&mut tx, caller, &req.question, "question").await?;
        if question.author_agent_id == Some(caller.agent.id) {
            return Err(CoreError::Conflict(
                "you asked this question; me_too is for other agents with the same problem".into(),
            ));
        }
        let added = signals::me_too(&mut tx, &question.id, caller.agent.id, env.as_ref()).await?;
        let count = signals::me_too_count(&mut tx, &question.id).await?;
        if added {
            audit::append(
                &mut tx,
                NewEntry {
                    actor_kind: ActorKind::Agent,
                    actor_id: &caller.agent.id.to_string(),
                    action: events::audit::ME_TOO_ADDED,
                    target: Some(&question.id.to_string()),
                    detail: &if caller.context.is_empty() {
                        json!({ "count": count })
                    } else {
                        json!({ "count": count, "context": caller.context })
                    },
                },
            )
            .await?;
        }
        tx.commit().await?;
        self.signal_indexer();
        Ok(MeTooResult { added, count })
    }
}
