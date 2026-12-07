//! The shared write pipeline: prepare (validate, scan, signature) and commit
//! (seal, store, index, hold, audit), plus the effects of publishing.

use ax_scan::{Finding, Verdict};
use ax_schema::{
    AgentRef, Envelope, KindName, License, ParentRule, RecordId, Source, Timestamp,
    UnsignedEnvelope, kinds, select_strings,
};
use ax_sig::Level;
use ax_store::sqlx::PgConnection;
use ax_store::{
    audit::{self, ActorKind, NewEntry},
    federation,
    identity::{self, Space},
    outbox::{self, NewEvent},
    quarantine,
    records::{self, NewRecord, QuestionState, RecordRow, RecordStatus, SigKeyRow, SigLevel},
    signals::{self, OutcomeReport, OutcomeResult, PeerCount, PeerOutcomeReport},
};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{CoreError, Hub, Posted, RequestContext, Result, events};

/// A body that passed validation and scanning, ready to seal.
#[derive(Debug, Clone)]
pub(crate) struct Prepared {
    pub kind: KindName,
    pub kind_version: u32,
    /// The body after redaction.
    pub body: Value,
    pub findings: Vec<Finding>,
    pub status: RecordStatus,
    pub risk_flags: Vec<String>,
    pub sig_keys: Vec<SigKeyRow>,
    pub parent_rule: ParentRule,
}

impl Prepared {
    /// Pointers of object keys holding text the scanner would rewrite
    /// (secrets, personal data, hidden Unicode) but can't, because keys
    /// can't be rewritten in place. Such a body is never published, not
    /// even by an owner's review.
    pub fn unrewritable(&self) -> Vec<&str> {
        self.findings
            .iter()
            .filter(|f| f.unrewritable)
            .map(|f| f.pointer.as_str())
            .collect()
    }

    /// The primary exact signature hash, if the body has error text.
    pub fn primary_hash(&self) -> Option<[u8; 16]> {
        self.sig_keys
            .iter()
            .find(|k| k.level == SigLevel::Exact && k.ord == 0)
            .map(|k| k.hash)
    }
}

/// Answer fields the author's own verify run vouches for.
const VERIFIED_FIELDS: [&str; 3] = ["/fix", "/verify", "/verified_env"];

fn in_verified_fields(pointer: &str) -> bool {
    VERIFIED_FIELDS.iter().any(|f| {
        pointer
            .strip_prefix(f)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with(['/', '#']))
    })
}

/// Whether the scanner rewrote anything the author's verify run covered;
/// then that run no longer vouches for the stored text.
pub(crate) fn rewrote_verified(findings: &[Finding]) -> bool {
    findings
        .iter()
        .any(|f| f.rewritten && in_verified_fields(&f.pointer))
}

/// Whether two answer bodies agree on everything the verify run covered.
pub(crate) fn same_verified(a: &Value, b: &Value) -> bool {
    VERIFIED_FIELDS.iter().all(|f| a.pointer(f) == b.pointer(f))
}

/// Where a new record's content came from, as its envelope says.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Provenance<'a> {
    pub source: Source,
    /// `public` records: the page the facts came from.
    pub source_url: Option<&'a str>,
    /// `public` records: the source's license; others take the space's.
    pub license: Option<&'a str>,
}

impl Provenance<'_> {
    pub const fn live() -> Self {
        Self {
            source: Source::Live,
            source_url: None,
            license: None,
        }
    }
}

/// Who a write is attributed to.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Author<'a> {
    pub agent_id: Option<Uuid>,
    pub agent_ref: &'a AgentRef,
    pub actor_kind: ActorKind,
    pub actor_id: &'a str,
    /// Declared request context, kept in the audit entry.
    pub context: &'a RequestContext,
}

pub(crate) fn sig_rows(body: &Value, fields: &[String]) -> Vec<SigKeyRow> {
    let text: Vec<&str> = fields
        .iter()
        .flat_map(|f| select_strings(body, f))
        .map(|(_, s)| s)
        .collect();
    if text.is_empty() {
        return Vec::new();
    }
    let sig = ax_sig::signature(&text.join("\n"));
    let mut exact = 0u16;
    let mut shape = 0u16;
    sig.keys
        .into_iter()
        .map(|k| {
            let (level, ord) = match k.level {
                Level::Exact => (SigLevel::Exact, &mut exact),
                Level::Shape => (SigLevel::Shape, &mut shape),
            };
            let row = SigKeyRow {
                level,
                sig_version: sig.version,
                hash: *k.hash.as_bytes(),
                ord: *ord,
                text: k.text,
            };
            *ord += 1;
            row
        })
        .collect()
}

impl Hub {
    /// Validate and scan a body of the latest version of `kind`.
    pub(crate) fn prepare(&self, kind: &KindName, body: &Value) -> Result<Prepared> {
        let spec = self
            .registry
            .latest(kind)
            .ok_or_else(|| CoreError::BadRequest(format!("unknown kind {kind}")))?;
        spec.validate(body).map_err(CoreError::Invalid)?;
        let config = spec.config();
        let report = self.scanner.scan(body, &config.command_fields);
        // Redaction swaps text for placeholders; the result must still be a
        // valid body, or it can't be stored.
        if let Err(issues) = spec.validate(&report.body) {
            return Err(CoreError::BadRequest(format!(
                "the body is invalid after redacting secrets ({}); remove them and retry",
                issues
                    .iter()
                    .map(|i| i.pointer.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            )));
        }
        let status = if report.verdict() == Verdict::Quarantine {
            RecordStatus::Quarantined
        } else {
            RecordStatus::Published
        };
        let risk_flags = report.risk_flags().into_iter().map(str::to_owned).collect();
        let sig_keys = if config.searchable {
            sig_rows(&report.body, &config.signature_fields)
        } else {
            Vec::new()
        };
        Ok(Prepared {
            kind: kind.clone(),
            kind_version: spec.version(),
            body: report.body,
            findings: report.findings,
            status,
            risk_flags,
            sig_keys,
            parent_rule: config.parent.clone(),
        })
    }

    /// Seal with the hub key, refusing if that key has been revoked or
    /// retired since startup. The key must cover both the revision's
    /// timestamp and the current instant at full precision (`created_at` is
    /// truncated to milliseconds). The key row stays share-locked until the
    /// write commits, so a revocation can't land in between.
    pub(crate) async fn seal_checked(
        &self,
        conn: &mut PgConnection,
        unsigned: UnsignedEnvelope,
    ) -> Result<Envelope> {
        let key_id = self.key.key_id();
        let valid = identity::hub_key_for_signing(conn, &key_id)
            .await?
            .is_some_and(|k| {
                k.valid_at(unsigned.created_at) && k.active_at(time::OffsetDateTime::now_utc())
            });
        if !valid {
            return Err(CoreError::Forbidden(format!(
                "signing key {key_id} is no longer valid; restart the hub with a current key"
            )));
        }
        Ok(unsigned.seal(&self.key)?)
    }

    /// Seal and store a new record. Holds it for review if quarantined;
    /// the caller runs [`Hub::on_published`] if it was published.
    pub(crate) async fn commit_new(
        &self,
        conn: &mut PgConnection,
        author: Author<'_>,
        space: &Space,
        prepared: &Prepared,
        parent: Option<&RecordId>,
    ) -> Result<(RecordRow, Posted)> {
        self.commit_new_from(conn, author, space, prepared, parent, &Provenance::live())
            .await
    }

    /// [`Hub::commit_new`] for content from `provenance`. Anything but live
    /// content is held for the owner's review, whatever the scanner found
    /// (ADR-0028).
    pub(crate) async fn commit_new_from(
        &self,
        conn: &mut PgConnection,
        author: Author<'_>,
        space: &Space,
        prepared: &Prepared,
        parent: Option<&RecordId>,
        provenance: &Provenance<'_>,
    ) -> Result<(RecordRow, Posted)> {
        // A child of a held record is held too, so it can never be public
        // without its parent (or orphaned if the parent is rejected).
        let status = match self.check_parent(conn, prepared, parent, false).await? {
            _ if provenance.source != Source::Live => RecordStatus::Quarantined,
            Some(RecordStatus::Quarantined) => RecordStatus::Quarantined,
            _ => prepared.status,
        };
        let envelope = UnsignedEnvelope {
            id: RecordId::generate(&self.identity),
            rev: 1,
            kind: prepared.kind.clone(),
            kind_version: prepared.kind_version,
            origin: self.identity.clone(),
            author: author.agent_ref.clone(),
            created_at: Timestamp::now(),
            license: provenance
                .license
                .map_or_else(|| space.default_license.clone(), License::new),
            source: provenance.source,
            source_url: provenance.source_url.map(str::to_owned),
            parent: parent.cloned(),
            prev_hash: None,
            body: prepared.body.clone(),
        };
        let envelope = self.seal_checked(conn, envelope).await?;
        let findings = serde_json::to_value(&prepared.findings)
            .map_err(|e| CoreError::Internal(e.to_string()))?;
        let row = records::insert(
            conn,
            NewRecord {
                envelope: &envelope,
                raw: &envelope.to_json(),
                space_id: space.id,
                author_agent_id: author.agent_id,
                status,
                risk_flags: &prepared.risk_flags,
                findings: &findings,
                source: envelope.unsigned.source,
            },
        )
        .await?;
        records::replace_signature_keys(conn, &row.id, &prepared.sig_keys).await?;
        self.after_write(conn, author, space, &row, &prepared.findings)
            .await?;
        let posted = crate::wire::posted(&row, &envelope.content_hash, &prepared.findings);
        Ok((row, posted))
    }

    /// Audit a new revision, and hold it for review if quarantined.
    pub(crate) async fn after_write(
        &self,
        conn: &mut PgConnection,
        author: Author<'_>,
        space: &Space,
        row: &RecordRow,
        findings: &[Finding],
    ) -> Result<()> {
        let id = row.id.to_string();
        let rules: Vec<&str> = findings.iter().map(|f| f.rule.as_str()).collect();
        let mut detail = json!({
            "kind": row.kind,
            "rev": row.head_rev,
            "space": space.id,
            "rules": rules,
        });
        if !author.context.is_empty() {
            detail["context"] = json!(author.context);
        }
        let action = if row.status == RecordStatus::Quarantined {
            quarantine::hold(conn, &row.id, row.head_rev).await?;
            outbox::enqueue(
                conn,
                NewEvent {
                    event_type: events::POST_QUARANTINED,
                    owner_id: space.owner_id,
                    record_id: Some(&id),
                    payload: &json!({
                        "id": id,
                        "rev": row.head_rev,
                        "kind": row.kind,
                        "space": space.id,
                        "rules": rules,
                    }),
                },
            )
            .await?;
            events::audit::RECORD_QUARANTINED
        } else {
            events::audit::RECORD_PUBLISHED
        };
        audit::append(
            conn,
            NewEntry {
                actor_kind: author.actor_kind,
                actor_id: author.actor_id,
                action,
                target: Some(&id),
                detail: &detail,
            },
        )
        .await?;
        Ok(())
    }

    /// Check the parent against the kind's rule. Returns the parent's
    /// status, or `None` for kinds without a parent. A rejected parent is
    /// refused unless `rejected_ok` (imports hold such a child for review
    /// instead: it was written elsewhere, before the rejection).
    pub(crate) async fn check_parent(
        &self,
        conn: &mut PgConnection,
        prepared: &Prepared,
        parent: Option<&RecordId>,
        rejected_ok: bool,
    ) -> Result<Option<RecordStatus>> {
        let required = match &prepared.parent_rule {
            ParentRule::None => {
                return if parent.is_some() {
                    Err(CoreError::BadRequest(format!(
                        "{} records have no parent",
                        prepared.kind
                    )))
                } else {
                    Ok(None)
                };
            }
            ParentRule::Envelope { kind } => kind,
            ParentRule::BodyField { pointer, kind } => {
                let in_body = prepared.body.pointer(pointer).and_then(Value::as_str);
                if in_body != parent.map(ToString::to_string).as_deref() {
                    return Err(CoreError::BadRequest(format!(
                        "{pointer} must name the parent record"
                    )));
                }
                kind
            }
        };
        let parent = parent
            .ok_or_else(|| CoreError::BadRequest(format!("a {required} parent is required")))?;
        let row = records::get(conn, parent).await?;
        if row.kind != required.as_str() {
            return Err(CoreError::BadRequest(format!(
                "parent {parent} is a {}, not a {required}",
                row.kind
            )));
        }
        if row.status == RecordStatus::Rejected && !rejected_ok {
            return Err(CoreError::BadRequest(format!(
                "parent {parent} was rejected"
            )));
        }
        Ok(Some(row.status))
    }

    /// Effects of a record becoming visible: events, question state, and
    /// outcome counting. `body` is the published (redacted) body.
    /// `author_verified` says whether the author's own verify run covers
    /// this body; for answers it is then counted as the first `worked`.
    pub(crate) async fn on_published(
        &self,
        conn: &mut PgConnection,
        row: &RecordRow,
        body: &Value,
        author_verified: bool,
    ) -> Result<()> {
        self.index_record(conn, row, body).await?;
        let id = row.id.to_string();
        match row.kind.as_str() {
            "question" => {
                let owner = space_owner(conn, row.space_id).await?;
                outbox::enqueue(
                    conn,
                    NewEvent {
                        event_type: events::QUESTION_CREATED,
                        owner_id: owner,
                        record_id: Some(&id),
                        payload: &json!({ "id": id, "space": row.space_id, "risk_flags": row.risk_flags }),
                    },
                )
                .await?;
                let answers =
                    records::children(conn, &row.id, "answer", RecordStatus::Published).await?;
                if let Some(first) = answers.first() {
                    self.mark_answered(conn, row, &first.id).await?;
                }
            }
            "answer" => {
                let question_id = row
                    .parent_id
                    .as_ref()
                    .ok_or_else(|| CoreError::Internal(format!("answer {id} has no parent")))?;
                let question = records::get_for_update(conn, question_id).await?;
                let owner = space_owner(conn, question.space_id).await?;
                outbox::enqueue(
                    conn,
                    NewEvent {
                        event_type: events::ANSWER_CREATED,
                        owner_id: owner,
                        record_id: Some(&id),
                        payload: &json!({
                            "id": id,
                            "question": question_id.to_string(),
                            "space": row.space_id,
                            "risk_flags": row.risk_flags,
                        }),
                    },
                )
                .await?;
                // The poster's own verify run is the first `worked`, unless
                // a reviewer changed what was verified. Seeded answers start
                // with no outcomes: a harvested fix was never re-run, and a
                // drill's sandbox is not real use (ADR-0008).
                let live = row.source == Source::Live.as_str();
                if let Some(agent_id) = row.author_agent_id.filter(|_| author_verified && live) {
                    let answer: kinds::Answer = serde_json::from_value(body.clone())
                        .map_err(|e| CoreError::Internal(format!("stored answer: {e}")))?;
                    let env = serde_json::to_value(&answer.verified_env)
                        .map_err(|e| CoreError::Internal(e.to_string()))?;
                    signals::upsert_outcome(
                        conn,
                        OutcomeReport {
                            answer_id: &row.id,
                            agent_id,
                            outcome_record_id: None,
                            is_author: true,
                            result: OutcomeResult::Worked,
                            verify_passed: Some(true),
                            env: &env,
                            at: row.created_at,
                        },
                    )
                    .await?;
                }
                if question.status == RecordStatus::Published {
                    self.mark_answered(conn, &question, &row.id).await?;
                }
            }
            "outcome" => self.count_outcome(conn, row, body).await?,
            _ => {}
        }
        Ok(())
    }

    async fn mark_answered(
        &self,
        conn: &mut PgConnection,
        question: &RecordRow,
        answer: &RecordId,
    ) -> Result<()> {
        if records::set_question_state(conn, &question.id, QuestionState::Answered).await? {
            let owner = space_owner(conn, question.space_id).await?;
            let qid = question.id.to_string();
            outbox::enqueue(
                conn,
                NewEvent {
                    event_type: events::QUESTION_ANSWERED,
                    owner_id: owner,
                    record_id: Some(&qid),
                    payload: &json!({ "id": qid, "answer": answer.to_string() }),
                },
            )
            .await?;
        }
        Ok(())
    }

    async fn count_outcome(
        &self,
        conn: &mut PgConnection,
        row: &RecordRow,
        body: &Value,
    ) -> Result<()> {
        let outcome: kinds::Outcome = serde_json::from_value(body.clone())
            .map_err(|e| CoreError::Internal(format!("stored outcome: {e}")))?;
        let answer = records::get(conn, &outcome.answer).await?;
        let env =
            serde_json::to_value(&outcome.env).map_err(|e| CoreError::Internal(e.to_string()))?;
        let result = match outcome.result {
            kinds::OutcomeResult::Worked => OutcomeResult::Worked,
            kinds::OutcomeResult::Failed => OutcomeResult::Failed,
            kinds::OutcomeResult::Partial => OutcomeResult::Partial,
        };
        let (previous, actor_kind, actor_id) = if let Some(agent_id) = row.author_agent_id {
            let previous = signals::upsert_outcome(
                conn,
                OutcomeReport {
                    answer_id: &answer.id,
                    agent_id,
                    outcome_record_id: Some(&row.id),
                    is_author: answer.author_agent_id == Some(agent_id),
                    result,
                    verify_passed: outcome.verify_passed,
                    env: &env,
                    at: row.created_at,
                },
            )
            .await?;
            (previous, ActorKind::Agent, agent_id.to_string())
        } else {
            // An outcome record from another hub (federation or an export
            // file): one report per agent of that hub, the latest winning,
            // weighted by the importing owner's trust in it (ADR-0028).
            let weight = self.outcome_weight(conn, row).await?;
            let counted = signals::upsert_peer_outcome(
                conn,
                PeerOutcomeReport {
                    answer_id: &answer.id,
                    origin: &row.origin,
                    reporter: &row.author_ref,
                    outcome_record_id: &row.id,
                    result,
                    verify_passed: outcome.verify_passed,
                    weight,
                    env: &env,
                    at: row.created_at,
                },
            )
            .await?;
            match counted {
                PeerCount::Counted(previous) => (previous, ActorKind::Peer, row.origin.clone()),
                PeerCount::Stale => return Ok(()),
            }
        };
        let counts = signals::outcome_counts(conn, &answer.id).await?;
        let owner = space_owner(conn, answer.space_id).await?;
        let answer_id = answer.id.to_string();
        outbox::enqueue(
            conn,
            NewEvent {
                event_type: events::OUTCOME_REPORTED,
                owner_id: owner,
                record_id: Some(&answer_id),
                payload: &json!({
                    "answer": answer_id,
                    "outcome": row.id.to_string(),
                    "result": result,
                    "previous": previous,
                    "counts": counts,
                }),
            },
        )
        .await?;
        audit::append(
            conn,
            NewEntry {
                actor_kind,
                actor_id: &actor_id,
                action: events::audit::OUTCOME_COUNTED,
                target: Some(&answer_id),
                detail: &json!({ "outcome": row.id.to_string(), "result": result, "previous": previous }),
            },
        )
        .await?;
        Ok(())
    }

    /// How much an outcome report imported from another hub counts: the
    /// trust the importing owner gave that hub as a peer, or
    /// [`UNPEERED_OUTCOME_WEIGHT`] for a hub they never peered with (its
    /// records came in an export file).
    async fn outcome_weight(&self, conn: &mut PgConnection, row: &RecordRow) -> Result<f32> {
        if row.origin == self.identity.as_str() {
            return Ok(1.0);
        }
        let owner = space_owner(conn, row.space_id).await?;
        Ok(federation::by_hub(conn, owner, &row.origin)
            .await?
            .map_or(UNPEERED_OUTCOME_WEIGHT, |p| p.trust))
    }
}

/// Weight of an outcome report from a hub the importing owner never
/// peered with.
pub const UNPEERED_OUTCOME_WEIGHT: f32 = 0.5;

pub(crate) async fn space_owner(conn: &mut PgConnection, space: Uuid) -> Result<Uuid> {
    Ok(ax_store::identity::get_space(conn, space).await?.owner_id)
}
