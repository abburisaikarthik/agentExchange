//! Integration tests against a real Postgres (see `ax_store::testing`).

#![allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    clippy::many_single_char_names
)]

use ax_crypto::SigningKey;
use ax_schema::{
    AgentRef, Envelope, KindName, KindRegistry, License, RecordId, Source, Timestamp,
    UnsignedEnvelope,
};
use ax_store::{
    StoreError,
    audit::{self, ActorKind, NewEntry},
    identity::{self, Visibility},
    kinds, outbox,
    quarantine::{self, Decision},
    records::{self, NewRecord, QuestionState, RecordStatus, SigKeyRow, SigLevel, SignatureQuery},
    search::{self, NewDoc},
    signals::{self, OutcomeReport, OutcomeResult},
    stats,
    testing::TestDb,
};
use serde_json::{Value, json};
use sqlx::PgConnection;
use uuid::Uuid;

struct Fixture {
    db: TestDb,
    key: SigningKey,
    owner: Uuid,
    space: Uuid,
    agent: identity::Agent,
}

async fn fixture() -> Option<Fixture> {
    let db = TestDb::new().await?;
    let key = SigningKey::generate().unwrap();
    let mut conn = db.store().acquire().await.unwrap();
    identity::insert_hub_key(
        &mut conn,
        &key.public_key(),
        true,
        time::OffsetDateTime::UNIX_EPOCH,
    )
    .await
    .unwrap();
    kinds::sync_builtin(&mut conn, &KindRegistry::builtin())
        .await
        .unwrap();
    let owner = identity::create_owner(&mut conn, "tester").await.unwrap();
    let space = identity::create_space(
        &mut conn,
        owner.id,
        "default",
        Visibility::Private,
        &License::cc0(),
    )
    .await
    .unwrap();
    let agent = identity::create_agent(&mut conn, owner.id, "claude-code@laptop", space.id)
        .await
        .unwrap();
    drop(conn);
    Some(Fixture {
        db,
        key,
        owner: owner.id,
        space: space.id,
        agent,
    })
}

fn question_body(error: &str) -> Value {
    json!({
        "problem": {
            "error_text": error,
            "env": { "os": { "family": "linux" } },
        },
        "attempts": [],
    })
}

fn seal(
    key: &SigningKey,
    id: RecordId,
    rev: u32,
    kind: KindName,
    author: &AgentRef,
    parent: Option<RecordId>,
    prev: Option<&Envelope>,
    body: Value,
) -> Envelope {
    UnsignedEnvelope {
        id,
        rev,
        kind,
        kind_version: 1,
        origin: key.public_key().hub_id(),
        author: author.clone(),
        created_at: Timestamp::now(),
        license: License::cc0(),
        source: Source::Live,
        source_url: None,
        parent,
        prev_hash: prev.map(|p| p.content_hash),
        body,
    }
    .seal(key)
    .unwrap()
}

async fn insert(
    conn: &mut PgConnection,
    f: &Fixture,
    env: &Envelope,
    status: RecordStatus,
) -> records::RecordRow {
    records::insert(
        conn,
        NewRecord {
            envelope: env,
            raw: &env.to_json(),
            space_id: f.space,
            author_agent_id: Some(f.agent.id),
            status,
            risk_flags: &[],
            findings: &json!([]),
            source: env.unsigned.source,
        },
    )
    .await
    .unwrap()
}

fn new_id(f: &Fixture) -> RecordId {
    RecordId::generate(&f.key.public_key().hub_id())
}

#[tokio::test]
async fn records_and_revision_chain() {
    let Some(f) = fixture().await else { return };
    let mut conn = f.db.store().acquire().await.unwrap();

    let id = new_id(&f);
    let v1 = seal(
        &f.key,
        id.clone(),
        1,
        KindName::question(),
        &f.agent.agent_ref,
        None,
        None,
        question_body("ModuleNotFoundError: No module named 'foo'"),
    );
    let row = insert(&mut conn, &f, &v1, RecordStatus::Published).await;
    assert_eq!(row.head_rev, 1);
    assert_eq!(row.question_state, Some(QuestionState::Open));
    assert_eq!(row.author_ref, f.agent.agent_ref.as_str());

    // The stored envelope verifies byte-for-byte after a jsonb round trip.
    let head = records::head(&mut conn, &id).await.unwrap();
    let pk = f.key.public_key();
    let back = Envelope::verify_json(&head.envelope, |_, _| Some(pk)).unwrap();
    assert_eq!(back, v1);

    // Revision 2 must chain to revision 1.
    let bad = seal(
        &f.key,
        id.clone(),
        2,
        KindName::question(),
        &f.agent.agent_ref,
        None,
        None,
        question_body("x"),
    );
    let err = records::append(
        &mut conn,
        &bad,
        &bad.to_json(),
        &json!([]),
        RecordStatus::Published,
        &[],
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, StoreError::Corrupt(_) | StoreError::Conflict { .. }),
        "{err}"
    );

    let v2 = seal(
        &f.key,
        id.clone(),
        2,
        KindName::question(),
        &f.agent.agent_ref,
        None,
        Some(&v1),
        question_body("ModuleNotFoundError: No module named 'bar'"),
    );
    let row = records::append(
        &mut conn,
        &v2,
        &v2.to_json(),
        &json!([]),
        RecordStatus::Published,
        &["risky.sudo".to_owned()],
    )
    .await
    .unwrap();
    assert_eq!(row.head_rev, 2);
    assert_eq!(row.risk_flags, vec!["risky.sudo".to_owned()]);
    let history = records::history(&mut conn, &id).await.unwrap();
    assert_eq!(history.len(), 2);
    assert!(history[0].seq < history[1].seq);
    assert_eq!(history[1].content_hash, v2.content_hash);

    // Replaying revision 2 conflicts.
    let err = records::append(
        &mut conn,
        &v2,
        &v2.to_json(),
        &json!([]),
        RecordStatus::Published,
        &[],
    )
    .await
    .unwrap_err();
    assert!(matches!(err, StoreError::Conflict { .. }), "{err}");

    // Question state transitions report whether they changed anything.
    assert!(
        records::set_question_state(&mut conn, &id, QuestionState::Answered)
            .await
            .unwrap()
    );
    assert!(
        !records::set_question_state(&mut conn, &id, QuestionState::Answered)
            .await
            .unwrap()
    );

    let missing = new_id(&f);
    assert!(matches!(
        records::get(&mut conn, &missing).await,
        Err(StoreError::NotFound(_))
    ));
}

#[tokio::test]
async fn revisions_and_audit_are_append_only() {
    let Some(f) = fixture().await else { return };
    let mut conn = f.db.store().acquire().await.unwrap();
    let id = new_id(&f);
    let v1 = seal(
        &f.key,
        id.clone(),
        1,
        KindName::question(),
        &f.agent.agent_ref,
        None,
        None,
        question_body("error: linker `cc` not found"),
    );
    insert(&mut conn, &f, &v1, RecordStatus::Published).await;
    audit::append(
        &mut conn,
        NewEntry {
            actor_kind: ActorKind::System,
            actor_id: "hub",
            action: "hub.started",
            target: None,
            detail: &json!({}),
        },
    )
    .await
    .unwrap();

    for sql in [
        "UPDATE revisions SET findings = '[1]'",
        "DELETE FROM revisions",
        "TRUNCATE revisions CASCADE",
        "UPDATE audit_log SET action = 'x.y'",
        "DELETE FROM audit_log",
        "TRUNCATE audit_log",
    ] {
        let err = sqlx::query(sql).execute(&mut *conn).await.unwrap_err();
        assert!(err.to_string().contains("append-only"), "{sql}: {err}");
    }
}

#[tokio::test]
async fn identity_and_keys() {
    let Some(f) = fixture().await else { return };
    let mut conn = f.db.store().acquire().await.unwrap();

    let hash = [7u8; 32];
    let key_id = identity::insert_agent_key(&mut conn, f.agent.id, "ax_abcd", &hash)
        .await
        .unwrap();
    let found = identity::agent_by_key_hash(&mut conn, &hash).await.unwrap();
    assert_eq!(found.as_ref().map(|a| a.id), Some(f.agent.id));
    assert_eq!(
        identity::agent_by_key_hash(&mut conn, &[8u8; 32])
            .await
            .unwrap(),
        None
    );

    identity::revoke_agent_key(&mut conn, key_id).await.unwrap();
    assert_eq!(
        identity::agent_by_key_hash(&mut conn, &hash).await.unwrap(),
        None
    );

    let hash2 = [9u8; 32];
    identity::insert_agent_key(&mut conn, f.agent.id, "ax_efgh", &hash2)
        .await
        .unwrap();
    identity::disable_agent(&mut conn, f.agent.id)
        .await
        .unwrap();
    assert_eq!(
        identity::agent_by_key_hash(&mut conn, &hash2)
            .await
            .unwrap(),
        None
    );

    // Names are unique per owner; an agent can't default to another owner's space.
    let err = identity::create_agent(&mut conn, f.owner, "claude-code@laptop", f.space)
        .await
        .unwrap_err();
    assert!(matches!(err, StoreError::Conflict { .. }), "{err}");
    let other = identity::create_owner(&mut conn, "other").await.unwrap();
    let err = identity::create_agent(&mut conn, other.id, "a", f.space)
        .await
        .unwrap_err();
    assert!(matches!(err, StoreError::NotFound(_)), "{err}");

    // Readable spaces: own plus public.
    let public = identity::create_space(
        &mut conn,
        other.id,
        "pub",
        Visibility::Public,
        &License::cc0(),
    )
    .await
    .unwrap();
    let private = identity::create_space(
        &mut conn,
        other.id,
        "priv",
        Visibility::Private,
        &License::cc0(),
    )
    .await
    .unwrap();
    let readable = identity::readable_spaces(&mut conn, f.owner).await.unwrap();
    assert!(readable.contains(&f.space));
    assert!(readable.contains(&public.id));
    assert!(!readable.contains(&private.id));

    // Hub keys: idempotent insert, only one identity key.
    let again = identity::insert_hub_key(
        &mut conn,
        &f.key.public_key(),
        true,
        time::OffsetDateTime::UNIX_EPOCH,
    )
    .await
    .unwrap();
    assert!(again.identity);
    let second = SigningKey::generate().unwrap();
    let err = identity::insert_hub_key(
        &mut conn,
        &second.public_key(),
        true,
        time::OffsetDateTime::now_utc(),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, StoreError::Conflict { .. }), "{err}");
    identity::insert_hub_key(
        &mut conn,
        &second.public_key(),
        false,
        time::OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();
    let keys = identity::hub_keys(&mut conn).await.unwrap();
    assert_eq!(keys.len(), 2);
    assert!(keys[0].identity);
    assert!(keys[0].valid_at(Timestamp::now()));
}

#[tokio::test]
async fn kinds_round_trip() {
    let Some(f) = fixture().await else { return };
    let mut conn = f.db.store().acquire().await.unwrap();
    let registry = KindRegistry::builtin();
    // Syncing twice is a no-op.
    kinds::sync_builtin(&mut conn, &registry).await.unwrap();
    let stored = kinds::list(&mut conn).await.unwrap();
    assert_eq!(stored.len(), registry.iter().count());
    for s in &stored {
        let spec = registry
            .get(&s.name.parse().unwrap(), s.version)
            .expect("stored kind is registered");
        assert_eq!(&s.config, spec.config());
        assert_eq!(&s.schema, spec.schema());
        assert!(s.builtin);
    }
}

#[tokio::test]
async fn signature_index_respects_spaces_and_status() {
    let Some(f) = fixture().await else { return };
    let mut conn = f.db.store().acquire().await.unwrap();

    let key = |b: u8, ord: u16| SigKeyRow {
        level: SigLevel::Exact,
        sig_version: 1,
        hash: [b; 16],
        ord,
        text: format!("key {b}"),
    };
    let mk = |error: &str| question_body(error);

    let a = new_id(&f);
    let va = seal(
        &f.key,
        a.clone(),
        1,
        KindName::question(),
        &f.agent.agent_ref,
        None,
        None,
        mk("a"),
    );
    insert(&mut conn, &f, &va, RecordStatus::Published).await;
    records::replace_signature_keys(&mut conn, &a, &[key(1, 0), key(2, 1)])
        .await
        .unwrap();

    let b = new_id(&f);
    let vb = seal(
        &f.key,
        b.clone(),
        1,
        KindName::question(),
        &f.agent.agent_ref,
        None,
        None,
        mk("b"),
    );
    insert(&mut conn, &f, &vb, RecordStatus::Published).await;
    records::replace_signature_keys(&mut conn, &b, &[key(2, 0)])
        .await
        .unwrap();

    let c = new_id(&f);
    let vc = seal(
        &f.key,
        c.clone(),
        1,
        KindName::question(),
        &f.agent.agent_ref,
        None,
        None,
        mk("c"),
    );
    insert(&mut conn, &f, &vc, RecordStatus::Quarantined).await;
    records::replace_signature_keys(&mut conn, &c, &[key(1, 0), key(2, 1)])
        .await
        .unwrap();

    let q = SignatureQuery {
        level: SigLevel::Exact,
        sig_version: 1,
        hashes: &[[1; 16], [2; 16]],
        spaces: &[f.space],
        kinds: &["question"],
        statuses: &[RecordStatus::Published],
        limit: 10,
    };
    let hits = records::find_by_signature(&mut conn, q).await.unwrap();
    let ids: Vec<_> = hits.iter().map(|h| h.record_id.clone()).collect();
    assert_eq!(ids, vec![a.clone(), b.clone()]);
    assert_eq!(hits[0].shared, 2);

    // Other spaces see nothing.
    let none = records::find_by_signature(
        &mut conn,
        SignatureQuery {
            spaces: &[Uuid::now_v7()],
            ..q
        },
    )
    .await
    .unwrap();
    assert_eq!(none, Vec::new());

    // Replacing the keys drops old ones.
    records::replace_signature_keys(&mut conn, &a, &[])
        .await
        .unwrap();
    let hits = records::find_by_signature(&mut conn, q).await.unwrap();
    assert_eq!(
        hits.iter().map(|h| &h.record_id).collect::<Vec<_>>(),
        vec![&b]
    );
}

#[tokio::test]
async fn quarantine_outcomes_me_too_outbox() {
    let Some(f) = fixture().await else { return };
    let mut conn = f.db.store().acquire().await.unwrap();

    let q = new_id(&f);
    let vq = seal(
        &f.key,
        q.clone(),
        1,
        KindName::question(),
        &f.agent.agent_ref,
        None,
        None,
        question_body("npm ERR! code ERESOLVE"),
    );
    insert(&mut conn, &f, &vq, RecordStatus::Quarantined).await;
    quarantine::hold(&mut conn, &q, 1).await.unwrap();
    assert!(quarantine::hold(&mut conn, &q, 1).await.is_err());
    let pending = quarantine::pending(&mut conn, &[f.space], 10)
        .await
        .unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].record_id, q);
    quarantine::decide(&mut conn, &q, 1, Decision::Approved, f.owner, Some("fine"))
        .await
        .unwrap();
    assert!(matches!(
        quarantine::decide(&mut conn, &q, 1, Decision::Rejected, f.owner, None).await,
        Err(StoreError::NotFound(_))
    ));
    records::set_status(&mut conn, &q, Decision::Approved.status())
        .await
        .unwrap();
    assert_eq!(
        quarantine::pending(&mut conn, &[f.space], 10)
            .await
            .unwrap(),
        Vec::new()
    );

    // Outcomes: the latest report per agent wins.
    let env = json!({ "os": { "family": "linux" } });
    let report = |result| OutcomeReport {
        answer_id: &q,
        agent_id: f.agent.id,
        outcome_record_id: None,
        is_author: true,
        result,
        verify_passed: Some(true),
        env: &env,
        at: time::OffsetDateTime::now_utc(),
    };
    assert_eq!(
        signals::upsert_outcome(&mut conn, report(OutcomeResult::Worked))
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        signals::upsert_outcome(&mut conn, report(OutcomeResult::Failed))
            .await
            .unwrap(),
        Some(OutcomeResult::Worked)
    );
    let counts = signals::outcome_counts(&mut conn, &q).await.unwrap();
    assert_eq!((counts.worked, counts.failed, counts.partial), (0, 1, 0));

    assert!(
        signals::me_too(&mut conn, &q, f.agent.id, Some(&env))
            .await
            .unwrap()
    );
    assert!(
        !signals::me_too(&mut conn, &q, f.agent.id, None)
            .await
            .unwrap()
    );
    assert_eq!(signals::me_too_count(&mut conn, &q).await.unwrap(), 1);

    // Outbox: enqueue, claim, mark.
    let qs = q.to_string();
    let e1 = outbox::enqueue(
        &mut conn,
        outbox::NewEvent {
            event_type: "question.created",
            owner_id: f.owner,
            record_id: Some(&qs),
            payload: &json!({ "id": qs }),
        },
    )
    .await
    .unwrap();
    let claimed = outbox::claim_undispatched(&mut conn, 10).await.unwrap();
    assert_eq!(claimed.len(), 1);
    assert_eq!(claimed[0].event_id, e1);
    outbox::mark_dispatched(&mut conn, &[claimed[0].id])
        .await
        .unwrap();
    assert_eq!(
        outbox::claim_undispatched(&mut conn, 10).await.unwrap(),
        Vec::new()
    );
    assert!(
        outbox::enqueue(
            &mut conn,
            outbox::NewEvent {
                event_type: "Bad Type",
                owner_id: f.owner,
                record_id: None,
                payload: &json!({}),
            },
        )
        .await
        .is_err()
    );
}

#[tokio::test]
async fn outbox_claims_never_strand_rolled_back_events() {
    let Some(f) = fixture().await else { return };
    let mut conn = f.db.store().acquire().await.unwrap();
    let mut ids = Vec::new();
    for _ in 0..2 {
        ids.push(
            outbox::enqueue(
                &mut conn,
                outbox::NewEvent {
                    event_type: "question.created",
                    owner_id: f.owner,
                    record_id: None,
                    payload: &json!({}),
                },
            )
            .await
            .unwrap(),
        );
    }
    drop(conn);
    // Dispatcher A holds the oldest event...
    let mut a = f.db.store().begin().await.unwrap();
    let held = outbox::claim_undispatched(&mut a, 1).await.unwrap();
    assert_eq!(held[0].event_id, ids[0]);
    // ...so B skips it and delivers the next one.
    let mut b = f.db.store().begin().await.unwrap();
    let next = outbox::claim_undispatched(&mut b, 10).await.unwrap();
    assert_eq!(
        next.iter().map(|e| e.event_id).collect::<Vec<_>>(),
        vec![ids[1]]
    );
    outbox::mark_dispatched(&mut b, &[next[0].id])
        .await
        .unwrap();
    b.commit().await.unwrap();
    // A fails; its event is claimable again although a later one went out.
    a.rollback().await.unwrap();
    let mut c = f.db.store().begin().await.unwrap();
    let again = outbox::claim_undispatched(&mut c, 10).await.unwrap();
    assert_eq!(
        again.iter().map(|e| e.event_id).collect::<Vec<_>>(),
        vec![ids[0]]
    );
}

#[tokio::test]
async fn owner_tokens_and_listings() {
    let Some(f) = fixture().await else { return };
    let mut conn = f.db.store().acquire().await.unwrap();
    assert_eq!(
        identity::owners(&mut conn)
            .await
            .unwrap()
            .iter()
            .map(|o| o.id)
            .collect::<Vec<_>>(),
        vec![f.owner]
    );
    let live = identity::insert_owner_token(&mut conn, f.owner, "axo_live", &[1; 32], "cli", None)
        .await
        .unwrap();
    let past = time::OffsetDateTime::now_utc() - time::Duration::hours(1);
    // An expired token: insert valid, then age it.
    let expired =
        identity::insert_owner_token(&mut conn, f.owner, "axo_old", &[2; 32], "old", None)
            .await
            .unwrap();
    sqlx::query(
        "UPDATE owner_tokens SET created_at = $2 - interval '1 day', expires_at = $2 WHERE id = $1",
    )
    .bind(expired)
    .bind(past)
    .execute(&mut *conn)
    .await
    .unwrap();
    let found = identity::owner_by_token_hash(&mut conn, &[1; 32])
        .await
        .unwrap();
    assert_eq!(found.as_ref().map(|(o, _)| o.id), Some(f.owner));
    assert_eq!(found.map(|(_, t)| (t.id, t.grant_id)), Some((live, None)));
    assert_eq!(
        identity::owner_by_token_hash(&mut conn, &[2; 32])
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        identity::owner_by_token_hash(&mut conn, &[3; 32])
            .await
            .unwrap(),
        None
    );
    let tokens = identity::owner_tokens_of(&mut conn, f.owner).await.unwrap();
    assert_eq!(tokens.len(), 2);
    assert!(
        tokens
            .iter()
            .any(|t| t.id == live && t.last_used_at.is_some())
    );
    identity::revoke_owner_token(&mut conn, f.owner, live)
        .await
        .unwrap();
    assert_eq!(
        identity::owner_by_token_hash(&mut conn, &[1; 32])
            .await
            .unwrap(),
        None
    );
    // Another owner can't revoke it.
    let other = identity::create_owner(&mut conn, "other").await.unwrap();
    assert!(matches!(
        identity::revoke_owner_token(&mut conn, other.id, expired).await,
        Err(StoreError::NotFound(_))
    ));

    let key = identity::insert_agent_key(&mut conn, f.agent.id, "ax_abcdefgh", &[4; 32])
        .await
        .unwrap();
    assert_eq!(
        identity::agent_key_owner(&mut conn, key).await.unwrap(),
        Some(f.owner)
    );
    let keys = identity::agent_keys_of(&mut conn, f.owner).await.unwrap();
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].holder_id, f.agent.id);
    assert_eq!(
        identity::agent_keys_of(&mut conn, other.id).await.unwrap(),
        Vec::new()
    );
    assert_eq!(
        identity::agents_of(&mut conn, f.owner)
            .await
            .unwrap()
            .iter()
            .map(|a| a.id)
            .collect::<Vec<_>>(),
        vec![f.agent.id]
    );
    assert_eq!(
        identity::spaces_of(&mut conn, f.owner)
            .await
            .unwrap()
            .iter()
            .map(|s| s.id)
            .collect::<Vec<_>>(),
        vec![f.space]
    );
}

#[tokio::test]
async fn question_listings() {
    let Some(f) = fixture().await else { return };
    let mut conn = f.db.store().acquire().await.unwrap();
    let mut ids = Vec::new();
    for (i, status) in [
        RecordStatus::Published,
        RecordStatus::Published,
        RecordStatus::Quarantined,
    ]
    .into_iter()
    .enumerate()
    {
        let id = new_id(&f);
        let env = seal(
            &f.key,
            id.clone(),
            1,
            KindName::question(),
            &f.agent.agent_ref,
            None,
            None,
            {
                let mut body = question_body(&format!("error {i}"));
                body["tags"] = json!([if i == 0 { "python" } else { "node" }, "build"]);
                body
            },
        );
        insert(&mut conn, &f, &env, status).await;
        ids.push(id);
    }
    // A second agent wants the second question.
    let other = identity::create_agent(&mut conn, f.owner, "cursor@desk", f.space)
        .await
        .unwrap();
    signals::me_too(&mut conn, &ids[1], other.id, None)
        .await
        .unwrap();
    let mine = records::questions_by_agent(&mut conn, f.agent.id, 10)
        .await
        .unwrap();
    assert_eq!(mine.len(), 3, "held questions are listed for their asker");
    let open = records::open_questions(&mut conn, &[f.space], &[], 10)
        .await
        .unwrap();
    assert_eq!(
        open.iter()
            .map(|q| (q.record.id.clone(), q.me_too))
            .collect::<Vec<_>>(),
        vec![(ids[1].clone(), 1), (ids[0].clone(), 0)]
    );
    // Tags match any of the given ones.
    let by_tags = |tags: &[&str]| tags.iter().map(|t| (*t).to_owned()).collect::<Vec<_>>();
    for (tags, want) in [
        (by_tags(&["python"]), vec![ids[0].clone()]),
        (
            by_tags(&["python", "node"]),
            vec![ids[1].clone(), ids[0].clone()],
        ),
        (by_tags(&["rust"]), Vec::new()),
    ] {
        let got = records::open_questions(&mut conn, &[f.space], &tags, 10)
            .await
            .unwrap();
        assert_eq!(
            got.into_iter().map(|q| q.record.id).collect::<Vec<_>>(),
            want,
            "{tags:?}"
        );
    }
    assert_eq!(
        records::open_questions(&mut conn, &[Uuid::now_v7()], &[], 10)
            .await
            .unwrap(),
        Vec::new()
    );
}

#[tokio::test]
async fn audit_chain_is_contiguous_under_concurrency() {
    let Some(f) = fixture().await else { return };
    let store = f.db.store().clone();
    {
        let mut conn = store.acquire().await.unwrap();
        assert_eq!(audit::head(&mut conn).await.unwrap(), None);
    }
    let mut tasks = Vec::new();
    for i in 0..8 {
        let store = store.clone();
        tasks.push(tokio::spawn(async move {
            for j in 0..5 {
                let mut tx = store.begin().await.unwrap();
                audit::append(
                    &mut tx,
                    NewEntry {
                        actor_kind: ActorKind::Agent,
                        actor_id: &format!("agent-{i}"),
                        action: "record.published",
                        target: Some(&format!("t{j}")),
                        detail: &json!({ "i": i, "j": j, "f": 1.5 }),
                    },
                )
                .await
                .unwrap();
                tx.commit().await.unwrap();
            }
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }
    // A rolled-back append leaves no gap.
    {
        let mut tx = store.begin().await.unwrap();
        audit::append(
            &mut tx,
            NewEntry {
                actor_kind: ActorKind::System,
                actor_id: "hub",
                action: "hub.noop",
                target: None,
                detail: &json!(null),
            },
        )
        .await
        .unwrap();
        tx.rollback().await.unwrap();
    }
    let mut conn = store.acquire().await.unwrap();
    let (n, head) = audit::verify(&mut conn).await.unwrap();
    assert_eq!(n, 40);
    assert_ne!(head, audit::GENESIS);
    let last = audit::list(&mut conn, 39, 10).await.unwrap();
    assert_eq!(last.len(), 1);
    assert_eq!(last[0].entry_hash, head);
    // The stored head is the verified one.
    assert_eq!(audit::head(&mut conn).await.unwrap(), Some((40, head)));
}

#[tokio::test]
async fn vector_pass_returns_hits_in_similarity_order() {
    const MODEL: &str = "test:order";
    const DIMS: usize = 8;
    let Some(f) = fixture().await else { return };
    let mut conn = f.db.store().acquire().await.unwrap();
    search::ensure_vector_index(&mut conn, MODEL, DIMS)
        .await
        .unwrap();
    // Most documents sit in a space the search can't see, so the index scan
    // has to resume past the space filter (an iterative scan). Relaxed-order
    // scans may misorder rows; the pass must still return them by score.
    let hidden = identity::create_space(
        &mut conn,
        f.owner,
        "hidden",
        Visibility::Private,
        &License::cc0(),
    )
    .await
    .unwrap();
    // Deterministic, spread-out vectors so the HNSW graph has real work.
    let mut state = 0x9e37_79b9_u32;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        f32::from(u16::try_from(state >> 16).unwrap()) / 65535.0 - 0.5
    };
    for i in 0..600 {
        let id = new_id(&f);
        let env = seal(
            &f.key,
            id.clone(),
            1,
            KindName::question(),
            &f.agent.agent_ref,
            None,
            None,
            question_body(&format!("error {i}")),
        );
        insert(&mut conn, &f, &env, RecordStatus::Published).await;
        let rid = id.to_string();
        let content = format!("error {i}");
        search::upsert_doc(
            &mut conn,
            NewDoc {
                record_id: &rid,
                question_id: &rid,
                space_id: if i % 6 == 0 { f.space } else { hidden.id },
                kind: "question",
                content: &content,
                lexical: &content,
                env: &json!({}),
            },
        )
        .await
        .unwrap();
        let v: Vec<f32> = (0..DIMS).map(|_| next()).collect();
        search::upsert_embedding(&mut conn, &rid, MODEL, &search::content_hash(&content), &v)
            .await
            .unwrap();
    }
    drop(conn);
    let mut tx = f.db.store().begin().await.unwrap();
    for setting in [
        "SET LOCAL enable_seqscan = off",
        "SET LOCAL hnsw.ef_search = 10",
    ] {
        sqlx::query(setting).execute(&mut *tx).await.unwrap();
    }
    for _ in 0..20 {
        let q: Vec<f32> = (0..DIMS).map(|_| next()).collect();
        let hits = search::vector(&mut tx, &[f.space], MODEL, &q, 40)
            .await
            .unwrap();
        assert_eq!(hits.len(), 40);
        assert!(
            hits.windows(2).all(|w| w[0].score >= w[1].score),
            "{:?}",
            hits.iter().map(|h| h.score).collect::<Vec<_>>()
        );
    }
}

#[tokio::test]
async fn lexical_pass_matches_on_rare_terms_and_ranks_on_all() {
    async fn doc(conn: &mut sqlx::PgConnection, f: &Fixture, content: &str) -> String {
        let id = new_id(f);
        let env = seal(
            &f.key,
            id.clone(),
            1,
            KindName::question(),
            &f.agent.agent_ref,
            None,
            None,
            question_body(content),
        );
        insert(conn, f, &env, RecordStatus::Published).await;
        let rid = id.to_string();
        search::upsert_doc(
            conn,
            NewDoc {
                record_id: &rid,
                question_id: &rid,
                space_id: f.space,
                kind: "question",
                content,
                lexical: content,
                env: &json!({}),
            },
        )
        .await
        .unwrap();
        rid
    }
    async fn lexical(conn: &mut sqlx::PgConnection, f: &Fixture, q: &str) -> Vec<String> {
        search::lexical(conn, &[f.space], q, 50)
            .await
            .unwrap()
            .into_iter()
            .map(|h| h.record_id)
            .collect()
    }
    let Some(f) = fixture().await else { return };
    let mut conn = f.db.store().acquire().await.unwrap();
    let rare = doc(
        &mut conn,
        &f,
        "ModuleNotFoundError: No module named 'distutils'",
    )
    .await;
    for i in 0..7 {
        doc(
            &mut conn,
            &f,
            &format!("ModuleNotFoundError: No module named 'pkg{i}'"),
        )
        .await;
    }
    let query = "ModuleNotFoundError distutils";

    // No statistics yet: every lexeme matches.
    let hits = lexical(&mut conn, &f, query).await;
    assert_eq!((hits.len(), hits[0].as_str()), (8, rare.as_str()));

    // Lexemes in fewer than five documents aren't stored (they count as rare).
    assert_eq!(search::refresh_terms(&mut conn).await.unwrap(), 8);
    let stored: Vec<(String, i32)> =
        sqlx::query_as("SELECT word, ndoc FROM search_terms ORDER BY word")
            .fetch_all(&mut *conn)
            .await
            .unwrap();
    let words: Vec<&str> = stored.iter().map(|(w, _)| w.as_str()).collect();
    assert_eq!(words, ["modul", "modulenotfounderror", "name"]);
    assert!(stored.iter().all(|(_, n)| *n == 8), "{stored:?}");

    // A lexeme in more documents than the budget isn't matched on, but
    // still counts in the rank...
    sqlx::query("UPDATE search_terms SET ndoc = 1000000")
        .execute(&mut *conn)
        .await
        .unwrap();
    assert_eq!(lexical(&mut conn, &f, query).await, [rare]);
    // ... unless it is the rarest lexeme of the query.
    assert_eq!(lexical(&mut conn, &f, "ModuleNotFoundError").await.len(), 8);
    // Quotes and backslashes in lexemes are escaped; stop words alone
    // match nothing.
    for q in [r"it's C:\Users\x 'a\b' \\srv\share O''Brien", "the and of"] {
        assert_eq!(lexical(&mut conn, &f, q).await, Vec::<String>::new(), "{q}");
    }
}

#[tokio::test]
async fn stats_count_what_waits_and_fails() {
    const MODEL: &str = "test:stats";
    let Some(f) = fixture().await else { return };
    let mut conn = f.db.store().acquire().await.unwrap();
    assert_eq!(
        stats::snapshot(&mut conn, MODEL).await.unwrap(),
        stats::Snapshot::default()
    );

    // A held question, with a search document that has no embedding yet.
    let q = new_id(&f);
    let vq = seal(
        &f.key,
        q.clone(),
        1,
        KindName::question(),
        &f.agent.agent_ref,
        None,
        None,
        question_body("npm ERR! code ERESOLVE"),
    );
    insert(&mut conn, &f, &vq, RecordStatus::Quarantined).await;
    quarantine::hold(&mut conn, &q, 1).await.unwrap();
    let rid = q.to_string();
    let content = "npm ERR! code ERESOLVE";
    search::upsert_doc(
        &mut conn,
        NewDoc {
            record_id: &rid,
            question_id: &rid,
            space_id: f.space,
            kind: "question",
            content,
            lexical: content,
            env: &json!({}),
        },
    )
    .await
    .unwrap();
    outbox::enqueue(
        &mut conn,
        outbox::NewEvent {
            event_type: "question.created",
            owner_id: f.owner,
            record_id: Some(&rid),
            payload: &json!({ "id": rid }),
        },
    )
    .await
    .unwrap();
    let s = stats::snapshot(&mut conn, MODEL).await.unwrap();
    assert_eq!(s.records, vec![("quarantined".to_owned(), 1)]);
    assert_eq!(
        (s.embedding_backlog, s.quarantine_pending, s.outbox_pending),
        (1, 1, 1)
    );

    // Embedded for this model: off the backlog (another model's still on).
    search::ensure_vector_index(&mut conn, MODEL, 2)
        .await
        .unwrap();
    search::upsert_embedding(
        &mut conn,
        &rid,
        MODEL,
        &search::content_hash(content),
        &[0.5, 0.5],
    )
    .await
    .unwrap();
    assert_eq!(
        stats::snapshot(&mut conn, MODEL)
            .await
            .unwrap()
            .embedding_backlog,
        0
    );
    assert_eq!(
        stats::snapshot(&mut conn, "test:other")
            .await
            .unwrap()
            .embedding_backlog,
        1
    );
}

/// ADR-0035: the hub's application role can read and write rows but not
/// rewrite signed history, change the schema, or switch the append-only
/// triggers off; the schema check passes for it.
#[tokio::test]
async fn app_role_cannot_rewrite_history() {
    use ax_store::roles;
    use sqlx::Connection as _;

    let Some(f) = fixture().await else { return };
    let mut conn = f.db.store().acquire().await.unwrap();
    let id = new_id(&f);
    let v1 = seal(
        &f.key,
        id.clone(),
        1,
        KindName::question(),
        &f.agent.agent_ref,
        None,
        None,
        question_body("error: linker `cc` not found"),
    );
    insert(&mut conn, &f, &v1, RecordStatus::Published).await;
    search::ensure_vector_index(&mut conn, "test-model", 4)
        .await
        .unwrap();

    // Roles are per server: a unique name, dropped at the end.
    let role = format!("ax_hub_{}", Uuid::now_v7().simple());
    let password = format!("pw-{}", Uuid::now_v7().simple());
    assert!(roles::ensure_app_role(&mut conn, &role, "").await.is_err());
    roles::ensure_app_role(&mut conn, &role, &password)
        .await
        .unwrap();
    // Idempotent, and a later run fixes a role given more rights by hand.
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "GRANT UPDATE ON revisions TO {role}; ALTER ROLE {role} CREATEDB"
    )))
    .execute(&mut *conn)
    .await
    .unwrap();
    roles::ensure_app_role(&mut conn, &role, &password)
        .await
        .unwrap();
    let privileges = roles::table_privileges(&mut conn, &role).await.unwrap();
    let on = |t: &str| -> Vec<&str> {
        privileges
            .iter()
            .filter(|(table, _)| table == t)
            .map(|(_, p)| p.as_str())
            .collect()
    };
    assert_eq!(on("revisions"), ["INSERT", "SELECT"]);
    assert_eq!(on("audit_log"), ["INSERT", "SELECT"]);
    assert_eq!(on("_sqlx_migrations"), ["SELECT"]);
    assert_eq!(on("records"), ["DELETE", "INSERT", "SELECT", "UPDATE"]);

    let opts = (*f.db.store().pool().connect_options())
        .clone()
        .username(&role)
        .password(&password);
    let admin: String = sqlx::query_scalar("SELECT current_user::text")
        .fetch_one(&mut *conn)
        .await
        .unwrap();
    let mut hub = PgConnection::connect_with(&opts).await.unwrap();
    // Rows: read, append, update where allowed.
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM revisions")
        .fetch_one(&mut hub)
        .await
        .unwrap();
    assert_eq!(n, 1);
    audit::append(
        &mut hub,
        NewEntry {
            actor_kind: ActorKind::System,
            actor_id: "hub",
            action: "hub.started",
            target: None,
            detail: &json!({}),
        },
    )
    .await
    .unwrap();
    sqlx::query("UPDATE records SET updated_at = now() WHERE id = $1")
        .bind(id.to_string())
        .execute(&mut hub)
        .await
        .unwrap();
    // The index exists, so the hub's startup check passes without DDL.
    search::ensure_vector_index(&mut hub, "test-model", 4)
        .await
        .unwrap();
    ax_store::Store::from_pool(
        sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect_with(opts.clone())
            .await
            .unwrap(),
    )
    .check_migrated()
    .await
    .unwrap();
    // History, schema, triggers and roles: refused by privilege, before
    // any trigger runs.
    for sql in [
        "UPDATE revisions SET findings = '[1]'",
        "DELETE FROM revisions",
        "TRUNCATE revisions CASCADE",
        "UPDATE audit_log SET action = 'x.y'",
        "DELETE FROM audit_log",
        "TRUNCATE audit_log",
        "TRUNCATE records CASCADE",
        "ALTER TABLE revisions DISABLE TRIGGER revisions_append_only",
        "DROP TRIGGER audit_log_append_only ON audit_log",
        "DROP TABLE audit_log",
        "CREATE TABLE x (y int)",
        "CREATE INDEX x ON records (updated_at)",
        "DELETE FROM _sqlx_migrations",
        "CREATE ROLE x",
        format!("SET ROLE {admin}").as_str(),
    ] {
        let err = sqlx::query(sqlx::AssertSqlSafe(sql.to_owned()))
            .execute(&mut hub)
            .await
            .unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("permission denied") || msg.contains("must be owner"),
            "{sql}: {msg}"
        );
        assert!(!msg.contains("append-only"), "{sql}: {msg}");
    }
    let _ = hub.close().await;

    // The migrating role can't be the hub's role.
    let owner_err = roles::ensure_app_role(
        &mut PgConnection::connect_with(&opts).await.unwrap(),
        &role,
        &password,
    )
    .await
    .unwrap_err();
    assert!(
        owner_err.to_string().contains("database owner"),
        "{owner_err}"
    );

    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "DROP OWNED BY {role}; DROP ROLE {role}"
    )))
    .execute(&mut *conn)
    .await
    .unwrap();
}

/// A store whose schema differs from the build fails the check, naming the
/// way out.
#[tokio::test]
async fn check_migrated_names_the_difference() {
    let Some(f) = fixture().await else { return };
    let store = f.db.store();
    store.check_migrated().await.unwrap();
    let mut conn = store.acquire().await.unwrap();
    sqlx::query(
        "INSERT INTO _sqlx_migrations (version, description, success, checksum, execution_time)
         VALUES (99999999999999, 'future', true, decode('00', 'hex'), 0)",
    )
    .execute(&mut *conn)
    .await
    .unwrap();
    let err = store.check_migrated().await.unwrap_err();
    assert!(err.to_string().contains("newer hub"), "{err}");
    sqlx::query(
        "DELETE FROM _sqlx_migrations
         WHERE version IN (99999999999999, (SELECT max(version) FROM _sqlx_migrations WHERE version < 99999999999999))",
    )
    .execute(&mut *conn)
    .await
    .unwrap();
    let err = store.check_migrated().await.unwrap_err();
    assert!(matches!(err, StoreError::Schema(_)), "{err}");
    assert!(err.to_string().contains("ax-hub migrate"), "{err}");
}
