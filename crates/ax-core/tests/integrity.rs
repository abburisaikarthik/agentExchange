//! The integrity check (ADR-0035) against a real Postgres: a clean hub
//! verifies; edits made around the append-only triggers are found.

use ax_api::{EXPORT_FORMAT, ExportHeader, PublishedKey};
use ax_core::{CreateAgent, Hub, PostSolution, integrity};
use ax_crypto::{SigningKey, token_hash};
use ax_schema::{AgentRef, KindName, License, RecordId, Source, Timestamp, UnsignedEnvelope};
use ax_store::{sqlx, testing::TestDb};
use serde_json::{Value, json};

fn question(error: &str) -> Value {
    json!({
        "problem": { "error_text": error, "env": { "os": { "family": "linux" } } },
        "attempts": []
    })
}

fn answer(cmd: &str) -> Value {
    json!({
        "cause": "distutils was removed from the standard library in Python 3.12.",
        "fix": [ { "op": "run", "cmd": cmd } ],
        "verify": { "cmd": "python -c \"import distutils\"", "expect": { "exit_code": 0 } },
        "verified_env": { "os": { "family": "linux" } }
    })
}

/// A hub with one local solution (two revisions of two records) and one
/// question imported from another hub's export file, whose key this hub
/// doesn't pin.
async fn hub() -> Option<(TestDb, Hub, RecordId)> {
    let db = TestDb::new().await?;
    let mut hub = Hub::new(db.store().clone(), SigningKey::generate().unwrap());
    hub.bootstrap().await.unwrap();
    let (owner, _) = hub.ensure_owner("me").await.unwrap();
    let token = hub.issue_owner_token(owner.id, "test", None).await.unwrap();
    let owner = hub
        .authenticate_owner(&token_hash(&token.secret))
        .await
        .unwrap()
        .unwrap();
    let agent = hub
        .create_agent(
            &owner,
            CreateAgent {
                name: "agent".into(),
                space: None,
            },
        )
        .await
        .unwrap();
    let key = hub.issue_agent_key(&owner, agent.id).await.unwrap();
    let agent = hub
        .authenticate(&token_hash(&key.secret))
        .await
        .unwrap()
        .unwrap();
    let solved = hub
        .post_solution(
            &agent,
            PostSolution {
                question: question("ModuleNotFoundError: No module named 'distutils'"),
                answer: answer("python -m pip install -U setuptools"),
                space: None,
                confirm_new: false,
            },
        )
        .await
        .unwrap();

    let other = SigningKey::generate().unwrap();
    let other_hub = other.public_key().hub_id();
    let id = RecordId::generate(&other_hub);
    let env = UnsignedEnvelope {
        id,
        rev: 1,
        kind: KindName::question(),
        kind_version: 1,
        origin: other_hub.clone(),
        author: AgentRef::generate(),
        created_at: Timestamp::now(),
        license: License::cc0(),
        source: Source::Live,
        source_url: None,
        parent: None,
        prev_hash: None,
        body: question("E: Unable to locate package foo"),
    }
    .seal(&other)
    .unwrap();
    let header = ExportHeader {
        format: EXPORT_FORMAT.into(),
        version: 1,
        hub_id: other_hub.to_string(),
        space: "default".into(),
        exported_at: Timestamp::now().to_string(),
        keys: vec![PublishedKey {
            key_id: other.key_id().to_string(),
            alg: "ed25519".into(),
            public_key: other.public_key().to_string(),
            valid_from: "2026-01-01T00:00:00.000Z".into(),
            valid_to: None,
            revoked: false,
            revoked_at: None,
        }],
    };
    let file = format!(
        "{}\n{}\n",
        serde_json::to_string(&header).unwrap(),
        env.to_json()
    );
    let s = hub
        .import_file(&owner, None, file.as_bytes())
        .await
        .unwrap();
    assert_eq!(s.imported, 1, "{s:?}");
    Some((db, hub, solved.answer.id.clone()))
}

/// Run `sql` as the owner with the append-only triggers off, as someone
/// with the database owner's rights could.
async fn tamper(hub: &Hub, sql: &str) {
    let mut conn = hub.store().acquire().await.unwrap();
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "ALTER TABLE revisions DISABLE TRIGGER USER;
         ALTER TABLE audit_log DISABLE TRIGGER USER;
         {sql};
         ALTER TABLE revisions ENABLE TRIGGER USER;
         ALTER TABLE audit_log ENABLE TRIGGER USER;"
    )))
    .execute(&mut *conn)
    .await
    .unwrap();
}

#[tokio::test]
async fn a_clean_hub_verifies() {
    let Some((_db, hub, _)) = hub().await else {
        return;
    };
    let r = integrity::verify(hub.store()).await.unwrap();
    assert!(r.ok, "{r:?}");
    assert_eq!(
        (r.revisions, r.verified, r.unverifiable, r.failed),
        (3, 2, 1, 0),
        "{r:?}"
    );
    assert!(r.audit_entries > 0 && r.audit_head.is_some(), "{r:?}");
    assert_eq!(r.failures, []);
}

#[tokio::test]
async fn edited_revisions_and_audit_entries_are_found() {
    let Some((_db, hub, answer)) = hub().await else {
        return;
    };
    let answer = answer.to_string();

    // A changed body: the hash no longer matches.
    tamper(
        &hub,
        &format!(
            "UPDATE revisions SET envelope = jsonb_set(envelope, '{{body,cause}}', '\"it was fine\"')
             WHERE record_id = '{answer}'"
        ),
    )
    .await;
    let r = integrity::verify(hub.store()).await.unwrap();
    assert!(!r.ok);
    assert_eq!(r.failed, 1, "{r:?}");
    assert_eq!(r.failures[0].record_id, answer);
    assert!(r.failures[0].reason.contains("content hash"), "{r:?}");

    // A changed column beside an intact envelope, and an added revision
    // whose prev_hash names no predecessor: both found, the second by the
    // chain check too.
    tamper(
        &hub,
        &format!(
            "UPDATE revisions SET envelope = envelope - 'x' WHERE record_id = '{answer}';
             UPDATE revisions SET key_id = 'k_aaaaaaaaaaaaaaaaaaaaaaaaaa'
             WHERE record_id <> '{answer}' AND key_id <> 'k_aaaaaaaaaaaaaaaaaaaaaaaaaa'
               AND envelope->>'origin' = (SELECT envelope->>'origin' FROM revisions WHERE record_id = '{answer}');
             INSERT INTO revisions (record_id, rev, kind, kind_version, envelope, content_hash,
                                    prev_hash, key_id, created_at)
             SELECT record_id, 2, kind, kind_version, envelope, 'sha256:' || repeat('0', 64),
                    'sha256:' || repeat('1', 64), key_id, created_at
             FROM revisions WHERE record_id = '{answer}'"
        ),
    )
    .await;
    let r = integrity::verify(hub.store()).await.unwrap();
    let reasons: Vec<&str> = r.failures.iter().map(|f| f.reason.as_str()).collect();
    assert!(reasons.iter().any(|x| x.contains("key_id column")), "{r:?}");
    assert!(
        reasons.iter().any(|x| x.contains("prev_hash is not")),
        "{r:?}"
    );

    // An edited audit entry breaks the chain.
    assert!(r.audit_error.is_none(), "{r:?}");
    tamper(&hub, "UPDATE audit_log SET action = 'x.y' WHERE seq = 1").await;
    let r = integrity::verify(hub.store()).await.unwrap();
    assert!(!r.ok);
    assert!(r.audit_error.as_deref().unwrap().contains("seq 1"), "{r:?}");
    assert!(r.audit_head.is_none());
}
