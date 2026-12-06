//! Owner operations and question listings against a real Postgres.

#![allow(clippy::too_many_lines)]

use ax_core::{
    Ask, AskResult, CreateAgent, CreateSpace, Hub, ListOpenQuestions, MeToo, OwnerCaller, Review,
};
use ax_crypto::{SigningKey, token_hash};
use ax_store::{audit, testing::TestDb};
use serde_json::{Value, json};

async fn hub() -> Option<(TestDb, Hub)> {
    let db = TestDb::new().await?;
    let mut hub = Hub::new(db.store().clone(), SigningKey::generate().unwrap());
    hub.bootstrap().await.unwrap();
    Some((db, hub))
}

async fn owner_of(hub: &Hub, name: &str) -> OwnerCaller {
    let (owner, _) = hub.ensure_owner(name).await.unwrap();
    let token = hub.issue_owner_token(owner.id, "test", None).await.unwrap();
    hub.authenticate_owner(&token_hash(&token.secret))
        .await
        .unwrap()
        .expect("fresh owner token authenticates")
}

fn question(error: &str) -> Value {
    json!({
        "problem": { "error_text": error, "env": { "os": { "family": "linux" } } },
        "attempts": [ { "tried": "retrying", "result": "same error" } ]
    })
}

#[tokio::test]
async fn owners_mint_and_revoke_agent_keys() {
    let Some((_db, hub)) = hub().await else {
        return;
    };
    let owner = owner_of(&hub, "me").await;
    // First boot made one owner with a private default space; a second
    // call returns the same owner.
    let (again, created) = hub.ensure_owner("again").await.unwrap();
    assert_eq!((again.id, created), (owner.owner.id, false));
    let spaces = hub.spaces(&owner).await.unwrap();
    assert_eq!(
        spaces
            .iter()
            .map(|s| (s.name.as_str(), s.visibility.as_str()))
            .collect::<Vec<_>>(),
        vec![("default", "private")]
    );

    let agent = hub
        .create_agent(
            &owner,
            CreateAgent {
                name: "claude-code@laptop".into(),
                space: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(agent.default_space, "default");
    let dup = hub
        .create_agent(
            &owner,
            CreateAgent {
                name: "claude-code@laptop".into(),
                space: None,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(dup.code(), "conflict");

    let key = hub.issue_agent_key(&owner, agent.id).await.unwrap();
    assert!(key.secret.starts_with("ax_") && key.secret.starts_with(&key.prefix));
    let caller = hub
        .authenticate(&token_hash(&key.secret))
        .await
        .unwrap()
        .expect("agent key authenticates");
    assert_eq!(caller.agent.id, agent.id);
    // The secret is never listed.
    let listed = hub.agents(&owner).await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].keys.len(), 1);
    assert!(!format!("{listed:?}").contains(&key.secret));

    // Another owner can't see or touch these.
    let mut conn = hub.store().acquire().await.unwrap();
    let other = ax_store::identity::create_owner(&mut conn, "other")
        .await
        .unwrap();
    drop(conn);
    let token = hub
        .issue_owner_token(other.id, "other", None)
        .await
        .unwrap();
    let other = hub
        .authenticate_owner(&token_hash(&token.secret))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(hub.agents(&other).await.unwrap(), Vec::new());
    for err in [
        hub.revoke_agent_key(&other, key.id).await.unwrap_err(),
        hub.issue_agent_key(&other, agent.id).await.unwrap_err(),
        hub.disable_agent(&other, agent.id).await.unwrap_err(),
    ] {
        assert_eq!(err.code(), "not_found", "{err:?}");
    }

    hub.revoke_agent_key(&owner, key.id).await.unwrap();
    assert!(
        hub.authenticate(&token_hash(&key.secret))
            .await
            .unwrap()
            .is_none()
    );
    let second = hub.issue_agent_key(&owner, agent.id).await.unwrap();
    hub.disable_agent(&owner, agent.id).await.unwrap();
    assert!(
        hub.authenticate(&token_hash(&second.secret))
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        hub.issue_agent_key(&owner, agent.id)
            .await
            .unwrap_err()
            .code(),
        "conflict"
    );

    // Every owner action is audited.
    let mut conn = hub.store().acquire().await.unwrap();
    let actions: Vec<String> = audit::list(&mut conn, 0, 100)
        .await
        .unwrap()
        .into_iter()
        .map(|e| e.action)
        .collect();
    for a in [
        "owner_token.issued",
        "agent.created",
        "agent_key.issued",
        "agent_key.revoked",
        "agent.disabled",
    ] {
        assert!(
            actions.iter().any(|x| x == a),
            "{a} missing from {actions:?}"
        );
    }
}

#[tokio::test]
async fn owner_tokens_and_spaces() {
    let Some((_db, hub)) = hub().await else {
        return;
    };
    let owner = owner_of(&hub, "me").await;
    assert_eq!(
        hub.issue_owner_token(owner.owner.id, "", None)
            .await
            .unwrap_err()
            .code(),
        "bad_request"
    );
    assert_eq!(
        hub.issue_owner_token(owner.owner.id, "x", Some(time::Duration::seconds(-1)))
            .await
            .unwrap_err()
            .code(),
        "bad_request"
    );
    let short = hub
        .issue_owner_token(owner.owner.id, "short", Some(time::Duration::hours(1)))
        .await
        .unwrap();
    assert!(short.secret.starts_with("axo_"));
    let tokens = hub.owner_tokens(&owner).await.unwrap();
    assert_eq!(tokens.len(), 2);
    assert!(
        tokens
            .iter()
            .any(|t| t.id == short.id && t.expires_at.is_some())
    );
    hub.revoke_owner_token(&owner, short.id).await.unwrap();
    assert!(
        hub.authenticate_owner(&token_hash(&short.secret))
            .await
            .unwrap()
            .is_none()
    );

    for bad in ["", "Has-Caps", "-dash", "x".repeat(41).as_str(), "sp ace"] {
        let err = hub
            .create_space(
                &owner,
                CreateSpace {
                    name: bad.to_owned(),
                    visibility: None,
                },
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), "bad_request", "{bad}");
    }
    let team = hub
        .create_space(
            &owner,
            CreateSpace {
                name: "team-notes".into(),
                visibility: Some("team".into()),
            },
        )
        .await
        .unwrap();
    assert_eq!(team.visibility, "team");
    assert_eq!(
        hub.create_space(
            &owner,
            CreateSpace {
                name: "team-notes".into(),
                visibility: None,
            },
        )
        .await
        .unwrap_err()
        .code(),
        "conflict"
    );
    // With two spaces, a new agent lands in `default` unless it names one.
    let agent = hub
        .create_agent(
            &owner,
            CreateAgent {
                name: "codex@ci".into(),
                space: Some("team-notes".into()),
            },
        )
        .await
        .unwrap();
    assert_eq!(agent.default_space, "team-notes");
    let missing = hub
        .create_agent(
            &owner,
            CreateAgent {
                name: "x".into(),
                space: Some("nope".into()),
            },
        )
        .await
        .unwrap_err();
    assert_eq!(missing.code(), "not_found");
}

#[tokio::test]
async fn question_listings_and_the_review_queue() {
    let Some((_db, hub)) = hub().await else {
        return;
    };
    let owner = owner_of(&hub, "me").await;
    let mut callers = Vec::new();
    for name in ["asker", "helper"] {
        let a = hub
            .create_agent(
                &owner,
                CreateAgent {
                    name: name.into(),
                    space: None,
                },
            )
            .await
            .unwrap();
        let key = hub.issue_agent_key(&owner, a.id).await.unwrap();
        callers.push(
            hub.authenticate(&token_hash(&key.secret))
                .await
                .unwrap()
                .unwrap(),
        );
    }
    let (asker, helper) = (&callers[0], &callers[1]);
    let AskResult::Created { record: open, .. } = hub
        .ask(
            asker,
            Ask {
                question: question("Error: listen EADDRINUSE: address already in use :::3000"),
                space: None,
                confirm_new: true,
            },
        )
        .await
        .unwrap()
    else {
        panic!("expected a new question")
    };
    // A question with a secret in an object key is held for review.
    let token = format!("ghp_{}", "Ab1Cd2Ef3G".repeat(4).get(..36).unwrap());
    let mut held = question("npm ERR! 401 Unauthorized");
    held["problem"]["env"]["packages"] = json!({ format!("npm:{token}"): "1.0" });
    let AskResult::Created { record: held, .. } = hub
        .ask(
            asker,
            Ask {
                question: held,
                space: None,
                confirm_new: true,
            },
        )
        .await
        .unwrap()
    else {
        panic!("expected a new question")
    };
    hub.me_too(
        helper,
        MeToo {
            question: open.id.clone(),
            env: None,
        },
    )
    .await
    .unwrap();

    let mine = hub.my_questions(asker, None).await.unwrap();
    assert_eq!(
        mine.questions
            .iter()
            .map(|q| (q.id.clone(), q.status.as_str(), q.me_too))
            .collect::<Vec<_>>(),
        vec![
            (held.id.clone(), "quarantined", 0),
            (open.id.clone(), "published", 1)
        ]
    );
    assert!(mine.questions[1].title.contains("EADDRINUSE"));
    assert_eq!(
        hub.my_questions(helper, None).await.unwrap().questions,
        Vec::new()
    );

    let listed = hub
        .list_open_questions(helper, ListOpenQuestions::default())
        .await
        .unwrap();
    assert_eq!(listed.notice, ax_core::search::UNTRUSTED_NOTICE);
    assert_eq!(
        listed
            .questions
            .iter()
            .map(|q| q.id.clone())
            .collect::<Vec<_>>(),
        vec![open.id.clone()],
        "held questions are not listed"
    );

    let queue = hub.review_queue(&owner, 10).await.unwrap();
    assert_eq!(queue.len(), 1);
    assert_eq!(queue[0].id, held.id);
    assert_eq!(queue[0].space, "default");
    assert_ne!(queue[0].findings, json!([]));
    hub.review(owner.owner.id, &held.id, Review::Reject, None)
        .await
        .unwrap();
    assert_eq!(hub.review_queue(&owner, 10).await.unwrap().len(), 0);
}
