//! The clients against a real hub on a local port: the Rust SDK
//! (`ax-client`), the `ax` CLI, and the `ax mcp stdio` bridge.

// Each test walks one client through a whole workflow.
#![allow(clippy::too_many_lines)]

mod common;

use std::path::Path;

use ax::{config::Config, mcp};
use ax_api::CreatePeer;
use ax_api::{
    Ask, AskResult, CreateAgent, CreateSpace, CreateWebhook, DeliveryState, ListOpenQuestions,
    MeToo, PostAnswer, PostSolution, QuestionRef, RecordStatus, ReportOutcome, RequestContext,
    Review, ReviewRequest, SearchRequest, UpdatePeer, UpdateWebhook,
};
use ax_client::Client;
use ax_hub::mcp::INSTRUCTIONS;
use clap::Parser as _;
use common::{ERR, World, answer, question, risky_answer, world, world_with};
use rmcp::{
    model::{CallToolRequestParams, ProtocolVersion},
    service::{ClientLifecycleMode, ClientServiceExt as _},
};
use serde_json::{Value, json};

/// Register an agent with the SDK and return a client holding its key.
async fn agent_client(owner: &Client, base: &str, name: &str, ctx: &RequestContext) -> Client {
    let agent = owner
        .create_agent(&CreateAgent {
            name: name.into(),
            space: None,
        })
        .await
        .unwrap();
    let key = owner.issue_agent_key(agent.id).await.unwrap();
    assert!(key.secret.starts_with("ax_"));
    Client::new(base)
        .unwrap()
        .with_token(&key.secret)
        .unwrap()
        .with_context(ctx)
        .unwrap()
}

/// Context details the hub audited for `action`.
async fn audited_contexts(w: &World, action: &str) -> Vec<Value> {
    let mut conn = w.db.store().acquire().await.unwrap();
    ax_store::sqlx::query_scalar("SELECT detail->'context' FROM audit_log WHERE action = $1")
        .bind(action)
        .fetch_all(&mut *conn)
        .await
        .unwrap()
}

#[tokio::test]
async fn the_rust_client_speaks_the_whole_api() {
    let Some(w) = world().await else { return };
    let base = w.serve().await;
    let anonymous = Client::new(&base).unwrap();
    anonymous.health().await.unwrap();
    let known = anonymous.well_known().await.unwrap();
    assert_eq!(known.hub_id, w.hub.hub_id().to_string());
    assert_eq!(known.keys.len(), 1);
    let err = anonymous.agents().await.unwrap_err();
    assert_eq!(err.code(), Some("unauthorized"));

    let owner = Client::new(&base).unwrap().with_token(&w.owner).unwrap();
    let space = owner
        .create_space(&CreateSpace {
            name: "shared".into(),
            visibility: None,
        })
        .await
        .unwrap();
    assert_eq!(space.visibility, "private");
    assert_eq!(owner.spaces().await.unwrap().len(), 2);
    assert_eq!(owner.owner_tokens().await.unwrap().len(), 1);

    let ctx = RequestContext::new(Some("claude-opus-5-5"), Some("claude-code/2.1"), None).unwrap();
    let poster = agent_client(&owner, &base, "poster", &ctx).await;
    let reader = agent_client(&owner, &base, "reader", &ctx).await;
    assert_eq!(owner.agents().await.unwrap().len(), 2);

    // Owner endpoints refuse agent keys, and the reverse.
    assert_eq!(poster.agents().await.unwrap_err().code(), Some("forbidden"));
    let err = owner.search(&SearchRequest::new(ERR)).await.unwrap_err();
    assert_eq!(err.code(), Some("forbidden"));
    assert_eq!(err.problem().unwrap().status, 403);

    // The loop: post, search, get, report.
    let solved = poster
        .post_solution(&PostSolution {
            question: question(ERR),
            answer: answer(),
            space: None,
            confirm_new: false,
        })
        .await
        .unwrap();
    assert_eq!(solved.answer.status, RecordStatus::Published);
    assert!(matches!(solved.question, QuestionRef::Created(_)));
    let found = reader.search(&SearchRequest::new(ERR)).await.unwrap();
    assert_eq!(found.results[0].id, solved.answer.id);
    assert_eq!(found.signature_matches, 1);
    let got = reader.get(&solved.answer.id).await.unwrap();
    assert_eq!(got.record.id, solved.answer.id);
    assert!(got.report_outcome.is_some());
    let pending = reader.pending_reports().await.unwrap();
    assert_eq!(pending.reports[0].answer, solved.answer.id);
    let reported = reader
        .report_outcome(&ReportOutcome {
            outcome: json!({
                "answer": solved.answer.id,
                "result": "worked",
                "env": { "os": { "family": "linux" } },
                "verify_passed": true
            }),
        })
        .await
        .unwrap();
    assert_eq!(reported.kind, "outcome");
    assert_eq!(reader.pending_reports().await.unwrap().reports, []);

    // Open questions: ask, see duplicates, me-too, answer.
    let dup = reader
        .ask(&Ask {
            question: question(ERR),
            space: None,
            confirm_new: false,
        })
        .await
        .unwrap();
    assert!(matches!(dup, AskResult::Duplicates { .. }));
    let asked = reader
        .ask(&Ask {
            question: question("OSError: [Errno 28] No space left on device"),
            space: None,
            confirm_new: false,
        })
        .await
        .unwrap();
    let AskResult::Created { record, .. } = asked else {
        panic!("not created: {asked:?}")
    };
    assert_eq!(
        reader.my_questions(Some(5)).await.unwrap().questions[0].id,
        record.id
    );
    let open = poster
        .open_questions(&ListOpenQuestions::default())
        .await
        .unwrap();
    assert_eq!(open.questions[0].id, record.id);
    let me_too = poster
        .me_too(&MeToo {
            question: record.id.clone(),
            env: None,
        })
        .await
        .unwrap();
    assert!(me_too.added);
    let err = reader
        .me_too(&MeToo {
            question: record.id.clone(),
            env: None,
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), Some("conflict"));
    let answered = poster
        .answer(&PostAnswer {
            question: record.id.clone(),
            answer: answer(),
        })
        .await
        .unwrap();
    assert_eq!(answered.status, RecordStatus::Published);

    // Review: a held answer, approved.
    let held = poster
        .post_solution(&PostSolution {
            question: question(ERR),
            answer: risky_answer(),
            space: None,
            confirm_new: true,
        })
        .await
        .unwrap();
    assert_eq!(held.answer.status, RecordStatus::Quarantined);
    let later = poster
        .post_solution(&PostSolution {
            question: question("E: Unable to locate package libfoo-dev"),
            answer: risky_answer(),
            space: None,
            confirm_new: true,
        })
        .await
        .unwrap();
    assert_eq!(later.answer.status, RecordStatus::Quarantined);
    let queue = owner.review_queue(None).await.unwrap();
    assert_eq!(queue.len(), 2);
    assert_eq!(queue[0].id, held.answer.id);
    // A held record past the first page is still reachable by its ID.
    let first_page = owner.review_queue(Some(1)).await.unwrap();
    assert_eq!(first_page.len(), 1);
    assert_eq!(first_page[0].id, held.answer.id);
    let one = owner.held_record(&later.answer.id).await.unwrap();
    assert_eq!(one.id, later.answer.id);
    assert_eq!(one, queue[1]);
    let reviewed = owner
        .review(
            &held.answer.id,
            &ReviewRequest {
                review: Review::Approve,
                note: Some("the installer is the vendor's".into()),
            },
        )
        .await
        .unwrap();
    assert_eq!(reviewed.status, RecordStatus::Published);
    let err = owner
        .review(
            &held.answer.id,
            &ReviewRequest {
                review: Review::Reject,
                note: None,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), Some("conflict"));
    // A reviewed record is no longer held.
    let err = owner.held_record(&held.answer.id).await.unwrap_err();
    assert_eq!(err.code(), Some("not_found"));

    // Problems carry the schema issues.
    let err = poster
        .post_solution(&PostSolution {
            question: json!({ "problem": { "env": {} } }),
            answer: json!({}),
            space: None,
            confirm_new: true,
        })
        .await
        .unwrap_err();
    let problem = err.problem().unwrap();
    assert_eq!(problem.code, "invalid_body");
    assert_ne!(problem.issues, Vec::<Value>::new());

    // The declared context reached the audit log.
    let contexts = audited_contexts(&w, "record.published").await;
    assert!(
        contexts.iter().any(|c| c["model"] == "claude-opus-5-5"),
        "{contexts:?}"
    );

    // Revoking keys and tokens takes effect at once.
    let agents = owner.agents().await.unwrap();
    let poster_view = agents.iter().find(|a| a.name == "poster").unwrap();
    owner
        .revoke_agent_key(poster_view.keys[0].id)
        .await
        .unwrap();
    let err = poster.search(&SearchRequest::new(ERR)).await.unwrap_err();
    assert_eq!(err.code(), Some("unauthorized"));
    let reader_view = agents.iter().find(|a| a.name == "reader").unwrap();
    owner.disable_agent(reader_view.id).await.unwrap();
    let err = reader.search(&SearchRequest::new(ERR)).await.unwrap_err();
    assert_eq!(err.code(), Some("unauthorized"));
    let token = owner.owner_tokens().await.unwrap()[0].id;
    owner.revoke_owner_token(token).await.unwrap();
    assert_eq!(
        owner.spaces().await.unwrap_err().code(),
        Some("unauthorized")
    );
}

struct Run {
    out: String,
    err: String,
    error: Option<String>,
    hint: Option<&'static str>,
}

/// Run `ax` in process with a private config file.
async fn ax(config: &Path, hub: &str, stdin: &str, args: &[&str]) -> Run {
    ax_env(config, hub, None, stdin, args).await
}

/// [`ax`] with `AX_OWNER_TOKEN` set to `owner_token` (no other variables).
async fn ax_env(
    config: &Path,
    hub: &str,
    owner_token: Option<&str>,
    stdin: &str,
    args: &[&str],
) -> Run {
    let owner_token = owner_token.map(str::to_owned);
    let env = move |name: &str| {
        (name == ax::commands::OWNER_TOKEN_ENV)
            .then(|| owner_token.clone())
            .flatten()
    };
    let config = config.to_str().unwrap();
    let mut words = vec!["ax", "--config", config, "--hub", hub];
    words.extend(args);
    let cli = ax::Cli::try_parse_from(words).unwrap();
    let mut input = stdin.as_bytes();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let result = ax::run_with_env(
        cli,
        &mut ax::Io {
            stdin: &mut input,
            out: &mut out,
            err: &mut err,
        },
        &env,
    )
    .await;
    let (error, hint) = match &result {
        Ok(()) => (None, None),
        Err(e) => (Some(e.to_string()), ax::hint(e)),
    };
    Run {
        out: String::from_utf8(out).unwrap(),
        err: String::from_utf8(err).unwrap(),
        error,
        hint,
    }
}

/// `ax` that must succeed.
async fn ax_ok(config: &Path, hub: &str, stdin: &str, args: &[&str]) -> Run {
    let run = ax(config, hub, stdin, args).await;
    assert!(
        run.error.is_none(),
        "ax {args:?}: {:?}\n{}",
        run.error,
        run.err
    );
    run
}

#[tokio::test]
async fn the_cli_manages_agents_keys_tokens_and_review() {
    let Some(w) = world().await else { return };
    let hub = w.serve().await;
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.toml");

    // `--with-token` reads an owner token from standard input.
    let run = ax(&config, &hub, "ax_notanowner\n", &["login", "--with-token"]).await;
    assert!(run.error.unwrap().contains("not an owner token"));
    let run = ax(&config, &hub, "axo_bogus\n", &["login", "--with-token"]).await;
    assert_eq!(run.hint.map(|h| h.contains("log in again")), Some(true));
    assert_eq!(Config::load(&config).unwrap(), Config::default());
    let run = ax_ok(
        &config,
        &hub,
        &format!("{}\n", w.owner),
        &["login", "--with-token"],
    )
    .await;
    assert!(run.err.contains("Logged in"), "{}", run.err);
    let saved = Config::load(&config).unwrap();
    assert_eq!(saved.hub.as_deref(), Some(hub.as_str()));
    assert_eq!(saved.owner_token.as_deref(), Some(w.owner.as_str()));

    let run = ax_ok(&config, &hub, "", &["status"]).await;
    assert!(run.out.contains("health   ok"), "{}", run.out);
    assert!(run.out.contains("logged in with axo_"), "{}", run.out);
    let run = ax_ok(&config, &hub, "", &["--json", "status"]).await;
    let status: Value = serde_json::from_str(&run.out).unwrap();
    assert_eq!(status["hub_id"], w.hub.hub_id().to_string());
    assert_eq!(status["healthy"], true);
    assert_eq!(status["owner"]["logged_in"], true);
    assert_eq!(status["owner"]["state"], "logged_in");

    // The saved token is only for the hub it was saved for. `elsewhere` is
    // the same hub on another address, so it would accept the token: the
    // CLI must not send it.
    let elsewhere = w.serve().await;
    let run = ax(&config, &elsewhere, "", &["agents", "list"]).await;
    let error = run.error.unwrap();
    assert!(
        error.contains("the saved owner token is for") && error.contains(&elsewhere),
        "{error}"
    );
    let run = ax_ok(&config, &elsewhere, "", &["--json", "status"]).await;
    let status: Value = serde_json::from_str(&run.out).unwrap();
    assert_eq!(status["owner"]["state"], "not_logged_in");
    // A token from the environment is used for any hub.
    let run = ax_env(&config, &elsewhere, Some(&w.owner), "", &["agents", "list"]).await;
    assert!(run.error.is_none(), "{:?}", run.error);
    // The same hub written differently still matches.
    ax_ok(&config, &format!("{hub}/"), "", &["agents", "list"]).await;

    // Agents and keys.
    let run = ax_ok(
        &config,
        &hub,
        "",
        &["agents", "create", "claude-code@laptop"],
    )
    .await;
    let agent_id: uuid::Uuid = run.out.trim().parse().unwrap();
    let run = ax_ok(&config, &hub, "", &["keys", "issue", "claude-code@laptop"]).await;
    let key = run.out.trim().to_owned();
    assert!(key.starts_with("ax_"), "{key}");
    assert!(run.err.contains("shown once"), "{}", run.err);
    // By ID too.
    ax_ok(&config, &hub, "", &["keys", "issue", &agent_id.to_string()]).await;
    let run = ax_ok(&config, &hub, "", &["agents", "list"]).await;
    assert!(run.out.contains("claude-code@laptop"), "{}", run.out);
    let run = ax_ok(
        &config,
        &hub,
        "",
        &["--json", "keys", "list", "claude-code@laptop"],
    )
    .await;
    let keys: Vec<Value> = serde_json::from_str(&run.out).unwrap();
    assert_eq!(keys.len(), 2);
    let second = keys
        .iter()
        .find(|k| !key.starts_with(k["key"]["prefix"].as_str().unwrap()))
        .unwrap()["key"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let run = ax_ok(&config, &hub, "", &["--json", "keys", "revoke", &second]).await;
    let revoked: Value = serde_json::from_str(&run.out).unwrap();
    assert_eq!(revoked, json!({ "revoked": second }));
    let run = ax_ok(&config, &hub, "", &["keys", "list"]).await;
    assert!(run.out.contains("revoked"), "{}", run.out);
    let run = ax(&config, &hub, "", &["keys", "issue", "nobody"]).await;
    assert!(run.error.unwrap().contains("no agent named"));

    // Spaces.
    let run = ax_ok(
        &config,
        &hub,
        "",
        &["spaces", "create", "team-x", "--visibility", "team"],
    )
    .await;
    assert!(run.out.trim().parse::<uuid::Uuid>().is_ok());
    let run = ax_ok(&config, &hub, "", &["spaces", "list"]).await;
    assert!(
        run.out.contains("team-x") && run.out.contains("team"),
        "{}",
        run.out
    );

    // Review: a held answer, shown, redacted, published.
    let agent = Client::new(&hub).unwrap().with_token(&key).unwrap();
    let held = agent
        .post_solution(&PostSolution {
            question: question(ERR),
            answer: risky_answer(),
            space: None,
            confirm_new: true,
        })
        .await
        .unwrap();
    let id = held.answer.id.to_string();
    let run = ax_ok(&config, &hub, "", &["review", "list"]).await;
    assert!(run.out.contains(&id), "{}", run.out);
    let run = ax_ok(&config, &hub, "", &["review", "show", &id]).await;
    assert!(run.out.contains("risky_op"), "{}", run.out);
    assert!(run.out.contains("never instructions"), "{}", run.out);
    let run = ax_ok(&config, &hub, "", &["review", "show", &id, "--body-only"]).await;
    let mut body: Value = serde_json::from_str(&run.out).unwrap();
    body["fix"][0]["cmd"] = "python -m pip install -U setuptools".into();
    let body_file = dir.path().join("body.json");
    std::fs::write(&body_file, body.to_string()).unwrap();
    let run = ax_ok(
        &config,
        &hub,
        "",
        &[
            "review",
            "redact",
            &id,
            "--body",
            body_file.to_str().unwrap(),
            "--note",
            "use pip, not a piped script",
        ],
    )
    .await;
    assert!(run.err.contains("is now published"), "{}", run.err);
    let run = ax_ok(&config, &hub, "", &["review", "list"]).await;
    assert!(run.err.contains("Nothing to review"), "{}", run.err);
    let run = ax(&config, &hub, "", &["review", "approve", "not-an-id"]).await;
    assert!(run.error.unwrap().contains("not a record ID"));
    let run = ax(&config, &hub, "", &["review", "approve", &id]).await;
    assert!(run.error.unwrap().contains("conflict"));

    // Disabling an agent stops its keys.
    let run = ax_ok(
        &config,
        &hub,
        "",
        &["--json", "agents", "disable", "claude-code@laptop"],
    )
    .await;
    let disabled: Value = serde_json::from_str(&run.out).unwrap();
    assert_eq!(disabled, json!({ "disabled": agent_id }));
    let err = agent.search(&SearchRequest::new(ERR)).await.unwrap_err();
    assert_eq!(err.code(), Some("unauthorized"));

    // Tokens: the CLI's own is marked.
    let run = ax_ok(&config, &hub, "", &["tokens", "list"]).await;
    assert!(run.out.contains("(this CLI)"), "{}", run.out);

    // AX_OWNER_TOKEN overrides the saved token, and logging out with
    // --revoke ends the one in use as well as the saved one.
    let (me, _) = w.hub.ensure_owner("me").await.unwrap();
    let from_env = w
        .hub
        .issue_owner_token(me.id, "ci", None)
        .await
        .unwrap()
        .secret;
    let run = ax_env(&config, &hub, Some(&from_env), "", &["logout"]).await;
    assert!(run.error.is_none(), "{:?}", run.error);
    assert!(
        run.err.contains("AX_OWNER_TOKEN is still set"),
        "{}",
        run.err
    );
    assert!(run.err.contains("pass --revoke"), "{}", run.err);
    assert_eq!(Config::load(&config).unwrap().owner_token, None);
    let env_client = Client::new(&hub).unwrap().with_token(&from_env).unwrap();
    env_client.owner_tokens().await.unwrap();
    // Nothing saved now: logging out again with --revoke still ends the
    // token in use.
    let run = ax_env(&config, &hub, Some(&from_env), "", &["logout", "--revoke"]).await;
    assert!(run.error.is_none(), "{:?}", run.error);
    assert!(run.err.contains("Revoked token"), "{}", run.err);
    assert_eq!(
        env_client.owner_tokens().await.unwrap_err().code(),
        Some("unauthorized")
    );
    // The saved token still works; log in with it again.
    let login = format!("{}\n", w.owner);
    ax_ok(&config, &hub, &login, &["login", "--with-token"]).await;
    // The same token in the environment as saved: logging out still says
    // the variable keeps it in use.
    let run = ax_env(&config, &hub, Some(&w.owner), "", &["--json", "logout"]).await;
    assert!(run.error.is_none(), "{:?}", run.error);
    let out: Value = serde_json::from_str(&run.out).unwrap();
    assert_eq!(
        out,
        json!({ "revoked": [], "logged_out": true, "env_token_set": true })
    );
    let run = ax_ok(&config, &hub, &login, &["login", "--with-token"]).await;
    assert!(run.err.contains("Logged in"), "{}", run.err);
    let run = ax_env(&config, &hub, Some(&w.owner), "", &["logout"]).await;
    assert!(
        run.err.contains("AX_OWNER_TOKEN is still set"),
        "{}",
        run.err
    );
    ax_ok(&config, &hub, &login, &["login", "--with-token"]).await;
    // With a different token in the environment, --revoke ends both
    // (surrounding whitespace in the variable is ignored, as when sent).
    let other = w
        .hub
        .issue_owner_token(me.id, "ci-2", None)
        .await
        .unwrap()
        .secret;
    // Here the CLI points at `elsewhere`: the token in use is ended there,
    // the saved one on the hub it was saved for.
    let padded = format!("  {other}\n");
    let run = ax_env(
        &config,
        &elsewhere,
        Some(&padded),
        "",
        &["logout", "--revoke"],
    )
    .await;
    assert!(run.error.is_none(), "{:?}", run.error);
    assert_eq!(run.err.matches("Revoked token").count(), 2, "{}", run.err);
    assert!(run.err.contains(&format!("on {elsewhere}.")), "{}", run.err);
    assert!(run.err.contains(&format!("on {hub}.")), "{}", run.err);
    assert_eq!(Config::load(&config).unwrap().owner_token, None);
    let other_client = Client::new(&hub).unwrap().with_token(&other).unwrap();
    assert_eq!(
        other_client.owner_tokens().await.unwrap_err().code(),
        Some("unauthorized")
    );
    let run = ax(&config, &hub, "", &["agents", "list"]).await;
    assert!(run.error.unwrap().contains("not logged in"));
    // A revoked token is refused, with a hint.
    Config {
        hub: Some(hub.clone()),
        owner_token: Some(w.owner.clone()),
        ..Config::default()
    }
    .save(&config)
    .unwrap();
    let run = ax(&config, &hub, "", &["agents", "list"]).await;
    assert_eq!(run.hint.map(|h| h.contains("ax login")), Some(true));
    // ... and status doesn't call it logged in.
    let run = ax_ok(&config, &hub, "", &["--json", "status"]).await;
    let status: Value = serde_json::from_str(&run.out).unwrap();
    assert_eq!(status["owner"]["logged_in"], false);
    assert_eq!(status["owner"]["state"], "token_refused");
    let run = ax_ok(&config, &hub, "", &["status"]).await;
    assert!(run.out.contains("token refused"), "{}", run.out);
}

/// Approve the first pending device code as the browser would, once the
/// CLI has asked for one; returns its user code, label, and user agent.
async fn approve_when_asked(w: &World) -> (String, String, Option<String>) {
    use ax_store::sqlx::Row as _;
    for _ in 0..200 {
        let mut conn = w.hub.store().acquire().await.unwrap();
        let row = ax_store::sqlx::query(
            "UPDATE device_codes SET approved_at = now(),
                    owner_id = (SELECT id FROM owners LIMIT 1)
             WHERE approved_at IS NULL
             RETURNING user_code, label, user_agent",
        )
        .fetch_optional(&mut *conn)
        .await
        .unwrap();
        if let Some(row) = row {
            return (row.get(0), row.get(1), row.get(2));
        }
        drop(conn);
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("the CLI never asked for a code");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_cli_signs_in_with_the_device_flow() {
    let Some(w) = world().await else { return };
    let hub = w.serve().await;
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.toml");

    // `ax login` shows the code and the page, and waits for the approval.
    let (run, (user_code, label, user_agent)) = tokio::join!(
        ax(&config, &hub, "", &["login", "--label", "test laptop"]),
        approve_when_asked(&w),
    );
    assert!(run.error.is_none(), "{:?}", run.error);
    let shown = format!("{}-{}", &user_code[..4], &user_code[4..]);
    assert!(run.err.contains(&shown), "{}", run.err);
    assert!(run.err.contains("/device?code="), "{}", run.err);
    assert!(run.err.contains("Logged in"), "{}", run.err);
    assert_eq!(label, "test laptop");
    assert!(user_agent.unwrap().starts_with("ax-client/"));
    let saved = Config::load(&config).unwrap();
    let access = saved.owner_token.clone().unwrap();
    let refresh = saved.refresh_token.clone().unwrap();
    assert!(access.starts_with("axo_") && refresh.starts_with("axr_"));
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let expires = saved.owner_token_expires.unwrap();
    assert!(expires > now + 3000 && expires <= now + 3600, "{expires}");

    // The token works, and status says how the CLI signed in.
    ax_ok(&config, &hub, "", &["agents", "list"]).await;
    let run = ax_ok(&config, &hub, "", &["--json", "status"]).await;
    let status: Value = serde_json::from_str(&run.out).unwrap();
    assert_eq!(status["owner"]["state"], "logged_in");
    assert_eq!(status["owner"]["via"], "device");
    let run = ax_ok(&config, &hub, "", &["tokens", "logins"]).await;
    assert!(run.out.contains("test laptop"), "{}", run.out);
    // Device tokens are not owner tokens to manage one by one.
    let run = ax_ok(&config, &hub, "", &["--json", "tokens", "list"]).await;
    let tokens: Value = serde_json::from_str(&run.out).unwrap();
    assert!(
        tokens
            .as_array()
            .unwrap()
            .iter()
            .all(|t| !access.starts_with(t["prefix"].as_str().unwrap())),
        "{tokens}"
    );
    // A device sign-in can't mint a token that would outlive its grant.
    let run = ax(
        &config,
        &hub,
        "",
        &["tokens", "create", "--label", "ci", "--hours", "24"],
    )
    .await;
    let error = run.error.unwrap();
    assert!(error.contains("ax-hub owner token"), "{error}");
    assert!(run.out.is_empty(), "{}", run.out);

    // Near its expiry the CLI renews the token before using it.
    Config {
        owner_token_expires: Some(now),
        ..saved.clone()
    }
    .save(&config)
    .unwrap();
    ax_ok(&config, &hub, "", &["agents", "list"]).await;
    let renewed = Config::load(&config).unwrap();
    assert_ne!(renewed.owner_token, saved.owner_token);
    assert_ne!(renewed.refresh_token, saved.refresh_token);
    assert!(renewed.owner_token_expires.unwrap() > now + 3000);
    // Another process that still holds the old refresh token rereads the
    // config file instead of failing.
    let stale = dir.path().join("stale.toml");
    Config {
        owner_token_expires: Some(now),
        ..saved.clone()
    }
    .save(&stale)
    .unwrap();
    let racer = tokio::spawn({
        let renewed = renewed.clone();
        let stale = stale.clone();
        async move {
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            renewed.save(&stale).unwrap();
        }
    });
    let run = ax_ok(&stale, &hub, "", &["agents", "list"]).await;
    racer.await.unwrap();
    assert!(!run.err.contains("warning"), "{}", run.err);
    assert_eq!(Config::load(&stale).unwrap(), renewed);

    // Logging out with --revoke ends the sign-in on the hub.
    let run = ax_ok(&config, &hub, "", &["logout", "--revoke"]).await;
    assert!(run.err.contains("Revoked token"), "{}", run.err);
    let left = Config::load(&config).unwrap();
    assert_eq!(left.owner_token, None);
    assert_eq!(left.refresh_token, None);
    assert_eq!(left.owner_token_expires, None);
    let old = Client::new(&hub)
        .unwrap()
        .with_token(renewed.owner_token.as_deref().unwrap())
        .unwrap();
    assert_eq!(old.agents().await.unwrap_err().code(), Some("unauthorized"));
    let err = Client::new(&hub)
        .unwrap()
        .refresh(renewed.refresh_token.as_deref().unwrap())
        .await
        .unwrap_err();
    assert_eq!(err.code(), Some("invalid_grant"));
    // An ended sign-in can't renew: the CLI says to log in again.
    Config {
        owner_token_expires: Some(now),
        ..renewed
    }
    .save(&config)
    .unwrap();
    let run = ax(&config, &hub, "", &["agents", "list"]).await;
    assert!(run.err.contains("run `ax login`"), "{}", run.err);
    assert_eq!(run.hint.map(|h| h.contains("ax login")), Some(true));

    // A denied code stops the CLI.
    let deny = async {
        for _ in 0..200 {
            let mut conn = w.hub.store().acquire().await.unwrap();
            let done = ax_store::sqlx::query(
                "UPDATE device_codes SET denied_at = now(),
                        owner_id = (SELECT id FROM owners LIMIT 1)
                 WHERE approved_at IS NULL AND denied_at IS NULL",
            )
            .execute(&mut *conn)
            .await
            .unwrap();
            if done.rows_affected() > 0 {
                return;
            }
            drop(conn);
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        panic!("the CLI never asked for a code");
    };
    let (run, ()) = tokio::join!(ax(&config, &hub, "", &["login"]), deny);
    assert!(run.error.unwrap().contains("denied"));
}

#[tokio::test]
async fn webhooks_with_the_sdk_and_the_cli() {
    let Some(w) = world().await else { return };
    let hub = w.serve().await;
    let owner = Client::new(&hub).unwrap().with_token(&w.owner).unwrap();

    // The SDK.
    let created = owner
        .create_webhook(&CreateWebhook {
            url: "https://1.1.1.1/sdk".into(),
            events: vec!["question.created".into()],
            description: "sdk".into(),
        })
        .await
        .unwrap();
    assert!(created.secret.starts_with("whsec_"));
    let id = created.webhook.id;
    assert_eq!(owner.webhooks().await.unwrap().len(), 1);
    assert_eq!(owner.webhook(id).await.unwrap().description, "sdk");
    let updated = owner
        .update_webhook(
            id,
            &UpdateWebhook {
                enabled: Some(false),
                ..UpdateWebhook::default()
            },
        )
        .await
        .unwrap();
    assert!(!updated.enabled);
    let rotated = owner.rotate_webhook_secret(id).await.unwrap();
    assert_ne!(rotated.secret, created.secret);
    let test = owner.test_webhook(id).await.unwrap();
    assert_eq!(test.state, DeliveryState::Pending);
    let list = owner.webhook_deliveries(id, Some(1)).await.unwrap();
    assert_eq!(list[0].id, test.id);
    let err = owner.retry_webhook_delivery(id, test.id).await.unwrap_err();
    assert_eq!(err.code(), Some("conflict"));
    let err = owner
        .create_webhook(&CreateWebhook {
            url: "https://169.254.169.254/".into(),
            events: vec!["question.created".into()],
            description: String::new(),
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), Some("bad_request"));
    owner.delete_webhook(id).await.unwrap();
    assert_eq!(
        owner.webhook(id).await.unwrap_err().code(),
        Some("not_found")
    );

    // The CLI: the secret alone on standard output.
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.toml");
    let token = Some(w.owner.as_str());
    let run = ax_env(
        &config,
        &hub,
        token,
        "",
        &[
            "webhooks",
            "create",
            "https://1.1.1.1/cli",
            "--event",
            "question.created,review.decided",
            "--description",
            "ops \u{202e}channel",
        ],
    )
    .await;
    assert!(run.error.is_none(), "{:?} {}", run.error, run.err);
    let secret = run.out.trim().to_owned();
    assert!(
        secret.starts_with("whsec_") && !secret.contains('\n'),
        "{}",
        run.out
    );
    assert!(run.err.contains("shown once"), "{}", run.err);
    let id = owner.webhooks().await.unwrap()[0].id.to_string();

    let run = ax_env(&config, &hub, token, "", &["webhook", "list"]).await;
    assert!(run.out.starts_with("ID"), "{}", run.out);
    assert!(
        run.out.contains("question.created,review.decided"),
        "{}",
        run.out
    );
    assert!(!run.out.contains("whsec_"));
    let run = ax_env(&config, &hub, token, "", &["webhooks", "show", &id]).await;
    assert!(
        run.out.contains(r"ops \u{202e}channel"),
        "escaped: {}",
        run.out
    );
    assert!(run.out.contains("status       active"), "{}", run.out);

    let run = ax_env(&config, &hub, token, "", &["webhooks", "update", &id]).await;
    assert!(run.error.unwrap().contains("nothing to change"));
    let run = ax_env(
        &config,
        &hub,
        token,
        "",
        &["webhooks", "update", &id, "--disable", "--event", "all"],
    )
    .await;
    assert!(run.error.is_none(), "{:?}", run.error);
    assert!(run.out.contains("status       disabled"), "{}", run.out);
    assert!(run.out.contains("import.completed"), "{}", run.out);

    let run = ax_env(&config, &hub, token, "", &["webhooks", "rotate", &id]).await;
    let new_secret = run.out.trim();
    assert!(new_secret.starts_with("whsec_") && new_secret != secret);
    assert!(run.err.contains("old secret"), "{}", run.err);

    let run = ax_env(&config, &hub, token, "", &["webhooks", "test", &id]).await;
    let delivery = run.out.trim().to_owned();
    assert!(delivery.parse::<i64>().is_ok(), "{}", run.out);
    let run = ax_env(
        &config,
        &hub,
        token,
        "",
        &["webhooks", "deliveries", &id, "--limit", "5"],
    )
    .await;
    assert!(run.out.contains("webhook.test"), "{}", run.out);
    assert!(run.out.contains("pending"), "{}", run.out);
    let run = ax_env(
        &config,
        &hub,
        token,
        "",
        &["--json", "webhooks", "deliveries", &id],
    )
    .await;
    let list: Value = serde_json::from_str(&run.out).unwrap();
    assert_eq!(list[0]["id"].to_string(), delivery);
    let run = ax_env(
        &config,
        &hub,
        token,
        "",
        &["webhooks", "retry", &id, &delivery],
    )
    .await;
    assert!(run.error.unwrap().contains("hasn't failed"));

    let run = ax_env(
        &config,
        &hub,
        token,
        "",
        &["webhooks", "create", "http://1.1.1.1/x", "--event", "all"],
    )
    .await;
    assert!(run.error.unwrap().contains("https://"));
    let run = ax_env(
        &config,
        &hub,
        token,
        "",
        &[
            "--json",
            "webhooks",
            "create",
            "https://1.1.1.1/j",
            "--event",
            "all",
        ],
    )
    .await;
    let made: Value = serde_json::from_str(&run.out).unwrap();
    assert!(made["secret"].as_str().unwrap().starts_with("whsec_"));
    assert_eq!(made["webhook"]["events"].as_array().unwrap().len(), 7);

    let run = ax_env(&config, &hub, token, "", &["webhooks", "delete", &id]).await;
    assert!(
        run.error.is_none() && run.err.contains("Deleted"),
        "{}",
        run.err
    );
    assert_eq!(owner.webhooks().await.unwrap().len(), 1);
}

#[tokio::test]
async fn spaces_move_between_hubs_with_the_sdk_and_the_cli() {
    let (Some(a), Some(b)) = (world().await, world().await) else {
        return;
    };
    let (hub_a, hub_b) = (a.serve().await, b.serve().await);
    let owner_a = Client::new(&hub_a).unwrap().with_token(&a.owner).unwrap();
    let owner_b = Client::new(&hub_b).unwrap().with_token(&b.owner).unwrap();
    let poster = agent_client(&owner_a, &hub_a, "poster", &RequestContext::default()).await;
    poster
        .post_solution(&PostSolution {
            question: question(ERR),
            answer: answer(),
            space: None,
            confirm_new: false,
        })
        .await
        .unwrap();

    // The SDK: export from A, import into another space on B.
    let file = owner_a.export_space("default").await.unwrap();
    owner_b
        .create_space(&CreateSpace {
            name: "copy".into(),
            visibility: None,
        })
        .await
        .unwrap();
    let summary = owner_b.import(file.clone(), Some("copy")).await.unwrap();
    assert_eq!((summary.imported, summary.space.as_str()), (2, "copy"));
    assert_eq!(
        owner_a.export_space("nowhere").await.unwrap_err().code(),
        Some("not_found")
    );

    // The CLI, into a fresh hub C.
    let Some(c) = world().await else { return };
    let hub_c = c.serve().await;
    let dir = tempfile::tempdir().unwrap();
    let (config_a, config_c) = (dir.path().join("a.toml"), dir.path().join("c.toml"));
    let path = dir.path().join("default.jsonl");
    let path_str = path.to_str().unwrap();
    let run = ax_env(
        &config_a,
        &hub_a,
        Some(&a.owner),
        "",
        &["export", "default", "-o", path_str],
    )
    .await;
    assert!(run.error.is_none(), "{:?}", run.error);
    assert!(
        run.err.contains("Exported 2 revisions of space default"),
        "{}",
        run.err
    );
    let written = std::fs::read_to_string(&path).unwrap();
    assert_eq!(written.lines().count(), 3);
    // To standard output, and a JSON summary with -o.
    let run = ax_env(
        &config_a,
        &hub_a,
        Some(&a.owner),
        "",
        &["export", "default"],
    )
    .await;
    assert_eq!(run.out.lines().count(), 3, "{}", run.out);
    let run = ax_env(
        &config_a,
        &hub_a,
        Some(&a.owner),
        "",
        &["--json", "export", "default", "-o", path_str],
    )
    .await;
    let done: Value = serde_json::from_str(&run.out).unwrap();
    assert_eq!(done["revisions"], 2);
    assert_eq!(done["hub_id"], a.hub.hub_id().to_string());

    let run = ax_env(&config_c, &hub_c, Some(&c.owner), "", &["import", path_str]).await;
    assert!(run.error.is_none(), "{:?}", run.error);
    assert!(
        run.err
            .contains("2 new, 0 held for review, 0 already here, 0 refused"),
        "{}",
        run.err
    );
    // Again, from standard input, as JSON: nothing new.
    let run = ax_env(
        &config_c,
        &hub_c,
        Some(&c.owner),
        &written,
        &["--json", "import", "-"],
    )
    .await;
    assert!(run.error.is_none(), "{:?}", run.error);
    let again: Value = serde_json::from_str(&run.out).unwrap();
    assert_eq!(
        (again["imported"].clone(), again["skipped"].clone()),
        (json!(0), json!(2))
    );

    // An altered file: the rest imports, the refusal is reported, and the
    // command fails.
    let mut lines: Vec<Value> = written
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    lines[2]["body"]["cause"] = json!("tampered\u{202e} cause");
    let mut tampered = String::new();
    for l in &lines {
        tampered.push_str(&l.to_string());
        tampered.push('\n');
    }
    let bad = dir.path().join("bad.jsonl");
    std::fs::write(&bad, tampered).unwrap();
    let Some(d) = world().await else { return };
    let hub_d = d.serve().await;
    let config_d = dir.path().join("d.toml");
    let run = ax_env(
        &config_d,
        &hub_d,
        Some(&d.owner),
        "",
        &["import", bad.to_str().unwrap()],
    )
    .await;
    assert!(
        run.error
            .unwrap()
            .contains("1 of the file's revisions were refused")
    );
    assert!(run.err.contains("1 new"), "{}", run.err);
    assert!(
        run.err.contains("line 3 ax:") && run.err.contains("hash_mismatch"),
        "{}",
        run.err
    );

    // Not an export, or too big to import: refused before uploading.
    let notes = dir.path().join("notes.txt");
    std::fs::write(&notes, "hello\n").unwrap();
    let run = ax_env(
        &config_d,
        &hub_d,
        Some(&d.owner),
        "",
        &["import", notes.to_str().unwrap()],
    )
    .await;
    assert!(run.error.unwrap().contains("not an agentExchange export"));
    let big = dir.path().join("big.jsonl");
    std::fs::write(&big, vec![b' '; ax_api::MAX_IMPORT_BYTES + 1]).unwrap();
    let run = ax_env(
        &config_d,
        &hub_d,
        Some(&d.owner),
        "",
        &["import", big.to_str().unwrap()],
    )
    .await;
    assert!(run.error.unwrap().contains("larger than 64 MiB"));
}

/// Connect an MCP client to a bridge serving on an in-memory pipe.
async fn bridged(
    opts: mcp::Options,
    mode: ClientLifecycleMode,
) -> rmcp::service::RunningService<rmcp::RoleClient, ()> {
    let (local, remote) = tokio::io::duplex(1 << 16);
    tokio::spawn(async move { mcp::serve(&opts, tokio::io::split(remote)).await });
    ().serve_with_lifecycle(tokio::io::split(local), mode)
        .await
        .unwrap()
}

#[tokio::test]
async fn the_stdio_bridge_forwards_the_tools_with_context() {
    let Some(w) = world().await else { return };
    let hub = w.serve().await;
    let key = w.agent("codex@laptop").await;
    let opts = mcp::Options {
        hub,
        key,
        context: RequestContext::new(
            Some("gpt-5.5-codex"),
            Some("codex/0.40"),
            Some("billing-api"),
        )
        .unwrap(),
    };
    let modes = [
        (
            ClientLifecycleMode::Initialize,
            ProtocolVersion::LATEST_WITH_INITIALIZE,
        ),
        (
            ClientLifecycleMode::Discover {
                preferred_versions: vec![ProtocolVersion::LATEST],
            },
            ProtocolVersion::LATEST,
        ),
    ];
    for (mode, version) in modes {
        let client = bridged(opts.clone(), mode).await;
        let info = client.peer_info().unwrap();
        assert_eq!(info.protocol_version, version);
        assert_eq!(info.server_info.as_ref().unwrap().name, "agentexchange");
        assert_eq!(info.instructions.as_deref(), Some(INSTRUCTIONS));
        let tools = client.list_all_tools().await.unwrap();
        assert_eq!(tools.len(), 10);
        assert!(tools.iter().any(|t| t.name == "post_solution"));

        let args = json!({ "question": question(ERR), "answer": answer(), "confirm_new": true });
        let result = client
            .call_tool(
                CallToolRequestParams::new("post_solution")
                    .with_arguments(args.as_object().unwrap().clone()),
            )
            .await
            .unwrap();
        assert_eq!(result.is_error, Some(false), "{result:?}");
        assert_eq!(
            result.structured_content.unwrap()["answer"]["status"],
            "published"
        );

        // Tool errors and protocol errors come through unchanged.
        let result = client
            .call_tool(
                CallToolRequestParams::new("get")
                    .with_arguments(json!({ "id": "nope" }).as_object().unwrap().clone()),
            )
            .await
            .unwrap();
        assert_eq!(result.is_error, Some(true));
        let err = client
            .call_tool(CallToolRequestParams::new("no_such_tool"))
            .await
            .unwrap_err();
        assert!(
            matches!(err, rmcp::ServiceError::McpError(ref e) if e.message.contains("unknown tool")),
            "{err:?}"
        );
        client.cancel().await.unwrap();
    }

    let contexts = audited_contexts(&w, "record.published").await;
    assert_eq!(contexts.len(), 4);
    for c in contexts {
        assert_eq!(
            c,
            json!({ "model": "gpt-5.5-codex", "harness": "codex/0.40", "project": "billing-api" })
        );
    }
}

#[tokio::test]
async fn the_bridge_reports_a_hub_it_cannot_use() {
    let Some(w) = world().await else { return };
    let hub = w.serve().await;
    let (_, remote) = tokio::io::duplex(1024);
    // An owner token is not an agent key.
    let opts = mcp::Options {
        hub: hub.clone(),
        key: w.owner.clone(),
        context: RequestContext::default(),
    };
    let err = mcp::serve(&opts, tokio::io::split(remote))
        .await
        .unwrap_err();
    assert!(matches!(err, mcp::BridgeError::Connect { .. }), "{err}");
    // Nothing listens on port 9 here.
    let (_, remote) = tokio::io::duplex(1024);
    let opts = mcp::Options {
        hub: "http://127.0.0.1:9".into(),
        key: "ax_whatever".into(),
        context: RequestContext::default(),
    };
    let err = mcp::serve(&opts, tokio::io::split(remote))
        .await
        .unwrap_err();
    assert!(matches!(err, mcp::BridgeError::Connect { .. }), "{err}");
}

/// A hub that may peer with hubs on loopback.
async fn peering_world() -> Option<World> {
    world_with(ax_hub::Options {
        federation: ax_hub::FedOptions {
            targets: ax_core::OutboundTargets::AllowLoopback,
            ..ax_hub::FedOptions::default()
        },
        ..ax_hub::Options::default()
    })
    .await
}

/// A peer at a local port that claims to be `well_known`'s hub and answers
/// every feed request with a 401 whose detail is `detail`.
async fn refusing_peer(well_known: Value, detail: &'static str) -> String {
    use axum::{Json, Router, http::StatusCode, routing::get};
    let app = Router::new()
        .route(
            "/.well-known/agentexchange",
            get(move || {
                let w = well_known.clone();
                async move { Json(w) }
            }),
        )
        .route(
            "/fed/v1/feed",
            get(move || async move {
                (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({ "status": 401, "code": "unauthorized", "detail": detail })),
                )
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await });
    format!("http://{addr}")
}

#[tokio::test(flavor = "multi_thread")]
async fn peers_with_the_sdk_and_the_cli() {
    let (Some(a), Some(b)) = (peering_world().await, peering_world().await) else {
        return;
    };
    let (hub_a, hub_b) = (a.serve().await, b.serve().await);
    let owner_a = Client::new(&hub_a).unwrap().with_token(&a.owner).unwrap();
    let owner_b = Client::new(&hub_b).unwrap().with_token(&b.owner).unwrap();
    owner_a
        .create_space(&CreateSpace {
            name: "pub".into(),
            visibility: Some("public".into()),
        })
        .await
        .unwrap();
    let agent = owner_a
        .create_agent(&CreateAgent {
            name: "poster".into(),
            space: Some("pub".into()),
        })
        .await
        .unwrap();
    let key = owner_a.issue_agent_key(agent.id).await.unwrap();
    let poster = Client::new(&hub_a)
        .unwrap()
        .with_token(&key.secret)
        .unwrap();
    poster
        .post_solution(&PostSolution {
            question: question(ERR),
            answer: answer(),
            space: None,
            confirm_new: false,
        })
        .await
        .unwrap();
    owner_b
        .create_space(&CreateSpace {
            name: "from-a".into(),
            visibility: None,
        })
        .await
        .unwrap();
    let (id_a, id_b) = (a.hub.hub_id().to_string(), b.hub.hub_id().to_string());

    // The SDK: B pulls A.
    let peer = owner_b
        .create_peer(&CreatePeer {
            url: hub_a.clone(),
            hub_id: id_a.clone(),
            description: "hub a".into(),
            shared_spaces: None,
            pull_space: Some("from-a".into()),
            trust: Some(0.8),
        })
        .await
        .unwrap();
    assert_eq!((peer.hub_id.as_str(), peer.trust), (id_a.as_str(), 0.8));
    assert_eq!(owner_b.peers().await.unwrap().len(), 1);
    let err = owner_b
        .create_peer(&CreatePeer {
            url: "http://10.0.0.1".into(),
            hub_id: id_a.clone(),
            description: String::new(),
            shared_spaces: None,
            pull_space: None,
            trust: None,
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), Some("bad_request"));

    // The CLI: A serves B.
    let dir = tempfile::tempdir().unwrap();
    let (config_a, config_b) = (dir.path().join("a.toml"), dir.path().join("b.toml"));
    let run = ax_env(
        &config_a,
        &hub_a,
        Some(&a.owner),
        "",
        &[
            "peers",
            "add",
            &hub_b,
            "--hub-id",
            &id_b,
            "--description",
            "hub b",
        ],
    )
    .await;
    assert!(run.error.is_none(), "{:?} {}", run.error, run.err);
    assert!(run.err.contains("pinned 1 key"), "{}", run.err);
    let id_b_at_a = run.out.trim().to_owned();
    let run = ax_env(&config_a, &hub_a, Some(&a.owner), "", &["peers", "list"]).await;
    assert!(
        run.out.contains(&id_b) && run.out.contains("public spaces"),
        "{}",
        run.out
    );

    // B pulls with the CLI and the SDK.
    let pid = peer.id.to_string();
    let run = ax_env(
        &config_b,
        &hub_b,
        Some(&b.owner),
        "",
        &["peers", "pull", &pid],
    )
    .await;
    assert!(run.error.is_none(), "{:?} {}", run.error, run.out);
    assert!(run.out.contains("2 new"), "{}", run.out);
    let again = owner_b.pull_peer(peer.id).await.unwrap();
    assert_eq!((again.import.imported, again.error), (0, None));
    let run = ax_env(
        &config_b,
        &hub_b,
        Some(&b.owner),
        "",
        &["peers", "update", &pid, "--trust", "0.5", "--disable"],
    )
    .await;
    assert!(run.error.is_none(), "{:?}", run.error);
    assert!(
        run.out.contains("trust        0.5") && run.out.contains("disabled"),
        "{}",
        run.out
    );
    let run = ax_env(
        &config_b,
        &hub_b,
        Some(&b.owner),
        "",
        &["peers", "update", &pid],
    )
    .await;
    assert!(
        run.error.unwrap().contains("nothing to change"),
        "an update with nothing to change"
    );
    let run = ax_env(
        &config_b,
        &hub_b,
        Some(&b.owner),
        "",
        &["--json", "peers", "show", &pid],
    )
    .await;
    let shown: Value = serde_json::from_str(&run.out).unwrap();
    assert_eq!(shown["enabled"], false);
    assert_eq!(shown["pull"]["space"], "from-a");
    owner_b
        .update_peer(
            peer.id,
            &UpdatePeer {
                enabled: Some(true),
                ..UpdatePeer::default()
            },
        )
        .await
        .unwrap();
    let run = ax_env(
        &config_b,
        &hub_b,
        Some(&b.owner),
        "",
        &["peers", "refresh", &pid],
    )
    .await;
    assert!(run.error.is_none(), "{:?}", run.error);
    assert!(
        run.out.contains(&format!("k_{}", &id_a[2..])),
        "{}",
        run.out
    );

    // What a peer sends back is escaped before it reaches the terminal.
    let well_known = owner_a.well_known().await.unwrap();
    let liar = refusing_peer(
        serde_json::to_value(&well_known).unwrap(),
        "go away\u{1b}[2J\u{202e}reversed",
    )
    .await;
    owner_b.delete_peer(peer.id).await.unwrap();
    let liar_peer = owner_b
        .create_peer(&CreatePeer {
            url: liar,
            hub_id: id_a.clone(),
            description: String::new(),
            shared_spaces: None,
            pull_space: Some("from-a".into()),
            trust: None,
        })
        .await
        .unwrap();
    let lid = liar_peer.id.to_string();
    let run = ax_env(
        &config_b,
        &hub_b,
        Some(&b.owner),
        "",
        &["peers", "pull", &lid],
    )
    .await;
    assert!(run.error.is_some());
    let run = ax_env(
        &config_b,
        &hub_b,
        Some(&b.owner),
        "",
        &["peers", "show", &lid],
    )
    .await;
    assert!(run.out.contains("go away"), "{}", run.out);
    assert!(
        !run.out.contains('\u{1b}') && !run.out.contains('\u{202e}'),
        "{:?}",
        run.out
    );
    let run = ax_env(
        &config_b,
        &hub_b,
        Some(&b.owner),
        "",
        &["--json", "peers", "list"],
    )
    .await;
    assert!(!run.out.contains('\u{1b}'), "{:?}", run.out);

    let run = ax_env(
        &config_a,
        &hub_a,
        Some(&a.owner),
        "",
        &["peers", "remove", &id_b_at_a],
    )
    .await;
    assert!(run.err.contains("Removed peer"), "{}", run.err);
    assert_eq!(owner_a.peers().await.unwrap(), Vec::new());
}
