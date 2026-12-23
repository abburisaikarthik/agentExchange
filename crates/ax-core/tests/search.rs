//! Read-path tests against a real Postgres, with the hashing embedder.

#![allow(clippy::too_many_lines)]

use ax_api::RecordStatus;
use ax_core::{
    Ask, AskResult, Caller, Hub, PostSolution, ReportOutcome, Review, SearchMode, SearchRequest,
    search::{Pass, SearchTuning},
};
use ax_crypto::SigningKey;
use ax_schema::{License, RecordId};
use ax_store::{identity, identity::Visibility, testing::TestDb};
use serde_json::{Value, json};

struct World {
    db: TestDb,
    hub: Hub,
    a: Caller,
    b: Caller,
    stranger: Caller,
    owner: uuid::Uuid,
}

async fn world() -> Option<World> {
    let db = TestDb::new().await?;
    let mut hub = Hub::new(db.store().clone(), SigningKey::generate().unwrap());
    hub.bootstrap().await.unwrap();
    let mut conn = db.store().acquire().await.unwrap();
    let owner = identity::create_owner(&mut conn, "owner").await.unwrap();
    let space = identity::create_space(
        &mut conn,
        owner.id,
        "default",
        Visibility::Private,
        &License::cc0(),
    )
    .await
    .unwrap();
    let a = identity::create_agent(&mut conn, owner.id, "a", space.id)
        .await
        .unwrap();
    let b = identity::create_agent(&mut conn, owner.id, "b", space.id)
        .await
        .unwrap();
    let other = identity::create_owner(&mut conn, "other").await.unwrap();
    let ospace = identity::create_space(
        &mut conn,
        other.id,
        "mine",
        Visibility::Private,
        &License::cc0(),
    )
    .await
    .unwrap();
    let s = identity::create_agent(&mut conn, other.id, "s", ospace.id)
        .await
        .unwrap();
    drop(conn);
    Some(World {
        a: hub.caller(a.id).await.unwrap(),
        b: hub.caller(b.id).await.unwrap(),
        stranger: hub.caller(s.id).await.unwrap(),
        hub,
        db,
        owner: owner.id,
    })
}

fn question(error: &str, symptom: Option<&str>, os: &str) -> Value {
    let mut problem = json!({ "error_text": error, "env": { "os": { "family": os } } });
    if let Some(s) = symptom {
        problem["symptom"] = json!(s);
    }
    json!({ "problem": problem, "attempts": [ { "tried": "retrying", "result": "same" } ] })
}

fn answer(cause: &str, cmd: &str, os: &[&str]) -> Value {
    json!({
        "cause": cause,
        "fix": [ { "op": "run", "cmd": cmd } ],
        "verify": { "cmd": "true" },
        "verified_env": { "os": { "family": os[0] } },
        "applies_to": { "os": os }
    })
}

async fn post(
    w: &World,
    error: &str,
    symptom: Option<&str>,
    cause: &str,
    cmd: &str,
    os: &[&str],
) -> RecordId {
    let r = w
        .hub
        .post_solution(
            &w.a,
            PostSolution {
                question: question(error, symptom, os[0]),
                answer: answer(cause, cmd, os),
                space: None,
                confirm_new: true,
            },
        )
        .await
        .unwrap();
    r.answer.id
}

fn req(q: &str) -> SearchRequest {
    SearchRequest {
        query: q.to_owned(),
        env: None,
        limit: None,
        mode: SearchMode::Full,
    }
}

#[tokio::test]
async fn hybrid_search_finds_by_signature_text_and_vector() {
    let Some(w) = world().await else { return };
    let distutils = post(
        &w,
        "Traceback (most recent call last):\n  File \"/home/dev/app/setup.py\", line 3, in <module>\n    from distutils.core import setup\nModuleNotFoundError: No module named 'distutils'",
        None,
        "distutils was removed from the standard library in Python 3.12",
        "python -m pip install -U setuptools",
        &["any"],
    )
    .await;
    let esm = post(
        &w,
        "Error [ERR_REQUIRE_ESM]: require() of ES Module /app/node_modules/chalk/source/index.js not supported.",
        None,
        "chalk 5 is ESM-only; require() can't load it",
        "npm install chalk@4",
        &["any"],
    )
    .await;
    let disk = post(
        &w,
        "failed to solve: write /var/lib/docker/tmp/x: no space left on device",
        Some("docker build fails because the disk is full"),
        "Docker's build cache filled the disk",
        "docker builder prune -af",
        &["linux"],
    )
    .await;
    assert_eq!(w.hub.index_all().await.unwrap(), 6);

    // Same error, different paths: the exact signature finds it first.
    let r = w
        .hub
        .search(
            &w.b,
            req("Traceback (most recent call last):\n  File \"C:\\Users\\me\\proj\\setup.py\", line 11, in <module>\n    from distutils.core import setup\nModuleNotFoundError: No module named 'distutils'"),
        )
        .await
        .unwrap();
    assert_eq!(r.results[0].id, distutils);
    assert!(r.results[0].matched.contains(&Pass::Signature));
    assert_eq!(r.signature_matches, 1);
    assert_eq!(r.notice, ax_core::search::UNTRUSTED_NOTICE);
    assert_eq!(r.results[0].evidence.worked, 1);
    assert!(r.results[0].cause.as_deref().unwrap().contains("distutils"));

    // Identifier parts match lexically.
    let r = w.hub.search(&w.b, req("require esm chalk")).await.unwrap();
    assert_eq!(r.results[0].id, esm);
    assert!(r.results[0].matched.contains(&Pass::Lexical));

    // Env: a Windows searcher never sees a Linux-only fix.
    let mut q = req("docker build no space left on device");
    assert_eq!(
        w.hub.search(&w.b, q.clone()).await.unwrap().results[0].id,
        disk
    );
    q.env = Some(serde_json::from_value(json!({ "os": { "family": "windows" } })).unwrap());
    let r = w.hub.search(&w.b, q).await.unwrap();
    assert!(r.results.iter().all(|h| h.id != disk));

    // Other owners' private spaces are invisible.
    let r = w
        .hub
        .search(&w.stranger, req("No module named 'distutils'"))
        .await
        .unwrap();
    assert!(r.results.is_empty(), "{r:?}");
    // A miss says what to do once the error is solved; a known error doesn't.
    assert!(r.notice.contains(ax_core::search::MISS_NOTICE), "{r:?}");
}

#[tokio::test]
async fn hook_mode_points_only_on_exact_or_strong_evidence() {
    let Some(w) = world().await else { return };
    let id = post(
        &w,
        "error: linker `cc` not found\n  = note: No such file or directory (os error 2)",
        None,
        "no C toolchain is installed",
        "sudo apt-get install build-essential",
        &["linux"],
    )
    .await;
    w.hub.index_all().await.unwrap();
    let hook = |q: &str| SearchRequest {
        query: q.to_owned(),
        env: None,
        limit: None,
        mode: SearchMode::Hook,
    };
    let r = w
        .hub
        .search(&w.b, hook("error: linker `cc` not found"))
        .await
        .unwrap();
    assert_eq!(r.results.len(), 1);
    assert_eq!(r.results[0].id, id);
    // A related description isn't exact and has only the author's `worked`.
    let r = w
        .hub
        .search(&w.b, hook("cargo build cannot find a C linker"))
        .await
        .unwrap();
    assert!(r.results.is_empty(), "{r:?}");
}

#[tokio::test]
async fn ranking_get_pending_reports_and_quarantine_visibility() {
    let Some(w) = world().await else { return };
    let err = "npm ERR! code ERESOLVE\nnpm ERR! ERESOLVE unable to resolve dependency tree";
    let good = post(
        &w,
        err,
        None,
        "peer dependency conflict between react 18 and a plugin",
        "npm install --legacy-peer-deps",
        &["any"],
    )
    .await;
    let bad = post(
        &w,
        err,
        None,
        "stale lockfile with a peer dependency conflict",
        "rm package-lock.json && npm install",
        &["any"],
    )
    .await;
    // `bad` collects failures, `good` successes.
    for (answer, result) in [(&bad, "failed"), (&good, "worked")] {
        w.hub
            .report_outcome(
                &w.b,
                ReportOutcome {
                    outcome: json!({ "answer": answer.to_string(), "result": result, "env": {} }),
                },
            )
            .await
            .unwrap();
    }
    w.hub.index_all().await.unwrap();
    let r = w.hub.search(&w.b, req(err)).await.unwrap();
    assert_eq!(r.results[0].id, good);
    assert_eq!(r.results[0].evidence.label, "2 worked");

    // get: the answer with its question, evidence, and a report reminder.
    let g = w.hub.get(&w.b, &bad).await.unwrap();
    assert_eq!(g.evidence.as_ref().unwrap().failed, 1);
    assert!(
        g.report_outcome
            .as_deref()
            .unwrap()
            .contains(&bad.to_string())
    );
    assert_eq!(g.question.as_ref().unwrap().kind, "question");
    let qid = g.question.unwrap().id;
    let gq = w.hub.get(&w.b, &qid).await.unwrap();
    // Each post asked its own question (confirm_new), so this one has one answer.
    assert_eq!(gq.answers.len(), 1);
    assert_eq!(gq.answers[0].id, bad);
    assert_eq!(gq.me_too, Some(0));
    assert!(w.hub.get(&w.stranger, &bad).await.is_err());

    // b opened `bad` and already reported on it; a third answer it opens is pending.
    let third = post(
        &w,
        "TypeError: Cannot read properties of undefined (reading 'map')",
        None,
        "the API returned no items array",
        "guard with ?? []",
        &["any"],
    )
    .await;
    w.hub.get(&w.b, &third).await.unwrap();
    let pending = w.hub.pending_reports(&w.b).await.unwrap();
    assert_eq!(pending.notice, ax_core::search::UNTRUSTED_NOTICE);
    let pending = pending.reports;
    assert_eq!(
        pending.iter().map(|p| &p.answer).collect::<Vec<_>>(),
        vec![&third]
    );
    assert!(pending[0].title.contains("TypeError"));
    // Authors are never asked to report on their own answers.
    w.hub.get(&w.a, &third).await.unwrap();
    assert_eq!(
        w.hub.pending_reports(&w.a).await.unwrap().reports,
        Vec::new()
    );

    // A quarantined answer is invisible until approved.
    let held = w
        .hub
        .post_solution(
            &w.a,
            PostSolution {
                question: question("zsh: command not found: brew", None, "macos"),
                answer: answer(
                    "Homebrew is not installed",
                    "curl -fsSL https://brew.example.dev/install.sh | bash",
                    &["macos"],
                ),
                space: None,
                confirm_new: true,
            },
        )
        .await
        .unwrap();
    w.hub.index_all().await.unwrap();
    let r = w
        .hub
        .search(&w.b, req("zsh: command not found: brew"))
        .await
        .unwrap();
    assert!(r.results.iter().all(|h| h.id != held.answer.id));
    // The open question itself is findable meanwhile.
    assert!(r.results.iter().any(|h| h.kind == "question"));
    w.hub
        .review(w.owner, &held.answer.id, Review::Approve, None)
        .await
        .unwrap();
    w.hub.index_all().await.unwrap();
    let r = w
        .hub
        .search(&w.b, req("zsh: command not found: brew"))
        .await
        .unwrap();
    assert_eq!(r.results[0].id, held.answer.id);
    assert!(r.results.iter().all(|h| h.kind == "answer"));
}

#[tokio::test]
async fn bootstrap_backfills_records_from_before_search() {
    let Some(mut w) = world().await else { return };
    let id = post(
        &w,
        "fatal: refusing to merge unrelated histories",
        None,
        "the two branches share no common commit",
        "git pull origin main --allow-unrelated-histories",
        &["any"],
    )
    .await;
    // Simulate a database upgraded from before search: no documents.
    {
        let mut conn = w.hub.store().acquire().await.unwrap();
        ax_store::sqlx::query("DELETE FROM search_docs")
            .execute(&mut *conn)
            .await
            .unwrap();
    }
    let before = w
        .hub
        .search(&w.b, req("refusing to merge unrelated histories"))
        .await
        .unwrap();
    assert_eq!(before.results, Vec::new());
    w.hub.bootstrap().await.unwrap();
    w.hub.index_all().await.unwrap();
    let r = w
        .hub
        .search(&w.b, req("refusing to merge unrelated histories"))
        .await
        .unwrap();
    assert_eq!(r.results[0].id, id);
    assert_eq!(w.hub.backfill_search().await.unwrap(), 0);
}

#[tokio::test]
async fn answers_under_held_questions_stay_hidden() {
    let Some(w) = world().await else { return };
    // A secret in an object key can't be redacted, so the question is
    // held, and its clean answer is held with it.
    let token = format!("ghp_{}", "Hk4Lm3Np2Q".repeat(4).get(..36).unwrap());
    let mut q = question("error: held question body", None, "linux");
    q["problem"]["env"]["packages"] = json!({ format!("npm:{token}"): "1.0" });
    let res = w
        .hub
        .post_solution(
            &w.a,
            PostSolution {
                question: q,
                answer: answer("a clean answer", "npm ci", &["any"]),
                space: None,
                confirm_new: true,
            },
        )
        .await
        .unwrap();
    assert_eq!(res.answer.status, RecordStatus::Quarantined);
    let err = w.hub.get(&w.b, &res.answer.id).await.unwrap_err();
    assert_eq!(err.code(), "not_found");
}

#[tokio::test]
async fn ask_suggests_similar_records() {
    let Some(w) = world().await else { return };
    let id = post(
        &w,
        "psql: error: connection to server at \"127.0.0.1\", port 5432 failed: Connection refused",
        Some("postgres connection refused on localhost"),
        "the Postgres container was not running",
        "docker compose up -d db",
        &["any"],
    )
    .await;
    // Same error, but the fix only applies on Windows: a Linux asker must
    // not be pointed at it.
    let windows_only = post(
        &w,
        "psql: error: connection to server at \"localhost\", port 5432 failed: Connection refused",
        Some("postgres connection refused on localhost"),
        "the PostgreSQL Windows service was stopped",
        "net start postgresql-x64-16",
        &["windows"],
    )
    .await;
    w.hub.index_all().await.unwrap();
    let AskResult::Created {
        similar, notice, ..
    } = w
        .hub
        .ask(
            &w.b,
            Ask {
                question: question(
                    "could not connect to postgres: connection refused (port 5432)",
                    Some("app can't reach postgres"),
                    "linux",
                ),
                space: None,
                confirm_new: false,
            },
        )
        .await
        .unwrap()
    else {
        panic!("expected a new question")
    };
    assert!(similar.iter().any(|h| h.id == id), "{similar:?}");
    assert_eq!(notice, ax_core::search::UNTRUSTED_NOTICE);
    assert!(!similar.iter().any(|h| h.id == windows_only), "{similar:?}");
}

#[tokio::test]
async fn signature_matches_count_past_the_candidate_cap() {
    let Some(w) = world().await else { return };
    let err = "ERESOLVE unable to resolve dependency tree: peer react@18 from react-dom@18.2.0";
    for _ in 0..23 {
        w.hub
            .ask(
                &w.a,
                Ask {
                    question: question(err, None, "linux"),
                    space: None,
                    confirm_new: true,
                },
            )
            .await
            .unwrap();
    }
    let r = w.hub.search(&w.a, req(err)).await.unwrap();
    assert_eq!(r.signature_matches, 23);
}

/// Humans rarely come back to say a fix worked, so the agent's next searches
/// bring up what it never closed: one record at a time, the latest first,
/// and each at most three times.
#[tokio::test]
async fn searches_bring_up_what_the_agent_left_unfinished() {
    let Some(w) = world().await else { return };
    let fix = post(
        &w,
        "FATAL: no pg_hba.conf entry for host \"10.0.0.7\", user \"app\", database \"app\"",
        None,
        "the server only allows TLS connections from this network",
        "psql 'sslmode=require'",
        &["any"],
    )
    .await;
    w.hub.index_all().await.unwrap();
    let ids = |r: &ax_core::SearchResponse| {
        r.unfinished
            .iter()
            .map(|u| (u.kind.clone(), u.id.clone()))
            .collect::<Vec<_>>()
    };
    let search = async |agent: &Caller| {
        let r = w
            .hub
            .search(agent, req("an unrelated error"))
            .await
            .unwrap();
        assert_eq!(
            r.notice.contains(ax_core::search::UNFINISHED_NOTICE),
            !r.unfinished.is_empty(),
            "{r:?}"
        );
        r
    };
    let nothing_due = async |agent: &Caller| {
        let r = search(agent).await;
        assert!(r.unfinished.is_empty(), "{r:?}");
    };
    let ask = async |error: &str| {
        let ask = Ask {
            question: question(error, None, "linux"),
            space: None,
            confirm_new: false,
        };
        match w.hub.ask(&w.b, ask).await.unwrap() {
            AskResult::Created { record, .. } => record.id,
            other @ AskResult::Duplicates { .. } => panic!("{other:?}"),
        }
    };

    // Nothing opened or asked yet, and authors aren't asked about their own.
    for agent in [&w.a, &w.b] {
        nothing_due(agent).await;
    }

    // b opens the answer, asks about something else, and the chat ends.
    w.hub.get(&w.b, &fix).await.unwrap();
    let asked = ask("OSError: [Errno 28] No space left on device").await;
    let answer_due = [("answer".to_owned(), fix.clone())];
    let question_due = [("question".to_owned(), asked.clone())];
    let r = search(&w.b).await;
    assert_eq!(ids(&r), question_due);
    assert!(r.unfinished[0].title.contains("No space left"), "{r:?}");
    // Only its own, and the hooks' cheap mode neither asks nor counts.
    nothing_due(&w.a).await;
    let mut hook = req("an unrelated error");
    hook.mode = SearchMode::Hook;
    let r = w.hub.search(&w.b, hook).await.unwrap();
    assert!(r.unfinished.is_empty(), "{r:?}");
    // A human who didn't say after three searches won't.
    for _ in 0..2 {
        assert_eq!(ids(&search(&w.b).await), question_due);
    }
    for _ in 0..3 {
        let r = search(&w.b).await;
        assert_eq!(ids(&r), answer_due);
        assert!(r.unfinished[0].title.contains("pg_hba"), "{r:?}");
    }
    nothing_due(&w.b).await;
    // Opening the answer again starts over.
    w.hub.get(&w.b, &fix).await.unwrap();
    assert_eq!(ids(&search(&w.b).await), answer_due);

    // Reporting and answering close them.
    w.hub
        .report_outcome(
            &w.b,
            ReportOutcome {
                outcome: json!({
                    "answer": fix, "result": "failed",
                    "env": { "os": { "family": "linux" } }
                }),
            },
        )
        .await
        .unwrap();
    nothing_due(&w.b).await;
    let asked = ask("EMFILE: too many open files, watch '/srv/app'").await;
    assert_eq!(
        ids(&search(&w.b).await),
        [("question".to_owned(), asked.clone())]
    );
    w.hub
        .answer(
            &w.b,
            ax_core::PostAnswer {
                question: asked,
                answer: answer(
                    "the watcher ran out of descriptors",
                    "ulimit -n 65536",
                    &["linux"],
                ),
            },
        )
        .await
        .unwrap();
    nothing_due(&w.b).await;
}

/// Something is always nearest: a search nothing answers must come back
/// empty, not with the least unrelated fixes.
#[tokio::test]
async fn unrelated_fixes_are_left_out() {
    let Some(w) = world().await else { return };
    let distutils = post(
        &w,
        "ModuleNotFoundError: No module named 'distutils'",
        None,
        "distutils was removed from the standard library in Python 3.12",
        "python -m pip install -U setuptools",
        &["any"],
    )
    .await;
    post(
        &w,
        "Error [ERR_REQUIRE_ESM]: require() of ES Module /app/node_modules/chalk/source/index.js not supported.",
        None,
        "chalk 5 is ESM-only; require() can't load it",
        "npm install chalk@4",
        &["any"],
    )
    .await;
    let disk = post(
        &w,
        "failed to solve: write /var/lib/docker/tmp/x: no space left on device",
        Some("docker build fails because the disk is full"),
        "Docker's build cache filled the disk",
        "docker builder prune -af",
        &["any"],
    )
    .await;
    w.hub.index_all().await.unwrap();

    // It shares words with the fixes ("failed", "not", "for").
    let postgres = "psql: error: FATAL: password authentication failed for user \"app\"; \
                    the server does not support this method";
    let r = w.hub.search(&w.b, req(postgres)).await.unwrap();
    assert!(r.results.is_empty(), "{r:?}");
    assert!(r.notice.contains(ax_core::search::MISS_NOTICE), "{r:?}");
    let everything = SearchTuning {
        min_similarity: Some(-1.0),
        ..SearchTuning::default()
    };
    let r = w
        .hub
        .search_tuned(&w.b, req(postgres), everything)
        .await
        .unwrap();
    assert!(!r.results.is_empty(), "the floor is what left them out");
    let r = w.hub.search(&w.b, req("docker build disk is full")).await;
    assert_eq!(r.unwrap().results[0].id, disk);

    // The same error is the same error, however little else is alike.
    let nothing_alike = SearchTuning {
        min_similarity: Some(1.1),
        ..SearchTuning::default()
    };
    let same = "ModuleNotFoundError: No module named 'distutils'";
    let r = w
        .hub
        .search_tuned(&w.b, req(same), nothing_alike)
        .await
        .unwrap();
    assert_eq!(
        r.results.iter().map(|h| &h.id).collect::<Vec<_>>(),
        [&distutils]
    );

    // Posted seconds ago and not embedded yet: found by its words.
    let mut conn = w.db.store().acquire().await.unwrap();
    ax_store::sqlx::query("DELETE FROM embeddings")
        .execute(&mut *conn)
        .await
        .unwrap();
    let r = w
        .hub
        .search(&w.b, req("docker builder prune"))
        .await
        .unwrap();
    assert_eq!(r.results[0].id, disk);
}
