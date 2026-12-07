//! Cold-start seeds over REST (ADR-0008, ADR-0029): every seed is held for
//! review, keeps its source, starts with zero outcomes, and is idempotent.

mod common;

use axum::http::{Method, StatusCode};
use common::{ERR, answer, assert_problem, question, world};
use serde_json::{Value, json};

fn harvest_seed(key: &str) -> Value {
    json!({
        "source": "harvested",
        "key": key,
        "question": question(ERR),
        "answer": answer(),
        "provenance": {
            "kind": "harvest",
            "harness": "claude-code",
            "detector": "same_step",
            "session": "b3:0123",
            "extractor": "fake",
            "has_edits": false
        }
    })
}

fn drill_provenance() -> Value {
    json!({
        "kind": "drill",
        "drill": "python-distutils-removed",
        "image": "python:3.12-slim",
        "image_digest": "sha256:0000",
        "runtime": "docker 29.1",
        "rootless_daemon": false,
        "user": "1000:1000",
        "capabilities_dropped": ["ALL"],
        "network": "none",
        "agent": "reference",
        "versions": { "python": "3.12.8" },
        "started_at": "2026-12-07T00:00:00Z",
        "verify_cmd": "python main.py",
        "failure_exit": 1,
        "failure_output": "ModuleNotFoundError: No module named 'distutils'",
        "verify_exit": 0,
        "verify_output": "ok",
        "replayed": true
    })
}

async fn approve(w: &common::World, id: &str) {
    let r = w
        .call(
            Method::POST,
            &format!("/v1/owner/review/{id}"),
            Some(&w.owner),
            Some(json!({ "decision": "approve" })),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["status"], "published");
}

#[tokio::test]
async fn harvested_seeds_wait_for_review_and_start_unconfirmed() {
    let Some(w) = world().await else { return };
    let key = w.agent("reader").await;

    // Agent keys can't seed: a seed claims where its content came from.
    let r = w
        .call(
            Method::POST,
            "/v1/owner/seeds",
            Some(&key),
            Some(harvest_seed("e1")),
        )
        .await;
    assert_problem(&r, axum::http::StatusCode::FORBIDDEN, "forbidden");

    let r = w
        .call(
            Method::POST,
            "/v1/owner/seeds",
            Some(&w.owner),
            Some(harvest_seed("e1")),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    assert_eq!(r.body["already_seeded"], false);
    // A clean body is held all the same.
    assert_eq!(r.body["question"]["resolution"], "created");
    assert_eq!(r.body["question"]["status"], "quarantined");
    assert_eq!(r.body["answer"]["status"], "quarantined");
    assert_eq!(r.body["answer"]["findings"], json!([]));
    let question_id = r.body["question"]["id"].as_str().unwrap().to_owned();
    let answer_id = r.body["answer"]["id"].as_str().unwrap().to_owned();

    // The same key again stores nothing.
    let again = w
        .call(
            Method::POST,
            "/v1/owner/seeds",
            Some(&w.owner),
            Some(harvest_seed("e1")),
        )
        .await;
    assert_eq!(again.status, StatusCode::OK, "{:?}", again.body);
    assert_eq!(again.body["already_seeded"], true);
    assert_eq!(again.body["answer"]["id"], answer_id.as_str());
    assert_eq!(again.body["question"]["id"], question_id.as_str());

    // The queue shows the source and how the seed was made.
    let r = w
        .call(Method::GET, "/v1/owner/review", Some(&w.owner), None)
        .await;
    assert_eq!(r.body.as_array().unwrap().len(), 2, "{:?}", r.body);
    let held = r
        .body
        .as_array()
        .unwrap()
        .iter()
        .find(|h| h["id"] == answer_id.as_str())
        .unwrap();
    assert_eq!(held["source"], "harvested");
    assert_eq!(held["license"], "CC0-1.0");
    assert_eq!(held["provenance"]["kind"], "harvest");
    assert_eq!(held["provenance"]["detector"], "same_step");
    let q = r
        .body
        .as_array()
        .unwrap()
        .iter()
        .find(|h| h["id"] == question_id.as_str())
        .unwrap();
    assert_eq!(q["source"], "harvested");
    assert!(q.get("provenance").is_none());

    // Not readable before review.
    let r = w
        .call(
            Method::GET,
            &format!("/v1/records/{answer_id}"),
            Some(&key),
            None,
        )
        .await;
    assert_problem(&r, StatusCode::NOT_FOUND, "not_found");

    approve(&w, &question_id).await;
    approve(&w, &answer_id).await;
    let r = w
        .call(
            Method::GET,
            &format!("/v1/records/{answer_id}"),
            Some(&key),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["record"]["source"], "harvested");
    // No outcome: not even the author's verify run counts.
    assert_eq!(r.body["evidence"]["worked"], 0);
    assert_eq!(r.body["evidence"]["label"], "harvested, unconfirmed");
}

#[tokio::test]
async fn harvested_seeds_start_in_a_private_space() {
    let Some(w) = world().await else { return };
    let r = w
        .call(
            Method::POST,
            "/v1/owner/spaces",
            Some(&w.owner),
            Some(json!({ "name": "shared", "visibility": "public" })),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    let mut seed = harvest_seed("e2");
    seed["space"] = json!("shared");
    let r = w
        .call(Method::POST, "/v1/owner/seeds", Some(&w.owner), Some(seed))
        .await;
    assert_problem(&r, StatusCode::BAD_REQUEST, "bad_request");
    assert!(r.body["detail"].as_str().unwrap().contains("private"));
}

#[tokio::test]
async fn drill_seeds_are_labelled_drill_verified_with_no_outcomes() {
    let Some(w) = world().await else { return };
    let key = w.agent("reader").await;
    let mut seed = json!({
        "source": "drill",
        "key": "drill:python-distutils-removed:run1",
        "question": question(ERR),
        "answer": answer(),
        "provenance": drill_provenance()
    });

    // A drill whose verify never failed proves nothing.
    seed["provenance"]["failure_exit"] = json!(0);
    let r = w
        .call(
            Method::POST,
            "/v1/owner/seeds",
            Some(&w.owner),
            Some(seed.clone()),
        )
        .await;
    assert_problem(&r, StatusCode::BAD_REQUEST, "bad_request");
    seed["provenance"]["failure_exit"] = json!(1);

    // Nor does a provenance of another source.
    let mut wrong = seed.clone();
    wrong["source"] = json!("harvested");
    let r = w
        .call(Method::POST, "/v1/owner/seeds", Some(&w.owner), Some(wrong))
        .await;
    assert_problem(&r, StatusCode::BAD_REQUEST, "bad_request");

    let r = w
        .call(Method::POST, "/v1/owner/seeds", Some(&w.owner), Some(seed))
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    let question_id = r.body["question"]["id"].as_str().unwrap().to_owned();
    let answer_id = r.body["answer"]["id"].as_str().unwrap().to_owned();
    let queue = w
        .call(Method::GET, "/v1/owner/review", Some(&w.owner), None)
        .await;
    let held = queue
        .body
        .as_array()
        .unwrap()
        .iter()
        .find(|h| h["id"] == answer_id.as_str())
        .unwrap()
        .clone();
    assert_eq!(held["provenance"]["image_digest"], "sha256:0000");
    assert_eq!(held["provenance"]["capabilities_dropped"], json!(["ALL"]));

    approve(&w, &question_id).await;
    approve(&w, &answer_id).await;
    let r = w
        .call(
            Method::GET,
            &format!("/v1/records/{answer_id}"),
            Some(&key),
            None,
        )
        .await;
    assert_eq!(r.body["record"]["source"], "drill");
    assert_eq!(r.body["evidence"]["worked"], 0);
    assert_eq!(r.body["evidence"]["label"], "drill-verified, 0 worked");

    // The seed agents never got keys; they only name the tool.
    let agents = w
        .call(Method::GET, "/v1/owner/agents", Some(&w.owner), None)
        .await;
    let drill = agents
        .body
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["name"] == "ax drill")
        .unwrap();
    assert_eq!(drill["keys"], json!([]));
}

#[tokio::test]
async fn public_seeds_keep_their_source_url_and_license() {
    let Some(w) = world().await else { return };
    let key = w.agent("reader").await;
    let provenance = json!({
        "kind": "public",
        "importer": "rustsec",
        "item": "RUSTSEC-2099-0001",
        "terms_review": "docs/sources/rustsec.md",
        "fetched_at": "2026-12-07T00:00:00Z"
    });
    let mut seed = json!({
        "source": "public",
        "key": "rustsec:RUSTSEC-2099-0001",
        "question": question("error[vulnerability]: RUSTSEC-2099-0001 in example"),
        "answer": answer(),
        "source_url": "https://rustsec.org/advisories/RUSTSEC-2099-0001.html",
        "license": "LicenseRef-all-rights-reserved",
        "provenance": provenance
    });
    let r = w
        .call(
            Method::POST,
            "/v1/owner/seeds",
            Some(&w.owner),
            Some(seed.clone()),
        )
        .await;
    assert_problem(&r, StatusCode::BAD_REQUEST, "bad_request");
    assert!(
        r.body["detail"]
            .as_str()
            .unwrap()
            .contains("redistribution")
    );

    seed["license"] = json!("CC0-1.0");
    seed["source_url"] = json!("http://rustsec.org/a");
    let r = w
        .call(
            Method::POST,
            "/v1/owner/seeds",
            Some(&w.owner),
            Some(seed.clone()),
        )
        .await;
    assert_problem(&r, StatusCode::BAD_REQUEST, "bad_request");

    seed["source_url"] = json!("https://rustsec.org/advisories/RUSTSEC-2099-0001.html");
    let r = w
        .call(Method::POST, "/v1/owner/seeds", Some(&w.owner), Some(seed))
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    let question_id = r.body["question"]["id"].as_str().unwrap().to_owned();
    let answer_id = r.body["answer"]["id"].as_str().unwrap().to_owned();
    approve(&w, &question_id).await;
    approve(&w, &answer_id).await;
    let r = w
        .call(
            Method::GET,
            &format!("/v1/records/{answer_id}"),
            Some(&key),
            None,
        )
        .await;
    assert_eq!(r.body["record"]["source"], "public");
    assert_eq!(r.body["record"]["license"], "CC0-1.0");
    assert_eq!(
        r.body["record"]["source_url"],
        "https://rustsec.org/advisories/RUSTSEC-2099-0001.html"
    );
}

#[tokio::test]
async fn a_seed_for_a_known_error_joins_the_published_question() {
    let Some(w) = world().await else { return };
    let key = w.agent("poster").await;
    let r = w
        .call(
            Method::POST,
            "/v1/solutions",
            Some(&key),
            Some(json!({ "question": question(ERR), "answer": answer() })),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    let live_question = r.body["question"]["id"].as_str().unwrap().to_owned();
    let r = w
        .call(
            Method::POST,
            "/v1/owner/seeds",
            Some(&w.owner),
            Some(harvest_seed("e3")),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    assert_eq!(r.body["question"]["resolution"], "existing");
    assert_eq!(r.body["question"]["id"], live_question.as_str());
    assert_eq!(r.body["answer"]["status"], "quarantined");
}
