//! Federation between hubs (ADR-0028): peers, the signed feed, and pulls,
//! over real HTTP between hubs on local ports.

#![allow(
    clippy::too_many_lines,
    clippy::many_single_char_names,
    reason = "end-to-end scenarios between hubs a, b, c"
)]

mod common;

use std::{sync::Arc, time::Duration};

use ax_core::{Hub, OutboundTargets};
use ax_crypto::SigningKey;
use ax_fed::{Federation, PullTiming, httpsig};
use ax_hub::{FedOptions, Options};
use ax_store::{sqlx, testing::TestDb};
use axum::{
    Json, Router,
    http::{Method, StatusCode},
    routing::get,
};
use common::{ERR, Reply, World, answer, assert_problem, question, risky_answer};
use serde_json::{Value, json};

/// A hub whose signing key the test keeps, so it can sign feed requests
/// as that hub. Peers may be on loopback.
struct Fed {
    w: World,
    key: SigningKey,
}

fn options(timing: PullTiming) -> Options {
    Options {
        federation: FedOptions {
            targets: OutboundTargets::AllowLoopback,
            timing,
            ..FedOptions::default()
        },
        ..Options::default()
    }
}

async fn fed_world_with(timing: PullTiming) -> Option<Fed> {
    let db = TestDb::new().await?;
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).unwrap();
    let mut hub = Hub::new(db.store().clone(), SigningKey::from_secret_bytes(&seed));
    hub.bootstrap().await.unwrap();
    let (owner, _) = hub.ensure_owner("me").await.unwrap();
    let token = hub.issue_owner_token(owner.id, "test", None).await.unwrap();
    let hub = Arc::new(hub);
    Some(Fed {
        w: World {
            db,
            app: ax_hub::app_with(Arc::clone(&hub), options(timing)),
            hub,
            owner: token.secret,
        },
        key: SigningKey::from_secret_bytes(&seed),
    })
}

async fn fed_world() -> Option<Fed> {
    fed_world_with(PullTiming::default()).await
}

impl Fed {
    fn hub_id(&self) -> String {
        self.w.hub.hub_id().to_string()
    }

    async fn owner(&self, method: Method, uri: &str, body: Option<Value>) -> Reply {
        self.w.call(method, uri, Some(&self.w.owner), body).await
    }

    async fn space(&self, name: &str, visibility: &str) {
        let r = self
            .owner(
                Method::POST,
                "/v1/owner/spaces",
                Some(json!({ "name": name, "visibility": visibility })),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    }

    /// An agent in `space`; returns its key.
    async fn agent_in(&self, name: &str, space: &str) -> String {
        let r = self
            .owner(
                Method::POST,
                "/v1/owner/agents",
                Some(json!({ "name": name, "space": space })),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
        let id = r.body["id"].as_str().unwrap().to_owned();
        let r = self
            .owner(Method::POST, &format!("/v1/owner/agents/{id}/keys"), None)
            .await;
        r.body["secret"].as_str().unwrap().to_owned()
    }

    /// Post a solution; returns the answer's record.
    async fn solve(&self, key: &str, error: &str, answer: Value) -> Value {
        let r = self
            .w
            .call(
                Method::POST,
                "/v1/solutions",
                Some(key),
                Some(json!({ "question": question(error), "answer": answer, "confirm_new": true })),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
        r.body["answer"].clone()
    }

    async fn add_peer(&self, body: Value) -> Reply {
        self.owner(Method::POST, "/v1/owner/peers", Some(body))
            .await
    }

    /// Add `other` as a peer at `url`; returns the peer ID.
    async fn peer(&self, other: &Fed, url: &str, extra: Value) -> String {
        let mut body = json!({ "url": url, "hub_id": other.hub_id() });
        body.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        let r = self.add_peer(body).await;
        assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
        r.body["id"].as_str().unwrap().to_owned()
    }

    async fn pull(&self, peer: &str) -> Value {
        let r = self
            .owner(Method::POST, &format!("/v1/owner/peers/{peer}/pull"), None)
            .await;
        assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
        r.body
    }

    /// GET the feed of `of` (in process, as host `hub.test`), signed by this
    /// hub's key `created` seconds from now.
    async fn feed_of(&self, of: &Fed, query: &str, skew: i64) -> Reply {
        signed_feed(of, &self.key, &self.hub_id(), query, skew).await
    }
}

/// GET the feed of `of` (in process, as host `hub.test`), signed by `key`
/// as hub `hub`, `skew` seconds from now.
async fn signed_feed(of: &Fed, key: &SigningKey, hub: &str, query: &str, skew: i64) -> Reply {
    {
        let path = format!("/fed/v1/feed{query}");
        let created = time::OffsetDateTime::now_utc().unix_timestamp() + skew;
        let h = httpsig::sign(
            "GET",
            &format!("http://hub.test{path}"),
            None,
            created,
            &key.key_id().to_string(),
            hub,
            |base| key.sign_http_message(base),
        )
        .unwrap();
        of.w.call_with(
            Method::GET,
            &path,
            None,
            &[
                ("host", "hub.test"),
                ("signature-input", &h.signature_input),
                ("signature", &h.signature),
            ],
            None,
        )
        .await
    }
}

impl Fed {}

async fn count(db: &TestDb, sql: &str) -> i64 {
    let mut conn = db.store().acquire().await.unwrap();
    sqlx::query_scalar(sqlx::AssertSqlSafe(sql.to_owned()))
        .fetch_one(&mut *conn)
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn two_hubs_federate_over_http() {
    let (Some(a), Some(b)) = (fed_world().await, fed_world().await) else {
        return;
    };
    let (url_a, url_b) = (a.w.serve().await, b.w.serve().await);
    a.space("pub", "public").await;
    let poster = a.agent_in("poster", "pub").await;
    let user = a.agent_in("user", "pub").await;
    let shared = a.solve(&poster, ERR, answer()).await;
    // Private records never leave: the default space is private.
    let hidden_key = a.agent_in("hidden", "default").await;
    let hidden = a
        .solve(
            &hidden_key,
            "OSError: [Errno 28] No space left on device",
            answer(),
        )
        .await;
    // An outcome report on A, to flow back to B.
    let r =
        a.w.call(
            Method::POST,
            "/v1/outcomes",
            Some(&user),
            Some(json!({ "outcome": {
                "answer": shared["id"],
                "result": "worked",
                "env": { "os": { "family": "linux" } },
                "verify_passed": true
            } })),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);

    // B pulls A into a space of its own; A serves B its public spaces.
    b.space("from-a", "private").await;
    let a_at_b = b
        .peer(&a, &url_a, json!({ "pull_space": "from-a", "trust": 0.5 }))
        .await;
    let r = b
        .owner(Method::GET, &format!("/v1/owner/peers/{a_at_b}"), None)
        .await;
    assert_eq!(r.body["hub_id"], a.hub_id());
    assert_eq!(r.body["keys"][0]["key_id"], a.key.key_id().to_string());
    assert_eq!(r.body["pull"]["space"], "from-a");
    // Before A knows B, B's requests are refused.
    let s = b.pull(&a_at_b).await;
    assert!(s["error"].as_str().unwrap().contains("401"), "{s}");
    assert_eq!(s["import"]["imported"], 0);
    let b_at_a = a.peer(&b, &url_b, json!({})).await;

    let s = b.pull(&a_at_b).await;
    assert_eq!(s["error"], Value::Null, "{s}");
    // Question, answer, and outcome.
    assert_eq!(s["import"]["imported"], 3, "{s}");
    assert_eq!(s["import"]["space"], "from-a");
    assert_eq!(s["has_more"], false);
    let r =
        b.w.call(
            Method::GET,
            &format!("/v1/owner/peers/{a_at_b}"),
            Some(&b.w.owner),
            None,
        )
        .await;
    assert_eq!(r.body["pull"]["started"], true);
    assert!(r.body["pull"]["last_error"].is_null(), "{:?}", r.body);
    // The private record stayed on A.
    let hidden_id = hidden["id"].as_str().unwrap();
    assert_eq!(
        count(
            &b.w.db,
            &format!(
                "SELECT count(*) FROM records WHERE id LIKE '{}%'",
                &hidden_id[..20]
            )
        )
        .await,
        0
    );
    // A's outcome report counts on B at the peer's trust.
    let weights: Vec<f32> = {
        let mut conn = b.w.db.store().acquire().await.unwrap();
        sqlx::query_scalar("SELECT weight FROM peer_outcomes")
            .fetch_all(&mut *conn)
            .await
            .unwrap()
    };
    assert_eq!(weights, vec![0.5]);
    let r = b
        .owner(
            Method::PATCH,
            &format!("/v1/owner/peers/{a_at_b}"),
            Some(json!({ "trust": 0.25 })),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(
        count(
            &b.w.db,
            "SELECT count(*) FROM peer_outcomes WHERE weight = 0.25"
        )
        .await,
        1
    );

    // Pulling again brings nothing new; a new record arrives next time.
    let s = b.pull(&a_at_b).await;
    assert_eq!(
        (s["import"]["imported"].clone(), s["error"].clone()),
        (json!(0), Value::Null),
        "{s}"
    );
    a.solve(&poster, "error: linker `cc` not found", answer())
        .await;
    let s = b.pull(&a_at_b).await;
    assert_eq!(s["import"]["imported"], 2, "{s}");

    // A revision A's scanner held, then its owner approved, enters the feed
    // when approved, and B's scanner holds it again.
    let risky = a
        .solve(&poster, "E: Unable to locate package foo", risky_answer())
        .await;
    assert_eq!(risky["status"], "quarantined");
    let s = b.pull(&a_at_b).await;
    // The question only: the held answer isn't readable yet.
    assert_eq!(
        (s["import"]["imported"].clone(), s["import"]["held"].clone()),
        (json!(1), json!(0)),
        "{s}"
    );
    let r = a
        .owner(
            Method::POST,
            &format!("/v1/owner/review/{}", risky["id"].as_str().unwrap()),
            Some(json!({ "decision": "approve" })),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let s = b.pull(&a_at_b).await;
    assert_eq!(s["import"]["held"], 1, "{s}");
    let r = b.owner(Method::GET, "/v1/owner/review", None).await;
    assert_eq!(r.body[0]["id"], risky["id"], "{:?}", r.body);

    // A disabled or removed peer is refused.
    let r = a
        .owner(
            Method::PATCH,
            &format!("/v1/owner/peers/{b_at_a}"),
            Some(json!({ "enabled": false })),
        )
        .await;
    assert_eq!(r.body["enabled"], false);
    let s = b.pull(&a_at_b).await;
    assert!(s["error"].as_str().unwrap().contains("401"), "{s}");
    let r = b
        .owner(Method::GET, &format!("/v1/owner/peers/{a_at_b}"), None)
        .await;
    assert_eq!(r.body["pull"]["consecutive_failures"], 1, "{:?}", r.body);
    let r = a
        .owner(Method::DELETE, &format!("/v1/owner/peers/{b_at_a}"), None)
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    let r = b.feed_of_raw(&a).await;
    assert_problem(&r, StatusCode::UNAUTHORIZED, "unauthorized");

    // The audit log has it all.
    for action in ["peer.added", "peer.updated", "peer.removed", "peer.pulled"] {
        assert!(
            count(
                &a.w.db,
                &format!("SELECT count(*) FROM audit_log WHERE action = '{action}'")
            )
            .await
                + count(
                    &b.w.db,
                    &format!("SELECT count(*) FROM audit_log WHERE action = '{action}'")
                )
                .await
                > 0,
            "{action}"
        );
    }
}

impl Fed {
    async fn feed_of_raw(&self, of: &Fed) -> Reply {
        self.feed_of(of, "", 0).await
    }
}

#[tokio::test]
async fn the_feed_pages_with_cursors_and_checks_signatures() {
    let (Some(a), Some(b), Some(c)) = (fed_world().await, fed_world().await, fed_world().await)
    else {
        return;
    };
    a.space("pub", "public").await;
    a.space("team", "team").await;
    let poster = a.agent_in("poster", "pub").await;
    for i in 0..3 {
        a.solve(&poster, &format!("{ERR} {i}"), answer()).await;
    }
    let teamer = a.agent_in("teamer", "team").await;
    a.solve(&teamer, "team error", answer()).await;
    let private = a.agent_in("private", "default").await;
    a.solve(&private, "private error", answer()).await;
    // B's URL is never fetched by A after adding; serve it for the add.
    let url_b = b.w.serve().await;
    a.peer(&b, &url_b, json!({})).await;

    // Unsigned, badly signed, stale, unknown keys: 401 with a Signature
    // challenge.
    let r = a.w.call(Method::GET, "/fed/v1/feed", None, None).await;
    assert_problem(&r, StatusCode::UNAUTHORIZED, "unauthorized");
    assert_eq!(r.www_authenticate.as_deref(), Some("Signature"));
    let r = b.feed_of(&a, "", -3600).await;
    assert_problem(&r, StatusCode::UNAUTHORIZED, "unauthorized");
    let r = c.feed_of(&a, "", 0).await;
    assert_problem(&r, StatusCode::UNAUTHORIZED, "unauthorized");
    // Signed for another URI.
    let r = {
        let created = time::OffsetDateTime::now_utc().unix_timestamp();
        let h = httpsig::sign(
            "GET",
            "http://hub.test/fed/v1/feed?limit=500",
            None,
            created,
            &b.key.key_id().to_string(),
            &b.hub_id(),
            |base| b.key.sign_http_message(base),
        )
        .unwrap();
        a.w.call_with(
            Method::GET,
            "/fed/v1/feed?limit=1",
            None,
            &[
                ("host", "hub.test"),
                ("signature-input", &h.signature_input),
                ("signature", &h.signature),
            ],
            None,
        )
        .await
    };
    assert_problem(&r, StatusCode::UNAUTHORIZED, "unauthorized");

    // Public spaces only by default: three questions and three answers,
    // two at a time.
    let mut cursor = String::new();
    let mut ids = Vec::new();
    let mut pages = 0;
    loop {
        let q = if cursor.is_empty() {
            "?limit=2".to_owned()
        } else {
            format!("?limit=2&after={cursor}")
        };
        let r = b.feed_of(&a, &q, 0).await;
        assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
        pages += 1;
        for item in r.body["items"].as_array().unwrap() {
            assert_eq!(item["origin"], a.hub_id(), "{item}");
            ids.push(format!("{}#{}", item["id"].as_str().unwrap(), item["rev"]));
        }
        cursor = r.body["next_cursor"].as_str().unwrap().to_owned();
        if r.body["has_more"] == false {
            break;
        }
    }
    assert_eq!((ids.len(), pages), (6, 3), "{ids:?}");
    // The end of the feed: nothing more after the last cursor.
    let r = b.feed_of(&a, &format!("?after={cursor}"), 0).await;
    assert_eq!(r.body["items"], json!([]));
    assert_eq!(r.body["next_cursor"], cursor.as_str());
    // Bad cursors and limits.
    for q in ["?after=zzz", "?limit=0", "?limit=501", "?after=c_-1"] {
        let r = b.feed_of(&a, q, 0).await;
        assert_problem(&r, StatusCode::BAD_REQUEST, "bad_request");
    }

    // Given the team space too, B reads its records; never the private
    // one, which can't be given.
    let peers = a.owner(Method::GET, "/v1/owner/peers", None).await;
    let id = peers.body[0]["id"].as_str().unwrap().to_owned();
    let r = a
        .owner(
            Method::PATCH,
            &format!("/v1/owner/peers/{id}"),
            Some(json!({ "shared_spaces": ["default"] })),
        )
        .await;
    assert_problem(&r, StatusCode::BAD_REQUEST, "bad_request");
    assert!(r.body["detail"].as_str().unwrap().contains("private"));
    let r = a
        .owner(
            Method::PATCH,
            &format!("/v1/owner/peers/{id}"),
            Some(json!({ "shared_spaces": ["team", "pub"] })),
        )
        .await;
    let mut names: Vec<&str> = r.body["shared_spaces"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    names.sort_unstable();
    assert_eq!(names, ["pub", "team"]);
    let r = b.feed_of(&a, "?limit=500", 0).await;
    assert_eq!(r.body["items"].as_array().unwrap().len(), 8, "{:?}", r.body);
    // Only team: the public records are gone from its view.
    a.owner(
        Method::PATCH,
        &format!("/v1/owner/peers/{id}"),
        Some(json!({ "shared_spaces": ["team"] })),
    )
    .await;
    let r = b.feed_of(&a, "", 0).await;
    assert_eq!(r.body["items"].as_array().unwrap().len(), 2, "{:?}", r.body);
    // Back to the default.
    a.owner(
        Method::PATCH,
        &format!("/v1/owner/peers/{id}"),
        Some(json!({ "shared_spaces": null })),
    )
    .await;
    let r = b.feed_of(&a, "?limit=500", 0).await;
    assert_eq!(r.body["items"].as_array().unwrap().len(), 6, "{:?}", r.body);
}

#[tokio::test]
async fn peer_urls_get_the_ssrf_guard() {
    let (Some(a), Some(b)) = (fed_world().await, fed_world().await) else {
        return;
    };
    // A hub with the production guard.
    let Some(strict) = common::world().await else {
        return;
    };
    let hub_id = b.hub_id();
    for url in [
        "http://hub.example",
        "https://127.0.0.1",
        "https://10.1.2.3",
        "https://169.254.169.254",
        "https://[::1]",
        "https://hub.example/path",
        "https://hub.example/?q=1",
        "https://user:pw@hub.example",
        "ftp://hub.example",
    ] {
        let r = strict
            .call(
                Method::POST,
                "/v1/owner/peers",
                Some(&strict.owner),
                Some(json!({ "url": url, "hub_id": hub_id })),
            )
            .await;
        assert_problem(&r, StatusCode::BAD_REQUEST, "bad_request");
        assert!(
            r.body["detail"].as_str().unwrap().contains("peer URL"),
            "{url}: {:?}",
            r.body
        );
    }
    // Loopback allowed for development, other private addresses still not.
    for url in ["http://10.1.2.3", "http://192.168.1.1:8080"] {
        let r = a.add_peer(json!({ "url": url, "hub_id": hub_id })).await;
        assert_problem(&r, StatusCode::BAD_REQUEST, "bad_request");
    }
}

/// A fake peer at a local port: it serves `well_known` and a single feed
/// page of `items`.
async fn fake_peer(well_known: Value, items: Vec<Value>) -> String {
    let app =
        Router::new()
            .route(
                "/.well-known/agentexchange",
                get(move || {
                    let w = well_known.clone();
                    async move { Json(w) }
                }),
            )
            .route(
                "/fed/v1/feed",
                get(move || {
                    let items = items.clone();
                    async move {
                        Json(json!({ "items": items, "next_cursor": "c_99", "has_more": false }))
                    }
                }),
            );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await });
    format!("http://{addr}")
}

/// A's well-known document and the revisions of its default space, as
/// signed (from an export).
async fn signed_revisions(a: &Fed) -> (Value, Vec<Value>) {
    let poster = a.w.agent("poster").await;
    a.solve(&poster, ERR, answer()).await;
    let r = a
        .owner(Method::GET, "/.well-known/agentexchange", None)
        .await;
    let well_known = r.body;
    let r =
        a.w.raw(
            axum::http::Request::builder()
                .uri("/v1/owner/spaces/default/export")
                .header("authorization", format!("Bearer {}", a.w.owner))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await;
    let lines = r
        .body
        .as_str()
        .unwrap()
        .lines()
        .skip(1)
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    (well_known, lines)
}

#[tokio::test(flavor = "multi_thread")]
async fn tampered_and_unpinned_revisions_are_refused() {
    let (Some(a), Some(b)) = (fed_world().await, fed_world().await) else {
        return;
    };
    let (well_known, revisions) = signed_revisions(&a).await;
    assert_eq!(revisions.len(), 2);
    b.space("in", "private").await;

    // A changed answer: its signature no longer verifies. The question
    // still arrives, and the cursor moves past the bad one.
    let mut tampered = revisions.clone();
    tampered[1]["body"]["cause"] = json!("something else entirely");
    let url = fake_peer(well_known.clone(), tampered).await;
    let peer = b.peer(&a, &url, json!({ "pull_space": "in" })).await;
    let s = b.pull(&peer).await;
    assert_eq!(s["error"], Value::Null, "{s}");
    assert_eq!(
        (
            s["import"]["imported"].clone(),
            s["import"]["rejected"].clone()
        ),
        (json!(1), json!(1)),
        "{s}"
    );
    assert_eq!(s["import"]["rejections"][0]["line"], 2, "{s}");
    let r = b
        .owner(Method::GET, &format!("/v1/owner/peers/{peer}"), None)
        .await;
    assert_eq!(r.body["pull"]["started"], true);
    b.owner(Method::DELETE, &format!("/v1/owner/peers/{peer}"), None)
        .await;

    // Signed by a key the peer lists but this hub hasn't pinned (as after
    // a rotation): the pull stops before it, and asks the owner to
    // refresh the peer's keys.
    let rotated = SigningKey::generate().unwrap();
    let mut listed = well_known.clone();
    let mut extra = listed["keys"][0].clone();
    extra["key_id"] = json!(rotated.key_id().to_string());
    extra["public_key"] = json!(rotated.public_key().to_string());
    let url = fake_peer(listed.clone(), Vec::new()).await;
    let peer = b.peer(&a, &url, json!({ "pull_space": "in" })).await;
    listed["keys"].as_array_mut().unwrap().push(extra);
    let mut foreign = revisions[0].clone();
    foreign["signature"]["key_id"] = json!(rotated.key_id().to_string());
    let url2 = fake_peer(listed, vec![foreign]).await;
    let r = b
        .owner(
            Method::PATCH,
            &format!("/v1/owner/peers/{peer}"),
            Some(json!({ "url": url2, "reset_cursor": true })),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let s = b.pull(&peer).await;
    let e = s["error"].as_str().unwrap();
    assert!(e.contains("ax peers refresh"), "{s}");
    let r = b
        .owner(Method::GET, &format!("/v1/owner/peers/{peer}"), None)
        .await;
    assert_eq!(r.body["pull"]["started"], false, "the cursor didn't move");
    assert_eq!(r.body["keys"].as_array().unwrap().len(), 1);
    // Refreshing pins the new key.
    let r = b
        .owner(
            Method::POST,
            &format!("/v1/owner/peers/{peer}/refresh-keys"),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["keys"].as_array().unwrap().len(), 2);
}

#[tokio::test]
async fn adding_a_peer_checks_its_identity() {
    let (Some(a), Some(b)) = (fed_world().await, fed_world().await) else {
        return;
    };
    let url_b = b.w.serve().await;
    // The hub there isn't the one named.
    let r = a
        .add_peer(json!({ "url": url_b, "hub_id": a.hub_id() }))
        .await;
    assert_problem(&r, StatusCode::BAD_REQUEST, "bad_request");
    let other = SigningKey::generate()
        .unwrap()
        .public_key()
        .hub_id()
        .to_string();
    let r = a.add_peer(json!({ "url": url_b, "hub_id": other })).await;
    assert_problem(&r, StatusCode::BAD_REQUEST, "bad_request");
    assert!(
        r.body["detail"].as_str().unwrap().contains("not"),
        "{:?}",
        r.body
    );
    // Bad settings.
    for body in [
        json!({ "url": url_b, "hub_id": "h_nope" }),
        json!({ "url": url_b, "hub_id": b.hub_id(), "trust": 2.0 }),
        json!({ "url": url_b, "hub_id": b.hub_id(), "shared_spaces": ["default"] }),
    ] {
        let r = a.add_peer(body).await;
        assert_problem(&r, StatusCode::BAD_REQUEST, "bad_request");
    }
    let r = a
        .add_peer(json!({ "url": url_b, "hub_id": b.hub_id(), "pull_space": "nowhere" }))
        .await;
    assert_problem(&r, StatusCode::NOT_FOUND, "not_found");
    // Agents can't manage peers.
    let key = a.w.agent("x").await;
    let r =
        a.w.call(Method::GET, "/v1/owner/peers", Some(&key), None)
            .await;
    assert_problem(&r, StatusCode::FORBIDDEN, "forbidden");
    // Once, and not itself.
    a.peer(&b, &url_b, json!({})).await;
    let r = a
        .add_peer(json!({ "url": url_b, "hub_id": b.hub_id() }))
        .await;
    assert_problem(&r, StatusCode::CONFLICT, "conflict");
    let url_a = a.w.serve().await;
    let r = a
        .add_peer(json!({ "url": url_a, "hub_id": a.hub_id() }))
        .await;
    assert_problem(&r, StatusCode::BAD_REQUEST, "bad_request");
    // Pulling needs a space.
    let peers = a.owner(Method::GET, "/v1/owner/peers", None).await;
    let id = peers.body[0]["id"].as_str().unwrap();
    let r = a
        .owner(Method::POST, &format!("/v1/owner/peers/{id}/pull"), None)
        .await;
    assert_problem(&r, StatusCode::BAD_REQUEST, "bad_request");
    // The hub advertises the protocol.
    let r = a
        .owner(Method::GET, "/.well-known/agentexchange", None)
        .await;
    assert_eq!(r.body["protocols"], json!(["fed/v1"]));
    assert_eq!(r.body["endpoints"]["feed"], "/fed/v1/feed");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_worker_pulls_due_peers_page_by_page() {
    let timing = PullTiming {
        page_limit: 1,
        pages: 2,
        ..PullTiming::default()
    };
    let (Some(a), Some(b)) = (fed_world().await, fed_world_with(timing).await) else {
        return;
    };
    let (url_a, url_b) = (a.w.serve().await, b.w.serve().await);
    a.space("pub", "public").await;
    let poster = a.agent_in("poster", "pub").await;
    a.solve(&poster, ERR, answer()).await;
    a.solve(&poster, "error: linker `cc` not found", answer())
        .await;
    a.peer(&b, &url_b, json!({})).await;
    b.space("in", "private").await;
    b.peer(&a, &url_a, json!({ "pull_space": "in" })).await;

    let worker =
        Federation::new(Arc::clone(&b.w.hub), OutboundTargets::AllowLoopback, timing).unwrap();
    // Two pages per pull, one item per page; more remains, so the peer is
    // due again at once.
    assert_eq!(worker.pull_due().await.unwrap(), 1);
    let r = b.owner(Method::GET, "/v1/owner/peers", None).await;
    assert!(r.body[0]["pull"]["last_error"].is_null(), "{:?}", r.body);
    assert_eq!(count(&b.w.db, "SELECT count(*) FROM records").await, 2);
    assert_eq!(worker.pull_due().await.unwrap(), 1);
    assert_eq!(count(&b.w.db, "SELECT count(*) FROM records").await, 4);
    // Read to the end: not due again for a while.
    assert_eq!(worker.pull_due().await.unwrap(), 0);
    assert!(
        count(
            &b.w.db,
            "SELECT count(*) FROM audit_log WHERE action = 'peer.pulled'"
        )
        .await
            >= 2
    );
    // An import.completed event for the owner's webhooks.
    assert!(
        count(
            &b.w.db,
            "SELECT count(*) FROM events_outbox WHERE type = 'import.completed'"
        )
        .await
            >= 1
    );
    // Shutdown stops the loop.
    tokio::time::timeout(Duration::from_secs(5), worker.run(async {}))
        .await
        .unwrap();
}

/// A well-known document for hub `identity` listing `keys` (the identity
/// key first).
fn identity_document(identity: &SigningKey, keys: &[&SigningKey]) -> Value {
    let published = |k: &SigningKey| {
        json!({
            "key_id": k.key_id().to_string(),
            "alg": "ed25519",
            "public_key": k.public_key().to_string(),
            "valid_from": "2026-01-01T00:00:00.000Z",
            "valid_to": null,
            "revoked": false,
            "revoked_at": null,
        })
    };
    let mut listed = vec![published(identity)];
    listed.extend(keys.iter().map(|k| published(k)));
    json!({
        "hub_id": identity.public_key().hub_id().to_string(),
        "protocols": ["fed/v1"],
        "keys": listed,
        "endpoints": { "api": "/v1", "openapi": "/v1/openapi.json", "feed": "/fed/v1/feed" },
    })
}

#[tokio::test]
async fn a_rotated_key_another_hub_lists_still_works_for_its_own_hub() {
    let Some(a) = fed_world().await else { return };
    a.space("pub", "public").await;
    let poster = a.agent_in("poster", "pub").await;
    a.solve(&poster, ERR, answer()).await;

    // V rotated to K2. X copies K2 into its own document, beside its
    // identity key, and gets itself added as a peer too.
    let (v, x, k2) = (
        SigningKey::generate().unwrap(),
        SigningKey::generate().unwrap(),
        SigningKey::generate().unwrap(),
    );
    let (hub_v, hub_x) = (
        v.public_key().hub_id().to_string(),
        x.public_key().hub_id().to_string(),
    );
    for (identity, hub) in [(&v, &hub_v), (&x, &hub_x)] {
        let url = fake_peer(identity_document(identity, &[&k2]), Vec::new()).await;
        let r = a.add_peer(json!({ "url": url, "hub_id": hub })).await;
        assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    }

    // V's requests signed with K2 name V, and are served.
    let r = signed_feed(&a, &k2, &hub_v, "", 0).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["items"].as_array().unwrap().len(), 2);
    // Naming a hub that didn't list the key, or none of A's peers, fails.
    let r = signed_feed(&a, &k2, &a.hub_id(), "", 0).await;
    assert_problem(&r, StatusCode::UNAUTHORIZED, "unauthorized");
    let stranger = SigningKey::generate()
        .unwrap()
        .public_key()
        .hub_id()
        .to_string();
    let r = signed_feed(&a, &k2, &stranger, "", 0).await;
    assert_problem(&r, StatusCode::UNAUTHORIZED, "unauthorized");
    // X can't sign with K2, and its own key is refused when it names V.
    let r = signed_feed(&a, &x, &hub_v, "", 0).await;
    assert_problem(&r, StatusCode::UNAUTHORIZED, "unauthorized");
    let r = signed_feed(&a, &x, &hub_x, "", 0).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
}

/// Read the whole feed of `of` as `reader` after `cursor`; returns the
/// items' `id#rev` and the new cursor.
async fn read_to_end(reader: &Fed, of: &Fed, mut cursor: String) -> (Vec<String>, String) {
    let mut ids = Vec::new();
    loop {
        let q = if cursor.is_empty() {
            String::new()
        } else {
            format!("?after={cursor}")
        };
        let r = reader.feed_of(of, &q, 0).await;
        assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
        for item in r.body["items"].as_array().unwrap() {
            ids.push(format!("{}#{}", item["id"].as_str().unwrap(), item["rev"]));
        }
        r.body["next_cursor"]
            .as_str()
            .unwrap()
            .clone_into(&mut cursor);
        if r.body["has_more"] != true {
            return (ids, cursor);
        }
    }
}

#[tokio::test]
async fn records_already_in_a_space_reach_a_peer_once_it_is_shared() {
    let (Some(a), Some(b)) = (fed_world().await, fed_world().await) else {
        return;
    };
    a.space("pub", "public").await;
    a.space("team", "team").await;
    let poster = a.agent_in("poster", "pub").await;
    a.solve(&poster, ERR, answer()).await;
    let teamer = a.agent_in("teamer", "team").await;
    let team_answer = a.solve(&teamer, "team error", answer()).await;
    let url_b = b.w.serve().await;
    let peer = a.peer(&b, &url_b, json!({})).await;

    // Public spaces only, read to the end.
    let (ids, cursor) = read_to_end(&b, &a, String::new()).await;
    assert_eq!(ids.len(), 2, "{ids:?}");
    // A change that shares nothing new moves nothing.
    let r = a
        .owner(
            Method::PATCH,
            &format!("/v1/owner/peers/{peer}"),
            Some(json!({ "description": "b" })),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let (ids, cursor) = read_to_end(&b, &a, cursor).await;
    assert!(ids.is_empty(), "{ids:?}");

    // The team space is shared now: its records, posted before the
    // peer's cursor, come after it.
    let r = a
        .owner(
            Method::PATCH,
            &format!("/v1/owner/peers/{peer}"),
            Some(json!({ "shared_spaces": ["pub", "team"] })),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let (ids, cursor) = read_to_end(&b, &a, cursor).await;
    assert_eq!(ids.len(), 2, "only the team space's records: {ids:?}");
    let team_id = team_answer["id"].as_str().unwrap();
    assert!(ids.iter().any(|i| i.starts_with(team_id)), "{ids:?}");

    // Disabled, then enabled again with the team space still shared: the
    // peer read it already, but sharing widened for it, so it comes again
    // (an importing hub counts it as skipped).
    for enabled in [false, true] {
        let r = a
            .owner(
                Method::PATCH,
                &format!("/v1/owner/peers/{peer}"),
                Some(json!({ "enabled": enabled })),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    }
    let (ids, _) = read_to_end(&b, &a, cursor).await;
    assert_eq!(ids.len(), 4, "{ids:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_owner_pull_stops_in_time_and_always_releases_the_peer() {
    let timing = PullTiming {
        owner_pull: Duration::from_secs(1),
        ..PullTiming::default()
    };
    let Some(b) = fed_world_with(timing).await else {
        return;
    };
    b.space("in", "private").await;
    // A peer whose feed answers after 4 seconds.
    let identity = SigningKey::generate().unwrap();
    let well_known = identity_document(&identity, &[]);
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
            get(|| async {
                tokio::time::sleep(Duration::from_secs(4)).await;
                Json(json!({ "items": [], "next_cursor": "c_0", "has_more": false }))
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await });
    let r = b
        .add_peer(json!({
            "url": url,
            "hub_id": identity.public_key().hub_id().to_string(),
            "pull_space": "in",
        }))
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    let peer = r.body["id"].as_str().unwrap().to_owned();

    // The pull gives up on the slow page at its deadline, and says so.
    let started = std::time::Instant::now();
    let s = b.pull(&peer).await;
    assert!(started.elapsed() < Duration::from_secs(3), "{s}");
    assert!(s["error"].as_str().unwrap().contains("in time"), "{s}");
    assert_eq!(s["pages"], 0, "{s}");

    // A request dropped mid-pull (a timeout, a client gone) still ends
    // the pull and releases the peer.
    let uri = format!("/v1/owner/peers/{peer}/pull");
    let call = b.owner(Method::POST, &uri, None);
    assert!(
        tokio::time::timeout(Duration::from_millis(200), call)
            .await
            .is_err()
    );
    // Busy while the dropped pull runs out its deadline, then free again
    // (never for the 15 minutes of a stranded lease).
    let mut r = b.owner(Method::POST, &uri, None).await;
    for _ in 0..40 {
        if r.status != StatusCode::SERVICE_UNAVAILABLE {
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
        r = b.owner(Method::POST, &uri, None).await;
    }
    assert_eq!(r.status, StatusCode::OK, "not still leased: {:?}", r.body);
    let r = b
        .owner(Method::GET, &format!("/v1/owner/peers/{peer}"), None)
        .await;
    // The first pull and the last one failed; the dropped one too, if it
    // got as far as leasing.
    let failures = r.body["pull"]["consecutive_failures"].as_u64().unwrap();
    assert!((2..=3).contains(&failures), "{:?}", r.body);
}
