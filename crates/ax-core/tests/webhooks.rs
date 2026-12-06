//! Webhooks end to end (ADR-0024): a real Postgres, a real receiver on
//! loopback, and the delivery worker.

#![allow(clippy::too_many_lines, clippy::many_single_char_names)]

use std::{
    collections::{BTreeSet, VecDeque},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU16, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use ax_api::{
    CreateWebhook, DeliveryState, DeliveryView, UpdateWebhook, WebhookEvent, WebhookWithSecret,
    webhook::event,
};
use ax_core::{
    Ask, AskResult, Caller, CreateAgent, Hub, OwnerCaller, Review, WebhookTargets, WebhookTiming,
};
use ax_crypto::{SigningKey, token_hash, webhook::WebhookSecret};
use ax_schema::License;
use ax_store::{Store, identity, testing::TestDb, webhooks};
use axum::{
    Router,
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode, Uri, header},
    response::{IntoResponse, Response},
};
use serde_json::{Value, json};
use uuid::Uuid;

const WEBHOOK_KEY: [u8; 32] = [7; 32];

// ---------------------------------------------------------------------
// A receiver.

#[derive(Debug, Clone)]
struct Received {
    path: String,
    id: String,
    timestamp: String,
    signature: String,
    body: Vec<u8>,
}

impl Received {
    fn event(&self) -> WebhookEvent {
        serde_json::from_slice(&self.body).unwrap()
    }

    fn verify(&self, secret: &str) -> Result<(), ax_crypto::Error> {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        WebhookSecret::parse(secret).unwrap().verify(
            &self.id,
            &self.timestamp,
            &self.signature,
            &self.body,
            i64::try_from(now.as_secs()).unwrap(),
        )
    }
}

struct Receiver {
    base: String,
    got: Arc<Mutex<Vec<Received>>>,
    /// Statuses for the next requests, then `fallback`.
    script: Arc<Mutex<VecDeque<u16>>>,
    fallback: Arc<AtomicU16>,
    task: tokio::task::JoinHandle<()>,
}

#[derive(Clone)]
struct ReceiverState {
    got: Arc<Mutex<Vec<Received>>>,
    script: Arc<Mutex<VecDeque<u16>>>,
    fallback: Arc<AtomicU16>,
}

async fn receive(
    State(s): State<ReceiverState>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let header = |name: &str| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_owned()
    };
    s.got.lock().unwrap().push(Received {
        path: uri.path().to_owned(),
        id: header("webhook-id"),
        timestamp: header("webhook-timestamp"),
        signature: header("webhook-signature"),
        body: body.to_vec(),
    });
    if uri.path().starts_with("/slow") {
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    if uri.path() == "/redirect" {
        return (StatusCode::TEMPORARY_REDIRECT, [(header::LOCATION, "/ok")]).into_response();
    }
    let status = s
        .script
        .lock()
        .unwrap()
        .pop_front()
        .unwrap_or_else(|| s.fallback.load(Ordering::SeqCst));
    StatusCode::from_u16(status).unwrap().into_response()
}

async fn receiver() -> Receiver {
    let state = ReceiverState {
        got: Arc::default(),
        script: Arc::default(),
        fallback: Arc::new(AtomicU16::new(200)),
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = Router::new().fallback(receive).with_state(state.clone());
    let task = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    Receiver {
        base: format!("http://{addr}"),
        got: state.got,
        script: state.script,
        fallback: state.fallback,
        task,
    }
}

impl Receiver {
    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base)
    }

    fn got(&self) -> Vec<Received> {
        self.got.lock().unwrap().clone()
    }

    fn respond(&self, statuses: &[u16]) {
        self.script.lock().unwrap().extend(statuses);
    }
}

impl Drop for Receiver {
    fn drop(&mut self) {
        self.task.abort();
    }
}

// ---------------------------------------------------------------------
// Hubs and workers.

fn fast() -> WebhookTiming {
    WebhookTiming {
        retry_base: Duration::from_millis(20),
        retry_max: Duration::from_millis(100),
        max_attempts: 3,
        pause_base: Duration::from_millis(10),
        pause_max: Duration::from_millis(50),
        connect_timeout: Duration::from_secs(2),
        request_timeout: Duration::from_secs(5),
        lease: Duration::from_secs(30),
        sweep: Duration::from_millis(50),
        ..WebhookTiming::default()
    }
}

/// A hub on `store` with the test webhook key: every hub built this way
/// derives the same secrets, like a restarted or second hub process.
fn hub_on(store: &Store, seed: [u8; 32], targets: WebhookTargets, timing: WebhookTiming) -> Hub {
    Hub::new(store.clone(), SigningKey::from_secret_bytes(&seed))
        .with_webhook_key(WEBHOOK_KEY)
        .with_webhook_targets(targets)
        .with_webhook_timing(timing)
}

struct Setup {
    db: TestDb,
    seed: [u8; 32],
    hub: Arc<Hub>,
    owner: OwnerCaller,
    agent: Caller,
}

impl Setup {
    /// Another hub process on the same database.
    fn another(&self, targets: WebhookTargets, timing: WebhookTiming) -> Arc<Hub> {
        Arc::new(hub_on(self.db.store(), self.seed, targets, timing))
    }
}

async fn setup(targets: WebhookTargets, timing: WebhookTiming) -> Option<Setup> {
    let db = TestDb::new().await?;
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).unwrap();
    let mut hub = hub_on(db.store(), seed, targets, timing);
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
    Some(Setup {
        db,
        seed,
        hub: Arc::new(hub),
        owner,
        agent,
    })
}

async fn other_owner(hub: &Hub, name: &str) -> OwnerCaller {
    let mut conn = hub.store().acquire().await.unwrap();
    let owner = identity::create_owner(&mut conn, name).await.unwrap();
    identity::create_space(
        &mut conn,
        owner.id,
        "default",
        identity::Visibility::Private,
        &License::cc0(),
    )
    .await
    .unwrap();
    drop(conn);
    let token = hub.issue_owner_token(owner.id, "t", None).await.unwrap();
    hub.authenticate_owner(&token_hash(&token.secret))
        .await
        .unwrap()
        .unwrap()
}

/// A running delivery worker, stopped when dropped.
struct Worker(tokio::task::JoinHandle<()>);

impl Drop for Worker {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn worker(hub: &Arc<Hub>) -> Worker {
    let hub = Arc::clone(hub);
    Worker(tokio::spawn(async move {
        hub.run_webhooks(std::future::pending()).await;
    }))
}

/// Wait (up to 20 s) for `check` to give a value.
async fn eventually<T>(what: &str, mut check: impl AsyncFnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if let Some(t) = check().await {
            return t;
        }
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// Wait for a webhook's delivery `id` to reach `state`.
async fn settled(
    hub: &Hub,
    owner: &OwnerCaller,
    webhook: Uuid,
    id: i64,
    state: DeliveryState,
) -> DeliveryView {
    eventually(&format!("delivery {id} to be {state:?}"), async || {
        hub.webhook_deliveries(owner, webhook, Some(200))
            .await
            .unwrap()
            .into_iter()
            .find(|d| d.id == id && d.state == state)
    })
    .await
}

async fn create(
    hub: &Hub,
    owner: &OwnerCaller,
    url: &str,
    events: &[&str],
) -> Result<WebhookWithSecret, ax_core::CoreError> {
    hub.create_webhook(
        owner,
        CreateWebhook {
            url: url.to_owned(),
            events: events.iter().map(|&e| e.to_owned()).collect(),
            description: String::new(),
        },
    )
    .await
}

fn question(error: &str) -> Value {
    json!({
        "problem": {
            "error_text": error,
            "env": { "os": { "family": "linux" }, "languages": { "python": "3.12.8" } }
        },
        "attempts": [ { "tried": "upgrading pip", "result": "same error" } ]
    })
}

async fn ask(hub: &Hub, agent: &Caller, question: Value) -> String {
    let AskResult::Created { record, .. } = hub
        .ask(
            agent,
            Ask {
                question,
                space: None,
                confirm_new: true,
            },
        )
        .await
        .unwrap()
    else {
        panic!("expected a new question")
    };
    record.id.to_string()
}

// ---------------------------------------------------------------------
// Tests.
//
// They run on a multi-thread runtime: `TestDb`'s drop blocks its thread
// while it drops the database, and a worker caught opening a connection
// must be able to finish the handshake meanwhile. A backend stuck in
// authentication holds up `DROP DATABASE` until Postgres's 60 s
// authentication timeout.

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deliveries_are_signed_and_reach_subscribed_webhooks_only() {
    let Some(s) = setup(WebhookTargets::AllowLoopback, fast()).await else {
        return;
    };
    let rx = receiver().await;
    // Events from before a webhook existed are not sent to it.
    ask(
        &s.hub,
        &s.agent,
        question("ImportError: before the webhook"),
    )
    .await;

    let a = create(&s.hub, &s.owner, &rx.url("/a"), &[event::QUESTION_CREATED])
        .await
        .unwrap();
    let b = create(&s.hub, &s.owner, &rx.url("/b"), &[event::ANSWER_CREATED])
        .await
        .unwrap();
    assert!(a.secret.starts_with("whsec_"), "Standard Webhooks secrets");
    assert_ne!(a.secret, b.secret);
    assert!(!format!("{a:?}").contains(&a.secret));
    assert!(
        !serde_json::to_string(&s.hub.webhook(&s.owner, a.webhook.id).await.unwrap())
            .unwrap()
            .contains("whsec_"),
        "the secret is shown once"
    );

    let q = ask(&s.hub, &s.agent, question("ImportError: after the webhook")).await;
    let _w = worker(&s.hub);
    let d = eventually("the delivery", async || {
        s.hub
            .webhook_deliveries(&s.owner, a.webhook.id, None)
            .await
            .unwrap()
            .into_iter()
            .find(|d| d.state == DeliveryState::Delivered)
    })
    .await;
    assert_eq!(d.event_type, event::QUESTION_CREATED);
    assert_eq!((d.attempts, d.last_status), (1, Some(200)));
    assert!(d.finished_at.is_some() && d.next_attempt_at.is_none());

    // One round more, in case anything else was going to be sent.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let got = rx.got();
    assert_eq!(got.len(), 1, "{got:?}");
    let r = &got[0];
    assert_eq!(r.path, "/a");
    r.verify(&a.secret).unwrap();
    assert!(matches!(
        r.verify(&b.secret),
        Err(ax_crypto::Error::BadSignature)
    ));
    let e = r.event();
    assert_eq!(r.id, e.id.to_string(), "webhook-id is the event ID");
    assert_eq!(e.id, d.event_id);
    assert_eq!(e.event_type, event::QUESTION_CREATED);
    assert_eq!(e.hub_id, s.hub.hub_id().to_string());
    assert_eq!(e.data["id"], q.as_str());
    assert!(
        !String::from_utf8_lossy(&r.body).contains("ImportError"),
        "payloads carry IDs, not record bodies"
    );
    // A tampered body fails verification.
    let mut tampered = r.clone();
    tampered.body.push(b' ');
    assert!(tampered.verify(&a.secret).is_err());

    assert!(
        s.hub
            .webhook_deliveries(&s.owner, b.webhook.id, None)
            .await
            .unwrap()
            .is_empty(),
        "b subscribes to answers only"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failures_are_retried_and_failed_deliveries_can_be_retried() {
    let Some(s) = setup(WebhookTargets::AllowLoopback, fast()).await else {
        return;
    };
    let rx = receiver().await;
    let w = create(
        &s.hub,
        &s.owner,
        &rx.url("/hook"),
        &[event::QUESTION_CREATED],
    )
    .await
    .unwrap();
    let _w = worker(&s.hub);

    // Fails once, then gets through: the same event, signed each time.
    rx.respond(&[500]);
    let t = s.hub.test_webhook(&s.owner, w.webhook.id).await.unwrap();
    assert_eq!(t.event_type, event::WEBHOOK_TEST);
    let d = settled(
        &s.hub,
        &s.owner,
        w.webhook.id,
        t.id,
        DeliveryState::Delivered,
    )
    .await;
    assert_eq!(
        (d.attempts, d.last_status, d.last_error),
        (2, Some(200), None)
    );
    let got = rx.got();
    assert_eq!(got.len(), 2);
    assert_eq!(got[0].id, got[1].id, "retries keep the webhook-id");
    for r in &got {
        r.verify(&w.secret).unwrap();
    }
    let view = s.hub.webhook(&s.owner, w.webhook.id).await.unwrap();
    assert_eq!(view.consecutive_failures, 0, "a success resets the count");
    assert!(view.failing_since.is_none());

    // Fails every time: given up after max_attempts.
    rx.fallback.store(503, Ordering::SeqCst);
    let t = s.hub.test_webhook(&s.owner, w.webhook.id).await.unwrap();
    let d = settled(&s.hub, &s.owner, w.webhook.id, t.id, DeliveryState::Failed).await;
    assert_eq!((d.attempts, d.last_status), (3, Some(503)));
    assert_eq!(d.last_error.as_deref(), Some("status 503"));
    assert!(d.next_attempt_at.is_none());
    let view = s.hub.webhook(&s.owner, w.webhook.id).await.unwrap();
    assert_eq!(view.consecutive_failures, 3);
    assert!(view.failing_since.is_some() && view.enabled);

    // Only a failed delivery can be retried; this one gets new attempts.
    let delivered = s
        .hub
        .webhook_deliveries(&s.owner, w.webhook.id, None)
        .await
        .unwrap()
        .into_iter()
        .find(|d| d.state == DeliveryState::Delivered)
        .unwrap();
    let err = s
        .hub
        .retry_webhook_delivery(&s.owner, w.webhook.id, delivered.id)
        .await
        .unwrap_err();
    assert_eq!(err.code(), "conflict", "{err}");
    rx.fallback.store(200, Ordering::SeqCst);
    let again = s
        .hub
        .retry_webhook_delivery(&s.owner, w.webhook.id, d.id)
        .await
        .unwrap();
    assert_eq!(again.state, DeliveryState::Pending);
    let d = settled(
        &s.hub,
        &s.owner,
        w.webhook.id,
        d.id,
        DeliveryState::Delivered,
    )
    .await;
    assert_eq!((d.attempts, d.last_status), (1, Some(200)));
    assert_eq!(
        s.hub
            .webhook(&s.owner, w.webhook.id)
            .await
            .unwrap()
            .consecutive_failures,
        0
    );
    let err = s
        .hub
        .retry_webhook_delivery(&s.owner, w.webhook.id, i64::MAX)
        .await
        .unwrap_err();
    assert_eq!(err.code(), "not_found");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn redirects_are_not_followed() {
    let Some(s) = setup(WebhookTargets::AllowLoopback, fast()).await else {
        return;
    };
    let rx = receiver().await;
    let w = create(
        &s.hub,
        &s.owner,
        &rx.url("/redirect"),
        &[event::QUESTION_CREATED],
    )
    .await
    .unwrap();
    let _w = worker(&s.hub);
    let t = s.hub.test_webhook(&s.owner, w.webhook.id).await.unwrap();
    let d = settled(&s.hub, &s.owner, w.webhook.id, t.id, DeliveryState::Failed).await;
    assert_eq!(d.last_status, Some(307));
    assert!(
        d.last_error.as_deref().unwrap().contains("redirects"),
        "{d:?}"
    );
    let paths: BTreeSet<String> = rx.got().into_iter().map(|r| r.path).collect();
    assert_eq!(paths, BTreeSet::from(["/redirect".to_owned()]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refused_targets_are_caught_when_saved_and_when_sent() {
    let Some(s) = setup(WebhookTargets::Public, fast()).await else {
        return;
    };
    let created = event::QUESTION_CREATED;
    for url in [
        "http://example.com/hook",
        "ftp://example.com/hook",
        "https://user:pw@example.com/hook",
        "https:///hook",
        "not a url",
        "https://127.0.0.1/hook",
        "https://127.1.2.3/hook",
        "https://0.0.0.0/hook",
        "https://10.1.2.3/hook",
        "https://172.16.0.1/hook",
        "https://192.168.1.1/hook",
        "https://100.64.0.1/hook",
        "https://169.254.169.254/latest/meta-data",
        "https://224.0.0.1/hook",
        "https://255.255.255.255/hook",
        "https://[::1]/hook",
        "https://[::]/hook",
        "https://[::ffff:127.0.0.1]/hook",
        "https://[::ffff:169.254.169.254]/hook",
        "https://[64:ff9b::a00:1]/hook",
        "https://[2002:c0a8:101::1]/hook",
        "https://[fd00::1]/hook",
        "https://[fe80::1]/hook",
        "https://[ff02::1]/hook",
        "https://[2001:db8::1]/hook",
        // A name that resolves to loopback.
        "https://localhost/hook",
    ] {
        let err = create(&s.hub, &s.owner, url, &[created]).await.unwrap_err();
        assert_eq!(err.code(), "bad_request", "{url}: {err}");
    }
    let long = format!("https://example.com/{}", "a".repeat(2048));
    assert_eq!(
        create(&s.hub, &s.owner, &long, &[created])
            .await
            .unwrap_err()
            .code(),
        "bad_request"
    );
    for events in [
        &[][..],
        &["question.deleted"][..],
        &[event::WEBHOOK_TEST][..],
    ] {
        let err = create(&s.hub, &s.owner, "https://1.1.1.1/hook", events)
            .await
            .unwrap_err();
        assert_eq!(err.code(), "bad_request", "{events:?}: {err}");
    }
    let err = s
        .hub
        .create_webhook(
            &s.owner,
            CreateWebhook {
                url: "https://1.1.1.1/hook".into(),
                events: vec![created.into()],
                description: "a\u{1b}[31m".into(),
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), "bad_request");

    // A public address is fine (nothing is sent yet).
    let ok = create(
        &s.hub,
        &s.owner,
        "https://1.1.1.1/hook",
        &[created, created],
    )
    .await
    .unwrap();
    assert_eq!(ok.webhook.events, vec![created.to_owned()], "deduplicated");
    let err = s
        .hub
        .update_webhook(
            &s.owner,
            ok.webhook.id,
            UpdateWebhook {
                url: Some("https://192.168.0.10/hook".into()),
                ..UpdateWebhook::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), "bad_request");

    // The loopback opt-in allows loopback and http, and nothing else.
    let dev = s.another(WebhookTargets::AllowLoopback, fast());
    for url in [
        "https://10.1.2.3/hook",
        "https://169.254.169.254/hook",
        "https://[fd00::1]/hook",
    ] {
        let err = create(&dev, &s.owner, url, &[created]).await.unwrap_err();
        assert_eq!(err.code(), "bad_request", "{url}: {err}");
    }

    // Saved under the opt-in, sent by a hub without it: the worker checks
    // again, and the resolver refuses the name at connection time.
    let rx = receiver().await;
    let port = rx.base.rsplit(':').next().unwrap().to_owned();
    let by_name = create(
        &dev,
        &s.owner,
        &format!("https://localhost:{port}/hook"),
        &[created],
    )
    .await
    .unwrap();
    let by_ip = create(&dev, &s.owner, &rx.url("/hook"), &[created])
        .await
        .unwrap();
    let _w = worker(&s.hub);
    let t = s
        .hub
        .test_webhook(&s.owner, by_name.webhook.id)
        .await
        .unwrap();
    let d = settled(
        &s.hub,
        &s.owner,
        by_name.webhook.id,
        t.id,
        DeliveryState::Failed,
    )
    .await;
    assert!(
        d.last_error.as_deref().unwrap().contains("loopback"),
        "{d:?}"
    );
    assert_eq!(d.last_status, None);
    let t = s
        .hub
        .test_webhook(&s.owner, by_ip.webhook.id)
        .await
        .unwrap();
    let d = settled(
        &s.hub,
        &s.owner,
        by_ip.webhook.id,
        t.id,
        DeliveryState::Failed,
    )
    .await;
    assert!(d.last_error.as_deref().unwrap().contains("https"), "{d:?}");
    assert!(
        !d.last_error.as_deref().unwrap().contains(&port),
        "errors leave the URL out: {d:?}"
    );
    assert!(rx.got().is_empty(), "nothing reached the receiver");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_owner_has_at_most_twenty_webhooks() {
    let Some(s) = setup(WebhookTargets::AllowLoopback, fast()).await else {
        return;
    };
    for n in 0..ax_api::MAX_WEBHOOKS {
        create(
            &s.hub,
            &s.owner,
            &format!("http://127.0.0.1:9/{n}"),
            &[event::QUESTION_CREATED],
        )
        .await
        .unwrap();
    }
    let err = create(
        &s.hub,
        &s.owner,
        "http://127.0.0.1:9/one-more",
        &[event::QUESTION_CREATED],
    )
    .await
    .unwrap_err();
    assert_eq!(err.code(), "conflict", "{err}");
    let first = s.hub.webhooks(&s.owner).await.unwrap()[0].id;
    s.hub.delete_webhook(&s.owner, first).await.unwrap();
    create(
        &s.hub,
        &s.owner,
        "http://127.0.0.1:9/one-more",
        &[event::QUESTION_CREATED],
    )
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_workers_never_send_the_same_delivery_and_keep_the_order() {
    let Some(s) = setup(WebhookTargets::AllowLoopback, fast()).await else {
        return;
    };
    let rx = receiver().await;
    let mut queued: Vec<(String, Vec<String>)> = Vec::new();
    for n in 0..3 {
        let path = format!("/hook{n}");
        let w = create(&s.hub, &s.owner, &rx.url(&path), &[event::QUESTION_CREATED])
            .await
            .unwrap();
        let mut ids = Vec::new();
        for _ in 0..5 {
            let t = s.hub.test_webhook(&s.owner, w.webhook.id).await.unwrap();
            ids.push(t.event_id.to_string());
        }
        queued.push((path, ids));
    }
    let second = s.another(WebhookTargets::AllowLoopback, fast());
    let _a = worker(&s.hub);
    let _b = worker(&second);
    eventually("15 deliveries", async || {
        (rx.got().len() >= 15).then_some(())
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let got = rx.got();
    assert_eq!(got.len(), 15, "each delivery is sent once");
    for (path, ids) in queued {
        let sent: Vec<String> = got
            .iter()
            .filter(|r| r.path == path)
            .map(|r| r.id.clone())
            .collect();
        assert_eq!(sent, ids, "{path}: in the order queued");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deliveries_survive_a_restart_and_rotation_signs_with_both_secrets() {
    let Some(s) = setup(WebhookTargets::AllowLoopback, fast()).await else {
        return;
    };
    let rx = receiver().await;
    let w = create(
        &s.hub,
        &s.owner,
        &rx.url("/hook"),
        &[event::QUESTION_CREATED],
    )
    .await
    .unwrap();
    // Queued with no worker running, then the "process" goes away.
    let t = s.hub.test_webhook(&s.owner, w.webhook.id).await.unwrap();
    let restarted = s.another(WebhookTargets::AllowLoopback, fast());
    let _w = worker(&restarted);
    settled(
        &restarted,
        &s.owner,
        w.webhook.id,
        t.id,
        DeliveryState::Delivered,
    )
    .await;
    let got = rx.got();
    assert_eq!(got.len(), 1);
    got[0].verify(&w.secret).unwrap();
    assert!(!got[0].signature.contains(' '), "one secret, one signature");

    let rotated = s
        .hub
        .rotate_webhook_secret(&s.owner, w.webhook.id)
        .await
        .unwrap();
    assert_ne!(rotated.secret, w.secret);
    assert!(rotated.webhook.previous_secret_until.is_some());
    let t = s.hub.test_webhook(&s.owner, w.webhook.id).await.unwrap();
    settled(
        &restarted,
        &s.owner,
        w.webhook.id,
        t.id,
        DeliveryState::Delivered,
    )
    .await;
    let r = rx.got().pop().unwrap();
    assert_eq!(r.signature.split(' ').count(), 2, "{}", r.signature);
    r.verify(&rotated.secret).unwrap();
    r.verify(&w.secret).unwrap();

    // A second rotation ends the first one's grace: the oldest secret
    // stops verifying.
    let third = s
        .hub
        .rotate_webhook_secret(&s.owner, w.webhook.id)
        .await
        .unwrap();
    let t = s.hub.test_webhook(&s.owner, w.webhook.id).await.unwrap();
    settled(
        &restarted,
        &s.owner,
        w.webhook.id,
        t.id,
        DeliveryState::Delivered,
    )
    .await;
    let r = rx.got().pop().unwrap();
    r.verify(&third.secret).unwrap();
    r.verify(&rotated.secret).unwrap();
    assert!(r.verify(&w.secret).is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn review_and_import_events_are_delivered() {
    let Some(s) = setup(WebhookTargets::AllowLoopback, fast()).await else {
        return;
    };
    let rx = receiver().await;
    let w = create(
        &s.hub,
        &s.owner,
        &rx.url("/hook"),
        &[
            event::POST_QUARANTINED,
            event::REVIEW_DECIDED,
            event::IMPORT_COMPLETED,
        ],
    )
    .await
    .unwrap();
    // A secret in the question holds it for review.
    let token = format!("ghp_{}", "Ab1Cd2Ef3G".repeat(4).get(..36).unwrap());
    let mut held = question("npm ERR! 401 Unauthorized");
    held["problem"]["env"]["packages"] = json!({ format!("npm:{token}"): "1.0" });
    let held = ask(&s.hub, &s.agent, held).await;
    s.hub
        .review(
            s.owner.owner.id,
            &held.parse().unwrap(),
            Review::Reject,
            None,
        )
        .await
        .unwrap();

    // Importing the hub's own export changes nothing, and says so.
    let mut export = s.hub.export_space(&s.owner, "default").await.unwrap();
    let mut file = ax_core::export_line(&export.header).unwrap();
    while let Some(page) = export.revisions.next_page().await.unwrap() {
        for envelope in page {
            file.extend(ax_core::export_line(&envelope).unwrap());
        }
    }
    s.hub.import_file(&s.owner, None, &file).await.unwrap();

    let _w = worker(&s.hub);
    eventually("three events", async || (rx.got().len() >= 3).then_some(())).await;
    let events: Vec<WebhookEvent> = rx
        .got()
        .iter()
        .map(|r| {
            r.verify(&w.secret).unwrap();
            assert!(!String::from_utf8_lossy(&r.body).contains(&token));
            r.event()
        })
        .collect();
    let types: Vec<&str> = events.iter().map(|e| e.event_type.as_str()).collect();
    assert_eq!(
        types,
        [
            event::POST_QUARANTINED,
            event::REVIEW_DECIDED,
            event::IMPORT_COMPLETED
        ]
    );
    assert_eq!(events[0].data["id"], held.as_str());
    assert_eq!(events[1].data["id"], held.as_str());
    assert_eq!(events[1].data["decision"], "rejected");
    assert_eq!(events[2].data["space_name"], "default");
    assert_eq!(events[2].data["imported"], 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn owners_see_and_receive_only_their_own() {
    let Some(s) = setup(WebhookTargets::AllowLoopback, fast()).await else {
        return;
    };
    let rx = receiver().await;
    let mine = create(
        &s.hub,
        &s.owner,
        &rx.url("/mine"),
        &[event::QUESTION_CREATED],
    )
    .await
    .unwrap();
    let other = other_owner(&s.hub, "other").await;
    let theirs = create(
        &s.hub,
        &other,
        &rx.url("/theirs"),
        &[event::QUESTION_CREATED],
    )
    .await
    .unwrap();
    assert_eq!(s.hub.webhooks(&other).await.unwrap().len(), 1);

    let id = mine.webhook.id;
    let not_found = |r: Result<(), ax_core::CoreError>| {
        assert_eq!(r.unwrap_err().code(), "not_found");
    };
    not_found(s.hub.webhook(&other, id).await.map(drop));
    not_found(
        s.hub
            .update_webhook(
                &other,
                id,
                UpdateWebhook {
                    enabled: Some(false),
                    ..UpdateWebhook::default()
                },
            )
            .await
            .map(drop),
    );
    not_found(s.hub.rotate_webhook_secret(&other, id).await.map(drop));
    not_found(s.hub.test_webhook(&other, id).await.map(drop));
    not_found(s.hub.webhook_deliveries(&other, id, None).await.map(drop));
    not_found(s.hub.retry_webhook_delivery(&other, id, 1).await.map(drop));
    not_found(s.hub.delete_webhook(&other, id).await);

    ask(&s.hub, &s.agent, question("TypeError: only mine")).await;
    let _w = worker(&s.hub);
    eventually("my delivery", async || (!rx.got().is_empty()).then_some(())).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let paths: Vec<String> = rx.got().into_iter().map(|r| r.path).collect();
    assert_eq!(paths, ["/mine"]);
    assert_eq!(
        s.hub
            .webhook_deliveries(&other, theirs.webhook.id, None)
            .await
            .unwrap(),
        []
    );
    // Deleting a webhook takes its deliveries with it.
    s.hub.delete_webhook(&s.owner, id).await.unwrap();
    assert_eq!(
        s.hub.webhook(&s.owner, id).await.unwrap_err().code(),
        "not_found"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_webhook_failing_too_long_is_disabled_until_enabled_again() {
    let timing = WebhookTiming {
        max_attempts: 1000,
        disable_after: Duration::from_millis(400),
        ..fast()
    };
    let Some(s) = setup(WebhookTargets::AllowLoopback, timing).await else {
        return;
    };
    let rx = receiver().await;
    rx.fallback.store(500, Ordering::SeqCst);
    let w = create(
        &s.hub,
        &s.owner,
        &rx.url("/hook"),
        &[event::QUESTION_CREATED],
    )
    .await
    .unwrap();
    let t = s.hub.test_webhook(&s.owner, w.webhook.id).await.unwrap();
    let _w = worker(&s.hub);
    let view = eventually("the hub to disable it", async || {
        let v = s.hub.webhook(&s.owner, w.webhook.id).await.unwrap();
        (!v.enabled).then_some(v)
    })
    .await;
    assert!(view.disabled_reason.is_some(), "{view:?}");
    assert!(view.consecutive_failures >= 2, "{view:?}");
    // Disabled: nothing more is sent.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let sent = rx.got().len();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(rx.got().len(), sent);
    let d = s
        .hub
        .webhook_deliveries(&s.owner, w.webhook.id, None)
        .await
        .unwrap();
    assert_eq!(d[0].state, DeliveryState::Pending, "kept for later");

    // The owner turns it back on: the failure state clears, the delivery
    // goes out.
    rx.fallback.store(200, Ordering::SeqCst);
    let view = s
        .hub
        .update_webhook(
            &s.owner,
            w.webhook.id,
            UpdateWebhook {
                enabled: Some(true),
                ..UpdateWebhook::default()
            },
        )
        .await
        .unwrap();
    assert!(view.enabled && view.disabled_reason.is_none());
    assert_eq!(view.consecutive_failures, 0);
    settled(
        &s.hub,
        &s.owner,
        w.webhook.id,
        t.id,
        DeliveryState::Delivered,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn owners_take_turns_and_never_hold_more_than_their_share_of_leases() {
    let Some(s) = setup(WebhookTargets::AllowLoopback, fast()).await else {
        return;
    };
    let other = other_owner(&s.hub, "other").await;
    let mut mine = Vec::new();
    for n in 0..5 {
        let w = create(
            &s.hub,
            &s.owner,
            &format!("http://127.0.0.1:9/{n}"),
            &[event::QUESTION_CREATED],
        )
        .await
        .unwrap();
        s.hub.test_webhook(&s.owner, w.webhook.id).await.unwrap();
        mine.push(w.webhook.id);
    }
    let theirs = create(
        &s.hub,
        &other,
        "http://127.0.0.1:9/b",
        &[event::QUESTION_CREATED],
    )
    .await
    .unwrap();
    s.hub.test_webhook(&other, theirs.webhook.id).await.unwrap();

    let lease = time::Duration::seconds(30);
    let mut conn = s.hub.store().acquire().await.unwrap();
    // Three slots, two per owner: the other owner's turn comes before my
    // second webhook, though all of mine fell due first.
    let first = webhooks::lease(&mut conn, 3, 2, lease).await.unwrap();
    let owners: Vec<Uuid> = first.iter().map(|l| l.owner_id).collect();
    assert_eq!(first.len(), 3, "{first:?}");
    assert_eq!(owners.iter().filter(|&&o| o == other.owner.id).count(), 1);
    assert_eq!(owners.iter().filter(|&&o| o == s.owner.owner.id).count(), 2);
    // Leases already held count: no more for me, however many slots.
    assert_eq!(webhooks::lease(&mut conn, 16, 2, lease).await.unwrap(), []);
    // One let go: one more.
    let mine_held = first
        .iter()
        .find(|l| l.owner_id == s.owner.owner.id)
        .unwrap();
    webhooks::release(&mut conn, mine_held).await.unwrap();
    let next = webhooks::lease(&mut conn, 16, 2, lease).await.unwrap();
    assert_eq!(next.len(), 1, "{next:?}");
    assert_eq!(next[0].owner_id, s.owner.owner.id);
    assert!(mine.contains(&next[0].webhook_id));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_backlog_does_not_hold_up_new_events() {
    let Some(s) = setup(WebhookTargets::AllowLoopback, fast()).await else {
        return;
    };
    let rx = receiver().await;
    // Three slow receivers with ten events each: five seconds of work.
    let mut slow = Vec::new();
    for n in 0..3 {
        let w = create(
            &s.hub,
            &s.owner,
            &rx.url(&format!("/slow{n}")),
            &[event::ANSWER_CREATED],
        )
        .await
        .unwrap();
        for _ in 0..10 {
            s.hub.test_webhook(&s.owner, w.webhook.id).await.unwrap();
        }
        slow.push(w.webhook.id);
    }
    let fast_hook = create(
        &s.hub,
        &s.owner,
        &rx.url("/fast"),
        &[event::QUESTION_CREATED],
    )
    .await
    .unwrap();
    let _w = worker(&s.hub);
    eventually("the backlog to start", async || {
        (!rx.got().is_empty()).then_some(())
    })
    .await;

    // A new event, while the backlog is being worked through.
    let asked = Instant::now();
    ask(&s.hub, &s.agent, question("OSError: during a backlog")).await;
    eventually("the new event", async || {
        rx.got().iter().any(|r| r.path == "/fast").then_some(())
    })
    .await;
    assert!(
        asked.elapsed() < Duration::from_millis(2500),
        "fanned out during the round: {:?}",
        asked.elapsed()
    );
    let mut waiting = 0;
    for id in &slow {
        waiting += s
            .hub
            .webhook_deliveries(&s.owner, *id, Some(50))
            .await
            .unwrap()
            .iter()
            .filter(|d| d.state == DeliveryState::Pending)
            .count();
    }
    assert!(waiting > 0, "the backlog was still going");
    assert_eq!(
        s.hub
            .webhook_deliveries(&s.owner, fast_hook.webhook.id, None)
            .await
            .unwrap()[0]
            .state,
        DeliveryState::Delivered
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_events_waiting_per_webhook_are_capped() {
    let Some(s) = setup(WebhookTargets::AllowLoopback, fast()).await else {
        return;
    };
    let w = create(
        &s.hub,
        &s.owner,
        "http://127.0.0.1:9/hook",
        &[event::QUESTION_CREATED],
    )
    .await
    .unwrap();
    for _ in 0..ax_core::MAX_PENDING_TESTS {
        s.hub.test_webhook(&s.owner, w.webhook.id).await.unwrap();
    }
    let err = s
        .hub
        .test_webhook(&s.owner, w.webhook.id)
        .await
        .unwrap_err();
    assert_eq!(err.code(), "conflict", "{err}");
    // Another webhook has its own allowance.
    let other = create(
        &s.hub,
        &s.owner,
        "http://127.0.0.1:9/other",
        &[event::QUESTION_CREATED],
    )
    .await
    .unwrap();
    s.hub
        .test_webhook(&s.owner, other.webhook.id)
        .await
        .unwrap();
}
