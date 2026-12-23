//! Owner sign-in end to end (ADR-0014, ADR-0025): first-boot setup with a
//! passkey, sessions with the `Origin` check and re-authentication,
//! recovery codes and recovery enrollment, and the CLI device flow with its
//! refreshable grants. A software passkey stands in for the browser.

#![allow(clippy::too_many_lines)]

mod common;

use std::num::NonZeroU32;

use ax_hub::{Options, RateLimit};
use axum::http::{Method, StatusCode, header};
use common::{PUBLIC_URL, Reply, World, assert_problem, first_boot, passkey::SoftPasskey};
use serde_json::{Value, json};

const RP_ID: &str = "hub.test";

/// A browser on the hub's pages: it sends the session cookie and the hub's
/// `Origin`.
struct Browser<'a> {
    w: &'a World,
    cookie: Option<String>,
    origin: Option<&'a str>,
}

impl<'a> Browser<'a> {
    fn new(w: &'a World) -> Self {
        Self {
            w,
            cookie: None,
            origin: Some(PUBLIC_URL),
        }
    }

    async fn call(&self, method: Method, uri: &str, body: Option<Value>) -> Reply {
        let cookie = self
            .cookie
            .as_ref()
            .map(|c| format!("__Host-ax_session={c}"));
        let mut headers: Vec<(&str, &str)> = vec![("user-agent", "TestBrowser/1.0")];
        if let Some(c) = &cookie {
            headers.push(("cookie", c));
        }
        if let Some(o) = self.origin {
            headers.push(("origin", o));
        }
        self.w.call_with(method, uri, None, &headers, body).await
    }

    /// Keep the session cookie a sign-in set.
    fn take_cookie(&mut self, r: &Reply) {
        let set = r
            .headers
            .get(header::SET_COOKIE)
            .expect("a sign-in sets the session cookie")
            .to_str()
            .unwrap();
        for attr in ["HttpOnly", "Secure", "SameSite=Strict", "Path=/"] {
            assert!(set.contains(attr), "cookie without {attr}: {set}");
        }
        let value = set
            .strip_prefix("__Host-ax_session=")
            .and_then(|v| v.split(';').next())
            .unwrap();
        assert!(value.starts_with("axw_"));
        self.cookie = Some(value.to_owned());
    }

    async fn setup(&mut self, token: &str, key: &mut SoftPasskey) -> Reply {
        let r = self
            .call(
                Method::POST,
                "/v1/auth/setup/start",
                Some(json!({ "token": token, "display_name": "Ada" })),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
        let credential = key.register(&r.body["options"], PUBLIC_URL);
        let r = self
            .call(
                Method::POST,
                "/v1/auth/setup/finish",
                Some(json!({
                    "token": token,
                    "challenge_id": r.body["challenge_id"],
                    "credential": credential,
                    "label": "laptop",
                })),
            )
            .await;
        if r.status == StatusCode::OK {
            self.take_cookie(&r);
        }
        r
    }

    async fn login(&mut self, key: &mut SoftPasskey) -> Reply {
        let r = self.call(Method::POST, "/v1/auth/login/start", None).await;
        assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
        assert!(
            r.body["options"]["publicKey"]["allowCredentials"]
                .as_array()
                .is_none_or(Vec::is_empty),
            "sign-in must not list credential IDs"
        );
        let credential = key.assert(&r.body["options"], PUBLIC_URL, RP_ID);
        let r = self
            .call(
                Method::POST,
                "/v1/auth/login/finish",
                Some(json!({ "challenge_id": r.body["challenge_id"], "credential": credential })),
            )
            .await;
        if r.status == StatusCode::OK {
            self.take_cookie(&r);
        }
        r
    }

    async fn reauth(&self, key: &mut SoftPasskey) -> Reply {
        let r = self.call(Method::POST, "/v1/auth/reauth/start", None).await;
        assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
        let credential = key.assert(&r.body["options"], PUBLIC_URL, RP_ID);
        self.call(
            Method::POST,
            "/v1/auth/reauth/finish",
            Some(json!({ "challenge_id": r.body["challenge_id"], "credential": credential })),
        )
        .await
    }
}

/// Age every session's last passkey check past the 5-minute window.
async fn make_stale(w: &World) {
    let mut conn = w.hub.store().acquire().await.unwrap();
    ax_store::sqlx::query("UPDATE owner_sessions SET reauth_at = now() - interval '10 minutes'")
        .execute(&mut *conn)
        .await
        .unwrap();
}

async fn setup_token(w: &World) -> String {
    w.hub
        .issue_setup_token()
        .await
        .unwrap()
        .expect("no owner yet")
        .as_str()
        .to_owned()
}

#[tokio::test]
async fn first_boot_setup_sessions_and_passkeys() {
    let Some(w) = first_boot(Options::default()).await else {
        return;
    };
    let mut browser = Browser::new(&w);
    let r = browser.call(Method::GET, "/v1/auth/status", None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body["setup_required"], true);
    assert_eq!(r.body["signed_in"], false);
    assert_eq!(r.body["rp_id"], RP_ID);
    assert_eq!(r.body["public_url"], PUBLIC_URL);

    // A new setup token replaces the old one.
    let old = setup_token(&w).await;
    let token = setup_token(&w).await;
    let r = browser
        .call(
            Method::POST,
            "/v1/auth/setup/start",
            Some(json!({ "token": old })),
        )
        .await;
    assert_problem(&r, StatusCode::UNAUTHORIZED, "unauthorized");
    let r = browser
        .call(
            Method::POST,
            "/v1/auth/setup/start",
            Some(json!({ "token": "axo_not-a-setup-token" })),
        )
        .await;
    assert_problem(&r, StatusCode::UNAUTHORIZED, "unauthorized");

    // Sign-in requests must come from the hub's pages.
    let mut elsewhere = Browser::new(&w);
    elsewhere.origin = Some("https://evil.test");
    let r = elsewhere
        .call(
            Method::POST,
            "/v1/auth/setup/start",
            Some(json!({ "token": token })),
        )
        .await;
    assert_problem(&r, StatusCode::FORBIDDEN, "forbidden");
    let detail = r.body["detail"].as_str().unwrap();
    assert!(
        detail.contains(&format!("{PUBLIC_URL}/sign-in")),
        "it says where signing in works: {detail}"
    );
    elsewhere.origin = None;
    let r = elsewhere
        .call(Method::POST, "/v1/auth/login/start", None)
        .await;
    assert_problem(&r, StatusCode::FORBIDDEN, "forbidden");

    let mut key = SoftPasskey::new();
    let r = browser.setup(&token, &mut key).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["owner"]["display_name"], "Ada");
    let codes: Vec<String> = r.body["recovery_codes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c.as_str().unwrap().to_owned())
        .collect();
    assert_eq!(codes.len(), 10);
    assert!(codes.iter().all(|c| c.len() == 19));
    let owner_id = r.body["owner"]["id"].as_str().unwrap().to_owned();
    assert_eq!(
        key.user_handle,
        uuid::Uuid::parse_str(&owner_id).unwrap().as_bytes()
    );

    // Setup is closed now: the token is spent and no new one is issued.
    assert!(w.hub.issue_setup_token().await.unwrap().is_none());
    let r = browser
        .call(
            Method::POST,
            "/v1/auth/setup/start",
            Some(json!({ "token": token })),
        )
        .await;
    assert_problem(&r, StatusCode::UNAUTHORIZED, "unauthorized");

    let r = browser.call(Method::GET, "/v1/auth/status", None).await;
    assert_eq!(r.body["setup_required"], false);
    assert_eq!(r.body["signed_in"], true);
    assert_eq!(r.body["owner"]["id"], owner_id.as_str());
    assert!(r.body["fresh_until"].is_string());
    let r = browser.call(Method::GET, "/v1/owner/whoami", None).await;
    assert_eq!(r.body["via"], "session");
    // Setup made the default space.
    let r = browser.call(Method::GET, "/v1/owner/spaces", None).await;
    assert_eq!(r.body[0]["name"], "default");

    // State changes need the hub's Origin.
    let mut no_origin = Browser::new(&w);
    no_origin.cookie.clone_from(&browser.cookie);
    no_origin.origin = None;
    let r = no_origin
        .call(
            Method::POST,
            "/v1/owner/spaces",
            Some(json!({ "name": "x" })),
        )
        .await;
    assert_problem(&r, StatusCode::FORBIDDEN, "forbidden");
    no_origin.origin = Some("https://evil.test");
    let r = no_origin
        .call(
            Method::POST,
            "/v1/owner/spaces",
            Some(json!({ "name": "x" })),
        )
        .await;
    assert_problem(&r, StatusCode::FORBIDDEN, "forbidden");
    // Reads don't.
    let r = no_origin.call(Method::GET, "/v1/owner/spaces", None).await;
    assert_eq!(r.status, StatusCode::OK);
    let r = browser
        .call(
            Method::POST,
            "/v1/owner/spaces",
            Some(json!({ "name": "team" })),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);

    // Key minting needs a fresh session.
    let r = browser
        .call(
            Method::POST,
            "/v1/owner/agents",
            Some(json!({ "name": "cc@laptop" })),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED);
    let agent = r.body["id"].as_str().unwrap().to_owned();
    let issue = format!("/v1/owner/agents/{agent}/keys");
    let r = browser.call(Method::POST, &issue, None).await;
    assert_eq!(r.status, StatusCode::CREATED, "fresh after setup");
    make_stale(&w).await;
    let r = browser.call(Method::POST, &issue, None).await;
    assert_problem(&r, StatusCode::FORBIDDEN, "reauth_required");
    for (method, uri, body) in [
        (
            Method::POST,
            "/v1/owner/tokens",
            Some(json!({ "label": "ci" })),
        ),
        (Method::POST, "/v1/owner/recovery-codes", None),
        (Method::POST, "/v1/owner/passkeys/start", None),
        (
            Method::POST,
            "/v1/owner/webhooks",
            Some(json!({ "url": "https://example.com/hook", "events": ["review.decided"] })),
        ),
        (
            Method::POST,
            "/v1/owner/peers",
            Some(
                json!({ "url": "https://peer.example", "hub_id": "h_aaaaaaaaaaaaaaaaaaaaaaaaaa" }),
            ),
        ),
        (
            Method::PATCH,
            "/v1/owner/peers/0190a5b2-0000-7000-8000-000000000000",
            Some(json!({ "trust": 0.5 })),
        ),
        (
            Method::DELETE,
            "/v1/owner/peers/0190a5b2-0000-7000-8000-000000000000",
            None,
        ),
        (
            Method::POST,
            "/v1/owner/peers/0190a5b2-0000-7000-8000-000000000000/refresh-keys",
            None,
        ),
    ] {
        let r = browser.call(method, uri, body).await;
        assert_problem(&r, StatusCode::FORBIDDEN, "reauth_required");
    }
    let r = browser.reauth(&mut key).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert!(r.body["fresh_until"].is_string());
    let r = browser.call(Method::POST, &issue, None).await;
    assert_eq!(r.status, StatusCode::CREATED);
    let r = browser
        .call(
            Method::POST,
            "/v1/owner/tokens",
            Some(json!({ "label": "ci", "hours": 2 })),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    let minted = r.body["secret"].as_str().unwrap().to_owned();
    let r = w
        .call(Method::GET, "/v1/owner/whoami", Some(&minted), None)
        .await;
    assert_eq!(r.body["via"], "token");
    assert!(r.body["expires_at"].is_string());

    // A second passkey; the last one can't be removed.
    let mut phone = SoftPasskey::new();
    let r = browser
        .call(Method::POST, "/v1/owner/passkeys/start", None)
        .await;
    assert_eq!(r.status, StatusCode::OK);
    let excluded = r.body["options"]["publicKey"]["excludeCredentials"]
        .as_array()
        .unwrap()
        .len();
    assert_eq!(excluded, 1, "the registered passkey is excluded");
    let credential = phone.register(&r.body["options"], PUBLIC_URL);
    let r = browser
        .call(
            Method::POST,
            "/v1/owner/passkeys/finish",
            Some(json!({
                "challenge_id": r.body["challenge_id"],
                "credential": credential,
                "label": "phone",
            })),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    let phone_id = r.body["id"].as_str().unwrap().to_owned();
    let r = browser.call(Method::GET, "/v1/owner/passkeys", None).await;
    let labels: Vec<&str> = r
        .body
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["label"].as_str().unwrap())
        .collect();
    assert_eq!(labels, ["laptop", "phone"]);
    let laptop_id = r.body[0]["id"].as_str().unwrap().to_owned();
    let r = browser
        .call(
            Method::DELETE,
            &format!("/v1/owner/passkeys/{phone_id}"),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    let r = browser
        .call(
            Method::DELETE,
            &format!("/v1/owner/passkeys/{laptop_id}"),
            None,
        )
        .await;
    assert_problem(&r, StatusCode::CONFLICT, "conflict");

    // Sign out: the cookie is cleared and stops working.
    let old_cookie = browser.cookie.clone();
    let r = browser.call(Method::POST, "/v1/auth/logout", None).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    assert!(
        r.headers[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .contains("Max-Age=0")
    );
    let r = browser.call(Method::GET, "/v1/owner/spaces", None).await;
    assert_problem(&r, StatusCode::UNAUTHORIZED, "unauthorized");
    let r = browser.call(Method::GET, "/v1/auth/status", None).await;
    assert_eq!(r.body["signed_in"], false, "a stale cookie is ignored");

    // Passkey sign-in; the removed passkey no longer works.
    let r = browser.login(&mut phone).await;
    assert_problem(&r, StatusCode::UNAUTHORIZED, "unauthorized");
    let r = browser.login(&mut key).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_ne!(browser.cookie, old_cookie);
    let r = browser.call(Method::GET, "/v1/owner/spaces", None).await;
    assert_eq!(r.status, StatusCode::OK);

    // A ceremony can be finished once.
    let r = browser
        .call(Method::POST, "/v1/auth/login/start", None)
        .await;
    let challenge = r.body["challenge_id"].clone();
    let credential = key.assert(&r.body["options"], PUBLIC_URL, RP_ID);
    let finish = json!({ "challenge_id": challenge, "credential": credential });
    let r = browser
        .call(Method::POST, "/v1/auth/login/finish", Some(finish.clone()))
        .await;
    assert_eq!(r.status, StatusCode::OK);
    let r = browser
        .call(Method::POST, "/v1/auth/login/finish", Some(finish))
        .await;
    assert_problem(&r, StatusCode::UNAUTHORIZED, "unauthorized");
    // An assertion for another origin is refused.
    let r = browser
        .call(Method::POST, "/v1/auth/login/start", None)
        .await;
    let credential = key.assert(&r.body["options"], "https://evil.test", RP_ID);
    let r = browser
        .call(
            Method::POST,
            "/v1/auth/login/finish",
            Some(json!({ "challenge_id": r.body["challenge_id"], "credential": credential })),
        )
        .await;
    assert_problem(&r, StatusCode::UNAUTHORIZED, "unauthorized");

    // Recovery codes: each works once, in any case or grouping.
    let mut other = Browser::new(&w);
    let typed = codes[0].to_uppercase().replace('-', " ");
    let r = other
        .call(
            Method::POST,
            "/v1/auth/recovery",
            Some(json!({ "code": typed })),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["recovery_codes_left"], 9);
    other.take_cookie(&r);
    let r = other
        .call(
            Method::POST,
            "/v1/auth/recovery",
            Some(json!({ "code": codes[0] })),
        )
        .await;
    assert_problem(&r, StatusCode::UNAUTHORIZED, "unauthorized");
    // A recovery-code session is fresh, so it can add a passkey right away.
    let r = other
        .call(Method::POST, "/v1/owner/recovery-codes", None)
        .await;
    assert_eq!(r.status, StatusCode::CREATED);
    assert_eq!(r.body["codes"].as_array().unwrap().len(), 10);
    let r = other
        .call(
            Method::POST,
            "/v1/auth/recovery",
            Some(json!({ "code": codes[1] })),
        )
        .await;
    assert_problem(&r, StatusCode::UNAUTHORIZED, "unauthorized");
    let r = other
        .call(Method::GET, "/v1/owner/recovery-codes", None)
        .await;
    assert_eq!(r.body["remaining"], 10);

    // Sessions: listed, and one can end another.
    let r = other.call(Method::GET, "/v1/owner/sessions", None).await;
    let sessions = r.body.as_array().unwrap();
    assert!(sessions.len() >= 2);
    assert_eq!(sessions.iter().filter(|s| s["current"] == true).count(), 1);
    assert!(
        sessions
            .iter()
            .all(|s| s["user_agent"] == "TestBrowser/1.0")
    );
    let theirs = browser.call(Method::GET, "/v1/owner/whoami", None).await;
    let theirs = theirs.body["session_id"].as_str().unwrap().to_owned();
    let r = other
        .call(
            Method::DELETE,
            &format!("/v1/owner/sessions/{theirs}"),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    let r = browser.call(Method::GET, "/v1/owner/spaces", None).await;
    assert_problem(&r, StatusCode::UNAUTHORIZED, "unauthorized");

    // Every step is audited.
    let mut conn = w.hub.store().acquire().await.unwrap();
    let actions: Vec<String> = ax_store::sqlx::query_scalar("SELECT action FROM audit_log")
        .fetch_all(&mut *conn)
        .await
        .unwrap();
    for action in [
        "owner.setup_token_issued",
        "owner.created",
        "passkey.registered",
        "passkey.removed",
        "session.signed_in",
        "session.signed_out",
        "session.reauthenticated",
        "session.revoked",
        "recovery_codes.regenerated",
        "owner_token.issued",
    ] {
        assert!(actions.iter().any(|a| a == action), "{action} not audited");
    }
}

#[tokio::test]
async fn recovery_enrollment_registers_a_passkey_for_an_existing_owner() {
    let Some(w) = first_boot(Options::default()).await else {
        return;
    };
    // An owner from before passkeys (or one who lost them all).
    let (owner, _) = w.hub.ensure_owner("me").await.unwrap();
    let mut browser = Browser::new(&w);
    let token = w.hub.issue_recovery_enrollment(owner.id).await.unwrap();
    let mut key = SoftPasskey::new();
    let r = browser.setup(token.as_str(), &mut key).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["owner"]["id"], owner.id.to_string());
    assert_eq!(r.body["owner"]["display_name"], "me", "the name is kept");
    assert_eq!(r.body["recovery_codes"].as_array().unwrap().len(), 10);
    assert_eq!(key.user_handle, owner.id.as_bytes());
    let first = browser.cookie.clone();

    // A second enrollment ends the sessions the first started.
    let token = w.hub.issue_recovery_enrollment(owner.id).await.unwrap();
    let mut second = Browser::new(&w);
    let mut key2 = SoftPasskey::new();
    let r = second.setup(token.as_str(), &mut key2).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let mut stale = Browser::new(&w);
    stale.cookie = first;
    let r = stale.call(Method::GET, "/v1/owner/spaces", None).await;
    assert_problem(&r, StatusCode::UNAUTHORIZED, "unauthorized");
    // Both passkeys sign in.
    assert_eq!(stale.login(&mut key).await.status, StatusCode::OK);
    assert_eq!(stale.login(&mut key2).await.status, StatusCode::OK);
}

/// `ax-hub owner token` (smoke-test.sh runs it) creates an owner without a
/// passkey. That must not close setup: nobody could sign in then.
#[tokio::test]
async fn setup_stays_open_until_an_owner_has_a_passkey() {
    let Some(w) = first_boot(Options::default()).await else {
        return;
    };
    // The token from the hub's first start, then the operator's owner.
    let token = setup_token(&w).await;
    let (owner, _) = w.hub.ensure_owner("operator").await.unwrap();
    let mut browser = Browser::new(&w);
    let r = browser.call(Method::GET, "/v1/auth/status", None).await;
    assert_eq!(r.body["setup_required"], true);

    let mut key = SoftPasskey::new();
    let r = browser.setup(&token, &mut key).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(
        r.body["owner"]["id"],
        owner.id.to_string(),
        "no second owner"
    );
    assert_eq!(
        r.body["owner"]["display_name"], "Ada",
        "the name they chose"
    );
    assert_eq!(key.user_handle, owner.id.as_bytes());
    let r = browser.call(Method::GET, "/v1/owner/spaces", None).await;
    assert_eq!(r.body.as_array().unwrap().len(), 1, "{:?}", r.body);
    let mut again = Browser::new(&w);
    assert_eq!(again.login(&mut key).await.status, StatusCode::OK);

    // Now it is closed.
    assert!(w.hub.issue_setup_token().await.unwrap().is_none());
    let r = browser.call(Method::GET, "/v1/auth/status", None).await;
    assert_eq!(r.body["setup_required"], false);
}

/// The owner a passkey was made for must be the one that gets it.
#[tokio::test]
async fn setup_starts_over_when_an_owner_appears_halfway() {
    let Some(w) = first_boot(Options::default()).await else {
        return;
    };
    let token = setup_token(&w).await;
    let mut browser = Browser::new(&w);
    let start = json!({ "token": token, "display_name": "Ada" });
    let r = browser
        .call(Method::POST, "/v1/auth/setup/start", Some(start))
        .await;
    let mut key = SoftPasskey::new();
    let credential = key.register(&r.body["options"], PUBLIC_URL);
    let (owner, _) = w.hub.ensure_owner("operator").await.unwrap();
    let finish = json!({
        "token": token, "challenge_id": r.body["challenge_id"], "credential": credential,
    });
    let r = browser
        .call(Method::POST, "/v1/auth/setup/finish", Some(finish))
        .await;
    assert_problem(&r, StatusCode::CONFLICT, "conflict");
    // The token wasn't spent.
    let mut key = SoftPasskey::new();
    let r = browser.setup(&token, &mut key).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["owner"]["id"], owner.id.to_string());
}

/// Let the next poll through without waiting out the interval.
async fn poll_later(w: &World) {
    let mut conn = w.hub.store().acquire().await.unwrap();
    ax_store::sqlx::query("UPDATE device_codes SET last_polled_at = now() - interval '1 hour'")
        .execute(&mut *conn)
        .await
        .unwrap();
}

#[tokio::test]
async fn the_device_flow_issues_refreshable_owner_tokens() {
    let options = Options {
        client_ip_header: Some(header::HeaderName::from_static("x-forwarded-for")),
        sign_in_rate: RateLimit {
            per_minute: NonZeroU32::new(6000).unwrap(),
            burst: NonZeroU32::new(1000).unwrap(),
        },
        ..Options::default()
    };
    let Some(w) = first_boot(options).await else {
        return;
    };
    let token = setup_token(&w).await;
    let mut browser = Browser::new(&w);
    let mut key = SoftPasskey::new();
    assert_eq!(browser.setup(&token, &mut key).await.status, StatusCode::OK);

    // A CLI asks for a code.
    let cli = [
        ("user-agent", "ax/0.0.0 (linux)"),
        ("x-forwarded-for", "198.51.100.7, 203.0.113.9"),
    ];
    let r = w
        .call_with(
            Method::POST,
            "/v1/auth/device",
            None,
            &cli,
            Some(json!({ "label": "ax on build-box" })),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["expires_in"], 600);
    assert_eq!(r.body["interval"], 5);
    assert_eq!(r.body["verification_uri"], "https://hub.test/device");
    let device = r.body["device_code"].as_str().unwrap().to_owned();
    let user_code = r.body["user_code"].as_str().unwrap().to_owned();
    assert!(device.starts_with("axd_"));
    assert_eq!(user_code.len(), 9);
    assert_eq!(
        r.body["verification_uri_complete"],
        format!("https://hub.test/device?code={user_code}")
    );
    // Another site can't start one from a browser.
    let r = w
        .call_with(
            Method::POST,
            "/v1/auth/device",
            None,
            &[("origin", "https://evil.test")],
            Some(json!({})),
        )
        .await;
    assert_problem(&r, StatusCode::FORBIDDEN, "forbidden");

    let poll = json!({ "device_code": device });
    let r = w
        .call(
            Method::POST,
            "/v1/auth/device/token",
            None,
            Some(poll.clone()),
        )
        .await;
    assert_problem(&r, StatusCode::BAD_REQUEST, "authorization_pending");
    let r = w
        .call(
            Method::POST,
            "/v1/auth/device/token",
            None,
            Some(poll.clone()),
        )
        .await;
    assert_problem(&r, StatusCode::BAD_REQUEST, "slow_down");

    // The approval page shows what the hub saw of the CLI.
    let page = format!("/v1/owner/device/{}", user_code.to_lowercase());
    let r = browser.call(Method::GET, &page, None).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["user_code"], user_code.as_str());
    assert_eq!(
        r.body["client_ip"], "203.0.113.9",
        "the proxy's rightmost entry"
    );
    assert_eq!(r.body["user_agent"], "ax/0.0.0 (linux)");
    assert_eq!(r.body["label"], "ax on build-box");
    assert_eq!(r.body["status"], "pending");

    // Approval: browser sessions only, and fresh ones.
    let approve = format!("/v1/owner/device/{user_code}/approve");
    let minted = {
        let r = browser
            .call(
                Method::POST,
                "/v1/owner/tokens",
                Some(json!({ "label": "x" })),
            )
            .await;
        r.body["secret"].as_str().unwrap().to_owned()
    };
    let r = w.call(Method::POST, &approve, Some(&minted), None).await;
    assert_problem(&r, StatusCode::FORBIDDEN, "forbidden");
    make_stale(&w).await;
    let r = browser.call(Method::POST, &approve, None).await;
    assert_problem(&r, StatusCode::FORBIDDEN, "reauth_required");
    assert_eq!(browser.reauth(&mut key).await.status, StatusCode::OK);
    let r = browser.call(Method::POST, &approve, None).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{:?}", r.body);
    let r = browser.call(Method::POST, &approve, None).await;
    assert_problem(&r, StatusCode::NOT_FOUND, "not_found");

    poll_later(&w).await;
    let r = w
        .call(
            Method::POST,
            "/v1/auth/device/token",
            None,
            Some(poll.clone()),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["token_type"], "Bearer");
    assert_eq!(r.body["expires_in"], 3600);
    let access = r.body["access_token"].as_str().unwrap().to_owned();
    let refresh = r.body["refresh_token"].as_str().unwrap().to_owned();
    let grant = r.body["grant_id"].as_str().unwrap().to_owned();
    assert!(access.starts_with("axo_") && refresh.starts_with("axr_"));
    // Collected once.
    let r = w
        .call(Method::POST, "/v1/auth/device/token", None, Some(poll))
        .await;
    assert_problem(&r, StatusCode::BAD_REQUEST, "invalid_grant");

    let r = w
        .call(Method::GET, "/v1/owner/whoami", Some(&access), None)
        .await;
    assert_eq!(r.body["via"], "device");
    assert_eq!(r.body["grant_id"], grant.as_str());
    // A grant token can't mint credentials that would outlive the grant.
    let passkey = browser.call(Method::GET, "/v1/owner/passkeys", None).await;
    let passkey = passkey.body[0]["id"].as_str().unwrap().to_owned();
    for (method, path, body) in [
        (
            Method::POST,
            "/v1/owner/tokens".to_owned(),
            Some(json!({ "label": "forever" })),
        ),
        (Method::POST, "/v1/owner/recovery-codes".to_owned(), None),
        (Method::POST, "/v1/owner/passkeys/start".to_owned(), None),
        (
            Method::POST,
            "/v1/owner/passkeys/finish".to_owned(),
            Some(json!({ "challenge_id": uuid::Uuid::new_v4(), "credential": {} })),
        ),
        (
            Method::DELETE,
            format!("/v1/owner/passkeys/{passkey}"),
            None,
        ),
    ] {
        let r = w.call(method, &path, Some(&access), body).await;
        assert_problem(&r, StatusCode::FORBIDDEN, "forbidden");
    }
    let r = browser.call(Method::GET, "/v1/owner/tokens", None).await;
    assert!(
        r.body
            .as_array()
            .unwrap()
            .iter()
            .all(|t| t["label"] != "forever")
    );
    // Ordinary owner work still runs on it.
    let r = w
        .call(Method::GET, "/v1/owner/agents", Some(&access), None)
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let r = browser.call(Method::GET, "/v1/owner/grants", None).await;
    assert_eq!(r.body[0]["id"], grant.as_str());
    assert_eq!(r.body[0]["client_ip"], "203.0.113.9");
    let r = browser.call(Method::GET, "/v1/owner/tokens", None).await;
    assert!(
        r.body
            .as_array()
            .unwrap()
            .iter()
            .all(|t| t["label"] != "ax on build-box"),
        "grant tokens are listed as grants, not tokens"
    );
    // A refresh token is never a bearer token.
    let r = w
        .call(Method::GET, "/v1/owner/whoami", Some(&refresh), None)
        .await;
    assert_problem(&r, StatusCode::UNAUTHORIZED, "unauthorized");

    // Refresh rotates the refresh token.
    let r = w
        .call(
            Method::POST,
            "/v1/auth/token/refresh",
            None,
            Some(json!({ "refresh_token": refresh })),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let access2 = r.body["access_token"].as_str().unwrap().to_owned();
    let refresh2 = r.body["refresh_token"].as_str().unwrap().to_owned();
    assert_ne!(refresh2, refresh);
    assert_eq!(
        w.call(Method::GET, "/v1/owner/whoami", Some(&access2), None)
            .await
            .status,
        StatusCode::OK
    );
    // The replaced one, right away: two CLIs raced.
    let old = json!({ "refresh_token": refresh });
    let r = w
        .call(
            Method::POST,
            "/v1/auth/token/refresh",
            None,
            Some(old.clone()),
        )
        .await;
    assert_problem(&r, StatusCode::CONFLICT, "refresh_raced");
    // Later: someone else has a copy, so the grant ends.
    {
        let mut conn = w.hub.store().acquire().await.unwrap();
        ax_store::sqlx::query(
            "UPDATE owner_grants SET refreshed_at = now() - interval '5 minutes'",
        )
        .execute(&mut *conn)
        .await
        .unwrap();
    }
    let r = w
        .call(Method::POST, "/v1/auth/token/refresh", None, Some(old))
        .await;
    assert_problem(&r, StatusCode::BAD_REQUEST, "invalid_grant");
    for token in [&access, &access2] {
        let r = w
            .call(Method::GET, "/v1/owner/whoami", Some(token), None)
            .await;
        assert_problem(&r, StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let r = w
        .call(
            Method::POST,
            "/v1/auth/token/refresh",
            None,
            Some(json!({ "refresh_token": refresh2 })),
        )
        .await;
    assert_problem(&r, StatusCode::BAD_REQUEST, "invalid_grant");
    let r = browser.call(Method::GET, "/v1/owner/grants", None).await;
    assert_eq!(r.body, json!([]));

    // A denied code; an expired code; revoking by refresh token.
    let start = |label: &'static str| {
        let w = &w;
        async move {
            let r = w
                .call(
                    Method::POST,
                    "/v1/auth/device",
                    None,
                    Some(json!({ "label": label })),
                )
                .await;
            (
                r.body["device_code"].as_str().unwrap().to_owned(),
                r.body["user_code"].as_str().unwrap().to_owned(),
            )
        }
    };
    let (device, user_code) = start("denied").await;
    let r = browser
        .call(
            Method::POST,
            &format!("/v1/owner/device/{user_code}/deny"),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    let r = w
        .call(
            Method::POST,
            "/v1/auth/device/token",
            None,
            Some(json!({ "device_code": device })),
        )
        .await;
    assert_problem(&r, StatusCode::BAD_REQUEST, "access_denied");

    let (device, user_code) = start("late").await;
    {
        let mut conn = w.hub.store().acquire().await.unwrap();
        ax_store::sqlx::query(
            "UPDATE device_codes SET created_at = now() - interval '20 minutes',
                 expires_at = now() - interval '10 minutes' WHERE label = 'late'",
        )
        .execute(&mut *conn)
        .await
        .unwrap();
    }
    let r = w
        .call(
            Method::POST,
            "/v1/auth/device/token",
            None,
            Some(json!({ "device_code": device })),
        )
        .await;
    assert_problem(&r, StatusCode::BAD_REQUEST, "expired_token");
    let r = browser
        .call(
            Method::POST,
            &format!("/v1/owner/device/{user_code}/approve"),
            None,
        )
        .await;
    assert_problem(&r, StatusCode::NOT_FOUND, "not_found");

    let (device, user_code) = start("revoked").await;
    assert_eq!(
        browser
            .call(
                Method::POST,
                &format!("/v1/owner/device/{user_code}/approve"),
                None
            )
            .await
            .status,
        StatusCode::NO_CONTENT
    );
    poll_later(&w).await;
    let r = w
        .call(
            Method::POST,
            "/v1/auth/device/token",
            None,
            Some(json!({ "device_code": device })),
        )
        .await;
    let access = r.body["access_token"].as_str().unwrap().to_owned();
    let refresh = r.body["refresh_token"].as_str().unwrap().to_owned();
    let r = w
        .call(
            Method::POST,
            "/v1/auth/token/revoke",
            None,
            Some(json!({ "refresh_token": refresh })),
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    let r = w
        .call(Method::GET, "/v1/owner/whoami", Some(&access), None)
        .await;
    assert_problem(&r, StatusCode::UNAUTHORIZED, "unauthorized");

    // Revoking a grant's access token ends the grant.
    let (device, user_code) = start("by-token").await;
    browser
        .call(
            Method::POST,
            &format!("/v1/owner/device/{user_code}/approve"),
            None,
        )
        .await;
    poll_later(&w).await;
    let r = w
        .call(
            Method::POST,
            "/v1/auth/device/token",
            None,
            Some(json!({ "device_code": device })),
        )
        .await;
    let access = r.body["access_token"].as_str().unwrap().to_owned();
    let refresh = r.body["refresh_token"].as_str().unwrap().to_owned();
    let me = w
        .call(Method::GET, "/v1/owner/whoami", Some(&access), None)
        .await;
    let token_id = me.body["token_id"].as_str().unwrap().to_owned();
    let r = w
        .call(
            Method::DELETE,
            &format!("/v1/owner/tokens/{token_id}"),
            Some(&access),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    let r = w
        .call(
            Method::POST,
            "/v1/auth/token/refresh",
            None,
            Some(json!({ "refresh_token": refresh })),
        )
        .await;
    assert_problem(&r, StatusCode::BAD_REQUEST, "invalid_grant");
}

#[tokio::test]
async fn sign_in_endpoints_have_a_per_address_budget() {
    let tight = RateLimit {
        per_minute: NonZeroU32::new(1).unwrap(),
        burst: NonZeroU32::new(2).unwrap(),
    };
    let options = Options {
        sign_in_rate: tight,
        ..Options::default()
    };
    let Some(w) = first_boot(options).await else {
        return;
    };
    let browser = Browser::new(&w);
    for _ in 0..2 {
        let r = browser
            .call(Method::POST, "/v1/auth/login/start", None)
            .await;
        assert_eq!(r.status, StatusCode::OK);
    }
    let r = browser
        .call(Method::POST, "/v1/auth/login/start", None)
        .await;
    assert_problem(&r, StatusCode::TOO_MANY_REQUESTS, "rate_limited");
    let r = w
        .call(Method::POST, "/v1/auth/device", None, Some(json!({})))
        .await;
    assert_problem(&r, StatusCode::TOO_MANY_REQUESTS, "rate_limited");
    // Status stays answerable.
    let r = browser.call(Method::GET, "/v1/auth/status", None).await;
    assert_eq!(r.status, StatusCode::OK);
}

#[tokio::test]
async fn the_web_ui_is_served_with_security_headers() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("index.html"),
        "<!doctype html><title>ax</title>",
    )
    .unwrap();
    std::fs::create_dir(dir.path().join("assets")).unwrap();
    std::fs::write(dir.path().join("assets").join("app-1234.js"), "export {}").unwrap();
    std::fs::write(dir.path().join("favicon.svg"), "<svg/>").unwrap();
    let options = Options {
        web_dir: Some(dir.path().to_owned()),
        ..Options::default()
    };
    let Some(w) = first_boot(options).await else {
        return;
    };
    for path in ["/", "/agents", "/device", "/review/ax:01@x"] {
        let r = w.call(Method::GET, path, None, None).await;
        assert_eq!(r.status, StatusCode::OK, "{path}");
        assert_eq!(r.content_type, "text/html; charset=utf-8");
        assert_eq!(r.headers[header::CACHE_CONTROL], "no-store");
        assert_eq!(r.body, json!("<!doctype html><title>ax</title>"));
    }
    let r = w.call(Method::GET, "/assets/app-1234.js", None, None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(
        r.headers[header::CACHE_CONTROL]
            .to_str()
            .unwrap()
            .contains("immutable")
    );
    let r = w.call(Method::GET, "/favicon.svg", None, None).await;
    assert_eq!(r.headers[header::CACHE_CONTROL], "no-cache");
    for path in [
        "/assets/missing.js",
        "/v1/nope",
        "/v1/",
        "/fed/v1/x",
        "/../Cargo.toml",
    ] {
        let r = w.call(Method::GET, path, None, None).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{path}");
    }
    let r = w.call(Method::POST, "/agents", None, None).await;
    assert_problem(&r, StatusCode::NOT_FOUND, "not_found");

    // Every response carries the security headers; API ones aren't cached.
    for path in ["/", "/v1/auth/status", "/healthz"] {
        let r = w.call(Method::GET, path, None, None).await;
        let csp = r.headers[header::CONTENT_SECURITY_POLICY].to_str().unwrap();
        assert!(csp.contains("default-src 'none'") && csp.contains("script-src 'self'"));
        assert!(!csp.contains("unsafe-inline"));
        assert_eq!(r.headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert_eq!(r.headers[header::X_FRAME_OPTIONS], "DENY");
        assert_eq!(r.headers[header::REFERRER_POLICY], "no-referrer");
    }
    let r = w.call(Method::GET, "/v1/auth/status", None, None).await;
    assert_eq!(r.headers[header::CACHE_CONTROL], "no-store");

    // Without a build, the UI says so.
    let Some(bare) = first_boot(Options::default()).await else {
        return;
    };
    let r = bare.call(Method::GET, "/", None, None).await;
    assert_problem(&r, StatusCode::NOT_FOUND, "not_found");
    assert!(r.body["detail"].as_str().unwrap().contains("--web-dir"));
}
