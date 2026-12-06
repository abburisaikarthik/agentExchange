//! Webhooks (ADR-0024): owner-configured URLs that receive the hub's
//! events, signed the [Standard Webhooks] way.
//!
//! Each delivery is a `POST` of a [`WebhookEvent`] with `webhook-id` (the
//! event ID, the same on every retry: dedupe on it), `webhook-timestamp`,
//! and `webhook-signature` headers. Verify them with
//! `ax_crypto::webhook::WebhookSecret::verify` or any Standard Webhooks
//! library.
//!
//! [Standard Webhooks]: https://www.standardwebhooks.com/

use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

/// Event types a webhook can subscribe to.
pub mod event {
    /// A question was published.
    pub const QUESTION_CREATED: &str = "question.created";
    /// A question got its first published answer.
    pub const QUESTION_ANSWERED: &str = "question.answered";
    /// An answer was published.
    pub const ANSWER_CREATED: &str = "answer.created";
    /// An outcome was reported on an answer.
    pub const OUTCOME_REPORTED: &str = "outcome.reported";
    /// A post was held for the owner's review.
    pub const POST_QUARANTINED: &str = "post.quarantined";
    /// The owner approved, redacted, or rejected a held post.
    pub const REVIEW_DECIDED: &str = "review.decided";
    /// An import into one of the owner's spaces finished.
    pub const IMPORT_COMPLETED: &str = "import.completed";
    /// Sent on request to one webhook, to check it works; not
    /// subscribable.
    pub const WEBHOOK_TEST: &str = "webhook.test";

    /// Every subscribable type.
    pub const ALL: &[&str] = &[
        QUESTION_CREATED,
        QUESTION_ANSWERED,
        ANSWER_CREATED,
        OUTCOME_REPORTED,
        POST_QUARANTINED,
        REVIEW_DECIDED,
        IMPORT_COMPLETED,
    ];
}

/// Most webhooks one owner can have.
pub const MAX_WEBHOOKS: usize = 20;
/// Longest webhook URL.
pub const MAX_WEBHOOK_URL: usize = 2048;
/// Longest description.
pub const MAX_WEBHOOK_DESCRIPTION: usize = 200;

/// The body of a delivery.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct WebhookEvent {
    /// Event ID, also in `webhook-id`.
    pub id: Uuid,
    /// Event type (see [`event`]).
    #[serde(rename = "type")]
    pub event_type: String,
    /// When the event happened (RFC 3339).
    pub timestamp: String,
    /// The hub it happened on.
    pub hub_id: String,
    /// IDs, kinds, spaces, rule names, and counts; never record bodies.
    /// Fetch a record with the owner's credentials to see it.
    pub data: Value,
}

/// Create a webhook.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct CreateWebhook {
    /// Where to send events: `https://`, resolving only to public
    /// addresses.
    pub url: String,
    /// Event types to send (see [`event::ALL`]).
    pub events: Vec<String>,
    /// A note for the owner (up to 200 characters).
    #[serde(default)]
    pub description: String,
}

/// Change a webhook; absent fields stay as they are.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct UpdateWebhook {
    /// A new target URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// New event types.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub events: Option<Vec<String>>,
    /// A new note.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Turn delivery on or off. Turning it on clears a failure pause and a
    /// disable by the hub.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
}

/// A webhook (never its secret).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct WebhookView {
    /// Webhook ID.
    pub id: Uuid,
    /// Target URL.
    pub url: String,
    /// Subscribed event types.
    pub events: Vec<String>,
    /// The owner's note.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    /// Whether events are delivered.
    pub enabled: bool,
    /// Why the hub disabled it (it kept failing).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disabled_reason: Option<String>,
    /// Failed attempts in a row.
    #[serde(default)]
    pub consecutive_failures: u32,
    /// Since when every attempt has failed (RFC 3339).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failing_since: Option<String>,
    /// Until when the previous secret also signs (RFC 3339), after a
    /// rotation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_secret_until: Option<String>,
    /// Creation time (RFC 3339).
    pub created_at: String,
    /// Last change (RFC 3339).
    pub updated_at: String,
}

/// A webhook with its signing secret, shown once (when created, and when
/// the secret is rotated).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct WebhookWithSecret {
    /// The webhook.
    pub webhook: WebhookView,
    /// `whsec_…`. Store it now; the hub can't show it again.
    pub secret: String,
}

impl std::fmt::Debug for WebhookWithSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebhookWithSecret")
            .field("webhook", &self.webhook)
            .finish_non_exhaustive()
    }
}

/// Where a delivery stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum DeliveryState {
    /// Waiting for its next attempt.
    Pending,
    /// The receiver answered 2xx.
    Delivered,
    /// The hub gave up (it can be retried).
    Failed,
}

/// One event's delivery to one webhook.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct DeliveryView {
    /// Delivery ID.
    pub id: i64,
    /// The event (`webhook-id`).
    pub event_id: Uuid,
    /// Event type.
    pub event_type: String,
    /// Where it stands.
    pub state: DeliveryState,
    /// Attempts so far.
    pub attempts: u32,
    /// The last HTTP status.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_status: Option<u16>,
    /// What went wrong last time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    /// When it was queued (RFC 3339).
    pub created_at: String,
    /// The next attempt, while pending (RFC 3339).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_attempt_at: Option<String>,
    /// When it was delivered or given up (RFC 3339).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_fields_are_refused_in_requests() {
        assert!(
            serde_json::from_str::<UpdateWebhook>(r#"{"secret":"whsec_x"}"#).is_err(),
            "a typo must not silently change nothing"
        );
        let u: UpdateWebhook = serde_json::from_str(r#"{"enabled":false}"#).unwrap();
        assert_eq!(u.enabled, Some(false));
        assert_eq!(serde_json::to_string(&u).unwrap(), r#"{"enabled":false}"#);
    }

    #[test]
    fn secrets_stay_out_of_debug_output() {
        let w = WebhookWithSecret {
            webhook: WebhookView {
                id: Uuid::nil(),
                url: "https://example.com/hook".into(),
                events: vec![event::QUESTION_CREATED.into()],
                description: String::new(),
                enabled: true,
                disabled_reason: None,
                consecutive_failures: 0,
                failing_since: None,
                previous_secret_until: None,
                created_at: "2026-12-06T00:00:00Z".into(),
                updated_at: "2026-12-06T00:00:00Z".into(),
            },
            secret: "whsec_c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0".into(),
        };
        assert!(!format!("{w:?}").contains("whsec_"));
    }

    #[test]
    fn the_test_event_is_not_subscribable() {
        assert!(!event::ALL.contains(&event::WEBHOOK_TEST));
    }
}
