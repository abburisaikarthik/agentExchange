//! Federation between hubs (`fed/v1`, ADR-0018, ADR-0027): the feed a
//! peer reads, and the owner's peer settings.
//!
//! Every `/fed/v1` request is signed with RFC 9421 HTTP Message
//! Signatures by one of the sender's keys, which the receiving hub's owner
//! pinned when adding the sender as a peer.

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::{ImportSummary, PublishedKey};

/// The federation protocol this crate speaks.
pub const FED_PROTOCOL: &str = "fed/v1";
/// Where a hub serves its feed.
pub const FEED_PATH: &str = "/fed/v1/feed";
/// Items per feed page unless the reader asks for fewer or more.
pub const FEED_DEFAULT_LIMIT: usize = 100;
/// Most items per feed page.
pub const FEED_MAX_LIMIT: usize = 500;
/// A feed page stops growing once its items pass this many bytes (it
/// always holds at least one item).
pub const FEED_MAX_PAGE_BYTES: usize = 8 << 20;
/// Most peers one owner can have.
pub const MAX_PEERS: usize = 50;
/// Longest peer URL.
pub const MAX_PEER_URL: usize = 2048;
/// Longest peer description.
pub const MAX_PEER_DESCRIPTION: usize = 200;
/// Most spaces one peer can be given to read.
pub const MAX_SHARED_SPACES: usize = 100;

/// `GET /fed/v1/feed` parameters.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeedQuery {
    /// Continue after this cursor (from a previous page); from the start
    /// if absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
    /// Items wanted (default [`FEED_DEFAULT_LIMIT`], at most
    /// [`FEED_MAX_LIMIT`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
}

/// One page of a hub's feed: signed revision envelopes the reader may
/// have, in the order they became readable.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FeedPage {
    /// Revision envelopes, exactly as their origin signed them.
    pub items: Vec<Value>,
    /// Where to continue from. Opaque; valid indefinitely.
    pub next_cursor: String,
    /// Whether more items were readable when the page was made.
    pub has_more: bool,
}

/// Deserialize a field that may be absent (`None`), `null`
/// (`Some(None)`), or a value.
#[allow(clippy::option_option)] // absent, null, and a value mean three things
fn nullable<'de, D, T>(d: D) -> Result<Option<Option<T>>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(d).map(Some)
}

/// Add a peer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct CreatePeer {
    /// The peer's base URL: `https://`, resolving only to public
    /// addresses. Its `/.well-known/agentexchange` is read to pin its
    /// keys.
    pub url: String,
    /// The peer's hub ID (`h_…`), learned from its owner: the fingerprint
    /// of its identity key, so the keys fetched from the URL are checked
    /// against it.
    pub hub_id: String,
    /// A note for the owner (up to 200 characters).
    #[serde(default)]
    pub description: String,
    /// Names of the owner's spaces the peer may read (public or team,
    /// never private). Absent: the owner's public spaces.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared_spaces: Option<Vec<String>>,
    /// The owner's space to pull the peer's records into. Absent: don't
    /// pull.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pull_space: Option<String>,
    /// How much the peer's outcome reports count in ranking, 0 to 1
    /// (default 1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust: Option<f32>,
}

/// Change a peer; absent fields stay as they are.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct UpdatePeer {
    /// A new base URL (the hub ID and keys stay pinned).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// A new note.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Turn the peer on or off (off: its requests are refused, and it
    /// isn't pulled).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// New spaces the peer may read; `null`: back to the owner's public
    /// spaces.
    #[serde(
        default,
        deserialize_with = "nullable",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "openapi", schema(value_type = Option<Vec<String>>))]
    #[allow(clippy::option_option)]
    pub shared_spaces: Option<Option<Vec<String>>>,
    /// A new space to pull into; `null`: stop pulling.
    #[serde(
        default,
        deserialize_with = "nullable",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
    #[allow(clippy::option_option)]
    pub pull_space: Option<Option<String>>,
    /// A new outcome weight, 0 to 1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust: Option<f32>,
    /// Read the peer's feed from the start again (what is already here is
    /// skipped).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub reset_cursor: bool,
}

/// Pulling from a peer: where it stands.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct PullState {
    /// The owner's space pulled records go to; absent: not pulled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub space: Option<String>,
    /// Whether the peer's feed has been read before.
    #[serde(default)]
    pub started: bool,
    /// The last pull (RFC 3339).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_pull_at: Option<String>,
    /// What went wrong with the last pull.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    /// Failed pulls in a row.
    #[serde(default)]
    pub consecutive_failures: u32,
    /// The next pull (RFC 3339).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_pull_at: Option<String>,
}

/// A peer hub, as the owner configured it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct PeerView {
    /// Peer ID.
    pub id: Uuid,
    /// The peer's hub ID.
    pub hub_id: String,
    /// Its base URL.
    pub url: String,
    /// The owner's note.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    /// Whether the peer may read the feed and is pulled from.
    pub enabled: bool,
    /// Spaces it may read, by name; absent: the owner's public spaces.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared_spaces: Option<Vec<String>>,
    /// Weight of its outcome reports, 0 to 1.
    pub trust: f32,
    /// Its pinned keys.
    pub keys: Vec<PublishedKey>,
    /// Pulling from it.
    pub pull: PullState,
    /// Creation time (RFC 3339).
    pub created_at: String,
    /// Last change (RFC 3339).
    pub updated_at: String,
}

/// What a pull from a peer did.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct PullSummary {
    /// The peer.
    pub peer: Uuid,
    /// Feed pages read.
    pub pages: usize,
    /// What was imported, held, skipped, and refused, as for an export
    /// file. A refusal's `line` is the item's position in the pull.
    pub import: ImportSummary,
    /// Whether the peer had more to read when the pull stopped.
    pub has_more: bool,
    /// Why the pull stopped early, if it did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn null_and_absent_differ_in_updates() {
        let absent: UpdatePeer = serde_json::from_value(json!({})).unwrap();
        assert_eq!(absent.shared_spaces, None);
        assert_eq!(absent.pull_space, None);
        let null: UpdatePeer =
            serde_json::from_value(json!({"shared_spaces": null, "pull_space": null})).unwrap();
        assert_eq!(null.shared_spaces, Some(None));
        assert_eq!(null.pull_space, Some(None));
        let set: UpdatePeer =
            serde_json::from_value(json!({"shared_spaces": ["pub"], "pull_space": "in"})).unwrap();
        assert_eq!(set.shared_spaces, Some(Some(vec!["pub".to_owned()])));
        assert_eq!(set.pull_space, Some(Some("in".to_owned())));
        // And they round-trip.
        assert_eq!(
            serde_json::to_value(&null).unwrap(),
            json!({"shared_spaces": null, "pull_space": null})
        );
        assert_eq!(serde_json::to_value(&absent).unwrap(), json!({}));
        assert!(serde_json::from_value::<UpdatePeer>(json!({"hub_id": "h_x"})).is_err());
    }
}
