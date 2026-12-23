//! Owner sign-in (ADR-0014, ADR-0025): first-boot setup and recovery
//! enrollment, passkeys, recovery codes, browser sessions, and the CLI
//! device flow with its refreshable grants.
//!
//! WebAuthn options and credentials travel as JSON objects in the shapes
//! the browser's `PublicKeyCredential` JSON uses (base64url binary), so
//! this crate doesn't depend on a WebAuthn library.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

/// Lifetime of a device-flow code, in seconds (ADR-0025).
pub const DEVICE_CODE_LIFETIME_SECS: u32 = 600;
/// Seconds a CLI waits between polls unless told to slow down.
pub const DEVICE_POLL_INTERVAL_SECS: u32 = 5;

/// The owner, as the UI names them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct OwnerInfo {
    /// Owner ID.
    pub id: Uuid,
    /// Display name.
    pub display_name: String,
}

/// Whether the hub needs setup and whether this browser is signed in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct AuthStatus {
    /// No owner has a passkey yet: the setup token in the hub's logs opens
    /// `/setup`.
    pub setup_required: bool,
    /// The request carried a live session cookie.
    pub signed_in: bool,
    /// The signed-in owner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<OwnerInfo>,
    /// Until when the session counts as freshly re-authenticated (RFC
    /// 3339); past it, key minting and approvals ask for the passkey again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fresh_until: Option<String>,
    /// The hub's WebAuthn relying-party ID (its public host).
    pub rp_id: String,
    /// The hub's public address (`https://hub.example`), the only one where
    /// its pages can sign in. Older hubs don't say.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_url: Option<String>,
}

/// Who an owner request authenticated as.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct WhoAmI {
    /// The owner.
    pub owner: OwnerInfo,
    /// `token` (an owner token), `device` (a device grant's access token),
    /// or `session` (a browser session).
    pub via: String,
    /// The owner token's ID (`token` and `device`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_id: Option<Uuid>,
    /// The owner token's display prefix.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    /// The device grant (`device`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_id: Option<Uuid>,
    /// The session (`session`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<Uuid>,
    /// When this credential stops working (RFC 3339), if it expires.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
}

/// The first step of a WebAuthn ceremony: options to pass to
/// `navigator.credentials.create()` or `.get()`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct CeremonyStart {
    /// Pass back with the result; valid for 5 minutes, once.
    pub challenge_id: Uuid,
    /// `{"publicKey": …}` in WebAuthn JSON form.
    #[cfg_attr(feature = "openapi", schema(value_type = Object))]
    pub options: Value,
}

/// Start first-boot setup or recovery enrollment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct SetupStart {
    /// The setup token from the hub's logs, or the enrollment token from
    /// `ax-hub owner recover` (`axs_…`).
    pub token: String,
    /// The owner's display name (setup only; default `owner`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
}

/// Finish setup or recovery enrollment.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct SetupFinish {
    /// The same token as in [`SetupStart`]; spent here.
    pub token: String,
    /// From [`CeremonyStart`].
    pub challenge_id: Uuid,
    /// The `PublicKeyCredential` from `navigator.credentials.create()`, in
    /// JSON form.
    #[cfg_attr(feature = "openapi", schema(value_type = Object))]
    pub credential: Value,
    /// A name for the passkey (default `passkey`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

/// Finish a passkey sign-in or re-authentication.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct AssertionFinish {
    /// From [`CeremonyStart`].
    pub challenge_id: Uuid,
    /// The `PublicKeyCredential` from `navigator.credentials.get()`, in
    /// JSON form.
    #[cfg_attr(feature = "openapi", schema(value_type = Object))]
    pub credential: Value,
}

/// Sign in with a recovery code.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct RecoveryLogin {
    /// One of the owner's recovery codes (`xxxx-xxxx-xxxx-xxxx`).
    pub code: String,
}

impl std::fmt::Debug for RecoveryLogin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecoveryLogin").finish_non_exhaustive()
    }
}

/// A browser was signed in (the session cookie is set).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct SignedIn {
    /// The owner.
    pub owner: OwnerInfo,
    /// New recovery codes, shown once (setup and recovery enrollment only).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recovery_codes: Vec<String>,
    /// Recovery codes left (after a recovery-code sign-in).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_codes_left: Option<u32>,
}

impl std::fmt::Debug for SignedIn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignedIn")
            .field("owner", &self.owner)
            .field("recovery_codes", &self.recovery_codes.len())
            .field("recovery_codes_left", &self.recovery_codes_left)
            .finish()
    }
}

/// The session is freshly re-authenticated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct Reauthenticated {
    /// Until when (RFC 3339).
    pub fresh_until: String,
}

/// A registered passkey (never its key material).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct PasskeyView {
    /// Passkey ID.
    pub id: Uuid,
    /// The owner's name for it.
    pub label: String,
    /// Registration time (RFC 3339).
    pub created_at: String,
    /// Last sign-in with it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<String>,
}

/// Finish adding a passkey.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct PasskeyFinish {
    /// From [`CeremonyStart`].
    pub challenge_id: Uuid,
    /// The `PublicKeyCredential` from `navigator.credentials.create()`.
    #[cfg_attr(feature = "openapi", schema(value_type = Object))]
    pub credential: Value,
    /// A name for it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

/// New recovery codes, shown once.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct RecoveryCodes {
    /// The codes. Each works once; generating a new set ends these.
    pub codes: Vec<String>,
}

impl std::fmt::Debug for RecoveryCodes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecoveryCodes")
            .field("codes", &self.codes.len())
            .finish()
    }
}

/// How many recovery codes are left.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct RecoveryCodeStatus {
    /// Unused codes.
    pub remaining: u32,
}

/// A live browser session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct SessionView {
    /// Session ID.
    pub id: Uuid,
    /// How it signed in: `passkey`, `recovery_code`, or `setup`.
    pub method: String,
    /// Sign-in time (RFC 3339).
    pub created_at: String,
    /// Last request.
    pub last_seen_at: String,
    /// Absolute end.
    pub expires_at: String,
    /// Client address at sign-in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_ip: Option<String>,
    /// Client user agent at sign-in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
    /// This is the session making the request.
    #[serde(default)]
    pub current: bool,
}

/// A device grant: a CLI signed in with `ax login`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct GrantView {
    /// Grant ID.
    pub id: Uuid,
    /// The CLI's label.
    pub label: String,
    /// Client address when the code was requested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_ip: Option<String>,
    /// Client user agent when the code was requested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
    /// Approval time (RFC 3339).
    pub created_at: String,
    /// Last refresh.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refreshed_at: Option<String>,
    /// When it ends, refreshed or not.
    pub expires_at: String,
}

/// Mint an owner token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct CreateOwnerToken {
    /// What it is for (1 to 100 characters).
    pub label: String,
    /// Lifetime in hours; no expiry if omitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(minimum = 1))]
    pub hours: Option<u32>,
}

/// Ask for a device-flow code (RFC 8628 §3.1).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct DeviceRequest {
    /// What the CLI calls itself on the approval page (default `ax CLI`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

/// A device-flow code (RFC 8628 §3.2).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct DeviceAuthorization {
    /// Secret: the CLI polls with it and never shows it.
    pub device_code: String,
    /// The code the owner checks on the approval page (`XXXX-XXXX`).
    pub user_code: String,
    /// Where the owner approves.
    pub verification_uri: String,
    /// The same, with the code filled in.
    pub verification_uri_complete: String,
    /// Seconds until the code expires.
    pub expires_in: u32,
    /// Seconds to wait between polls.
    pub interval: u32,
}

impl std::fmt::Debug for DeviceAuthorization {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceAuthorization")
            .field("user_code", &self.user_code)
            .field("verification_uri", &self.verification_uri)
            .field("expires_in", &self.expires_in)
            .field("interval", &self.interval)
            .finish_non_exhaustive()
    }
}

/// Poll for a device code's tokens (RFC 8628 §3.4).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct DeviceTokenRequest {
    /// From [`DeviceAuthorization`].
    pub device_code: String,
}

impl std::fmt::Debug for DeviceTokenRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceTokenRequest").finish_non_exhaustive()
    }
}

/// Renew a device grant, or end it (RFC 7009 style).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct RefreshRequest {
    /// The grant's current refresh token (`axr_…`).
    pub refresh_token: String,
}

impl std::fmt::Debug for RefreshRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RefreshRequest").finish_non_exhaustive()
    }
}

/// A device grant's tokens. Store both; the refresh token changes every
/// time it is used.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct DeviceTokens {
    /// An owner token (`axo_…`).
    pub access_token: String,
    /// Always `Bearer`.
    pub token_type: String,
    /// Seconds the access token lives.
    pub expires_in: u32,
    /// Renews the access token (`axr_…`).
    pub refresh_token: String,
    /// The grant, for listings and revocation.
    pub grant_id: Uuid,
    /// When the grant ends, refreshed or not (RFC 3339).
    pub grant_expires_at: String,
}

impl std::fmt::Debug for DeviceTokens {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceTokens")
            .field("grant_id", &self.grant_id)
            .field("expires_in", &self.expires_in)
            .finish_non_exhaustive()
    }
}

/// A device code as its approval page shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct DeviceCodeView {
    /// The user code (`XXXX-XXXX`).
    pub user_code: String,
    /// What the CLI calls itself.
    pub label: String,
    /// The client's address when it asked for the code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_ip: Option<String>,
    /// The client's user agent when it asked for the code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
    /// When it asked (RFC 3339).
    pub created_at: String,
    /// When the code expires.
    pub expires_at: String,
    /// `pending`, `approved`, or `expired`.
    pub status: String,
}

/// Normalize what someone typed as a user code: letters only, upper case.
/// `None` unless it is 8 letters from the code alphabet.
#[must_use]
pub fn normalize_user_code(input: &str) -> Option<String> {
    let code: String = input
        .chars()
        .filter(|c| !matches!(c, '-' | ' '))
        .map(|c| c.to_ascii_uppercase())
        .collect();
    (code.len() == 8 && code.bytes().all(|b| USER_CODE_ALPHABET.contains(&b))).then_some(code)
}

/// The user-code alphabet: consonants only, as RFC 8628 §6.1 suggests, so
/// codes can't spell words and don't mix up `0`/`O` or `1`/`I`.
pub const USER_CODE_ALPHABET: &[u8; 20] = b"BCDFGHJKLMNPQRSTVWXZ";

/// Format a normalized user code for display (`XXXX-XXXX`).
#[must_use]
pub fn format_user_code(code: &str) -> String {
    match (code.get(..4), code.get(4..)) {
        (Some(a), Some(b)) if code.len() == 8 => format!("{a}-{b}"),
        _ => code.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_codes_normalize() {
        assert_eq!(normalize_user_code("bcdf-ghjk"), Some("BCDFGHJK".into()));
        assert_eq!(normalize_user_code(" BCDF GHJK "), Some("BCDFGHJK".into()));
        assert_eq!(normalize_user_code("BCDF-GHJ"), None);
        assert_eq!(
            normalize_user_code("ABCD-EFGH"),
            None,
            "vowels are not in the alphabet"
        );
        assert_eq!(normalize_user_code("BCDF-GHJK-L"), None);
        assert_eq!(format_user_code("BCDFGHJK"), "BCDF-GHJK");
    }

    #[test]
    fn secrets_stay_out_of_debug() {
        let tokens = DeviceTokens {
            access_token: "axo_secret".into(),
            token_type: "Bearer".into(),
            expires_in: 3600,
            refresh_token: "axr_secret".into(),
            grant_id: Uuid::nil(),
            grant_expires_at: String::new(),
        };
        assert!(!format!("{tokens:?}").contains("secret"));
        let auth = DeviceAuthorization {
            device_code: "axd_secret".into(),
            user_code: "BCDF-GHJK".into(),
            verification_uri: String::new(),
            verification_uri_complete: String::new(),
            expires_in: 600,
            interval: 5,
        };
        assert!(!format!("{auth:?}").contains("secret"));
        let codes = RecoveryCodes {
            codes: vec!["secret".into()],
        };
        assert!(!format!("{codes:?}").contains("secret"));
        assert!(
            !format!(
                "{:?}",
                RecoveryLogin {
                    code: "secret".into()
                }
            )
            .contains("secret")
        );
    }
}
