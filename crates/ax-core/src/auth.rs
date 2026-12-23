//! Owner sign-in (ADR-0014, ADR-0025): first-boot setup and recovery
//! enrollment, passkeys (WebAuthn, via `webauthn-rs`), recovery codes,
//! browser sessions with re-authentication, and the CLI device flow with
//! its refreshable grants.
//!
//! Ceremony state, sessions, codes, and grants live in Postgres, so any hub
//! process can serve any step. Every secret is stored only as a BLAKE3 hash.

use ax_api::{
    AssertionFinish, CeremonyStart, CreateOwnerToken, DeviceAuthorization, DeviceCodeView,
    DeviceRequest, DeviceTokens, GrantView, IssuedSecret, OwnerInfo, PasskeyFinish, PasskeyView,
    Reauthenticated, RecoveryCodeStatus, RecoveryCodes, SessionView, SetupFinish, SetupStart,
    SignedIn, WhoAmI, format_user_code, normalize_user_code,
};
use ax_crypto::{Token, TokenKind, display_prefix, parse_token, token_hash};
use ax_schema::License;
use ax_store::{
    StoreError,
    audit::{self, ActorKind, NewEntry},
    identity::{self, Owner, Visibility},
    owner_auth::{
        self, ChallengePurpose, GrantRow, NewDeviceCode, NewGrant, NewSession, RefreshMatch,
        SessionMethod,
    },
    sqlx::PgConnection,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};
use url::Url;
use uuid::Uuid;
use webauthn_rs::prelude::{
    CredentialID, DiscoverableAuthentication, DiscoverableKey, Passkey, PasskeyAuthentication,
    PasskeyRegistration, PublicKeyCredential, RegisterPublicKeyCredential, Webauthn,
    WebauthnBuilder,
};
use zeroize::Zeroizing;

use crate::{AuthError, CoreError, Hub, OwnerCaller, Result, events};

/// How long a setup or recovery enrollment token works.
pub const ENROLLMENT_LIFETIME: Duration = Duration::minutes(30);
/// How long a WebAuthn ceremony may take.
pub const CHALLENGE_LIFETIME: Duration = Duration::minutes(5);
/// A session ends after this long without a request.
pub const SESSION_IDLE: Duration = Duration::hours(1);
/// A session ends this long after sign-in, used or not.
pub const SESSION_LIFETIME: Duration = Duration::hours(12);
/// A session counts as freshly re-authenticated for this long.
pub const FRESH_WINDOW: Duration = Duration::minutes(5);
/// How long a device-flow code works.
pub const DEVICE_CODE_LIFETIME: Duration =
    Duration::seconds(ax_api::DEVICE_CODE_LIFETIME_SECS as i64);
/// How long a device grant's access token works.
pub const ACCESS_TOKEN_LIFETIME: Duration = Duration::hours(1);
/// How long a device grant lasts, refreshed or not.
pub const GRANT_LIFETIME: Duration = Duration::days(30);
/// A replaced refresh token presented within this long after the refresh
/// that replaced it is a race between two CLI processes, not theft.
pub const REFRESH_RACE_WINDOW: Duration = Duration::seconds(60);

/// Recovery codes per set.
const RECOVERY_CODES: usize = 10;
/// Longest stored user agent.
const MAX_USER_AGENT: usize = 256;
/// Longest stored client address.
const MAX_CLIENT_IP: usize = 64;
/// Tries before giving up on a user-code or token-prefix collision.
const TRIES: usize = 8;

/// The hub's WebAuthn relying party.
pub struct AuthSettings {
    webauthn: Webauthn,
    public_url: Url,
    origin: String,
    rp_id: String,
}

impl std::fmt::Debug for AuthSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthSettings")
            .field("public_url", &self.public_url.as_str())
            .finish_non_exhaustive()
    }
}

impl AuthSettings {
    /// A relying party for the hub at `public_url` (the URL browsers use):
    /// its host is the RP ID and its origin the only one accepted.
    ///
    /// # Errors
    /// [`CoreError::BadRequest`] unless `public_url` is an `http(s)` URL
    /// with a host and no path, query, or fragment.
    pub fn new(public_url: &str) -> Result<Self> {
        let bad = |why: &str| CoreError::BadRequest(format!("public URL {public_url:?}: {why}"));
        let url = Url::parse(public_url).map_err(|e| bad(&e.to_string()))?;
        if !matches!(url.scheme(), "http" | "https") {
            return Err(bad("use http or https"));
        }
        if url.path() != "/" || url.query().is_some() || url.fragment().is_some() {
            return Err(bad("give the origin only, without a path"));
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(bad("no user name or password"));
        }
        let rp_id = url
            .host_str()
            .ok_or_else(|| bad("needs a host"))?
            .to_owned();
        let webauthn = WebauthnBuilder::new(&rp_id, &url)
            .and_then(|b| b.rp_name("agentExchange").build())
            .map_err(|e| bad(&e.to_string()))?;
        let origin = url.origin().ascii_serialization();
        Ok(Self {
            webauthn,
            public_url: url,
            origin,
            rp_id,
        })
    }

    /// The browser origin (`https://hub.example`), for `Origin` checks.
    #[must_use]
    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// The RP ID (the public host).
    #[must_use]
    pub fn rp_id(&self) -> &str {
        &self.rp_id
    }

    /// Whether the public URL is `https` (so cookies can be `Secure`
    /// everywhere, not only on `localhost`).
    #[must_use]
    pub fn is_https(&self) -> bool {
        self.public_url.scheme() == "https"
    }

    /// A page on the hub's web UI.
    #[must_use]
    pub fn page(&self, path_and_query: &str) -> String {
        format!("{}{}", self.origin, path_and_query)
    }
}

/// What the hub saw of a client, kept with sessions, codes, and grants.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClientInfo {
    /// The client's address.
    pub ip: Option<String>,
    /// Its `User-Agent`.
    pub user_agent: Option<String>,
}

impl ClientInfo {
    /// Client details, trimmed to storable lengths with control characters
    /// removed.
    #[must_use]
    pub fn new(ip: Option<&str>, user_agent: Option<&str>) -> Self {
        let clean = |s: &str, max: usize| -> Option<String> {
            let s: String = s.chars().filter(|c| !c.is_control()).take(max).collect();
            let s = s.trim();
            (!s.is_empty()).then(|| s.to_owned())
        };
        Self {
            ip: ip.and_then(|s| clean(s, MAX_CLIENT_IP)),
            user_agent: user_agent.and_then(|s| clean(s, MAX_USER_AGENT)),
        }
    }
}

/// How an owner request authenticated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnerCredential {
    /// An owner token (`axo_…`).
    Token {
        /// Token ID.
        id: Uuid,
        /// Display prefix.
        prefix: String,
        /// Expiry.
        expires_at: Option<OffsetDateTime>,
        /// The device grant it belongs to, for `ax login` tokens.
        grant_id: Option<Uuid>,
    },
    /// A browser session.
    Session {
        /// Session ID.
        id: Uuid,
        /// Last passkey assertion.
        reauth_at: OffsetDateTime,
        /// Absolute end.
        expires_at: OffsetDateTime,
    },
    /// The hub itself, working for the owner (pulling from the owner's
    /// peers, ADR-0028). Never a request's credential, and never fresh.
    System,
}

impl OwnerCaller {
    /// Whether the caller may mint keys and approve sign-ins without
    /// re-authenticating: always for bearer tokens, and for a browser
    /// session within [`FRESH_WINDOW`] of its last passkey check.
    #[must_use]
    pub fn is_fresh(&self) -> bool {
        match &self.credential {
            OwnerCredential::Token { .. } => true,
            OwnerCredential::System => false,
            OwnerCredential::Session { reauth_at, .. } => {
                OffsetDateTime::now_utc() < *reauth_at + FRESH_WINDOW
            }
        }
    }

    /// [`Self::is_fresh`], as an error.
    ///
    /// # Errors
    /// [`AuthError::ReauthRequired`] when the session's passkey check is
    /// stale.
    pub fn require_fresh(&self) -> Result<()> {
        if self.is_fresh() {
            Ok(())
        } else {
            Err(AuthError::ReauthRequired.into())
        }
    }

    /// Whether the caller may change the owner's lasting credentials
    /// (passkeys, recovery codes, owner tokens): like [`Self::is_fresh`],
    /// but never with an `ax login` grant token. A grant token lives an
    /// hour and dies with its grant; anything it could mint would outlive
    /// both (ADR-0025).
    ///
    /// # Errors
    /// [`CoreError::Forbidden`] for grant tokens;
    /// [`AuthError::ReauthRequired`] when the session's passkey check is
    /// stale.
    pub fn require_credential_rights(&self) -> Result<()> {
        if let OwnerCredential::Token {
            grant_id: Some(_), ..
        } = &self.credential
        {
            return Err(CoreError::Forbidden(
                "an `ax login` sign-in can't change passkeys, recovery codes or owner tokens; \
                 use the web UI, or a token from `ax-hub owner token`"
                    .into(),
            ));
        }
        self.require_fresh()
    }

    /// The session ID, for browser sessions.
    #[must_use]
    pub const fn session_id(&self) -> Option<Uuid> {
        match &self.credential {
            OwnerCredential::Session { id, .. } => Some(*id),
            OwnerCredential::Token { .. } | OwnerCredential::System => None,
        }
    }
}

/// A new session's cookie value. Shown once (in `Set-Cookie`).
pub struct SessionSecret {
    /// The cookie value (`axw_…`).
    pub secret: Zeroizing<String>,
    /// Cookie lifetime.
    pub max_age: Duration,
}

impl std::fmt::Debug for SessionSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionSecret")
            .field("max_age", &self.max_age)
            .finish_non_exhaustive()
    }
}

fn rfc3339(t: OffsetDateTime) -> String {
    ax_schema::Timestamp::from_datetime(t).to_string()
}

fn unauthorized(why: &str) -> CoreError {
    AuthError::Unauthorized(why.to_owned()).into()
}

fn internal(e: impl std::fmt::Display) -> CoreError {
    CoreError::Internal(e.to_string())
}

fn secret(kind: TokenKind) -> Result<Token> {
    Token::generate(kind).map_err(internal)
}

/// A hash of `token` if it is a well-formed token of `kind`.
fn hash_of(token: &str, kind: TokenKind) -> Option<[u8; 32]> {
    let token = token.trim();
    (parse_token(token) == Some(kind)).then(|| token_hash(token))
}

fn label_or(label: Option<&str>, default: &str) -> Result<String> {
    let label = label.map_or(default, str::trim);
    if label.is_empty() || label.chars().count() > 100 || label.chars().any(char::is_control) {
        return Err(CoreError::BadRequest(
            "a name is 1 to 100 printable characters".into(),
        ));
    }
    Ok(label.to_owned())
}

/// Random bytes from the OS.
fn random<const N: usize>() -> Result<Zeroizing<[u8; N]>> {
    let mut bytes = Zeroizing::new([0u8; N]);
    getrandom::fill(bytes.as_mut_slice()).map_err(internal)?;
    Ok(bytes)
}

/// A recovery code: 80 random bits as 16 base32 letters and digits,
/// grouped by four.
fn recovery_code() -> Result<Zeroizing<String>> {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let bytes = random::<16>()?;
    let mut code = Zeroizing::new(String::with_capacity(19));
    for (i, b) in bytes.iter().enumerate() {
        if i > 0 && i % 4 == 0 {
            code.push('-');
        }
        code.push(char::from(ALPHABET[usize::from(b & 31)]));
    }
    Ok(code)
}

/// The stored form of a recovery code as typed: lower case, grouped.
fn normalize_recovery_code(input: &str) -> Option<String> {
    let chars: Vec<char> = input
        .chars()
        .filter(|c| !matches!(c, '-' | ' '))
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if chars.len() != 16 || !chars.iter().all(|c| matches!(c, 'a'..='z' | '2'..='7')) {
        return None;
    }
    Some(
        chars
            .chunks(4)
            .map(|c| c.iter().collect::<String>())
            .collect::<Vec<_>>()
            .join("-"),
    )
}

/// A user code: 8 letters drawn evenly from the RFC 8628 consonants.
fn user_code() -> Result<String> {
    let alphabet = ax_api::auth::USER_CODE_ALPHABET;
    let mut code = String::with_capacity(8);
    while code.len() < 8 {
        for b in random::<16>()?.iter() {
            // 240 is the largest multiple of 20 below 256: no bias.
            if *b < 240 && code.len() < 8 {
                code.push(char::from(alphabet[usize::from(*b % 20)]));
            }
        }
    }
    Ok(code)
}

/// Serialized ceremony state.
#[derive(Serialize, Deserialize)]
struct RegisterState {
    reg: PasskeyRegistration,
    owner_id: Uuid,
    display_name: String,
    /// The enrollment being used (setup and recovery), if any.
    enrollment: Option<Uuid>,
}

fn to_value(state: &impl Serialize) -> Result<Value> {
    serde_json::to_value(state).map_err(internal)
}

fn from_value<T: for<'de> Deserialize<'de>>(state: Value) -> Result<T> {
    serde_json::from_value(state).map_err(internal)
}

/// Registration options that ask for a discoverable credential (what a
/// passkey is), so sign-in needs no user name. Verification doesn't depend
/// on it, so only the options sent to the browser change.
fn passkey_options(ccr: &webauthn_rs::prelude::CreationChallengeResponse) -> Result<Value> {
    let mut options = to_value(ccr)?;
    let selection = options
        .pointer_mut("/publicKey/authenticatorSelection")
        .and_then(Value::as_object_mut)
        .ok_or_else(|| internal("registration options without authenticatorSelection"))?;
    selection.insert("residentKey".into(), json!("required"));
    selection.insert("requireResidentKey".into(), json!(true));
    selection.insert("userVerification".into(), json!("required"));
    Ok(options)
}

async fn audit_owner(
    conn: &mut PgConnection,
    owner_id: Uuid,
    action: &str,
    target: &str,
    detail: &Value,
) -> Result<()> {
    audit::append(
        conn,
        NewEntry {
            actor_kind: ActorKind::Owner,
            actor_id: &owner_id.to_string(),
            action,
            target: Some(target),
            detail,
        },
    )
    .await?;
    Ok(())
}

async fn audit_system(
    conn: &mut PgConnection,
    action: &str,
    target: Option<&str>,
    detail: &Value,
) -> Result<()> {
    audit::append(
        conn,
        NewEntry {
            actor_kind: ActorKind::System,
            actor_id: "hub",
            action,
            target,
            detail,
        },
    )
    .await?;
    Ok(())
}

/// Start a session for `owner_id`; returns the cookie value.
async fn start_session(
    conn: &mut PgConnection,
    owner_id: Uuid,
    method: SessionMethod,
    client: &ClientInfo,
) -> Result<SessionSecret> {
    let token = secret(TokenKind::Session)?;
    let now = OffsetDateTime::now_utc();
    let id = owner_auth::insert_session(
        conn,
        NewSession {
            owner_id,
            hash: &token.hash(),
            method,
            expires_at: now + SESSION_LIFETIME,
            idle_expires_at: now + SESSION_IDLE,
            client_ip: client.ip.as_deref(),
            user_agent: client.user_agent.as_deref(),
        },
    )
    .await?;
    audit_owner(
        conn,
        owner_id,
        events::audit::SIGNED_IN,
        &id.to_string(),
        &json!({ "method": method.as_str(), "client_ip": client.ip }),
    )
    .await?;
    Ok(SessionSecret {
        secret: Zeroizing::new(token.expose().to_owned()),
        max_age: SESSION_LIFETIME,
    })
}

/// Generate and store a new set of recovery codes.
async fn new_recovery_codes(conn: &mut PgConnection, owner_id: Uuid) -> Result<Vec<String>> {
    let mut codes = Vec::with_capacity(RECOVERY_CODES);
    let mut hashes = Vec::with_capacity(RECOVERY_CODES);
    for _ in 0..RECOVERY_CODES {
        let code = recovery_code()?;
        hashes.push(token_hash(&code));
        codes.push(code.as_str().to_owned());
    }
    owner_auth::replace_recovery_codes(conn, owner_id, &hashes).await?;
    Ok(codes)
}

/// Create the hub's first owner and its default space.
async fn create_first_owner(
    conn: &mut PgConnection,
    id: Uuid,
    display_name: &str,
) -> Result<Owner> {
    let owner = identity::create_owner_with_id(conn, id, display_name).await?;
    identity::create_space(
        conn,
        owner.id,
        "default",
        Visibility::Private,
        &License::cc0(),
    )
    .await?;
    audit_owner(
        conn,
        owner.id,
        events::audit::OWNER_CREATED,
        &owner.id.to_string(),
        &json!({ "display_name": owner.display_name }),
    )
    .await?;
    Ok(owner)
}

/// How far first-boot setup is.
enum FirstBoot {
    /// No owner exists.
    NoOwner,
    /// The operator made an owner (`ax-hub owner token`) that has no
    /// passkey yet: setup registers the first one for it.
    NoPasskey(Owner),
    /// An owner has a passkey, so setup is closed.
    Done,
}

async fn first_boot(conn: &mut PgConnection) -> Result<FirstBoot> {
    let owners = identity::owners(conn).await?;
    for owner in &owners {
        if !owner_auth::passkeys_of(conn, owner.id).await?.is_empty() {
            return Ok(FirstBoot::Done);
        }
    }
    Ok(owners
        .into_iter()
        .next()
        .map_or(FirstBoot::NoOwner, FirstBoot::NoPasskey))
}

fn already_set_up() -> CoreError {
    CoreError::Conflict("the hub is already set up; sign in instead".into())
}

fn owner_info(owner: &Owner) -> OwnerInfo {
    OwnerInfo {
        id: owner.id,
        display_name: owner.display_name.clone(),
    }
}

fn grant_view(g: GrantRow) -> GrantView {
    GrantView {
        id: g.id,
        label: g.label,
        client_ip: g.client_ip,
        user_agent: g.user_agent,
        created_at: rfc3339(g.created_at),
        refreshed_at: g.refreshed_at.map(rfc3339),
        expires_at: rfc3339(g.expires_at),
    }
}

impl Hub {
    /// Serve owner sign-in for the hub at `public_url` (ADR-0025).
    ///
    /// # Errors
    /// [`CoreError::BadRequest`] for an unusable URL.
    pub fn with_public_url(mut self, public_url: &str) -> Result<Self> {
        self.auth = AuthSettings::new(public_url)?;
        Ok(self)
    }

    /// The WebAuthn relying party and public origin.
    #[must_use]
    pub const fn auth_settings(&self) -> &AuthSettings {
        &self.auth
    }

    /// Whether no owner has a passkey yet (first-boot setup is open).
    ///
    /// # Errors
    /// Storage errors.
    pub async fn setup_required(&self) -> Result<bool> {
        let mut conn = self.store.acquire().await?;
        Ok(!matches!(first_boot(&mut conn).await?, FirstBoot::Done))
    }

    /// While no owner has a passkey, issue a first-boot setup token
    /// (replacing any unused one). `None` once one has.
    ///
    /// # Errors
    /// Storage errors.
    pub async fn issue_setup_token(&self) -> Result<Option<Zeroizing<String>>> {
        let mut tx = self.store.begin().await?;
        ax_store::sqlx::query("SELECT pg_advisory_xact_lock(hashtext('ax.ensure_owner'))")
            .execute(&mut *tx)
            .await?;
        if matches!(first_boot(&mut tx).await?, FirstBoot::Done) {
            return Ok(None);
        }
        let token = secret(TokenKind::Setup)?;
        let expires_at = OffsetDateTime::now_utc() + ENROLLMENT_LIFETIME;
        owner_auth::create_enrollment(&mut tx, None, &token.hash(), expires_at).await?;
        audit_system(
            &mut tx,
            events::audit::SETUP_TOKEN_ISSUED,
            None,
            &json!({ "expires_at": rfc3339(expires_at) }),
        )
        .await?;
        tx.commit().await?;
        Ok(Some(Zeroizing::new(token.expose().to_owned())))
    }

    /// Issue a recovery enrollment token for an existing owner, for the
    /// hub operator (`ax-hub owner recover`): `/setup` with it registers a
    /// new passkey and replaces the recovery codes.
    ///
    /// # Errors
    /// [`CoreError::NotFound`] for an unknown owner; storage errors.
    pub async fn issue_recovery_enrollment(&self, owner_id: Uuid) -> Result<Zeroizing<String>> {
        let mut tx = self.store.begin().await?;
        identity::get_owner(&mut tx, owner_id).await?;
        let token = secret(TokenKind::Setup)?;
        let expires_at = OffsetDateTime::now_utc() + ENROLLMENT_LIFETIME;
        owner_auth::create_enrollment(&mut tx, Some(owner_id), &token.hash(), expires_at).await?;
        audit_system(
            &mut tx,
            events::audit::RECOVERY_ENROLLMENT_ISSUED,
            Some(&owner_id.to_string()),
            &json!({ "expires_at": rfc3339(expires_at) }),
        )
        .await?;
        tx.commit().await?;
        Ok(Zeroizing::new(token.expose().to_owned()))
    }

    /// Start setup or recovery enrollment: check the token (without
    /// spending it) and return passkey registration options.
    ///
    /// # Errors
    /// [`AuthError::Unauthorized`] for an unknown, used, or expired token;
    /// [`CoreError::Conflict`] if setup already happened.
    pub async fn setup_start(&self, req: &SetupStart) -> Result<CeremonyStart> {
        let hash = hash_of(&req.token, TokenKind::Setup)
            .ok_or_else(|| unauthorized("that is not a setup token (axs_…)"))?;
        let mut tx = self.store.begin().await?;
        let enrollment = owner_auth::live_enrollment(&mut tx, &hash)
            .await?
            .ok_or_else(|| {
                unauthorized(
                    "unknown, used, or expired setup token; restart the hub for a new one, \
                     or run `ax-hub owner recover`",
                )
            })?;
        let (owner_id, display_name, exclude) = match enrollment.owner_id {
            None => {
                let (owner_id, name) = match first_boot(&mut tx).await? {
                    FirstBoot::NoOwner => (Uuid::now_v7(), "owner".to_owned()),
                    FirstBoot::NoPasskey(owner) => (owner.id, owner.display_name),
                    FirstBoot::Done => return Err(already_set_up()),
                };
                let name = label_or(req.display_name.as_deref(), &name)?;
                (owner_id, name, Vec::new())
            }
            Some(owner_id) => {
                let owner = identity::get_owner(&mut tx, owner_id).await?;
                let exclude = self.credential_ids(&mut tx, owner_id).await?;
                (owner_id, owner.display_name, exclude)
            }
        };
        let (ccr, reg) = self
            .auth
            .webauthn
            .start_passkey_registration(owner_id, &display_name, &display_name, Some(exclude))
            .map_err(internal)?;
        let state = to_value(&RegisterState {
            reg,
            owner_id,
            display_name,
            enrollment: Some(enrollment.id),
        })?;
        let challenge_id = owner_auth::insert_challenge(
            &mut tx,
            ChallengePurpose::Register,
            enrollment.owner_id,
            &state,
            OffsetDateTime::now_utc() + CHALLENGE_LIFETIME,
        )
        .await?;
        tx.commit().await?;
        Ok(CeremonyStart {
            challenge_id,
            options: passkey_options(&ccr)?,
        })
    }

    /// Finish setup or recovery enrollment: verify the new passkey, spend
    /// the token, create the owner (setup, unless it only lacked a passkey)
    /// or end its sessions (recovery), store the passkey and new recovery codes, and sign in.
    ///
    /// # Errors
    /// [`AuthError::Unauthorized`] for a bad token, ceremony, or
    /// credential; [`CoreError::Conflict`] if setup already happened.
    pub async fn setup_finish(
        &self,
        req: &SetupFinish,
        client: &ClientInfo,
    ) -> Result<(SignedIn, SessionSecret)> {
        let hash = hash_of(&req.token, TokenKind::Setup)
            .ok_or_else(|| unauthorized("that is not a setup token (axs_…)"))?;
        let label = label_or(req.label.as_deref(), "passkey")?;
        let credential: RegisterPublicKeyCredential =
            serde_json::from_value(req.credential.clone())
                .map_err(|e| CoreError::BadRequest(format!("credential: {e}")))?;
        let mut tx = self.store.begin().await?;
        let (_, state) =
            owner_auth::take_challenge(&mut tx, req.challenge_id, ChallengePurpose::Register)
                .await?
                .ok_or_else(|| unauthorized("unknown or expired ceremony; start again"))?;
        let state: RegisterState = from_value(state)?;
        let enrollment = owner_auth::use_enrollment(&mut tx, &hash)
            .await?
            .filter(|e| Some(e.id) == state.enrollment)
            .ok_or_else(|| unauthorized("unknown, used, or expired setup token"))?;
        let passkey = self
            .auth
            .webauthn
            .finish_passkey_registration(&credential, &state.reg)
            .map_err(|e| unauthorized(&format!("the passkey was not accepted: {e}")))?;
        let owner = match enrollment.owner_id {
            None => {
                ax_store::sqlx::query("SELECT pg_advisory_xact_lock(hashtext('ax.ensure_owner'))")
                    .execute(&mut *tx)
                    .await?;
                match first_boot(&mut tx).await? {
                    FirstBoot::NoOwner => {
                        create_first_owner(&mut tx, state.owner_id, &state.display_name).await?
                    }
                    FirstBoot::NoPasskey(owner) if owner.id == state.owner_id => {
                        identity::rename_owner(&mut tx, owner.id, &state.display_name).await?
                    }
                    // The passkey is bound to another owner ID.
                    FirstBoot::NoPasskey(_) => {
                        return Err(CoreError::Conflict(
                            "the hub got an owner in the meantime; enter the token again".into(),
                        ));
                    }
                    FirstBoot::Done => return Err(already_set_up()),
                }
            }
            Some(owner_id) => {
                let owner = identity::get_owner(&mut tx, owner_id).await?;
                let ended = owner_auth::revoke_sessions_of(&mut tx, owner_id).await?;
                audit_owner(
                    &mut tx,
                    owner_id,
                    events::audit::OWNER_RECOVERED,
                    &owner_id.to_string(),
                    &json!({ "sessions_ended": ended }),
                )
                .await?;
                owner
            }
        };
        self.store_passkey(&mut tx, owner.id, &passkey, &label)
            .await?;
        let recovery_codes = new_recovery_codes(&mut tx, owner.id).await?;
        let session = start_session(&mut tx, owner.id, SessionMethod::Setup, client).await?;
        tx.commit().await?;
        Ok((
            SignedIn {
                owner: owner_info(&owner),
                recovery_codes,
                recovery_codes_left: None,
            },
            session,
        ))
    }

    async fn credential_ids(
        &self,
        conn: &mut PgConnection,
        owner_id: Uuid,
    ) -> Result<Vec<CredentialID>> {
        Ok(owner_auth::passkeys_of(conn, owner_id)
            .await?
            .into_iter()
            .map(|p| CredentialID::from(p.credential_id))
            .collect())
    }

    async fn store_passkey(
        &self,
        conn: &mut PgConnection,
        owner_id: Uuid,
        passkey: &Passkey,
        label: &str,
    ) -> Result<Uuid> {
        let id = owner_auth::insert_passkey(
            conn,
            owner_id,
            passkey.cred_id().as_ref(),
            &to_value(passkey)?,
            label,
        )
        .await
        .map_err(|e| match e {
            StoreError::Conflict { .. } => {
                CoreError::Conflict("this passkey is already registered".into())
            }
            e => e.into(),
        })?;
        audit_owner(
            conn,
            owner_id,
            events::audit::PASSKEY_REGISTERED,
            &id.to_string(),
            &json!({ "label": label }),
        )
        .await?;
        Ok(id)
    }

    /// Start a passkey sign-in. The browser picks the passkey
    /// (discoverable credentials), so no user name is needed.
    ///
    /// # Errors
    /// Storage errors.
    pub async fn login_start(&self) -> Result<CeremonyStart> {
        let (mut rcr, state) = self
            .auth
            .webauthn
            .start_discoverable_authentication()
            .map_err(internal)?;
        // A modal prompt; the UI can ask for conditional mediation itself.
        rcr.mediation = None;
        let mut conn = self.store.acquire().await?;
        let challenge_id = owner_auth::insert_challenge(
            &mut conn,
            ChallengePurpose::Login,
            None,
            &to_value(&state)?,
            OffsetDateTime::now_utc() + CHALLENGE_LIFETIME,
        )
        .await?;
        Ok(CeremonyStart {
            challenge_id,
            options: to_value(&rcr)?,
        })
    }

    /// Finish a passkey sign-in and start a session.
    ///
    /// # Errors
    /// [`AuthError::Unauthorized`] if the ceremony or assertion fails.
    pub async fn login_finish(
        &self,
        req: &AssertionFinish,
        client: &ClientInfo,
    ) -> Result<(SignedIn, SessionSecret)> {
        let credential: PublicKeyCredential = serde_json::from_value(req.credential.clone())
            .map_err(|e| CoreError::BadRequest(format!("credential: {e}")))?;
        let mut tx = self.store.begin().await?;
        let (_, state) =
            owner_auth::take_challenge(&mut tx, req.challenge_id, ChallengePurpose::Login)
                .await?
                .ok_or_else(|| unauthorized("unknown or expired ceremony; start again"))?;
        let state: DiscoverableAuthentication = from_value(state)?;
        let (owner_id, cred_id) = self
            .auth
            .webauthn
            .identify_discoverable_authentication(&credential)
            .map_err(|_| unauthorized("the passkey did not say whose it is"))?;
        let stored = owner_auth::passkey_by_credential(&mut tx, cred_id)
            .await?
            .filter(|p| p.owner_id == owner_id)
            .ok_or_else(|| unauthorized("this passkey is not registered on this hub"))?;
        let mut passkey: Passkey = from_value(stored.passkey)?;
        let result = self
            .auth
            .webauthn
            .finish_discoverable_authentication_v2(
                &credential,
                state,
                DiscoverableKey::from(&passkey),
            )
            .map_err(|e| unauthorized(&format!("the passkey check failed: {e}")))?;
        passkey.update_credential(&result);
        owner_auth::passkey_used(&mut tx, stored.id, &to_value(&passkey)?).await?;
        let owner = identity::get_owner(&mut tx, owner_id).await?;
        let session = start_session(&mut tx, owner_id, SessionMethod::Passkey, client).await?;
        tx.commit().await?;
        Ok((
            SignedIn {
                owner: owner_info(&owner),
                recovery_codes: Vec::new(),
                recovery_codes_left: None,
            },
            session,
        ))
    }

    /// Sign in with a recovery code (spent here).
    ///
    /// # Errors
    /// [`AuthError::Unauthorized`] for an unknown or used code.
    pub async fn recovery_login(
        &self,
        code: &str,
        client: &ClientInfo,
    ) -> Result<(SignedIn, SessionSecret)> {
        let refused = || unauthorized("unknown or already used recovery code");
        let code = normalize_recovery_code(code).ok_or_else(refused)?;
        let mut tx = self.store.begin().await?;
        let owner_id = owner_auth::use_recovery_code(&mut tx, &token_hash(&code))
            .await?
            .ok_or_else(refused)?;
        let owner = identity::get_owner(&mut tx, owner_id).await?;
        let left = owner_auth::recovery_codes_left(&mut tx, owner_id).await?;
        let session = start_session(&mut tx, owner_id, SessionMethod::RecoveryCode, client).await?;
        tx.commit().await?;
        Ok((
            SignedIn {
                owner: owner_info(&owner),
                recovery_codes: Vec::new(),
                recovery_codes_left: Some(u32::try_from(left).unwrap_or(u32::MAX)),
            },
            session,
        ))
    }

    /// Resolve a session cookie, and extend its idle time.
    ///
    /// # Errors
    /// Storage errors.
    pub async fn authenticate_session(&self, cookie: &str) -> Result<Option<OwnerCaller>> {
        let Some(hash) = hash_of(cookie, TokenKind::Session) else {
            return Ok(None);
        };
        let mut conn = self.store.acquire().await?;
        let idle_until = OffsetDateTime::now_utc() + SESSION_IDLE;
        let Some((owner, session)) =
            owner_auth::session_by_hash(&mut conn, &hash, idle_until).await?
        else {
            return Ok(None);
        };
        let spaces = identity::spaces_of(&mut conn, owner.id)
            .await?
            .into_iter()
            .map(|s| s.id)
            .collect();
        Ok(Some(OwnerCaller {
            owner,
            spaces,
            credential: OwnerCredential::Session {
                id: session.id,
                reauth_at: session.reauth_at,
                expires_at: session.expires_at,
            },
        }))
    }

    /// End the session with this cookie (sign-out). Unknown cookies are
    /// ignored.
    ///
    /// # Errors
    /// Storage errors.
    pub async fn logout(&self, cookie: &str) -> Result<()> {
        let Some(hash) = hash_of(cookie, TokenKind::Session) else {
            return Ok(());
        };
        let mut tx = self.store.begin().await?;
        if let Some((id, owner_id)) = owner_auth::revoke_session_by_hash(&mut tx, &hash).await? {
            audit_owner(
                &mut tx,
                owner_id,
                events::audit::SIGNED_OUT,
                &id.to_string(),
                &json!({}),
            )
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Who the caller is, and through which credential.
    #[must_use]
    pub fn whoami(&self, owner: &OwnerCaller) -> WhoAmI {
        let mut who = WhoAmI {
            owner: owner_info(&owner.owner),
            via: String::new(),
            token_id: None,
            prefix: None,
            grant_id: None,
            session_id: None,
            expires_at: None,
        };
        match &owner.credential {
            OwnerCredential::Token {
                id,
                prefix,
                expires_at,
                grant_id,
            } => {
                who.via.clear();
                who.via.push_str(if grant_id.is_some() {
                    "device"
                } else {
                    "token"
                });
                who.token_id = Some(*id);
                who.prefix = Some(prefix.clone());
                who.grant_id = *grant_id;
                who.expires_at = expires_at.map(rfc3339);
            }
            OwnerCredential::Session { id, expires_at, .. } => {
                "session".clone_into(&mut who.via);
                who.session_id = Some(*id);
                who.expires_at = Some(rfc3339(*expires_at));
            }
            OwnerCredential::System => "system".clone_into(&mut who.via),
        }
        who
    }

    /// Until when the caller's session is fresh, for browser sessions.
    #[must_use]
    pub fn fresh_until(&self, owner: &OwnerCaller) -> Option<String> {
        match &owner.credential {
            OwnerCredential::Session { reauth_at, .. } => Some(rfc3339(*reauth_at + FRESH_WINDOW)),
            OwnerCredential::Token { .. } | OwnerCredential::System => None,
        }
    }

    /// Start re-authenticating a browser session with one of the owner's
    /// passkeys.
    ///
    /// # Errors
    /// [`CoreError::BadRequest`] for bearer tokens or an owner without
    /// passkeys.
    pub async fn reauth_start(&self, owner: &OwnerCaller) -> Result<CeremonyStart> {
        if owner.session_id().is_none() {
            return Err(CoreError::BadRequest(
                "re-authentication is for browser sessions".into(),
            ));
        }
        let mut conn = self.store.acquire().await?;
        let passkeys: Vec<Passkey> = owner_auth::passkeys_of(&mut conn, owner.owner.id)
            .await?
            .into_iter()
            .map(|p| from_value(p.passkey))
            .collect::<Result<_>>()?;
        if passkeys.is_empty() {
            return Err(CoreError::BadRequest(
                "add a passkey first: there is none to check".into(),
            ));
        }
        let (rcr, state) = self
            .auth
            .webauthn
            .start_passkey_authentication(&passkeys)
            .map_err(internal)?;
        let challenge_id = owner_auth::insert_challenge(
            &mut conn,
            ChallengePurpose::Reauth,
            Some(owner.owner.id),
            &to_value(&state)?,
            OffsetDateTime::now_utc() + CHALLENGE_LIFETIME,
        )
        .await?;
        Ok(CeremonyStart {
            challenge_id,
            options: to_value(&rcr)?,
        })
    }

    /// Finish re-authenticating: the session is fresh for
    /// [`FRESH_WINDOW`].
    ///
    /// # Errors
    /// [`AuthError::Unauthorized`] if the ceremony or assertion fails.
    pub async fn reauth_finish(
        &self,
        owner: &OwnerCaller,
        req: &AssertionFinish,
    ) -> Result<Reauthenticated> {
        let session_id = owner.session_id().ok_or_else(|| {
            CoreError::BadRequest("re-authentication is for browser sessions".into())
        })?;
        let credential: PublicKeyCredential = serde_json::from_value(req.credential.clone())
            .map_err(|e| CoreError::BadRequest(format!("credential: {e}")))?;
        let mut tx = self.store.begin().await?;
        let state = owner_auth::take_challenge(&mut tx, req.challenge_id, ChallengePurpose::Reauth)
            .await?
            .filter(|(o, _)| *o == Some(owner.owner.id))
            .ok_or_else(|| unauthorized("unknown or expired ceremony; start again"))?
            .1;
        let state: PasskeyAuthentication = from_value(state)?;
        let result = self
            .auth
            .webauthn
            .finish_passkey_authentication(&credential, &state)
            .map_err(|e| unauthorized(&format!("the passkey check failed: {e}")))?;
        let stored = owner_auth::passkey_by_credential(&mut tx, result.cred_id().as_ref())
            .await?
            .filter(|p| p.owner_id == owner.owner.id)
            .ok_or_else(|| unauthorized("this passkey is not registered to you"))?;
        let mut passkey: Passkey = from_value(stored.passkey)?;
        passkey.update_credential(&result);
        owner_auth::passkey_used(&mut tx, stored.id, &to_value(&passkey)?).await?;
        let at = owner_auth::session_reauthenticated(&mut tx, session_id).await?;
        audit_owner(
            &mut tx,
            owner.owner.id,
            events::audit::REAUTHENTICATED,
            &session_id.to_string(),
            &json!({}),
        )
        .await?;
        tx.commit().await?;
        Ok(Reauthenticated {
            fresh_until: rfc3339(at + FRESH_WINDOW),
        })
    }

    /// The owner's passkeys.
    ///
    /// # Errors
    /// Storage errors.
    pub async fn passkeys(&self, owner: &OwnerCaller) -> Result<Vec<PasskeyView>> {
        let mut conn = self.store.acquire().await?;
        Ok(owner_auth::passkeys_of(&mut conn, owner.owner.id)
            .await?
            .into_iter()
            .map(|p| PasskeyView {
                id: p.id,
                label: p.label,
                created_at: rfc3339(p.created_at),
                last_used_at: p.last_used_at.map(rfc3339),
            })
            .collect())
    }

    /// Start adding a passkey. Needs a fresh session or a non-grant token.
    ///
    /// # Errors
    /// [`AuthError::ReauthRequired`]; [`CoreError::Forbidden`] for `ax
    /// login` tokens; storage errors.
    pub async fn passkey_start(&self, owner: &OwnerCaller) -> Result<CeremonyStart> {
        owner.require_credential_rights()?;
        let mut conn = self.store.acquire().await?;
        let exclude = self.credential_ids(&mut conn, owner.owner.id).await?;
        let name = &owner.owner.display_name;
        let (ccr, reg) = self
            .auth
            .webauthn
            .start_passkey_registration(owner.owner.id, name, name, Some(exclude))
            .map_err(internal)?;
        let state = to_value(&RegisterState {
            reg,
            owner_id: owner.owner.id,
            display_name: name.clone(),
            enrollment: None,
        })?;
        let challenge_id = owner_auth::insert_challenge(
            &mut conn,
            ChallengePurpose::Register,
            Some(owner.owner.id),
            &state,
            OffsetDateTime::now_utc() + CHALLENGE_LIFETIME,
        )
        .await?;
        Ok(CeremonyStart {
            challenge_id,
            options: passkey_options(&ccr)?,
        })
    }

    /// Finish adding a passkey.
    ///
    /// # Errors
    /// [`AuthError::ReauthRequired`]; [`CoreError::Forbidden`] for `ax
    /// login` tokens; [`AuthError::Unauthorized`] if the ceremony or
    /// credential fails.
    pub async fn passkey_finish(
        &self,
        owner: &OwnerCaller,
        req: &PasskeyFinish,
    ) -> Result<PasskeyView> {
        owner.require_credential_rights()?;
        let label = label_or(req.label.as_deref(), "passkey")?;
        let credential: RegisterPublicKeyCredential =
            serde_json::from_value(req.credential.clone())
                .map_err(|e| CoreError::BadRequest(format!("credential: {e}")))?;
        let mut tx = self.store.begin().await?;
        let (holder, state) =
            owner_auth::take_challenge(&mut tx, req.challenge_id, ChallengePurpose::Register)
                .await?
                .ok_or_else(|| unauthorized("unknown or expired ceremony; start again"))?;
        let state: RegisterState = from_value(state)?;
        if holder != Some(owner.owner.id) || state.enrollment.is_some() {
            return Err(unauthorized("unknown or expired ceremony; start again"));
        }
        let passkey = self
            .auth
            .webauthn
            .finish_passkey_registration(&credential, &state.reg)
            .map_err(|e| unauthorized(&format!("the passkey was not accepted: {e}")))?;
        let id = self
            .store_passkey(&mut tx, owner.owner.id, &passkey, &label)
            .await?;
        tx.commit().await?;
        Ok(PasskeyView {
            id,
            label,
            created_at: rfc3339(OffsetDateTime::now_utc()),
            last_used_at: None,
        })
    }

    /// Remove a passkey. The last one can't be removed. Needs a fresh
    /// session or a non-grant token.
    ///
    /// # Errors
    /// [`AuthError::ReauthRequired`]; [`CoreError::Forbidden`] for `ax
    /// login` tokens; [`CoreError::NotFound`];
    /// [`CoreError::Conflict`] for the last passkey.
    pub async fn delete_passkey(&self, owner: &OwnerCaller, id: Uuid) -> Result<()> {
        owner.require_credential_rights()?;
        let mut tx = self.store.begin().await?;
        // Lock the owner's passkeys so two removals can't both pass the
        // count check.
        ax_store::sqlx::query("SELECT id FROM owner_passkeys WHERE owner_id = $1 FOR UPDATE")
            .bind(owner.owner.id)
            .execute(&mut *tx)
            .await?;
        let passkeys = owner_auth::passkeys_of(&mut tx, owner.owner.id).await?;
        if !passkeys.iter().any(|p| p.id == id) {
            return Err(CoreError::NotFound(format!("passkey {id}")));
        }
        if passkeys.len() == 1 {
            return Err(CoreError::Conflict(
                "this is your only passkey; add another before removing it".into(),
            ));
        }
        owner_auth::delete_passkey(&mut tx, owner.owner.id, id).await?;
        audit_owner(
            &mut tx,
            owner.owner.id,
            events::audit::PASSKEY_REMOVED,
            &id.to_string(),
            &json!({}),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// How many recovery codes are left.
    ///
    /// # Errors
    /// Storage errors.
    pub async fn recovery_code_status(&self, owner: &OwnerCaller) -> Result<RecoveryCodeStatus> {
        let mut conn = self.store.acquire().await?;
        let left = owner_auth::recovery_codes_left(&mut conn, owner.owner.id).await?;
        Ok(RecoveryCodeStatus {
            remaining: u32::try_from(left).unwrap_or(u32::MAX),
        })
    }

    /// Replace the recovery codes. Needs a fresh session or a non-grant
    /// token.
    ///
    /// # Errors
    /// [`AuthError::ReauthRequired`]; [`CoreError::Forbidden`] for `ax
    /// login` tokens; storage errors.
    pub async fn regenerate_recovery_codes(&self, owner: &OwnerCaller) -> Result<RecoveryCodes> {
        owner.require_credential_rights()?;
        let mut tx = self.store.begin().await?;
        let codes = new_recovery_codes(&mut tx, owner.owner.id).await?;
        audit_owner(
            &mut tx,
            owner.owner.id,
            events::audit::RECOVERY_CODES_REGENERATED,
            &owner.owner.id.to_string(),
            &json!({ "count": codes.len() }),
        )
        .await?;
        tx.commit().await?;
        Ok(RecoveryCodes { codes })
    }

    /// The owner's live browser sessions.
    ///
    /// # Errors
    /// Storage errors.
    pub async fn sessions(&self, owner: &OwnerCaller) -> Result<Vec<SessionView>> {
        let mut conn = self.store.acquire().await?;
        let current = owner.session_id();
        Ok(owner_auth::sessions_of(&mut conn, owner.owner.id)
            .await?
            .into_iter()
            .map(|s| SessionView {
                current: Some(s.id) == current,
                id: s.id,
                method: s.method.as_str().to_owned(),
                created_at: rfc3339(s.created_at),
                last_seen_at: rfc3339(s.last_seen_at),
                expires_at: rfc3339(s.expires_at),
                client_ip: s.client_ip,
                user_agent: s.user_agent,
            })
            .collect())
    }

    /// End one of the owner's browser sessions.
    ///
    /// # Errors
    /// [`CoreError::NotFound`] if the owner has no such session.
    pub async fn revoke_session(&self, owner: &OwnerCaller, id: Uuid) -> Result<()> {
        let mut tx = self.store.begin().await?;
        owner_auth::revoke_session(&mut tx, owner.owner.id, id).await?;
        audit_owner(
            &mut tx,
            owner.owner.id,
            events::audit::SESSION_REVOKED,
            &id.to_string(),
            &json!({}),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Mint an owner token for the caller. Needs a fresh session or a
    /// non-grant token.
    ///
    /// # Errors
    /// [`AuthError::ReauthRequired`]; [`CoreError::Forbidden`] for `ax
    /// login` tokens; [`CoreError::BadRequest`] for a bad
    /// label or lifetime.
    pub async fn create_owner_token(
        &self,
        owner: &OwnerCaller,
        req: &CreateOwnerToken,
    ) -> Result<IssuedSecret> {
        owner.require_credential_rights()?;
        if req.hours == Some(0) {
            return Err(CoreError::BadRequest(
                "a token lifetime must be positive".into(),
            ));
        }
        let lifetime = req.hours.map(|h| Duration::hours(i64::from(h)));
        self.issue_owner_token_as(owner.owner.id, &req.label, lifetime, Some(owner))
            .await
    }

    /// The owner's live device grants (`ax login` sign-ins).
    ///
    /// # Errors
    /// Storage errors.
    pub async fn grants(&self, owner: &OwnerCaller) -> Result<Vec<GrantView>> {
        let mut conn = self.store.acquire().await?;
        Ok(owner_auth::grants_of(&mut conn, owner.owner.id)
            .await?
            .into_iter()
            .map(grant_view)
            .collect())
    }

    /// End a device grant and its access tokens.
    ///
    /// # Errors
    /// [`CoreError::NotFound`] if the owner has no such grant.
    pub async fn revoke_grant(&self, owner: &OwnerCaller, id: Uuid) -> Result<()> {
        let mut tx = self.store.begin().await?;
        owner_auth::revoke_grant(&mut tx, owner.owner.id, id).await?;
        audit_owner(
            &mut tx,
            owner.owner.id,
            events::audit::GRANT_REVOKED,
            &id.to_string(),
            &json!({}),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Start the device flow: one new code per call (RFC 8628 §3.2).
    ///
    /// # Errors
    /// [`CoreError::BadRequest`] for a bad label; storage errors.
    pub async fn device_start(
        &self,
        req: &DeviceRequest,
        client: &ClientInfo,
    ) -> Result<DeviceAuthorization> {
        let label = label_or(req.label.as_deref(), "ax CLI")?;
        let device = secret(TokenKind::Device)?;
        let expires_at = OffsetDateTime::now_utc() + DEVICE_CODE_LIFETIME;
        let interval = ax_api::DEVICE_POLL_INTERVAL_SECS;
        let mut conn = self.store.acquire().await?;
        for _ in 0..TRIES {
            let code = user_code()?;
            let stored = owner_auth::insert_device_code(
                &mut conn,
                NewDeviceCode {
                    hash: &device.hash(),
                    user_code: &code,
                    label: &label,
                    client_ip: client.ip.as_deref(),
                    user_agent: client.user_agent.as_deref(),
                    expires_at,
                    interval: i32::try_from(interval).unwrap_or(5),
                },
            )
            .await;
            match stored {
                Ok(_) => {
                    let shown = format_user_code(&code);
                    return Ok(DeviceAuthorization {
                        device_code: device.expose().to_owned(),
                        verification_uri: self.auth.page("/device"),
                        verification_uri_complete: self.auth.page(&format!("/device?code={shown}")),
                        user_code: shown,
                        expires_in: ax_api::DEVICE_CODE_LIFETIME_SECS,
                        interval,
                    });
                }
                Err(StoreError::Conflict { .. }) => {}
                Err(e) => return Err(e.into()),
            }
        }
        Err(internal("could not draw a unique user code"))
    }

    /// Poll a device code (RFC 8628 §3.4–3.5). Once approved, returns the
    /// grant's first tokens, once.
    ///
    /// # Errors
    /// [`AuthError::AuthorizationPending`], [`AuthError::SlowDown`],
    /// [`AuthError::AccessDenied`], [`AuthError::ExpiredToken`], or
    /// [`AuthError::InvalidGrant`].
    pub async fn device_poll(&self, device_code: &str) -> Result<DeviceTokens> {
        let invalid = || -> CoreError {
            AuthError::InvalidGrant("unknown or already used device code".into()).into()
        };
        let hash = hash_of(device_code, TokenKind::Device).ok_or_else(invalid)?;
        let mut tx = self.store.begin().await?;
        let code = owner_auth::device_code_by_hash(&mut tx, &hash)
            .await?
            .ok_or_else(invalid)?;
        let now = OffsetDateTime::now_utc();
        if code.consumed_at.is_some() {
            return Err(invalid());
        }
        if code.denied_at.is_some() {
            return Err(AuthError::AccessDenied.into());
        }
        if code.approved_at.is_none() {
            if code.expires_at <= now {
                return Err(AuthError::ExpiredToken.into());
            }
            // RFC 8628 §3.5: polling faster than the interval earns 5 more
            // seconds of it.
            let too_fast = code
                .last_polled_at
                .is_some_and(|t| now - t < Duration::seconds(i64::from(code.interval)));
            let interval = if too_fast {
                (code.interval + 5).min(300)
            } else {
                code.interval
            };
            owner_auth::device_code_polled(&mut tx, code.id, interval).await?;
            tx.commit().await?;
            return Err(if too_fast {
                AuthError::SlowDown(u32::try_from(interval).unwrap_or(300)).into()
            } else {
                AuthError::AuthorizationPending.into()
            });
        }
        let owner_id = code.owner_id.ok_or_else(invalid)?;
        owner_auth::consume_device_code(&mut tx, code.id).await?;
        let refresh = secret(TokenKind::Refresh)?;
        let grant_id = owner_auth::insert_grant(
            &mut tx,
            NewGrant {
                owner_id,
                label: &code.label,
                client_ip: code.client_ip.as_deref(),
                user_agent: code.user_agent.as_deref(),
                refresh_hash: &refresh.hash(),
                expires_at: now + GRANT_LIFETIME,
            },
        )
        .await?;
        let grant = owner_auth::grant(&mut tx, grant_id)
            .await?
            .ok_or_else(|| internal("grant vanished"))?;
        let access = mint_access(&mut tx, &grant).await?;
        tx.commit().await?;
        Ok(device_tokens(&grant, &access, &refresh))
    }

    /// The device code an approval page shows.
    ///
    /// # Errors
    /// [`CoreError::NotFound`] for an unknown, used, or denied code.
    pub async fn device_view(
        &self,
        _owner: &OwnerCaller,
        user_code: &str,
    ) -> Result<DeviceCodeView> {
        let code = normalize_user_code(user_code)
            .ok_or_else(|| CoreError::NotFound("no such code".into()))?;
        let mut conn = self.store.acquire().await?;
        let found = owner_auth::device_code_by_user_code(&mut conn, &code)
            .await?
            .ok_or_else(|| CoreError::NotFound("no such code, or it was already used".into()))?;
        let status = if found.approved_at.is_some() {
            "approved"
        } else if found.expires_at <= OffsetDateTime::now_utc() {
            "expired"
        } else {
            "pending"
        };
        Ok(DeviceCodeView {
            user_code: format_user_code(&found.user_code),
            label: found.label,
            client_ip: found.client_ip,
            user_agent: found.user_agent,
            created_at: rfc3339(found.created_at),
            expires_at: rfc3339(found.expires_at),
            status: status.to_owned(),
        })
    }

    /// Approve a device code: the CLI's next poll gets a grant. Needs a
    /// browser session that re-authenticated in the last 5 minutes.
    ///
    /// # Errors
    /// [`AuthError::ReauthRequired`]; [`CoreError::Forbidden`] for bearer
    /// tokens; [`CoreError::NotFound`] for an unknown or ended code.
    pub async fn device_approve(&self, owner: &OwnerCaller, user_code: &str) -> Result<()> {
        if owner.session_id().is_none() {
            return Err(CoreError::Forbidden(
                "approve sign-ins in the browser, with a passkey".into(),
            ));
        }
        owner.require_fresh()?;
        self.device_decide(owner, user_code, true).await
    }

    /// Deny a device code.
    ///
    /// # Errors
    /// [`CoreError::NotFound`] for an unknown or ended code.
    pub async fn device_deny(&self, owner: &OwnerCaller, user_code: &str) -> Result<()> {
        self.device_decide(owner, user_code, false).await
    }

    async fn device_decide(
        &self,
        owner: &OwnerCaller,
        user_code: &str,
        approve: bool,
    ) -> Result<()> {
        let gone = || CoreError::NotFound("no such code, or it expired or was already used".into());
        let code = normalize_user_code(user_code).ok_or_else(gone)?;
        let mut tx = self.store.begin().await?;
        let found = owner_auth::device_code_by_user_code(&mut tx, &code)
            .await?
            .ok_or_else(gone)?;
        let done = if approve {
            owner_auth::approve_device_code(&mut tx, found.id, owner.owner.id).await?
        } else {
            owner_auth::deny_device_code(&mut tx, found.id, owner.owner.id).await?
        };
        if !done {
            return Err(gone());
        }
        audit_owner(
            &mut tx,
            owner.owner.id,
            if approve {
                events::audit::DEVICE_APPROVED
            } else {
                events::audit::DEVICE_DENIED
            },
            &found.id.to_string(),
            &json!({
                "label": found.label,
                "client_ip": found.client_ip,
            }),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Renew a device grant: a new access token and a new refresh token
    /// (the old one stops working). A refresh token that was already
    /// replaced ends the grant, unless it was replaced within
    /// [`REFRESH_RACE_WINDOW`] (two CLI processes refreshing at once).
    ///
    /// # Errors
    /// [`AuthError::InvalidGrant`] for an unknown, ended, or reused token;
    /// [`AuthError::RefreshRaced`].
    pub async fn refresh_grant(&self, refresh_token: &str) -> Result<DeviceTokens> {
        let invalid = |why: &str| -> CoreError { AuthError::InvalidGrant(why.to_owned()).into() };
        let hash = hash_of(refresh_token, TokenKind::Refresh)
            .ok_or_else(|| invalid("that is not a refresh token (axr_…)"))?;
        let mut tx = self.store.begin().await?;
        let (grant, matched) = owner_auth::grant_by_refresh(&mut tx, &hash)
            .await?
            .ok_or_else(|| invalid("unknown refresh token; run `ax login` again"))?;
        let now = OffsetDateTime::now_utc();
        if grant.revoked_at.is_some() || grant.expires_at <= now {
            return Err(invalid("this sign-in ended; run `ax login` again"));
        }
        if matched == RefreshMatch::Previous {
            if grant
                .refreshed_at
                .is_some_and(|t| now - t < REFRESH_RACE_WINDOW)
            {
                return Err(AuthError::RefreshRaced.into());
            }
            owner_auth::revoke_grant(&mut tx, grant.owner_id, grant.id).await?;
            audit_system(
                &mut tx,
                events::audit::GRANT_REUSE_DETECTED,
                Some(&grant.id.to_string()),
                &json!({ "owner": grant.owner_id }),
            )
            .await?;
            tx.commit().await?;
            return Err(invalid(
                "this refresh token was already used, so the sign-in was ended; \
                 run `ax login` again",
            ));
        }
        let refresh = secret(TokenKind::Refresh)?;
        owner_auth::rotate_refresh(&mut tx, grant.id, &refresh.hash()).await?;
        let access = mint_access(&mut tx, &grant).await?;
        tx.commit().await?;
        Ok(device_tokens(&grant, &access, &refresh))
    }

    /// End a device grant by its refresh token (the current one or the one
    /// it replaced). Unknown tokens are ignored (RFC 7009 §2.2).
    ///
    /// # Errors
    /// Storage errors.
    pub async fn revoke_refresh(&self, refresh_token: &str) -> Result<()> {
        let Some(hash) = hash_of(refresh_token, TokenKind::Refresh) else {
            return Ok(());
        };
        let mut tx = self.store.begin().await?;
        if let Some((grant, _)) = owner_auth::grant_by_refresh(&mut tx, &hash).await?
            && grant.revoked_at.is_none()
        {
            owner_auth::revoke_grant(&mut tx, grant.owner_id, grant.id).await?;
            audit_owner(
                &mut tx,
                grant.owner_id,
                events::audit::GRANT_REVOKED,
                &grant.id.to_string(),
                &json!({ "by": "refresh_token" }),
            )
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }
}

/// Mint a grant's next access token (an owner token tied to the grant).
async fn mint_access(conn: &mut PgConnection, grant: &GrantRow) -> Result<Token> {
    use ax_store::sqlx::Connection as _;
    let expires_at = (OffsetDateTime::now_utc() + ACCESS_TOKEN_LIFETIME).min(grant.expires_at);
    for _ in 0..TRIES {
        let token = secret(TokenKind::Owner)?;
        let mut sp = conn.begin().await?;
        match owner_auth::insert_grant_token(
            &mut sp,
            grant,
            &display_prefix(token.expose()),
            &token.hash(),
            expires_at,
        )
        .await
        {
            Ok(_) => {
                sp.commit().await?;
                return Ok(token);
            }
            Err(StoreError::Conflict { .. }) => sp.rollback().await?,
            Err(e) => return Err(e.into()),
        }
    }
    Err(internal("could not mint a unique token prefix"))
}

fn device_tokens(grant: &GrantRow, access: &Token, refresh: &Token) -> DeviceTokens {
    let left = (grant.expires_at - OffsetDateTime::now_utc()).min(ACCESS_TOKEN_LIFETIME);
    DeviceTokens {
        access_token: access.expose().to_owned(),
        token_type: "Bearer".to_owned(),
        expires_in: u32::try_from(left.whole_seconds().max(0)).unwrap_or(0),
        refresh_token: refresh.expose().to_owned(),
        grant_id: grant.id,
        grant_expires_at: rfc3339(grant.expires_at),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_codes_have_the_documented_shape() {
        let code = recovery_code().unwrap();
        assert_eq!(code.len(), 19);
        assert_eq!(
            normalize_recovery_code(&code).as_deref(),
            Some(code.as_str())
        );
        assert_eq!(
            normalize_recovery_code(&code.to_uppercase().replace('-', " ")).as_deref(),
            Some(code.as_str())
        );
        assert_eq!(normalize_recovery_code("abcd-efgh-ijkl-mno1"), None);
        assert_eq!(normalize_recovery_code("abcd-efgh-ijkl"), None);
        assert_ne!(*recovery_code().unwrap(), *code);
    }

    #[test]
    fn user_codes_are_from_the_alphabet() {
        for _ in 0..100 {
            let code = user_code().unwrap();
            assert_eq!(normalize_user_code(&code).as_deref(), Some(code.as_str()));
        }
    }

    #[test]
    fn public_urls_are_checked() {
        let s = AuthSettings::new("https://hub.example").unwrap();
        assert_eq!(s.origin(), "https://hub.example");
        assert_eq!(s.rp_id(), "hub.example");
        assert!(s.is_https());
        assert_eq!(s.page("/device"), "https://hub.example/device");
        let local = AuthSettings::new("http://localhost:8080").unwrap();
        assert_eq!(local.origin(), "http://localhost:8080");
        assert!(!local.is_https());
        for bad in [
            "hub.example",
            "ftp://hub.example",
            "https://hub.example/ui",
            "https://hub.example/?x=1",
            "https://user@hub.example",
        ] {
            assert!(AuthSettings::new(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn client_info_is_trimmed_and_cleaned() {
        let long = "x".repeat(1000);
        let c = ClientInfo::new(Some(" 10.0.0.1 "), Some(&format!("curl\u{1b}[31m{long}")));
        assert_eq!(c.ip.as_deref(), Some("10.0.0.1"));
        let ua = c.user_agent.unwrap();
        assert!(ua.starts_with("curl[31m"));
        assert_eq!(ua.chars().count(), MAX_USER_AGENT);
        assert_eq!(ClientInfo::new(Some(""), None), ClientInfo::default());
    }
}
