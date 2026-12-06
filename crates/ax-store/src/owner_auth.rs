//! Owner sign-in state (ADR-0014, ADR-0025): passkeys, recovery codes,
//! setup and recovery enrollment, WebAuthn ceremony state, browser
//! sessions, device-flow codes, and device grants. Secrets arrive here
//! already hashed.

use serde_json::Value;
use sqlx::{PgConnection, Row, postgres::PgRow};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{Result, StoreError, identity::Owner};

// ---------------------------------------------------------------------------
// Passkeys

/// A stored passkey.
#[derive(Debug, Clone, PartialEq)]
pub struct PasskeyRow {
    /// Row ID.
    pub id: Uuid,
    /// Its owner.
    pub owner_id: Uuid,
    /// The WebAuthn credential ID.
    pub credential_id: Vec<u8>,
    /// The serialized webauthn-rs credential.
    pub passkey: Value,
    /// The owner's name for it.
    pub label: String,
    /// When it was registered.
    pub created_at: OffsetDateTime,
    /// Last sign-in with it.
    pub last_used_at: Option<OffsetDateTime>,
}

fn passkey_from_row(row: &PgRow) -> Result<PasskeyRow> {
    Ok(PasskeyRow {
        id: row.try_get("id")?,
        owner_id: row.try_get("owner_id")?,
        credential_id: row.try_get("credential_id")?,
        passkey: row.try_get("passkey")?,
        label: row.try_get("label")?,
        created_at: row.try_get("created_at")?,
        last_used_at: row.try_get("last_used_at")?,
    })
}

macro_rules! passkey_columns {
    () => {
        "id, owner_id, credential_id, passkey, label, created_at, last_used_at"
    };
}

/// Store a newly registered passkey.
///
/// # Errors
/// [`StoreError::Conflict`] if the credential is already registered.
pub async fn insert_passkey(
    conn: &mut PgConnection,
    owner_id: Uuid,
    credential_id: &[u8],
    passkey: &Value,
    label: &str,
) -> Result<Uuid> {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO owner_passkeys (id, owner_id, credential_id, passkey, label)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(id)
    .bind(owner_id)
    .bind(credential_id)
    .bind(passkey)
    .bind(label)
    .execute(conn)
    .await?;
    Ok(id)
}

/// An owner's passkeys, oldest first.
///
/// # Errors
/// Database errors.
pub async fn passkeys_of(conn: &mut PgConnection, owner_id: Uuid) -> Result<Vec<PasskeyRow>> {
    let rows = sqlx::query(concat!(
        "SELECT ",
        passkey_columns!(),
        " FROM owner_passkeys WHERE owner_id = $1 ORDER BY created_at, id"
    ))
    .bind(owner_id)
    .fetch_all(conn)
    .await?;
    rows.iter().map(passkey_from_row).collect()
}

/// The passkey with this credential ID, locked for update.
///
/// # Errors
/// Database errors.
pub async fn passkey_by_credential(
    conn: &mut PgConnection,
    credential_id: &[u8],
) -> Result<Option<PasskeyRow>> {
    let row = sqlx::query(concat!(
        "SELECT ",
        passkey_columns!(),
        " FROM owner_passkeys WHERE credential_id = $1 FOR UPDATE"
    ))
    .bind(credential_id)
    .fetch_optional(conn)
    .await?;
    row.as_ref().map(passkey_from_row).transpose()
}

/// Save a passkey's updated counter and backup state after a sign-in.
///
/// # Errors
/// Database errors.
pub async fn passkey_used(conn: &mut PgConnection, id: Uuid, passkey: &Value) -> Result<()> {
    sqlx::query("UPDATE owner_passkeys SET passkey = $2, last_used_at = now() WHERE id = $1")
        .bind(id)
        .bind(passkey)
        .execute(conn)
        .await?;
    Ok(())
}

/// Remove one of an owner's passkeys.
///
/// # Errors
/// [`StoreError::NotFound`] if the owner has no such passkey.
pub async fn delete_passkey(conn: &mut PgConnection, owner_id: Uuid, id: Uuid) -> Result<()> {
    let done = sqlx::query("DELETE FROM owner_passkeys WHERE id = $1 AND owner_id = $2")
        .bind(id)
        .bind(owner_id)
        .execute(conn)
        .await?;
    if done.rows_affected() == 0 {
        return Err(StoreError::NotFound(format!("passkey {id}")));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Recovery codes

/// Replace an owner's recovery codes with these hashes.
///
/// # Errors
/// Database errors.
pub async fn replace_recovery_codes(
    conn: &mut PgConnection,
    owner_id: Uuid,
    hashes: &[[u8; 32]],
) -> Result<()> {
    sqlx::query("DELETE FROM owner_recovery_codes WHERE owner_id = $1")
        .bind(owner_id)
        .execute(&mut *conn)
        .await?;
    for hash in hashes {
        sqlx::query(
            "INSERT INTO owner_recovery_codes (id, owner_id, code_hash) VALUES ($1, $2, $3)",
        )
        .bind(Uuid::now_v7())
        .bind(owner_id)
        .bind(hash.as_slice())
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}

/// Spend a recovery code; returns its owner if it was unused.
///
/// # Errors
/// Database errors.
pub async fn use_recovery_code(conn: &mut PgConnection, hash: &[u8; 32]) -> Result<Option<Uuid>> {
    let row = sqlx::query(
        "UPDATE owner_recovery_codes SET used_at = now()
         WHERE code_hash = $1 AND used_at IS NULL RETURNING owner_id",
    )
    .bind(hash.as_slice())
    .fetch_optional(conn)
    .await?;
    row.map(|r| r.try_get("owner_id"))
        .transpose()
        .map_err(Into::into)
}

/// How many of an owner's recovery codes are unused.
///
/// # Errors
/// Database errors.
pub async fn recovery_codes_left(conn: &mut PgConnection, owner_id: Uuid) -> Result<i64> {
    Ok(sqlx::query_scalar(
        "SELECT count(*) FROM owner_recovery_codes WHERE owner_id = $1 AND used_at IS NULL",
    )
    .bind(owner_id)
    .fetch_one(conn)
    .await?)
}

// ---------------------------------------------------------------------------
// Enrollment (setup and recovery)

/// A live enrollment token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Enrollment {
    /// Row ID.
    pub id: Uuid,
    /// The owner it enrolls a passkey for; `None` for first-boot setup.
    pub owner_id: Option<Uuid>,
}

/// Store an enrollment token, replacing any unused one for the same owner
/// (or, for setup, any unused setup token).
///
/// # Errors
/// Database errors.
pub async fn create_enrollment(
    conn: &mut PgConnection,
    owner_id: Option<Uuid>,
    hash: &[u8; 32],
    expires_at: OffsetDateTime,
) -> Result<Uuid> {
    sqlx::query(
        "DELETE FROM owner_enrollments
         WHERE owner_id IS NOT DISTINCT FROM $1 AND (used_at IS NULL OR expires_at < now())",
    )
    .bind(owner_id)
    .execute(&mut *conn)
    .await?;
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO owner_enrollments (id, owner_id, token_hash, expires_at)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(id)
    .bind(owner_id)
    .bind(hash.as_slice())
    .bind(expires_at)
    .execute(conn)
    .await?;
    Ok(id)
}

fn enrollment_from_row(row: &PgRow) -> Result<Enrollment> {
    Ok(Enrollment {
        id: row.try_get("id")?,
        owner_id: row.try_get("owner_id")?,
    })
}

/// The live (unused, unexpired) enrollment with this hash, without
/// spending it.
///
/// # Errors
/// Database errors.
pub async fn live_enrollment(
    conn: &mut PgConnection,
    hash: &[u8; 32],
) -> Result<Option<Enrollment>> {
    let row = sqlx::query(
        "SELECT id, owner_id FROM owner_enrollments
         WHERE token_hash = $1 AND used_at IS NULL AND expires_at > now()",
    )
    .bind(hash.as_slice())
    .fetch_optional(conn)
    .await?;
    row.as_ref().map(enrollment_from_row).transpose()
}

/// Spend an enrollment token; `None` if it was used, expired, or unknown.
///
/// # Errors
/// Database errors.
pub async fn use_enrollment(
    conn: &mut PgConnection,
    hash: &[u8; 32],
) -> Result<Option<Enrollment>> {
    let row = sqlx::query(
        "UPDATE owner_enrollments SET used_at = now()
         WHERE token_hash = $1 AND used_at IS NULL AND expires_at > now()
         RETURNING id, owner_id",
    )
    .bind(hash.as_slice())
    .fetch_optional(conn)
    .await?;
    row.as_ref().map(enrollment_from_row).transpose()
}

// ---------------------------------------------------------------------------
// WebAuthn ceremony state

/// What a ceremony is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChallengePurpose {
    /// Registering a passkey (setup, recovery, or adding one).
    Register,
    /// Signing in.
    Login,
    /// Re-authenticating a session.
    Reauth,
}

impl ChallengePurpose {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Register => "register",
            Self::Login => "login",
            Self::Reauth => "reauth",
        }
    }
}

/// Store a ceremony's state, and delete expired ones.
///
/// # Errors
/// Database errors.
pub async fn insert_challenge(
    conn: &mut PgConnection,
    purpose: ChallengePurpose,
    owner_id: Option<Uuid>,
    state: &Value,
    expires_at: OffsetDateTime,
) -> Result<Uuid> {
    sqlx::query("DELETE FROM webauthn_challenges WHERE expires_at < now()")
        .execute(&mut *conn)
        .await?;
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO webauthn_challenges (id, purpose, owner_id, state, expires_at)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(id)
    .bind(purpose.as_str())
    .bind(owner_id)
    .bind(state)
    .bind(expires_at)
    .execute(conn)
    .await?;
    Ok(id)
}

/// Take (delete and return) a live ceremony's owner and state. A ceremony
/// can be finished only once.
///
/// # Errors
/// Database errors.
pub async fn take_challenge(
    conn: &mut PgConnection,
    id: Uuid,
    purpose: ChallengePurpose,
) -> Result<Option<(Option<Uuid>, Value)>> {
    let row = sqlx::query(
        "DELETE FROM webauthn_challenges
         WHERE id = $1 AND purpose = $2 AND expires_at > now()
         RETURNING owner_id, state",
    )
    .bind(id)
    .bind(purpose.as_str())
    .fetch_optional(conn)
    .await?;
    row.map(|r| Ok((r.try_get("owner_id")?, r.try_get("state")?)))
        .transpose()
}

// ---------------------------------------------------------------------------
// Browser sessions

/// How a session was signed in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionMethod {
    /// A passkey assertion.
    Passkey,
    /// A recovery code.
    RecoveryCode,
    /// Setup or recovery enrollment (registered a passkey).
    Setup,
}

impl SessionMethod {
    /// The database and wire text.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Passkey => "passkey",
            Self::RecoveryCode => "recovery_code",
            Self::Setup => "setup",
        }
    }

    fn parse(s: &str) -> Result<Self> {
        match s {
            "passkey" => Ok(Self::Passkey),
            "recovery_code" => Ok(Self::RecoveryCode),
            "setup" => Ok(Self::Setup),
            other => Err(StoreError::Corrupt(format!("session method {other}"))),
        }
    }
}

/// A new session.
#[derive(Debug, Clone, Copy)]
pub struct NewSession<'a> {
    /// The owner.
    pub owner_id: Uuid,
    /// Hash of the cookie value.
    pub hash: &'a [u8; 32],
    /// How it signed in.
    pub method: SessionMethod,
    /// Absolute end.
    pub expires_at: OffsetDateTime,
    /// End if unused.
    pub idle_expires_at: OffsetDateTime,
    /// Client address.
    pub client_ip: Option<&'a str>,
    /// Client user agent.
    pub user_agent: Option<&'a str>,
}

/// A live session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionInfo {
    /// Session ID.
    pub id: Uuid,
    /// How it signed in.
    pub method: SessionMethod,
    /// When it signed in.
    pub created_at: OffsetDateTime,
    /// Absolute end.
    pub expires_at: OffsetDateTime,
    /// Last request.
    pub last_seen_at: OffsetDateTime,
    /// Last passkey assertion (or sign-in).
    pub reauth_at: OffsetDateTime,
    /// Client address at sign-in.
    pub client_ip: Option<String>,
    /// Client user agent at sign-in.
    pub user_agent: Option<String>,
}

fn session_from_row(row: &PgRow) -> Result<SessionInfo> {
    Ok(SessionInfo {
        id: row.try_get("session_id")?,
        method: SessionMethod::parse(&row.try_get::<String, _>("method")?)?,
        created_at: row.try_get("session_created_at")?,
        expires_at: row.try_get("expires_at")?,
        last_seen_at: row.try_get("last_seen_at")?,
        reauth_at: row.try_get("reauth_at")?,
        client_ip: row.try_get("client_ip")?,
        user_agent: row.try_get("user_agent")?,
    })
}

/// Start a session (fresh: `reauth_at` is now). Deletes sessions that
/// ended over a day ago.
///
/// # Errors
/// Database errors.
pub async fn insert_session(conn: &mut PgConnection, s: NewSession<'_>) -> Result<Uuid> {
    sqlx::query(
        "DELETE FROM owner_sessions
         WHERE least(expires_at, idle_expires_at, coalesce(revoked_at, 'infinity'))
               < now() - interval '1 day'",
    )
    .execute(&mut *conn)
    .await?;
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO owner_sessions
             (id, owner_id, token_hash, method, expires_at, idle_expires_at, reauth_at,
              client_ip, user_agent)
         VALUES ($1, $2, $3, $4, $5, $6, now(), $7, $8)",
    )
    .bind(id)
    .bind(s.owner_id)
    .bind(s.hash.as_slice())
    .bind(s.method.as_str())
    .bind(s.expires_at)
    .bind(s.idle_expires_at)
    .bind(s.client_ip)
    .bind(s.user_agent)
    .execute(conn)
    .await?;
    Ok(id)
}

macro_rules! session_columns {
    () => {
        "s.id AS session_id, s.method, s.created_at AS session_created_at,
     s.expires_at, s.last_seen_at, s.reauth_at, s.client_ip, s.user_agent"
    };
}

/// Resolve a live session by its cookie hash, and push its idle end out to
/// `idle_until` (never past its absolute end).
///
/// # Errors
/// Database errors.
pub async fn session_by_hash(
    conn: &mut PgConnection,
    hash: &[u8; 32],
    idle_until: OffsetDateTime,
) -> Result<Option<(Owner, SessionInfo)>> {
    let row = sqlx::query(concat!(
        "WITH s AS (
             UPDATE owner_sessions s
             SET last_seen_at = now(), idle_expires_at = least(s.expires_at, $2)
             WHERE s.token_hash = $1 AND s.revoked_at IS NULL
               AND s.expires_at > now() AND s.idle_expires_at > now()
             RETURNING s.*
         )
         SELECT o.id, o.display_name, o.created_at, ",
        session_columns!(),
        "
         FROM owners o JOIN s ON s.owner_id = o.id"
    ))
    .bind(hash.as_slice())
    .bind(idle_until)
    .fetch_optional(conn)
    .await?;
    row.as_ref()
        .map(|row| {
            Ok((
                Owner {
                    id: row.try_get("id")?,
                    display_name: row.try_get("display_name")?,
                    created_at: row.try_get("created_at")?,
                },
                session_from_row(row)?,
            ))
        })
        .transpose()
}

/// Mark a session freshly re-authenticated.
///
/// # Errors
/// [`StoreError::NotFound`] if it has ended.
pub async fn session_reauthenticated(conn: &mut PgConnection, id: Uuid) -> Result<OffsetDateTime> {
    let row = sqlx::query(
        "UPDATE owner_sessions SET reauth_at = now()
         WHERE id = $1 AND revoked_at IS NULL AND expires_at > now()
         RETURNING reauth_at",
    )
    .bind(id)
    .fetch_optional(conn)
    .await?
    .ok_or_else(|| StoreError::NotFound(format!("session {id}")))?;
    Ok(row.try_get("reauth_at")?)
}

/// An owner's live sessions, newest first.
///
/// # Errors
/// Database errors.
pub async fn sessions_of(conn: &mut PgConnection, owner_id: Uuid) -> Result<Vec<SessionInfo>> {
    let rows = sqlx::query(concat!(
        "SELECT ",
        session_columns!(),
        " FROM owner_sessions s
         WHERE s.owner_id = $1 AND s.revoked_at IS NULL
           AND s.expires_at > now() AND s.idle_expires_at > now()
         ORDER BY s.created_at DESC, s.id"
    ))
    .bind(owner_id)
    .fetch_all(conn)
    .await?;
    rows.iter().map(session_from_row).collect()
}

/// End one of an owner's sessions.
///
/// # Errors
/// [`StoreError::NotFound`] if the owner has no such session.
pub async fn revoke_session(conn: &mut PgConnection, owner_id: Uuid, id: Uuid) -> Result<()> {
    let done = sqlx::query(
        "UPDATE owner_sessions SET revoked_at = coalesce(revoked_at, now())
         WHERE id = $1 AND owner_id = $2",
    )
    .bind(id)
    .bind(owner_id)
    .execute(conn)
    .await?;
    if done.rows_affected() == 0 {
        return Err(StoreError::NotFound(format!("session {id}")));
    }
    Ok(())
}

/// End the session with this cookie hash (sign-out); its owner, if live.
///
/// # Errors
/// Database errors.
pub async fn revoke_session_by_hash(
    conn: &mut PgConnection,
    hash: &[u8; 32],
) -> Result<Option<(Uuid, Uuid)>> {
    let row = sqlx::query(
        "UPDATE owner_sessions SET revoked_at = now()
         WHERE token_hash = $1 AND revoked_at IS NULL RETURNING id, owner_id",
    )
    .bind(hash.as_slice())
    .fetch_optional(conn)
    .await?;
    row.map(|r| Ok((r.try_get("id")?, r.try_get("owner_id")?)))
        .transpose()
}

/// End every session of an owner.
///
/// # Errors
/// Database errors.
pub async fn revoke_sessions_of(conn: &mut PgConnection, owner_id: Uuid) -> Result<u64> {
    let done = sqlx::query(
        "UPDATE owner_sessions SET revoked_at = now() WHERE owner_id = $1 AND revoked_at IS NULL",
    )
    .bind(owner_id)
    .execute(conn)
    .await?;
    Ok(done.rows_affected())
}

// ---------------------------------------------------------------------------
// Device-flow codes

/// A new device code.
#[derive(Debug, Clone, Copy)]
pub struct NewDeviceCode<'a> {
    /// Hash of the secret device code.
    pub hash: &'a [u8; 32],
    /// The code the owner types or follows (8 letters, no dash).
    pub user_code: &'a str,
    /// What the CLI calls itself.
    pub label: &'a str,
    /// Client address.
    pub client_ip: Option<&'a str>,
    /// Client user agent.
    pub user_agent: Option<&'a str>,
    /// End of its life.
    pub expires_at: OffsetDateTime,
    /// Seconds between polls.
    pub interval: i32,
}

/// A device code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceCode {
    /// Row ID.
    pub id: Uuid,
    /// The user code (8 letters, no dash).
    pub user_code: String,
    /// What the CLI calls itself.
    pub label: String,
    /// Client address.
    pub client_ip: Option<String>,
    /// Client user agent.
    pub user_agent: Option<String>,
    /// When it was requested.
    pub created_at: OffsetDateTime,
    /// End of its life.
    pub expires_at: OffsetDateTime,
    /// Seconds between polls.
    pub interval: i32,
    /// Last poll.
    pub last_polled_at: Option<OffsetDateTime>,
    /// Who approved it.
    pub owner_id: Option<Uuid>,
    /// When it was approved.
    pub approved_at: Option<OffsetDateTime>,
    /// When it was denied.
    pub denied_at: Option<OffsetDateTime>,
    /// When the CLI collected its tokens.
    pub consumed_at: Option<OffsetDateTime>,
}

fn device_from_row(row: &PgRow) -> Result<DeviceCode> {
    Ok(DeviceCode {
        id: row.try_get("id")?,
        user_code: row.try_get("user_code")?,
        label: row.try_get("label")?,
        client_ip: row.try_get("client_ip")?,
        user_agent: row.try_get("user_agent")?,
        created_at: row.try_get("created_at")?,
        expires_at: row.try_get("expires_at")?,
        interval: row.try_get("poll_interval")?,
        last_polled_at: row.try_get("last_polled_at")?,
        owner_id: row.try_get("owner_id")?,
        approved_at: row.try_get("approved_at")?,
        denied_at: row.try_get("denied_at")?,
        consumed_at: row.try_get("consumed_at")?,
    })
}

macro_rules! device_columns {
    () => {
        "id, user_code, label, client_ip, user_agent, created_at, expires_at,
     poll_interval, last_polled_at, owner_id, approved_at, denied_at, consumed_at"
    };
}

/// Store a device code, and delete codes that ended over an hour ago.
///
/// # Errors
/// [`StoreError::Conflict`] if a pending code already has this user code
/// (draw another).
pub async fn insert_device_code(conn: &mut PgConnection, d: NewDeviceCode<'_>) -> Result<Uuid> {
    sqlx::query("DELETE FROM device_codes WHERE expires_at < now() - interval '1 hour'")
        .execute(&mut *conn)
        .await?;
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO device_codes
             (id, device_hash, user_code, label, client_ip, user_agent, expires_at, poll_interval)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(id)
    .bind(d.hash.as_slice())
    .bind(d.user_code)
    .bind(d.label)
    .bind(d.client_ip)
    .bind(d.user_agent)
    .bind(d.expires_at)
    .bind(d.interval)
    .execute(conn)
    .await?;
    Ok(id)
}

/// The newest code with this user code that is neither collected nor
/// denied (it may have expired).
///
/// # Errors
/// Database errors.
pub async fn device_code_by_user_code(
    conn: &mut PgConnection,
    user_code: &str,
) -> Result<Option<DeviceCode>> {
    let row = sqlx::query(concat!(
        "SELECT ",
        device_columns!(),
        " FROM device_codes
         WHERE user_code = $1 AND consumed_at IS NULL AND denied_at IS NULL
         ORDER BY created_at DESC LIMIT 1 FOR UPDATE"
    ))
    .bind(user_code)
    .fetch_optional(conn)
    .await?;
    row.as_ref().map(device_from_row).transpose()
}

/// The code with this device-code hash, locked for update.
///
/// # Errors
/// Database errors.
pub async fn device_code_by_hash(
    conn: &mut PgConnection,
    hash: &[u8; 32],
) -> Result<Option<DeviceCode>> {
    let row = sqlx::query(concat!(
        "SELECT ",
        device_columns!(),
        " FROM device_codes WHERE device_hash = $1 FOR UPDATE"
    ))
    .bind(hash.as_slice())
    .fetch_optional(conn)
    .await?;
    row.as_ref().map(device_from_row).transpose()
}

/// Record a poll, with the interval the next one must wait.
///
/// # Errors
/// Database errors.
pub async fn device_code_polled(conn: &mut PgConnection, id: Uuid, interval: i32) -> Result<()> {
    sqlx::query("UPDATE device_codes SET last_polled_at = now(), poll_interval = $2 WHERE id = $1")
        .bind(id)
        .bind(interval)
        .execute(conn)
        .await?;
    Ok(())
}

/// Approve a pending, unexpired code for `owner_id`. False if it was not
/// pending any more.
///
/// # Errors
/// Database errors.
pub async fn approve_device_code(
    conn: &mut PgConnection,
    id: Uuid,
    owner_id: Uuid,
) -> Result<bool> {
    let done = sqlx::query(
        "UPDATE device_codes SET approved_at = now(), owner_id = $2
         WHERE id = $1 AND approved_at IS NULL AND denied_at IS NULL
           AND consumed_at IS NULL AND expires_at > now()",
    )
    .bind(id)
    .bind(owner_id)
    .execute(conn)
    .await?;
    Ok(done.rows_affected() == 1)
}

/// Deny a pending code. False if it was not pending any more.
///
/// # Errors
/// Database errors.
pub async fn deny_device_code(conn: &mut PgConnection, id: Uuid, owner_id: Uuid) -> Result<bool> {
    let done = sqlx::query(
        "UPDATE device_codes SET denied_at = now(), owner_id = $2
         WHERE id = $1 AND approved_at IS NULL AND denied_at IS NULL AND consumed_at IS NULL",
    )
    .bind(id)
    .bind(owner_id)
    .execute(conn)
    .await?;
    Ok(done.rows_affected() == 1)
}

/// Mark a code's tokens collected.
///
/// # Errors
/// Database errors.
pub async fn consume_device_code(conn: &mut PgConnection, id: Uuid) -> Result<()> {
    sqlx::query("UPDATE device_codes SET consumed_at = now() WHERE id = $1")
        .bind(id)
        .execute(conn)
        .await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Device grants

/// A new grant.
#[derive(Debug, Clone, Copy)]
pub struct NewGrant<'a> {
    /// The owner.
    pub owner_id: Uuid,
    /// The CLI's label.
    pub label: &'a str,
    /// Client address when the code was requested.
    pub client_ip: Option<&'a str>,
    /// Client user agent when the code was requested.
    pub user_agent: Option<&'a str>,
    /// Hash of the first refresh token.
    pub refresh_hash: &'a [u8; 32],
    /// Absolute end.
    pub expires_at: OffsetDateTime,
}

/// A device grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantRow {
    /// Grant ID.
    pub id: Uuid,
    /// The owner.
    pub owner_id: Uuid,
    /// The CLI's label.
    pub label: String,
    /// Client address when the code was requested.
    pub client_ip: Option<String>,
    /// Client user agent when the code was requested.
    pub user_agent: Option<String>,
    /// Approval time.
    pub created_at: OffsetDateTime,
    /// Last refresh.
    pub refreshed_at: Option<OffsetDateTime>,
    /// Absolute end.
    pub expires_at: OffsetDateTime,
    /// Revocation time.
    pub revoked_at: Option<OffsetDateTime>,
}

fn grant_from_row(row: &PgRow) -> Result<GrantRow> {
    Ok(GrantRow {
        id: row.try_get("id")?,
        owner_id: row.try_get("owner_id")?,
        label: row.try_get("label")?,
        client_ip: row.try_get("client_ip")?,
        user_agent: row.try_get("user_agent")?,
        created_at: row.try_get("created_at")?,
        refreshed_at: row.try_get("refreshed_at")?,
        expires_at: row.try_get("expires_at")?,
        revoked_at: row.try_get("revoked_at")?,
    })
}

macro_rules! grant_columns {
    () => {
        "id, owner_id, label, client_ip, user_agent, created_at, refreshed_at, expires_at, revoked_at"
    };
}

/// Store a grant.
///
/// # Errors
/// Database errors.
pub async fn insert_grant(conn: &mut PgConnection, g: NewGrant<'_>) -> Result<Uuid> {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO owner_grants
             (id, owner_id, label, client_ip, user_agent, refresh_hash, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(id)
    .bind(g.owner_id)
    .bind(g.label)
    .bind(g.client_ip)
    .bind(g.user_agent)
    .bind(g.refresh_hash.as_slice())
    .bind(g.expires_at)
    .execute(conn)
    .await?;
    Ok(id)
}

/// Store an access token of a grant (an owner token that ends with it).
///
/// # Errors
/// [`StoreError::Conflict`] on a display-prefix collision.
pub async fn insert_grant_token(
    conn: &mut PgConnection,
    grant: &GrantRow,
    prefix: &str,
    hash: &[u8; 32],
    expires_at: OffsetDateTime,
) -> Result<Uuid> {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO owner_tokens (id, owner_id, prefix, token_hash, label, expires_at, grant_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(id)
    .bind(grant.owner_id)
    .bind(prefix)
    .bind(hash.as_slice())
    .bind(&grant.label)
    .bind(expires_at)
    .bind(grant.id)
    .execute(conn)
    .await?;
    Ok(id)
}

/// Which refresh token of a grant was presented.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefreshMatch {
    /// The current one.
    Current,
    /// The one the last refresh replaced.
    Previous,
}

/// The grant holding this refresh token (current or the one it replaced),
/// locked for update, whatever its state.
///
/// # Errors
/// Database errors.
pub async fn grant_by_refresh(
    conn: &mut PgConnection,
    hash: &[u8; 32],
) -> Result<Option<(GrantRow, RefreshMatch)>> {
    let row = sqlx::query(concat!(
        "SELECT ",
        grant_columns!(),
        ", refresh_hash = $1 AS is_current FROM owner_grants
         WHERE refresh_hash = $1 OR previous_refresh_hash = $1 FOR UPDATE"
    ))
    .bind(hash.as_slice())
    .fetch_optional(conn)
    .await?;
    row.as_ref()
        .map(|row| {
            let current: bool = row.try_get("is_current")?;
            Ok((
                grant_from_row(row)?,
                if current {
                    RefreshMatch::Current
                } else {
                    RefreshMatch::Previous
                },
            ))
        })
        .transpose()
}

/// The grant by ID, whatever its state.
///
/// # Errors
/// Database errors.
pub async fn grant(conn: &mut PgConnection, id: Uuid) -> Result<Option<GrantRow>> {
    let row = sqlx::query(concat!(
        "SELECT ",
        grant_columns!(),
        " FROM owner_grants WHERE id = $1"
    ))
    .bind(id)
    .fetch_optional(conn)
    .await?;
    row.as_ref().map(grant_from_row).transpose()
}

/// Rotate a grant's refresh token: the current one becomes the previous.
///
/// # Errors
/// Database errors.
pub async fn rotate_refresh(conn: &mut PgConnection, id: Uuid, new_hash: &[u8; 32]) -> Result<()> {
    sqlx::query(
        "UPDATE owner_grants
         SET previous_refresh_hash = refresh_hash, refresh_hash = $2, refreshed_at = now()
         WHERE id = $1",
    )
    .bind(id)
    .bind(new_hash.as_slice())
    .execute(conn)
    .await?;
    Ok(())
}

/// End a grant and its access tokens.
///
/// # Errors
/// [`StoreError::NotFound`] if the owner has no such grant.
pub async fn revoke_grant(conn: &mut PgConnection, owner_id: Uuid, id: Uuid) -> Result<()> {
    let done = sqlx::query(
        "UPDATE owner_grants SET revoked_at = coalesce(revoked_at, now())
         WHERE id = $1 AND owner_id = $2",
    )
    .bind(id)
    .bind(owner_id)
    .execute(&mut *conn)
    .await?;
    if done.rows_affected() == 0 {
        return Err(StoreError::NotFound(format!("grant {id}")));
    }
    sqlx::query(
        "UPDATE owner_tokens SET revoked_at = now() WHERE grant_id = $1 AND revoked_at IS NULL",
    )
    .bind(id)
    .execute(conn)
    .await?;
    Ok(())
}

/// An owner's live grants, newest first.
///
/// # Errors
/// Database errors.
pub async fn grants_of(conn: &mut PgConnection, owner_id: Uuid) -> Result<Vec<GrantRow>> {
    let rows = sqlx::query(concat!(
        "SELECT ",
        grant_columns!(),
        " FROM owner_grants
         WHERE owner_id = $1 AND revoked_at IS NULL AND expires_at > now()
         ORDER BY created_at DESC, id"
    ))
    .bind(owner_id)
    .fetch_all(conn)
    .await?;
    rows.iter().map(grant_from_row).collect()
}
