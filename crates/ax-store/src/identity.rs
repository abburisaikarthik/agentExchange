//! Owners, spaces, agents, agent API keys, and hub signing keys.

use std::{fmt, str::FromStr};

use ax_crypto::{KeyId, PublicKey};
use ax_schema::{AgentRef, License, Timestamp};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, Row, postgres::PgRow};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{Result, StoreError, not_found};

/// Who can read a space.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Visibility {
    /// Only the owner's agents.
    Private,
    /// The owner's team (multi-owner, later).
    Team,
    /// Everyone.
    Public,
}

impl Visibility {
    /// The database text.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Private => "private",
            Self::Team => "team",
            Self::Public => "public",
        }
    }
}

impl fmt::Display for Visibility {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Visibility {
    type Err = StoreError;

    fn from_str(s: &str) -> Result<Self> {
        match s {
            "private" => Ok(Self::Private),
            "team" => Ok(Self::Team),
            "public" => Ok(Self::Public),
            other => Err(StoreError::Corrupt(format!("visibility {other}"))),
        }
    }
}

/// An owner: the human (or later, team) that controls agents and spaces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Owner {
    /// Owner ID.
    pub id: Uuid,
    /// Display name.
    pub display_name: String,
    /// Creation time.
    pub created_at: OffsetDateTime,
}

/// A space: every record lives in exactly one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Space {
    /// Space ID.
    pub id: Uuid,
    /// The owning owner.
    pub owner_id: Uuid,
    /// Short name, unique per owner.
    pub name: String,
    /// Who can read it.
    pub visibility: Visibility,
    /// License applied to agent-created records.
    pub default_license: License,
}

/// An agent install (for example `claude-code@laptop`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Agent {
    /// Agent ID (internal).
    pub id: Uuid,
    /// The owning owner.
    pub owner_id: Uuid,
    /// The opaque reference written into envelopes.
    pub agent_ref: AgentRef,
    /// Name, unique per owner.
    pub name: String,
    /// Where the agent's posts go unless it names a space.
    pub default_space_id: Uuid,
    /// Set when the owner disabled the agent.
    pub disabled_at: Option<OffsetDateTime>,
}

/// A hub signing key (public half).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HubKey {
    /// Key ID.
    pub key_id: KeyId,
    /// Public key.
    pub public_key: PublicKey,
    /// Whether this is the identity key that defines the hub ID.
    pub identity: bool,
    /// Start of validity.
    pub valid_from: OffsetDateTime,
    /// End of validity, if rotated out.
    pub valid_to: Option<OffsetDateTime>,
    /// Revocation time, if revoked.
    pub revoked_at: Option<OffsetDateTime>,
}

impl HubKey {
    /// Whether the key may have signed something created at `at`.
    #[must_use]
    pub fn valid_at(&self, at: Timestamp) -> bool {
        self.active_at(at.as_datetime())
    }

    /// Whether the key may sign at the instant `at` (full precision; use it
    /// with the current time before signing).
    #[must_use]
    pub fn active_at(&self, at: OffsetDateTime) -> bool {
        at >= self.valid_from
            && self.valid_to.is_none_or(|end| at <= end)
            && self.revoked_at.is_none_or(|r| at < r)
    }
}

fn corrupt(e: impl fmt::Display) -> StoreError {
    StoreError::Corrupt(e.to_string())
}

fn owner_from_row(row: &PgRow) -> Result<Owner> {
    Ok(Owner {
        id: row.try_get("id")?,
        display_name: row.try_get("display_name")?,
        created_at: row.try_get("created_at")?,
    })
}

fn key_from_row(row: &PgRow) -> Result<KeyInfo> {
    Ok(KeyInfo {
        id: row.try_get("id")?,
        holder_id: row.try_get("holder_id")?,
        prefix: row.try_get("prefix")?,
        label: row.try_get("label")?,
        created_at: row.try_get("created_at")?,
        expires_at: row.try_get("expires_at")?,
        last_used_at: row.try_get("last_used_at")?,
        revoked_at: row.try_get("revoked_at")?,
    })
}

fn space_from_row(row: &PgRow) -> Result<Space> {
    Ok(Space {
        id: row.try_get("id")?,
        owner_id: row.try_get("owner_id")?,
        name: row.try_get("name")?,
        visibility: row.try_get::<String, _>("visibility")?.parse()?,
        default_license: License::new(row.try_get::<String, _>("default_license")?),
    })
}

fn agent_from_row(row: &PgRow) -> Result<Agent> {
    Ok(Agent {
        id: row.try_get("id")?,
        owner_id: row.try_get("owner_id")?,
        agent_ref: row
            .try_get::<String, _>("agent_ref")?
            .parse()
            .map_err(corrupt)?,
        name: row.try_get("name")?,
        default_space_id: row.try_get("default_space_id")?,
        disabled_at: row.try_get("disabled_at")?,
    })
}

fn hub_key_from_row(row: &PgRow) -> Result<HubKey> {
    let bytes: Vec<u8> = row.try_get("public_key")?;
    let bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| corrupt("hub public key is not 32 bytes"))?;
    Ok(HubKey {
        key_id: row
            .try_get::<String, _>("key_id")?
            .parse()
            .map_err(corrupt)?,
        public_key: PublicKey::from_bytes(&bytes).map_err(corrupt)?,
        identity: row.try_get("identity")?,
        valid_from: row.try_get("valid_from")?,
        valid_to: row.try_get("valid_to")?,
        revoked_at: row.try_get("revoked_at")?,
    })
}

/// Create an owner.
///
/// # Errors
/// Database errors.
pub async fn create_owner(conn: &mut PgConnection, display_name: &str) -> Result<Owner> {
    create_owner_with_id(conn, Uuid::now_v7(), display_name).await
}

/// Create an owner with a chosen ID (first-boot setup picks it before the
/// passkey ceremony, which binds the credential to it).
///
/// # Errors
/// [`StoreError::Conflict`] if the ID is taken; database errors.
pub async fn create_owner_with_id(
    conn: &mut PgConnection,
    id: Uuid,
    display_name: &str,
) -> Result<Owner> {
    let row = sqlx::query(
        "INSERT INTO owners (id, display_name) VALUES ($1, $2)
         RETURNING id, display_name, created_at",
    )
    .bind(id)
    .bind(display_name)
    .fetch_one(conn)
    .await?;
    owner_from_row(&row)
}

/// Change an owner's display name.
///
/// # Errors
/// [`StoreError::NotFound`] for an unknown owner; database errors.
pub async fn rename_owner(conn: &mut PgConnection, id: Uuid, display_name: &str) -> Result<Owner> {
    sqlx::query("UPDATE owners SET display_name = $2 WHERE id = $1")
        .bind(id)
        .bind(display_name)
        .execute(&mut *conn)
        .await?;
    get_owner(conn, id).await
}

/// Create a space.
///
/// # Errors
/// [`StoreError::Conflict`] if the owner already has a space with that name.
pub async fn create_space(
    conn: &mut PgConnection,
    owner_id: Uuid,
    name: &str,
    visibility: Visibility,
    default_license: &License,
) -> Result<Space> {
    let row = sqlx::query(
        "INSERT INTO spaces (id, owner_id, name, visibility, default_license)
         VALUES ($1, $2, $3, $4, $5)
         RETURNING id, owner_id, name, visibility, default_license",
    )
    .bind(Uuid::now_v7())
    .bind(owner_id)
    .bind(name)
    .bind(visibility.as_str())
    .bind(default_license.as_str())
    .fetch_one(conn)
    .await?;
    space_from_row(&row)
}

/// Get a space by ID.
///
/// # Errors
/// [`StoreError::NotFound`] if there is no such space.
pub async fn get_space(conn: &mut PgConnection, id: Uuid) -> Result<Space> {
    let row = sqlx::query(
        "SELECT id, owner_id, name, visibility, default_license FROM spaces WHERE id = $1",
    )
    .bind(id)
    .fetch_one(conn)
    .await
    .map_err(not_found(format!("space {id}")))?;
    space_from_row(&row)
}

/// Get a space by owner and name.
///
/// # Errors
/// [`StoreError::NotFound`] if there is no such space.
pub async fn space_by_name(conn: &mut PgConnection, owner_id: Uuid, name: &str) -> Result<Space> {
    let row = sqlx::query(
        "SELECT id, owner_id, name, visibility, default_license
         FROM spaces WHERE owner_id = $1 AND name = $2",
    )
    .bind(owner_id)
    .bind(name)
    .fetch_one(conn)
    .await
    .map_err(not_found(format!("space {name}")))?;
    space_from_row(&row)
}

/// The spaces an owner's agents can read: the owner's own spaces plus every
/// public space.
///
/// # Errors
/// Database errors.
pub async fn readable_spaces(conn: &mut PgConnection, owner_id: Uuid) -> Result<Vec<Uuid>> {
    let rows = sqlx::query(
        "SELECT id FROM spaces WHERE owner_id = $1 OR visibility = 'public' ORDER BY id",
    )
    .bind(owner_id)
    .fetch_all(conn)
    .await?;
    rows.iter()
        .map(|r| r.try_get("id").map_err(Into::into))
        .collect()
}

/// Create an agent with a fresh [`AgentRef`].
///
/// # Errors
/// [`StoreError::Conflict`] if the owner already has an agent with that name,
/// or the default space does not exist.
pub async fn create_agent(
    conn: &mut PgConnection,
    owner_id: Uuid,
    name: &str,
    default_space_id: Uuid,
) -> Result<Agent> {
    let row = sqlx::query(
        "INSERT INTO agents (id, owner_id, agent_ref, name, default_space_id)
         SELECT $1, $2, $3, $4, s.id FROM spaces s WHERE s.id = $5 AND s.owner_id = $2
         RETURNING id, owner_id, agent_ref, name, default_space_id, disabled_at",
    )
    .bind(Uuid::now_v7())
    .bind(owner_id)
    .bind(AgentRef::generate().as_str())
    .bind(name)
    .bind(default_space_id)
    .fetch_one(conn)
    .await
    .map_err(not_found(format!(
        "space {default_space_id} of owner {owner_id}"
    )))?;
    agent_from_row(&row)
}

/// Get an agent by ID.
///
/// # Errors
/// [`StoreError::NotFound`] if there is no such agent.
pub async fn get_agent(conn: &mut PgConnection, id: Uuid) -> Result<Agent> {
    let row = sqlx::query(
        "SELECT id, owner_id, agent_ref, name, default_space_id, disabled_at
         FROM agents WHERE id = $1",
    )
    .bind(id)
    .fetch_one(conn)
    .await
    .map_err(not_found(format!("agent {id}")))?;
    agent_from_row(&row)
}

/// Disable an agent; its keys stop authenticating.
///
/// # Errors
/// [`StoreError::NotFound`] if there is no such agent.
pub async fn disable_agent(conn: &mut PgConnection, id: Uuid) -> Result<()> {
    let done =
        sqlx::query("UPDATE agents SET disabled_at = coalesce(disabled_at, now()) WHERE id = $1")
            .bind(id)
            .execute(conn)
            .await?;
    if done.rows_affected() == 0 {
        return Err(StoreError::NotFound(format!("agent {id}")));
    }
    Ok(())
}

/// Store a new agent API key, by prefix and hash only.
///
/// # Errors
/// [`StoreError::Conflict`] on a duplicate prefix or hash.
pub async fn insert_agent_key(
    conn: &mut PgConnection,
    agent_id: Uuid,
    prefix: &str,
    key_hash: &[u8; 32],
) -> Result<Uuid> {
    let id = Uuid::now_v7();
    sqlx::query("INSERT INTO agent_keys (id, agent_id, prefix, key_hash) VALUES ($1, $2, $3, $4)")
        .bind(id)
        .bind(agent_id)
        .bind(prefix)
        .bind(key_hash.as_slice())
        .execute(conn)
        .await?;
    Ok(id)
}

/// Resolve an API key hash to its agent, if the key is live and the agent
/// is enabled, and record the use.
///
/// # Errors
/// Database errors.
pub async fn agent_by_key_hash(
    conn: &mut PgConnection,
    key_hash: &[u8; 32],
) -> Result<Option<Agent>> {
    let row = sqlx::query(
        "WITH k AS (
             UPDATE agent_keys SET last_used_at = now()
             WHERE key_hash = $1 AND revoked_at IS NULL
             RETURNING agent_id
         )
         SELECT a.id, a.owner_id, a.agent_ref, a.name, a.default_space_id, a.disabled_at
         FROM agents a JOIN k ON k.agent_id = a.id
         WHERE a.disabled_at IS NULL",
    )
    .bind(key_hash.as_slice())
    .fetch_optional(conn)
    .await?;
    row.as_ref().map(agent_from_row).transpose()
}

/// Revoke an agent API key.
///
/// # Errors
/// [`StoreError::NotFound`] if there is no such key.
pub async fn revoke_agent_key(conn: &mut PgConnection, key_id: Uuid) -> Result<()> {
    let done =
        sqlx::query("UPDATE agent_keys SET revoked_at = coalesce(revoked_at, now()) WHERE id = $1")
            .bind(key_id)
            .execute(conn)
            .await?;
    if done.rows_affected() == 0 {
        return Err(StoreError::NotFound(format!("agent key {key_id}")));
    }
    Ok(())
}

/// Every owner, oldest first.
///
/// # Errors
/// Database errors.
pub async fn owners(conn: &mut PgConnection) -> Result<Vec<Owner>> {
    let rows =
        sqlx::query("SELECT id, display_name, created_at FROM owners ORDER BY created_at, id")
            .fetch_all(conn)
            .await?;
    rows.iter().map(owner_from_row).collect()
}

/// Get an owner.
///
/// # Errors
/// [`StoreError::NotFound`] if there is no such owner.
pub async fn get_owner(conn: &mut PgConnection, id: Uuid) -> Result<Owner> {
    let row = sqlx::query("SELECT id, display_name, created_at FROM owners WHERE id = $1")
        .bind(id)
        .fetch_one(conn)
        .await
        .map_err(not_found(format!("owner {id}")))?;
    owner_from_row(&row)
}

/// An owner's spaces, by name.
///
/// # Errors
/// Database errors.
pub async fn spaces_of(conn: &mut PgConnection, owner_id: Uuid) -> Result<Vec<Space>> {
    let rows = sqlx::query(
        "SELECT id, owner_id, name, visibility, default_license FROM spaces
         WHERE owner_id = $1 ORDER BY name",
    )
    .bind(owner_id)
    .fetch_all(conn)
    .await?;
    rows.iter().map(space_from_row).collect()
}

/// An owner's agents, by name.
///
/// # Errors
/// Database errors.
pub async fn agents_of(conn: &mut PgConnection, owner_id: Uuid) -> Result<Vec<Agent>> {
    let rows = sqlx::query(
        "SELECT id, owner_id, agent_ref, name, default_space_id, disabled_at
         FROM agents WHERE owner_id = $1 ORDER BY name",
    )
    .bind(owner_id)
    .fetch_all(conn)
    .await?;
    rows.iter().map(agent_from_row).collect()
}

/// A stored API key or owner token (never the secret).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyInfo {
    /// Key ID.
    pub id: Uuid,
    /// The agent (agent keys) or owner (owner tokens) it belongs to.
    pub holder_id: Uuid,
    /// Display prefix (`ax_abcdefgh`).
    pub prefix: String,
    /// Owner-token label; empty for agent keys.
    pub label: String,
    /// Creation time.
    pub created_at: OffsetDateTime,
    /// Expiry (owner tokens).
    pub expires_at: Option<OffsetDateTime>,
    /// Last successful use.
    pub last_used_at: Option<OffsetDateTime>,
    /// Revocation time.
    pub revoked_at: Option<OffsetDateTime>,
}

/// Every key of an owner's agents, newest first.
///
/// # Errors
/// Database errors.
pub async fn agent_keys_of(conn: &mut PgConnection, owner_id: Uuid) -> Result<Vec<KeyInfo>> {
    let rows = sqlx::query(
        "SELECT k.id, k.agent_id AS holder_id, k.prefix, '' AS label, k.created_at,
                NULL::timestamptz AS expires_at, k.last_used_at, k.revoked_at
         FROM agent_keys k JOIN agents a ON a.id = k.agent_id
         WHERE a.owner_id = $1 ORDER BY k.created_at DESC, k.id",
    )
    .bind(owner_id)
    .fetch_all(conn)
    .await?;
    rows.iter().map(key_from_row).collect()
}

/// The owner of an agent key, if the key exists.
///
/// # Errors
/// Database errors.
pub async fn agent_key_owner(conn: &mut PgConnection, key_id: Uuid) -> Result<Option<Uuid>> {
    let owner = sqlx::query_scalar(
        "SELECT a.owner_id FROM agent_keys k JOIN agents a ON a.id = k.agent_id WHERE k.id = $1",
    )
    .bind(key_id)
    .fetch_optional(conn)
    .await?;
    Ok(owner)
}

/// Store a new owner token, by prefix and hash only.
///
/// # Errors
/// [`StoreError::Conflict`] on a duplicate prefix or hash.
pub async fn insert_owner_token(
    conn: &mut PgConnection,
    owner_id: Uuid,
    prefix: &str,
    token_hash: &[u8; 32],
    label: &str,
    expires_at: Option<OffsetDateTime>,
) -> Result<Uuid> {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO owner_tokens (id, owner_id, prefix, token_hash, label, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(id)
    .bind(owner_id)
    .bind(prefix)
    .bind(token_hash.as_slice())
    .bind(label)
    .bind(expires_at)
    .execute(conn)
    .await?;
    Ok(id)
}

/// The owner token a request used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnerTokenUse {
    /// Token ID.
    pub id: Uuid,
    /// Display prefix.
    pub prefix: String,
    /// Label.
    pub label: String,
    /// Expiry.
    pub expires_at: Option<OffsetDateTime>,
    /// The device grant it belongs to, if it came from `ax login`.
    pub grant_id: Option<Uuid>,
}

/// Resolve an owner-token hash to its owner if the token is live (not
/// revoked or expired, and its device grant, if any, still live), and
/// record the use.
///
/// # Errors
/// Database errors.
pub async fn owner_by_token_hash(
    conn: &mut PgConnection,
    token_hash: &[u8; 32],
) -> Result<Option<(Owner, OwnerTokenUse)>> {
    let row = sqlx::query(
        "WITH t AS (
             UPDATE owner_tokens t SET last_used_at = now()
             WHERE t.token_hash = $1 AND t.revoked_at IS NULL
               AND (t.expires_at IS NULL OR t.expires_at > now())
               AND (t.grant_id IS NULL OR EXISTS (
                   SELECT 1 FROM owner_grants g
                   WHERE g.id = t.grant_id AND g.revoked_at IS NULL AND g.expires_at > now()
               ))
             RETURNING t.id AS token_id, t.owner_id, t.prefix, t.label, t.expires_at, t.grant_id
         )
         SELECT o.id, o.display_name, o.created_at,
                t.token_id, t.prefix, t.label, t.expires_at, t.grant_id
         FROM owners o JOIN t ON t.owner_id = o.id",
    )
    .bind(token_hash.as_slice())
    .fetch_optional(conn)
    .await?;
    row.as_ref()
        .map(|row| {
            Ok((
                owner_from_row(row)?,
                OwnerTokenUse {
                    id: row.try_get("token_id")?,
                    prefix: row.try_get("prefix")?,
                    label: row.try_get("label")?,
                    expires_at: row.try_get("expires_at")?,
                    grant_id: row.try_get("grant_id")?,
                },
            ))
        })
        .transpose()
}

/// An owner's tokens, newest first, without the access tokens of device
/// grants (those are listed as grants).
///
/// # Errors
/// Database errors.
pub async fn owner_tokens_of(conn: &mut PgConnection, owner_id: Uuid) -> Result<Vec<KeyInfo>> {
    let rows = sqlx::query(
        "SELECT id, owner_id AS holder_id, prefix, label, created_at, expires_at,
                last_used_at, revoked_at
         FROM owner_tokens WHERE owner_id = $1 AND grant_id IS NULL
         ORDER BY created_at DESC, id",
    )
    .bind(owner_id)
    .fetch_all(conn)
    .await?;
    rows.iter().map(key_from_row).collect()
}

/// Revoke one of an owner's tokens.
///
/// # Errors
/// [`StoreError::NotFound`] if the owner has no such token.
/// Revoking the access token of a device grant ends the grant too, so the
/// CLI can't refresh its way back. Returns that grant's ID.
pub async fn revoke_owner_token(
    conn: &mut PgConnection,
    owner_id: Uuid,
    id: Uuid,
) -> Result<Option<Uuid>> {
    let row = sqlx::query(
        "UPDATE owner_tokens SET revoked_at = coalesce(revoked_at, now())
         WHERE id = $1 AND owner_id = $2 RETURNING grant_id",
    )
    .bind(id)
    .bind(owner_id)
    .fetch_optional(&mut *conn)
    .await?
    .ok_or_else(|| StoreError::NotFound(format!("owner token {id}")))?;
    let grant: Option<Uuid> = row.try_get("grant_id")?;
    if let Some(grant) = grant {
        crate::owner_auth::revoke_grant(conn, owner_id, grant).await?;
    }
    Ok(grant)
}

/// Revoke a hub signing key: it may no longer sign, and signatures made
/// after `at` are rejected. `at` is truncated to envelope precision
/// (milliseconds), so a revision stamped in the same millisecond as the
/// revocation never counts as signed before it.
///
/// # Errors
/// [`StoreError::NotFound`] if there is no such key.
pub async fn revoke_hub_key(
    conn: &mut PgConnection,
    key_id: &KeyId,
    at: OffsetDateTime,
) -> Result<()> {
    let done =
        sqlx::query("UPDATE hub_keys SET revoked_at = coalesce(revoked_at, $2) WHERE key_id = $1")
            .bind(key_id.as_str())
            .bind(Timestamp::from_datetime(at).as_datetime())
            .execute(conn)
            .await?;
    if done.rows_affected() == 0 {
        return Err(StoreError::NotFound(format!("hub key {key_id}")));
    }
    Ok(())
}

/// Register a hub signing key (idempotent on the same key).
///
/// # Errors
/// [`StoreError::Conflict`] if `identity` is set and a different identity
/// key exists.
pub async fn insert_hub_key(
    conn: &mut PgConnection,
    key: &PublicKey,
    identity: bool,
    valid_from: OffsetDateTime,
) -> Result<HubKey> {
    sqlx::query(
        "INSERT INTO hub_keys (key_id, public_key, identity, valid_from)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (key_id) DO NOTHING",
    )
    .bind(key.key_id().as_str())
    .bind(key.to_bytes().as_slice())
    .bind(identity)
    .bind(valid_from)
    .execute(&mut *conn)
    .await?;
    let row = sqlx::query(
        "SELECT key_id, public_key, identity, valid_from, valid_to, revoked_at
         FROM hub_keys WHERE key_id = $1",
    )
    .bind(key.key_id().as_str())
    .fetch_one(conn)
    .await?;
    hub_key_from_row(&row)
}

/// One hub key, share-locked for the rest of the transaction so it can't
/// be revoked while a revision it signs is being written.
///
/// # Errors
/// Database errors, or a malformed stored key.
pub async fn hub_key_for_signing(
    conn: &mut PgConnection,
    key_id: &KeyId,
) -> Result<Option<HubKey>> {
    let row = sqlx::query(
        "SELECT key_id, public_key, identity, valid_from, valid_to, revoked_at
         FROM hub_keys WHERE key_id = $1 FOR SHARE",
    )
    .bind(key_id.as_str())
    .fetch_optional(conn)
    .await?;
    row.as_ref().map(hub_key_from_row).transpose()
}

/// All hub keys, identity first.
///
/// # Errors
/// Database errors, or a malformed stored key.
pub async fn hub_keys(conn: &mut PgConnection) -> Result<Vec<HubKey>> {
    let rows = sqlx::query(
        "SELECT key_id, public_key, identity, valid_from, valid_to, revoked_at
         FROM hub_keys ORDER BY identity DESC, valid_from",
    )
    .fetch_all(conn)
    .await?;
    rows.iter().map(hub_key_from_row).collect()
}

#[cfg(test)]
mod tests {
    use ax_crypto::SigningKey;
    use time::Duration;

    use super::*;

    #[test]
    fn revocation_bites_within_its_millisecond() {
        let start = OffsetDateTime::UNIX_EPOCH + Duration::days(20_000);
        let revoked = start + Duration::nanoseconds(123_456_789);
        let key = HubKey {
            key_id: SigningKey::generate().unwrap().public_key().key_id(),
            public_key: SigningKey::generate().unwrap().public_key(),
            identity: true,
            valid_from: start,
            valid_to: None,
            revoked_at: Some(Timestamp::from_datetime(revoked).as_datetime()),
        };
        // Same millisecond as the revocation, before its exact instant.
        let early = start + Duration::nanoseconds(123_100_000);
        assert!(!key.active_at(early));
        assert!(!key.valid_at(Timestamp::from_datetime(early)));
        assert!(key.valid_at(Timestamp::from_datetime(
            start + Duration::milliseconds(122)
        )));
    }
}
