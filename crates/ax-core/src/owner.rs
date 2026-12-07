//! Owner operations (ADR-0013, ADR-0014): agents and their keys, spaces,
//! owner tokens, and the review queue. Agent keys can never reach these.

use ax_api::{AgentView, CreateAgent, CreateSpace, HeldRecord, IssuedSecret, KeyView, SpaceView};
use ax_crypto::{Token, TokenKind};
use ax_schema::{License, RecordId};
use ax_store::{
    StoreError,
    audit::{self, ActorKind, NewEntry},
    identity::{self, Agent, KeyInfo, Owner, Space, Visibility},
    quarantine, records,
};
use serde_json::{Value, json};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{CoreError, Hub, OwnerCredential, Result, events};

/// Tries before giving up on a display-prefix collision (40 random bits,
/// so a second try is already vanishingly rare).
const MINT_TRIES: usize = 4;

/// An authenticated owner and the spaces it controls.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnerCaller {
    /// The owner.
    pub owner: Owner,
    /// The owner's own spaces (review and settings reach only these).
    pub spaces: Vec<Uuid>,
    /// How this request authenticated.
    pub credential: OwnerCredential,
}

fn rfc3339(t: OffsetDateTime) -> String {
    ax_schema::Timestamp::from_datetime(t).to_string()
}

fn key_view(k: KeyInfo) -> KeyView {
    KeyView {
        id: k.id,
        prefix: k.prefix,
        label: k.label,
        created_at: rfc3339(k.created_at),
        expires_at: k.expires_at.map(rfc3339),
        last_used_at: k.last_used_at.map(rfc3339),
        revoked_at: k.revoked_at.map(rfc3339),
    }
}

fn space_view(s: &Space) -> SpaceView {
    SpaceView {
        id: s.id,
        name: s.name.clone(),
        visibility: s.visibility.as_str().to_owned(),
        default_license: s.default_license.as_str().to_owned(),
    }
}

impl Hub {
    /// Authenticate an owner token by its hash.
    ///
    /// # Errors
    /// Storage errors.
    pub async fn authenticate_owner(&self, token_hash: &[u8; 32]) -> Result<Option<OwnerCaller>> {
        let mut conn = self.store.acquire().await?;
        let Some((owner, token)) = identity::owner_by_token_hash(&mut conn, token_hash).await?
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
            credential: OwnerCredential::Token {
                id: token.id,
                prefix: token.prefix,
                expires_at: token.expires_at,
                grant_id: token.grant_id,
            },
        }))
    }

    /// An owner by ID, with their spaces: for work the hub does on an
    /// owner's behalf (pulling from their peers).
    ///
    /// # Errors
    /// [`CoreError::NotFound`] for an unknown owner; storage errors.
    pub async fn owner_caller(&self, owner_id: Uuid) -> Result<OwnerCaller> {
        let mut conn = self.store.acquire().await?;
        let owner = identity::get_owner(&mut conn, owner_id).await?;
        let spaces = identity::spaces_of(&mut conn, owner.id)
            .await?
            .into_iter()
            .map(|s| s.id)
            .collect();
        Ok(OwnerCaller {
            owner,
            spaces,
            credential: OwnerCredential::System,
        })
    }

    /// The hub's first owner, created with a private `default` space if
    /// there is none yet (single-owner hubs, ADR-0003). The flag is true
    /// when this call created it.
    ///
    /// # Errors
    /// Storage errors.
    pub async fn ensure_owner(&self, display_name: &str) -> Result<(Owner, bool)> {
        let mut tx = self.store.begin().await?;
        // Serialize first-boot setup so two hub processes can't both
        // create an owner.
        ax_store::sqlx::query("SELECT pg_advisory_xact_lock(hashtext('ax.ensure_owner'))")
            .execute(&mut *tx)
            .await?;
        if let Some(owner) = identity::owners(&mut tx).await?.into_iter().next() {
            return Ok((owner, false));
        }
        let owner = identity::create_owner(&mut tx, display_name).await?;
        identity::create_space(
            &mut tx,
            owner.id,
            "default",
            Visibility::Private,
            &License::cc0(),
        )
        .await?;
        tx.commit().await?;
        Ok((owner, true))
    }

    /// Mint an owner token, for the hub operator (`ax-hub owner token`):
    /// automation and recovery. Signed-in owners use
    /// [`Hub::create_owner_token`] or the device flow.
    ///
    /// # Errors
    /// [`CoreError::BadRequest`] for a bad label or lifetime; storage
    /// errors.
    pub async fn issue_owner_token(
        &self,
        owner_id: Uuid,
        label: &str,
        lifetime: Option<time::Duration>,
    ) -> Result<IssuedSecret> {
        self.issue_owner_token_as(owner_id, label, lifetime, None)
            .await
    }

    /// Mint an owner token, audited as the hub's (`actor` `None`) or the
    /// owner's own.
    pub(crate) async fn issue_owner_token_as(
        &self,
        owner_id: Uuid,
        label: &str,
        lifetime: Option<time::Duration>,
        actor: Option<&OwnerCaller>,
    ) -> Result<IssuedSecret> {
        if label.is_empty() || label.chars().count() > 100 {
            return Err(CoreError::BadRequest(
                "a token label is 1 to 100 characters".into(),
            ));
        }
        if lifetime.is_some_and(|d| !d.is_positive()) {
            return Err(CoreError::BadRequest(
                "a token lifetime must be positive".into(),
            ));
        }
        let expires_at = lifetime.map(|d| OffsetDateTime::now_utc() + d);
        let mut tx = self.store.begin().await?;
        identity::get_owner(&mut tx, owner_id).await?;
        let issued = mint(&mut tx, TokenKind::Owner, owner_id, label, expires_at).await?;
        let detail = json!({ "token": issued.id, "prefix": issued.prefix, "label": label });
        match actor {
            Some(owner) => {
                owner_audit(
                    &mut tx,
                    owner,
                    events::audit::OWNER_TOKEN_ISSUED,
                    &owner_id.to_string(),
                    &detail,
                )
                .await?;
            }
            None => {
                audit::append(
                    &mut tx,
                    NewEntry {
                        actor_kind: ActorKind::System,
                        actor_id: "hub",
                        action: events::audit::OWNER_TOKEN_ISSUED,
                        target: Some(&owner_id.to_string()),
                        detail: &detail,
                    },
                )
                .await?;
            }
        }
        tx.commit().await?;
        Ok(issued)
    }

    /// The owner's tokens.
    ///
    /// # Errors
    /// Storage errors.
    pub async fn owner_tokens(&self, owner: &OwnerCaller) -> Result<Vec<KeyView>> {
        let mut conn = self.store.acquire().await?;
        Ok(identity::owner_tokens_of(&mut conn, owner.owner.id)
            .await?
            .into_iter()
            .map(key_view)
            .collect())
    }

    /// Revoke one of the owner's tokens (the one in use included). A device
    /// grant's access token ends its grant too.
    ///
    /// # Errors
    /// [`CoreError::NotFound`] if the owner has no such token.
    pub async fn revoke_owner_token(&self, owner: &OwnerCaller, token_id: Uuid) -> Result<()> {
        let mut tx = self.store.begin().await?;
        let grant = identity::revoke_owner_token(&mut tx, owner.owner.id, token_id).await?;
        owner_audit(
            &mut tx,
            owner,
            events::audit::OWNER_TOKEN_REVOKED,
            &token_id.to_string(),
            &json!({ "grant": grant }),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// The owner's spaces.
    ///
    /// # Errors
    /// Storage errors.
    pub async fn spaces(&self, owner: &OwnerCaller) -> Result<Vec<SpaceView>> {
        let mut conn = self.store.acquire().await?;
        Ok(identity::spaces_of(&mut conn, owner.owner.id)
            .await?
            .iter()
            .map(space_view)
            .collect())
    }

    /// Create a space.
    ///
    /// # Errors
    /// [`CoreError::BadRequest`] for a bad name or visibility;
    /// [`CoreError::Conflict`] if the name is taken.
    pub async fn create_space(&self, owner: &OwnerCaller, req: CreateSpace) -> Result<SpaceView> {
        let valid = !req.name.is_empty()
            && req.name.len() <= 40
            && req
                .name
                .starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
            && req
                .name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !valid {
            return Err(CoreError::BadRequest(
                "a space name is lowercase letters, digits, and dashes (up to 40, starting with a letter or digit)"
                    .into(),
            ));
        }
        let visibility: Visibility = req
            .visibility
            .as_deref()
            .unwrap_or("private")
            .parse()
            .map_err(|_| CoreError::BadRequest("visibility is private, team, or public".into()))?;
        let mut tx = self.store.begin().await?;
        let space = identity::create_space(
            &mut tx,
            owner.owner.id,
            &req.name,
            visibility,
            &License::cc0(),
        )
        .await
        .map_err(|e| match e {
            StoreError::Conflict { .. } => {
                CoreError::Conflict(format!("space {} already exists", req.name))
            }
            e => e.into(),
        })?;
        owner_audit(
            &mut tx,
            owner,
            events::audit::SPACE_CREATED,
            &space.id.to_string(),
            &json!({ "name": space.name, "visibility": space.visibility.as_str() }),
        )
        .await?;
        tx.commit().await?;
        Ok(space_view(&space))
    }

    /// The owner's agents with their keys.
    ///
    /// # Errors
    /// Storage errors.
    pub async fn agents(&self, owner: &OwnerCaller) -> Result<Vec<AgentView>> {
        let mut conn = self.store.acquire().await?;
        let spaces = identity::spaces_of(&mut conn, owner.owner.id).await?;
        let mut keys = identity::agent_keys_of(&mut conn, owner.owner.id).await?;
        let agents = identity::agents_of(&mut conn, owner.owner.id).await?;
        Ok(agents
            .into_iter()
            .map(|a| {
                let (mine, rest): (Vec<KeyInfo>, Vec<KeyInfo>) =
                    keys.drain(..).partition(|k| k.holder_id == a.id);
                keys = rest;
                agent_view(&a, &spaces, mine)
            })
            .collect())
    }

    /// Register an agent install. It gets no key until one is issued.
    ///
    /// # Errors
    /// [`CoreError::BadRequest`] for a bad name; [`CoreError::NotFound`]
    /// for an unknown space; [`CoreError::Conflict`] if the name is taken.
    pub async fn create_agent(&self, owner: &OwnerCaller, req: CreateAgent) -> Result<AgentView> {
        let name = req.name.trim();
        if name.is_empty() || name.chars().count() > 100 || name.chars().any(char::is_control) {
            return Err(CoreError::BadRequest(
                "an agent name is 1 to 100 printable characters".into(),
            ));
        }
        let mut tx = self.store.begin().await?;
        let spaces = identity::spaces_of(&mut tx, owner.owner.id).await?;
        let space = match req.space.as_deref() {
            Some(n) => spaces.iter().find(|s| s.name == n),
            None if spaces.len() == 1 => spaces.first(),
            None => spaces.iter().find(|s| s.name == "default"),
        }
        .ok_or_else(|| {
            CoreError::NotFound(format!(
                "space {}",
                req.space.as_deref().unwrap_or("default")
            ))
        })?;
        let agent = identity::create_agent(&mut tx, owner.owner.id, name, space.id)
            .await
            .map_err(|e| match e {
                StoreError::Conflict { .. } => {
                    CoreError::Conflict(format!("agent {name} already exists"))
                }
                e => e.into(),
            })?;
        owner_audit(
            &mut tx,
            owner,
            events::audit::AGENT_CREATED,
            &agent.id.to_string(),
            &json!({ "name": agent.name, "space": space.name }),
        )
        .await?;
        tx.commit().await?;
        Ok(agent_view(&agent, &spaces, Vec::new()))
    }

    /// Disable an agent: all its keys stop working.
    ///
    /// # Errors
    /// [`CoreError::NotFound`] if the owner has no such agent.
    pub async fn disable_agent(&self, owner: &OwnerCaller, agent_id: Uuid) -> Result<()> {
        let mut tx = self.store.begin().await?;
        let agent = owned_agent(&mut tx, owner, agent_id).await?;
        identity::disable_agent(&mut tx, agent.id).await?;
        owner_audit(
            &mut tx,
            owner,
            events::audit::AGENT_DISABLED,
            &agent.id.to_string(),
            &json!({ "name": agent.name }),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Issue an API key for one of the owner's agents. A browser session
    /// must have re-authenticated in the last 5 minutes.
    ///
    /// # Errors
    /// [`crate::AuthError::ReauthRequired`] for a stale session;
    /// [`CoreError::NotFound`] if the owner has no such agent;
    /// [`CoreError::Conflict`] if it is disabled.
    pub async fn issue_agent_key(
        &self,
        owner: &OwnerCaller,
        agent_id: Uuid,
    ) -> Result<IssuedSecret> {
        owner.require_fresh()?;
        let mut tx = self.store.begin().await?;
        let agent = owned_agent(&mut tx, owner, agent_id).await?;
        if agent.disabled_at.is_some() {
            return Err(CoreError::Conflict(format!(
                "agent {} is disabled",
                agent.name
            )));
        }
        let issued = mint(&mut tx, TokenKind::Agent, agent.id, "", None).await?;
        owner_audit(
            &mut tx,
            owner,
            events::audit::AGENT_KEY_ISSUED,
            &agent.id.to_string(),
            &json!({ "key": issued.id, "prefix": issued.prefix }),
        )
        .await?;
        tx.commit().await?;
        Ok(issued)
    }

    /// Revoke one of the owner's agent keys.
    ///
    /// # Errors
    /// [`CoreError::NotFound`] if the owner has no such key.
    pub async fn revoke_agent_key(&self, owner: &OwnerCaller, key_id: Uuid) -> Result<()> {
        let mut tx = self.store.begin().await?;
        if identity::agent_key_owner(&mut tx, key_id).await? != Some(owner.owner.id) {
            return Err(CoreError::NotFound(format!("agent key {key_id}")));
        }
        identity::revoke_agent_key(&mut tx, key_id).await?;
        owner_audit(
            &mut tx,
            owner,
            events::audit::AGENT_KEY_REVOKED,
            &key_id.to_string(),
            &json!({}),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Held revisions in the owner's spaces, oldest first.
    ///
    /// # Errors
    /// Storage errors.
    pub async fn review_queue(&self, owner: &OwnerCaller, limit: usize) -> Result<Vec<HeldRecord>> {
        let limit = i64::try_from(limit.clamp(1, 200)).unwrap_or(200);
        let mut conn = self.store.acquire().await?;
        let spaces = identity::spaces_of(&mut conn, owner.owner.id).await?;
        let pending = quarantine::pending(&mut conn, &owner.spaces, limit).await?;
        let mut out = Vec::with_capacity(pending.len());
        for p in pending {
            out.push(held_view(&mut conn, &spaces, p).await?);
        }
        Ok(out)
    }

    /// One held record in the owner's spaces, wherever it is in the queue.
    ///
    /// # Errors
    /// `not_found` if it is not waiting for this owner's review.
    pub async fn held_record(&self, owner: &OwnerCaller, id: &RecordId) -> Result<HeldRecord> {
        let mut conn = self.store.acquire().await?;
        let pending = quarantine::pending_one(&mut conn, &owner.spaces, id)
            .await?
            .ok_or_else(|| CoreError::NotFound(format!("{id} is not waiting for review")))?;
        let spaces = identity::spaces_of(&mut conn, owner.owner.id).await?;
        held_view(&mut conn, &spaces, pending).await
    }
}

/// The owner's view of a pending entry: the held body and its findings.
async fn held_view(
    conn: &mut ax_store::sqlx::PgConnection,
    spaces: &[Space],
    p: quarantine::Pending,
) -> Result<HeldRecord> {
    let rev = records::revision(conn, &p.record_id, p.rev).await?;
    Ok(HeldRecord {
        body: rev.envelope.get("body").cloned().unwrap_or(Value::Null),
        id: p.record_id,
        rev: p.rev,
        kind: p.kind,
        space: spaces
            .iter()
            .find(|s| s.id == p.space_id)
            .map(|s| s.name.clone())
            .unwrap_or_default(),
        held_at: rfc3339(p.created_at),
        findings: p.findings,
        source: p.source,
        license: p.license,
        source_url: p.source_url,
        // A row this hub wrote; one it can't read is left out rather than
        // failing the whole queue.
        provenance: p
            .provenance
            .and_then(|v| serde_json::from_value::<ax_api::Provenance>(v).ok()),
    })
}

/// Mint a token for `holder` (an agent or an owner) and store its hash.
/// Each insert runs in a savepoint, so a display-prefix collision can be
/// retried without aborting the caller's transaction.
async fn mint(
    conn: &mut ax_store::sqlx::PgConnection,
    kind: TokenKind,
    holder: Uuid,
    label: &str,
    expires_at: Option<OffsetDateTime>,
) -> Result<IssuedSecret> {
    use ax_store::sqlx::Connection as _;
    for _ in 0..MINT_TRIES {
        let token = Token::generate(kind).map_err(|e| CoreError::Internal(e.to_string()))?;
        let prefix = token.display_prefix();
        let hash = token.hash();
        let mut sp = conn.begin().await?;
        let stored = match kind {
            TokenKind::Agent => identity::insert_agent_key(&mut sp, holder, &prefix, &hash).await,
            TokenKind::Owner => {
                identity::insert_owner_token(&mut sp, holder, &prefix, &hash, label, expires_at)
                    .await
            }
            other => {
                return Err(CoreError::Internal(format!(
                    "mint stores agent keys and owner tokens, not {other:?}"
                )));
            }
        };
        match stored {
            Ok(id) => {
                sp.commit().await?;
                return Ok(IssuedSecret {
                    id,
                    prefix,
                    secret: token.expose().to_owned(),
                });
            }
            Err(StoreError::Conflict { .. }) => sp.rollback().await?,
            Err(e) => return Err(e.into()),
        }
    }
    Err(CoreError::Internal(
        "could not mint a unique token prefix".into(),
    ))
}

async fn owned_agent(
    conn: &mut ax_store::sqlx::PgConnection,
    owner: &OwnerCaller,
    agent_id: Uuid,
) -> Result<Agent> {
    match identity::get_agent(conn, agent_id).await {
        Ok(a) if a.owner_id == owner.owner.id => Ok(a),
        Ok(_) | Err(StoreError::NotFound(_)) => {
            Err(CoreError::NotFound(format!("agent {agent_id}")))
        }
        Err(e) => Err(e.into()),
    }
}

fn agent_view(a: &Agent, spaces: &[Space], keys: Vec<KeyInfo>) -> AgentView {
    AgentView {
        id: a.id,
        name: a.name.clone(),
        agent_ref: a.agent_ref.as_str().to_owned(),
        default_space: spaces
            .iter()
            .find(|s| s.id == a.default_space_id)
            .map(|s| s.name.clone())
            .unwrap_or_default(),
        disabled: a.disabled_at.is_some(),
        keys: keys.into_iter().map(key_view).collect(),
    }
}

async fn owner_audit(
    conn: &mut ax_store::sqlx::PgConnection,
    owner: &OwnerCaller,
    action: &str,
    target: &str,
    detail: &Value,
) -> Result<()> {
    audit::append(
        conn,
        NewEntry {
            actor_kind: ActorKind::Owner,
            actor_id: &owner.owner.id.to_string(),
            action,
            target: Some(target),
            detail,
        },
    )
    .await?;
    Ok(())
}
