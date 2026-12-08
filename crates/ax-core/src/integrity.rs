//! Re-verify the stored history (ADR-0035): the audit log's hash chain,
//! and every stored revision's content hash and signature against the
//! keys this hub holds, plus the revision chains.
//!
//! The append-only triggers and the hub's database role stop the hub
//! from rewriting history; this check catches what they can't: edits by
//! someone with the database owner's rights, or on disk, or in a restored
//! backup. Run daily by the hub (`serve`), on demand with
//! `ax-hub integrity verify`, and by the restore drill.

use std::{collections::HashMap, sync::Arc, time::Instant};

use ax_crypto::{HubId, KeyId, PublicKey};
use ax_schema::{Envelope, EnvelopeError, Timestamp};
use ax_store::{
    Store, StoreError, audit, federation,
    identity::{self, HubKey},
    records::{self, RawRevision},
};
use serde::Serialize;

use crate::{CoreError, Result};

/// Revisions read and verified per batch.
const PAGE: i64 = 500;
/// At most this many failures are listed (all are counted).
const MAX_LISTED: usize = 100;
/// At most this many broken revision chains are read.
const CHAINS_LISTED: i64 = 100;

/// The result of a check.
#[derive(Debug, Clone, Serialize)]
pub struct IntegrityReport {
    /// Whether everything verified: the audit chain, and every revision
    /// that could be checked.
    pub ok: bool,
    /// Audit log entries checked.
    pub audit_entries: i64,
    /// The audit log's head hash (hex), when the chain verified and isn't
    /// empty.
    pub audit_head: Option<String>,
    /// Why the audit chain doesn't verify.
    pub audit_error: Option<String>,
    /// Revisions read.
    pub revisions: u64,
    /// Revisions whose hash and signature verified.
    pub verified: u64,
    /// Revisions of other hubs whose hash verified but whose signing key
    /// this hub doesn't hold (records imported from an export file of a
    /// hub that isn't a peer): not failures.
    pub unverifiable: u64,
    /// Revisions that failed (all of them; `failures` lists the first
    /// ones).
    pub failed: u64,
    /// The first failures.
    pub failures: Vec<IntegrityFailure>,
    /// How long the check took.
    pub seconds: f64,
}

/// One revision that failed.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct IntegrityFailure {
    /// The record.
    pub record_id: String,
    /// The revision.
    pub rev: i32,
    /// What is wrong.
    pub reason: String,
}

/// Every key a revision may be signed with, by origin hub.
#[derive(Debug, Default)]
struct KeyRing {
    /// This hub's ID, once it has an identity key.
    local: Option<HubId>,
    by_hub: HashMap<String, Vec<HubKey>>,
}

impl KeyRing {
    fn key_for(&self, origin: &str, id: &KeyId, at: Timestamp) -> Option<PublicKey> {
        self.by_hub
            .get(origin)?
            .iter()
            .find(|k| &k.key_id == id && k.valid_at(at))
            .map(|k| k.public_key)
    }

    fn is_local(&self, origin: &str) -> bool {
        self.local.as_ref().is_some_and(|h| h.as_str() == origin)
    }
}

/// Outcome of one revision.
enum Verdict {
    Verified,
    Unverifiable,
    Failed(String),
}

/// Run the whole check. Reads only; safe to run while the hub serves.
///
/// # Errors
/// Database errors (a broken audit chain or a bad revision is a result,
/// not an error).
pub async fn verify(store: &Store) -> Result<IntegrityReport> {
    let started = Instant::now();
    let mut conn = store.acquire().await?;
    let (audit_entries, audit_head, audit_error) = match audit::verify(&mut conn).await {
        Ok((n, head)) => (n, (n > 0).then(|| hex(&head)), None),
        Err(StoreError::Corrupt(e)) => {
            let n = audit::head(&mut conn).await?.map_or(0, |(seq, _)| seq);
            (n, None, Some(e))
        }
        Err(e) => return Err(e.into()),
    };

    // Every key in the hub key table is this hub's: the identity key, and
    // rotated ones (whose fingerprints aren't the hub ID).
    let mut ring = KeyRing::default();
    let local_keys = identity::hub_keys(&mut conn).await?;
    ring.local = local_keys
        .iter()
        .find(|k| k.identity)
        .map(|k| k.public_key.hub_id());
    if let Some(local) = &ring.local {
        ring.by_hub.insert(local.as_str().to_owned(), local_keys);
    }
    for (hub, key) in federation::all_pinned_keys(&mut conn).await? {
        if !ring.is_local(&hub) {
            ring.by_hub.entry(hub).or_default().push(key);
        }
    }
    let ring = Arc::new(ring);

    let mut report = IntegrityReport {
        ok: false,
        audit_entries,
        audit_head,
        audit_error,
        revisions: 0,
        verified: 0,
        unverifiable: 0,
        failed: 0,
        failures: Vec::new(),
        seconds: 0.0,
    };
    let mut after = 0;
    loop {
        let page = records::revisions_after(&mut conn, after, PAGE).await?;
        let Some(last) = page.last() else { break };
        after = last.seq;
        let ring = Arc::clone(&ring);
        // Hashing and signature checks are CPU work: off the async threads.
        let verdicts = tokio::task::spawn_blocking(move || {
            page.into_iter()
                .map(|r| {
                    let v = check(&r, &ring);
                    (r.record_id, r.rev, v)
                })
                .collect::<Vec<_>>()
        })
        .await
        .map_err(|e| CoreError::Internal(format!("integrity check: {e}")))?;
        for (record_id, rev, verdict) in verdicts {
            report.revisions += 1;
            match verdict {
                Verdict::Verified => report.verified += 1,
                Verdict::Unverifiable => report.unverifiable += 1,
                Verdict::Failed(reason) => report.fail(record_id, rev, reason),
            }
        }
    }
    let (broken, listed) = records::broken_chains(&mut conn, CHAINS_LISTED).await?;
    // Count the ones not listed too.
    let unlisted = u64::try_from(broken)
        .unwrap_or(0)
        .saturating_sub(listed.len() as u64);
    for (record_id, rev) in listed {
        report.fail(
            record_id,
            rev,
            "prev_hash is not the previous revision's content hash".into(),
        );
    }
    report.failed += unlisted;
    report.ok = report.audit_error.is_none() && report.failed == 0;
    report.seconds = started.elapsed().as_secs_f64();
    Ok(report)
}

impl IntegrityReport {
    fn fail(&mut self, record_id: String, rev: i32, reason: String) {
        self.failed += 1;
        if self.failures.len() < MAX_LISTED {
            self.failures.push(IntegrityFailure {
                record_id,
                rev,
                reason,
            });
        }
    }
}

/// Check one stored revision: the envelope's hash and signature, and that
/// the indexed columns say what the signed envelope says.
fn check(r: &RawRevision, ring: &KeyRing) -> Verdict {
    let origin = r
        .envelope
        .get("origin")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let env = match Envelope::verify_json(&r.envelope, |id, at| ring.key_for(&origin, id, at)) {
        Ok(env) => env,
        Err(EnvelopeError::UnknownKey(key)) => {
            // The hash verified (it is checked first).
            return if ring.is_local(&origin) {
                Verdict::Failed(format!(
                    "signed by {key}, which is not a valid key of this hub at the revision's time"
                ))
            } else {
                Verdict::Unverifiable
            };
        }
        Err(EnvelopeError::HashMismatch) => {
            return Verdict::Failed("the content hash does not match the content".into());
        }
        Err(EnvelopeError::BadSignature) => {
            return Verdict::Failed("the signature does not verify".into());
        }
        Err(e) => return Verdict::Failed(e.to_string()),
    };
    let u = &env.unsigned;
    let columns = [
        (u.id.to_string() == r.record_id, "record_id"),
        (i64::from(u.rev) == i64::from(r.rev), "rev"),
        (
            env.content_hash.to_string() == r.content_hash,
            "content_hash",
        ),
        (
            u.prev_hash.as_ref().map(ToString::to_string) == r.prev_hash,
            "prev_hash",
        ),
        (env.signature.key_id.as_str() == r.key_id, "key_id"),
    ];
    if let Some((_, column)) = columns.iter().find(|(same, _)| !same) {
        return Verdict::Failed(format!(
            "the {column} column differs from the signed envelope"
        ));
    }
    Verdict::Verified
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::with_capacity(64), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}
