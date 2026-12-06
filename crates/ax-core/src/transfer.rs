//! Export and import of one space as signed JSONL (`fed/v1` section 8,
//! ADR-0023).
//!
//! An export carries the exporting hub's signed revisions as they are
//! stored. An import trusts none of the exporter's judgement: it verifies
//! each revision against the exporter's identity key, validates the body
//! against its kind's schema, re-scans it with this hub's scanner, and holds
//! anything flagged for the owner's review (ADR-0015, ADR-0018). Bodies are
//! stored exactly as signed, so a body this hub's scanner would rewrite
//! (a secret, personal data, hidden Unicode) is held rather than published.
//!
//! The verification and store steps ([`TrustedKeys`], [`verify_revision`],
//! [`Hub::import_revisions`]) don't depend on the file format, so
//! federation (`ax-fed`) reuses them for revisions that arrive over
//! `/fed/v1`.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};

use ax_api::{
    EXPORT_FORMAT, EXPORT_VERSION, ExportHeader, ImportRejection, ImportSummary, MAX_IMPORT_BYTES,
    MAX_IMPORT_LINE, MAX_IMPORT_REVISIONS, PublishedKey, transfer::MAX_HEADER_KEYS,
    transfer::MAX_LISTED_REJECTIONS,
};
use ax_crypto::{ContentHash, HubId, KeyId, PublicKey};
use ax_scan::Verdict;
use ax_schema::{
    Envelope, EnvelopeError, KindName, ParentRule, RecordId, Source, Timestamp, UnsignedEnvelope,
};
use ax_store::{
    StoreError, Tx,
    audit::{self, ActorKind, NewEntry},
    federation,
    identity::{self, HubKey, Space},
    outbox::{self, NewEvent},
    quarantine,
    records::{self, RecordRow, RecordStatus, StoredRevision},
    sqlx::PgConnection,
};
use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio::{sync::mpsc, time::Instant};
use uuid::Uuid;

use crate::{CoreError, Hub, OwnerCaller, Result, events, pipeline::Prepared};

/// Longest source URL an imported record may carry.
const MAX_SOURCE_URL: usize = 2048;

/// Longest license expression an imported record may carry.
const MAX_LICENSE: usize = 100;

/// Revisions read per export page.
const EXPORT_PAGE: i64 = 500;

/// A hub key as `/.well-known/agentexchange` and export headers publish it.
#[must_use]
pub fn published_key(k: &HubKey) -> PublishedKey {
    let at = |t: OffsetDateTime| Timestamp::from_datetime(t).to_string();
    PublishedKey {
        key_id: k.key_id.to_string(),
        alg: ax_schema::SIGNATURE_ALG.to_owned(),
        public_key: k.public_key.to_string(),
        valid_from: at(k.valid_from),
        valid_to: k.valid_to.map(at),
        revoked: k.revoked_at.is_some(),
        revoked_at: k.revoked_at.map(at),
    }
}

/// A space export: its header line, then its revisions, all read from one
/// database snapshot.
pub struct Export {
    /// The first line of the file.
    pub header: ExportHeader,
    /// The revisions, page by page.
    pub revisions: ExportCursor,
}

impl std::fmt::Debug for Export {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Export")
            .field("header", &self.header)
            .finish_non_exhaustive()
    }
}

/// Exports running at once on one hub. Each holds a pooled database
/// connection for as long as its download lasts, so the rest of the hub
/// keeps most of the pool.
pub const EXPORT_SLOTS: usize = 4;

/// Exports running at once for one owner.
pub const EXPORT_SLOTS_PER_OWNER: usize = 2;

/// How long an export may last, how long it waits on a reader that
/// stopped reading, and how slowly the reader may read. Past any of these,
/// its snapshot ends, its connection and slot go back, and the reader gets
/// an error instead of the rest of the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExportLimits {
    /// The whole export.
    pub total: Duration,
    /// One page waiting for the reader.
    pub stall: Duration,
    /// Slowest the reader may take the file, in bytes per second, counted
    /// over the time pages wait for it once the first `stall` of waiting
    /// has passed (0: no minimum). Stops a reader from keeping a slot by
    /// taking each page just inside `stall`.
    pub min_rate: u64,
}

impl Default for ExportLimits {
    /// 15 minutes; one minute; 128 KiB/s (a 64 MiB file in under ten
    /// minutes).
    fn default() -> Self {
        Self {
            total: Duration::from_mins(15),
            stall: Duration::from_mins(1),
            min_rate: 128 * 1024,
        }
    }
}

/// One line of an export file as hubs write it: the JSON value with hidden
/// characters as `\u` escapes (so the file is safe to view, and clients
/// that re-check it keep its size), then a newline.
///
/// # Errors
/// [`CoreError::Internal`] if the value doesn't serialize.
pub fn export_line(value: &impl serde::Serialize) -> Result<Vec<u8>> {
    let text = serde_json::to_string(value).map_err(|e| CoreError::Internal(e.to_string()))?;
    let mut line = ax_scan::escape_hidden_json(text).into_bytes();
    line.push(b'\n');
    Ok(line)
}

/// The largest export file a hub imports, and so the largest it exports:
/// an export past these would be a backup that can't be restored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransferLimits {
    /// The whole file, in bytes.
    pub max_bytes: usize,
    /// One line, in bytes.
    pub max_line: usize,
    /// Revisions, not counting the header.
    pub max_revisions: usize,
}

impl Default for TransferLimits {
    /// [`MAX_IMPORT_BYTES`], [`MAX_IMPORT_LINE`], [`MAX_IMPORT_REVISIONS`].
    fn default() -> Self {
        Self {
            max_bytes: MAX_IMPORT_BYTES,
            max_line: MAX_IMPORT_LINE,
            max_revisions: MAX_IMPORT_REVISIONS,
        }
    }
}

/// Imports running at once on one hub. An import holds its whole file in
/// memory, and its parsed revisions too, until it ends.
pub const IMPORT_SLOTS: usize = 2;

/// Imports running at once for one owner.
pub const IMPORT_SLOTS_PER_OWNER: usize = 1;

/// Bulk work (exports or imports) running on a hub, counted overall and
/// per owner.
#[derive(Debug)]
pub(crate) struct Slots {
    what: &'static str,
    total: usize,
    per_owner: usize,
    running: Mutex<(usize, HashMap<Uuid, usize>)>,
}

impl Slots {
    pub(crate) fn new(what: &'static str, total: usize, per_owner: usize) -> Self {
        Self {
            what,
            total,
            per_owner,
            running: Mutex::default(),
        }
    }

    /// Take a slot for `owner`, or say why there is none.
    fn take(self: &Arc<Self>, owner: Uuid) -> Result<Slot> {
        let mut guard = self
            .running
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (total, per_owner) = &mut *guard;
        let mine = per_owner.entry(owner).or_default();
        if *mine >= self.per_owner {
            return Err(CoreError::Busy(format!(
                "you already run as many {} at once as the hub allows ({}); \
                 wait for one to finish",
                self.what, self.per_owner
            )));
        }
        if *total >= self.total {
            return Err(CoreError::Busy(format!(
                "the hub is running as many {} as it allows; try again shortly",
                self.what
            )));
        }
        *mine += 1;
        *total += 1;
        Ok(Slot {
            slots: Arc::clone(self),
            owner,
        })
    }
}

/// One running export's or import's slot, given back when dropped.
pub struct Slot {
    slots: Arc<Slots>,
    owner: Uuid,
}

impl std::fmt::Debug for Slot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Slot")
            .field("what", &self.slots.what)
            .field("owner", &self.owner)
            .finish()
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut guard = self
            .slots
            .running
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (total, per_owner) = &mut *guard;
        *total = total.saturating_sub(1);
        if let Some(mine) = per_owner.get_mut(&self.owner) {
            *mine = mine.saturating_sub(1);
            if *mine == 0 {
                per_owner.remove(&self.owner);
            }
        }
    }
}

/// Reads an export's revisions in commit order inside a read-only,
/// repeatable-read transaction, so the file is one consistent snapshot
/// however long the download takes (within [`ExportLimits`]).
pub struct ExportCursor {
    tx: Option<Tx>,
    space: Uuid,
    origin: String,
    after: i64,
    _slot: Slot,
}

/// What the export task hands the reader.
enum Sent {
    /// The next piece of the file's revision lines ([`export_line`]s).
    Page(Vec<u8>),
    Failed(CoreError),
    Done,
}

/// An export's pages, read for the reader by a task of their own, so the
/// snapshot ends on time even if the reader stops reading (see
/// [`ExportCursor::pages`]).
pub struct ExportPages {
    rx: mpsc::Receiver<Sent>,
    finished: bool,
}

impl ExportPages {
    /// The next piece of the file's revision lines ([`export_line`]s; a
    /// piece may end inside a line), `None` after the last. An export cut short (the reader stalled, read too slowly,
    /// or the time limit passed) ends with an error, never with `None`, so
    /// a cut file can't pass for a whole one.
    pub async fn next(&mut self) -> Option<Result<Vec<u8>>> {
        if self.finished {
            return None;
        }
        let sent = self.rx.recv().await;
        if !matches!(sent, Some(Sent::Page(_))) {
            self.finished = true;
        }
        match sent {
            Some(Sent::Page(p)) => Some(Ok(p)),
            Some(Sent::Failed(e)) => Some(Err(e)),
            Some(Sent::Done) => None,
            None => Some(Err(CoreError::Internal(
                "the export was cut short: the reader stalled, read too slowly, or the time \
                 limit passed"
                    .to_owned(),
            ))),
        }
    }
}

impl ExportCursor {
    /// Check, from the snapshot itself, that the file will fit `limits`
    /// (after a header line of `header` bytes), so it can be imported
    /// again. Measures each line as [`export_line`] writes it. Reads the
    /// revisions once, a page at a time, and stops at the first limit
    /// passed.
    async fn check_fits(&mut self, header: usize, limits: TransferLimits) -> Result<()> {
        let Some(tx) = self.tx.as_mut() else {
            return Ok(());
        };
        let refuse = |what: String| {
            CoreError::TooLarge(format!(
                "{what}, more than an import takes, so the file couldn't be restored"
            ))
        };
        let (mut bytes, mut count, mut after) = (header, 0usize, 0);
        loop {
            let page =
                records::export_page(tx, self.space, &self.origin, after, EXPORT_PAGE).await?;
            let Some(last) = page.last() else {
                return Ok(());
            };
            after = last.seq;
            for r in &page {
                // Without its newline, as the importer counts it.
                let line = export_line(&r.envelope)?.len() - 1;
                if line > limits.max_line {
                    return Err(refuse(format!(
                        "revision {} of {} is longer than {}",
                        r.rev,
                        r.record_id,
                        size(limits.max_line)
                    )));
                }
                bytes += line + 1;
                count += 1;
            }
            if count > limits.max_revisions {
                return Err(refuse(format!(
                    "the space has more than {} revisions to export",
                    limits.max_revisions
                )));
            }
            if bytes > limits.max_bytes {
                return Err(refuse(format!(
                    "the export would be larger than {}",
                    size(limits.max_bytes)
                )));
            }
        }
    }

    /// Read the pages in a task of their own, a page ahead of the reader,
    /// and hand them over in chunks of at most 256 KiB (smaller if a
    /// reader at `limits.min_rate` couldn't take one in half of
    /// `limits.stall`). The task ends the snapshot, and gives back its
    /// connection and export slot, once the export is read, once the
    /// reader is gone, once a chunk has waited `limits.stall` for the
    /// reader, once the reader falls below `limits.min_rate`, or after
    /// `limits.total`, whichever comes first. A reader that stops polling
    /// (an HTTP client that stops reading) or that takes each chunk just
    /// inside the stall limit can't hold the connection and slot longer
    /// than that; one at the minimum rate or faster is never cut off by
    /// either, however large the space's revisions are.
    #[must_use]
    pub fn pages(mut self, limits: ExportLimits) -> ExportPages {
        let (tx, rx) = mpsc::channel(1);
        tokio::spawn(async move {
            let deadline = Instant::now() + limits.total;
            // Bytes handed over, and time spent waiting for the reader to
            // take them (not time spent reading the snapshot).
            let (mut sent_bytes, mut waited) = (0u64, Duration::ZERO);
            let chunk = chunk_size(limits);
            'pages: loop {
                let Ok(next) = tokio::time::timeout_at(deadline, self.next_page_lines()).await
                else {
                    break;
                };
                // A page goes to the reader in chunks a reader at the
                // minimum rate takes well within `stall`, so neither limit
                // depends on how large the space's revisions are.
                let (chunks, last) = match next {
                    Ok(Some(page)) => (
                        page.chunks(chunk)
                            .map(|c| Sent::Page(c.to_vec()))
                            .collect::<Vec<_>>(),
                        false,
                    ),
                    Ok(None) => (vec![Sent::Done], true),
                    Err(e) => (vec![Sent::Failed(e)], true),
                };
                for sent in chunks {
                    let len = match &sent {
                        Sent::Page(p) => u64::try_from(p.len()).unwrap_or(u64::MAX),
                        _ => 0,
                    };
                    let Some(budget) = wait_budget(limits, sent_bytes, waited) else {
                        break 'pages;
                    };
                    let start = Instant::now();
                    let wait = deadline.min(start + budget);
                    if !matches!(
                        tokio::time::timeout_at(wait, tx.send(sent)).await,
                        Ok(Ok(()))
                    ) {
                        break 'pages;
                    }
                    waited += start.elapsed();
                    sent_bytes = sent_bytes.saturating_add(len);
                }
                if last {
                    break;
                }
            }
            // Dropping the cursor rolls back an unfinished snapshot and
            // gives back its connection and slot.
            drop(self);
        });
        ExportPages {
            rx,
            finished: false,
        }
    }

    /// The next page of signed envelopes, or `None` once all were read
    /// (the snapshot then ends).
    ///
    /// # Errors
    /// Storage errors.
    pub async fn next_page(&mut self) -> Result<Option<Vec<Value>>> {
        let Some(tx) = self.tx.as_mut() else {
            return Ok(None);
        };
        let page =
            records::export_page(tx, self.space, &self.origin, self.after, EXPORT_PAGE).await?;
        let Some(last) = page.last() else {
            if let Some(tx) = self.tx.take() {
                tx.commit().await?;
            }
            return Ok(None);
        };
        self.after = last.seq;
        Ok(Some(page.into_iter().map(|r| r.envelope).collect()))
    }

    /// [`Self::next_page`] as the file's lines ([`export_line`]).
    async fn next_page_lines(&mut self) -> Result<Option<Vec<u8>>> {
        let Some(page) = self.next_page().await? else {
            return Ok(None);
        };
        let mut lines = Vec::new();
        for envelope in &page {
            lines.extend(export_line(envelope)?);
        }
        Ok(Some(lines))
    }
}

/// Largest piece of an export handed to the reader at once.
const EXPORT_CHUNK: usize = 256 * 1024;

/// How much of an export to hand over at once: [`EXPORT_CHUNK`], or less
/// if a reader at `min_rate` couldn't take that in half of `stall`.
fn chunk_size(limits: ExportLimits) -> usize {
    if limits.min_rate == 0 {
        return EXPORT_CHUNK;
    }
    let half_stall = u128::from(limits.min_rate) * limits.stall.as_millis() / 2000;
    usize::try_from(half_stall)
        .unwrap_or(usize::MAX)
        .clamp(1, EXPORT_CHUNK)
}

/// How long the next chunk may wait for the reader: at most `stall`, and
/// no longer than keeps the reader at `min_rate` or faster once the first
/// `stall` of waiting has passed. `None` if the reader is already too
/// slow.
fn wait_budget(limits: ExportLimits, sent_bytes: u64, waited: Duration) -> Option<Duration> {
    if limits.min_rate == 0 {
        return Some(limits.stall);
    }
    // The reader may have waited `stall` plus the time `min_rate` needs
    // for the bytes it has taken.
    let earned = Duration::from_millis(sent_bytes.saturating_mul(1000) / limits.min_rate);
    let budget = (limits.stall + earned).checked_sub(waited)?;
    (!budget.is_zero()).then(|| budget.min(limits.stall))
}

/// The keys an import accepts signatures from, all of one origin hub.
#[derive(Debug, Clone)]
pub struct TrustedKeys {
    origin: HubId,
    keys: Vec<HubKey>,
    /// Keys the source listed but that can't be trusted from it alone.
    untrusted: Vec<KeyId>,
}

impl TrustedKeys {
    /// This hub's own keys, from its key table: for re-importing its own
    /// export.
    #[must_use]
    pub fn local(origin: HubId, keys: Vec<HubKey>) -> Self {
        Self {
            origin,
            keys,
            untrusted: Vec::new(),
        }
    }

    /// A peer's keys as the owner pinned them (ADR-0025): every pinned key,
    /// rotated ones included, within its validity window. Revisions from a
    /// pinned peer verify against these, whether they arrive over `/fed/v1`
    /// or in an export file.
    #[must_use]
    pub fn pinned(origin: HubId, keys: Vec<HubKey>) -> Self {
        Self {
            origin,
            keys,
            untrusted: Vec::new(),
        }
    }

    /// The keys an export header vouches for. The hub ID must be the
    /// fingerprint of one of the listed keys, the identity key, and only
    /// that key is trusted: nothing in a file can vouch for the hub's other
    /// (rotated) keys, so anyone could list their own key beside a real
    /// hub's identity key. A hub the importing owner pinned as a peer is
    /// trusted with its pinned keys instead ([`TrustedKeys::pinned`]).
    ///
    /// # Errors
    /// [`CoreError::BadRequest`] for an unsupported header, a hub ID that is
    /// no key's fingerprint, or a malformed key.
    pub fn from_header(header: &ExportHeader) -> Result<Self> {
        let bad = |m: String| CoreError::BadRequest(m);
        if header.format != EXPORT_FORMAT {
            return Err(bad("line 1 is not an agentExchange export header".into()));
        }
        if header.version != EXPORT_VERSION {
            return Err(bad(format!(
                "export format version {} is not supported (this hub reads version {EXPORT_VERSION})",
                header.version
            )));
        }
        let origin: HubId = header
            .hub_id
            .parse()
            .map_err(|_| bad("the header's hub_id is not a hub ID (h_…)".into()))?;
        if header.keys.len() > MAX_HEADER_KEYS {
            return Err(bad(format!(
                "the header lists more than {MAX_HEADER_KEYS} keys"
            )));
        }
        let mut identity = None;
        let mut untrusted = Vec::new();
        for k in &header.keys {
            let key = parse_published_key(k).map_err(bad)?;
            if key.public_key.hub_id() == origin {
                identity = Some(key);
            } else {
                untrusted.push(key.key_id);
            }
        }
        let identity = identity.ok_or_else(|| {
            bad(format!(
                "the header's hub_id {origin} is not the fingerprint of any key it lists"
            ))
        })?;
        Ok(Self {
            origin,
            keys: vec![identity],
            untrusted,
        })
    }

    /// The origin hub.
    #[must_use]
    pub const fn origin(&self) -> &HubId {
        &self.origin
    }

    /// Whether `id` is one of the trusted keys at all (valid or not at any
    /// particular time).
    #[must_use]
    pub fn knows(&self, id: &KeyId) -> bool {
        self.keys.iter().any(|k| &k.key_id == id)
    }

    fn key_for(&self, id: &KeyId, at: Timestamp) -> Option<PublicKey> {
        self.keys
            .iter()
            .find(|k| &k.key_id == id && k.valid_at(at))
            .map(|k| k.public_key)
    }
}

/// Parse a published key (`/.well-known/agentexchange`, an export header),
/// checking that its ID is its fingerprint and its algorithm `ed25519`.
/// `revoked` without a time revokes it from its start.
///
/// # Errors
/// What is wrong with the key.
pub fn parse_published_key(k: &PublishedKey) -> std::result::Result<HubKey, String> {
    let public_key: PublicKey = k
        .public_key
        .parse()
        .map_err(|_| format!("key {:?} has a malformed public key", k.key_id))?;
    let key_id = public_key.key_id();
    if k.key_id != key_id.to_string() {
        return Err(format!(
            "key {:?} is not the fingerprint of its public key",
            k.key_id
        ));
    }
    if k.alg != ax_schema::SIGNATURE_ALG {
        return Err(format!(
            "key {key_id} uses unsupported algorithm {:?}",
            k.alg
        ));
    }
    let time = |s: &str| {
        s.parse::<Timestamp>()
            .map(|t| t.as_datetime())
            .map_err(|_| format!("key {key_id} has a malformed time {s:?}"))
    };
    let valid_from = time(&k.valid_from)?;
    let valid_to = k.valid_to.as_deref().map(time).transpose()?;
    // Revoked without a time: no signature by it is trusted.
    let revoked_at = match (&k.revoked_at, k.revoked) {
        (Some(t), _) => Some(time(t)?),
        (None, true) => Some(valid_from),
        (None, false) => None,
    };
    Ok(HubKey {
        key_id,
        public_key,
        identity: true,
        valid_from,
        valid_to,
        revoked_at,
    })
}

/// A revision received from another hub (or this hub's own export) whose
/// signature verified.
#[derive(Debug, Clone)]
pub struct Incoming {
    /// Where it came from: a line number in a file, or a position in a
    /// batch.
    pub line: usize,
    /// The envelope exactly as received; this is what gets stored.
    pub raw: Value,
    /// The parsed envelope.
    pub envelope: Envelope,
}

/// Why one revision was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    /// Stable code (see [`ImportRejection::code`]).
    pub code: &'static str,
    /// What was wrong.
    pub reason: String,
}

impl Refusal {
    fn new(code: &'static str, reason: impl Into<String>) -> Self {
        Self {
            code,
            reason: reason.into(),
        }
    }
}

/// Verify one received envelope: its content hash, its signature by one of
/// `keys`, and that it belongs to their origin hub.
///
/// # Errors
/// The refusal, with its code.
pub fn verify_revision(raw: &Value, keys: &TrustedKeys) -> std::result::Result<Envelope, Refusal> {
    let envelope = Envelope::verify_json(raw, |id, at| keys.key_for(id, at)).map_err(|e| match e {
        EnvelopeError::HashMismatch => Refusal::new(
            "hash_mismatch",
            "the content hash does not match the content: the revision was altered",
        ),
        EnvelopeError::BadSignature => Refusal::new(
            "bad_signature",
            format!("the signature does not verify against {}'s key", keys.origin),
        ),
        EnvelopeError::UnsupportedAlg(alg) => Refusal::new(
            "bad_signature",
            format!("unsupported signature algorithm {alg:?}"),
        ),
        EnvelopeError::UnknownKey(key) => {
            let reason = if keys.untrusted.iter().any(|k| k.as_str() == key) {
                format!(
                    "signed by {key}, which is not {}'s identity key; an export file can only vouch \
                     for the identity key (add the hub as a peer to pin its other keys)",
                    keys.origin
                )
            } else {
                format!("signed by {key}, which is not a valid key of {} at the revision's time", keys.origin)
            };
            Refusal::new("unknown_key", reason)
        }
        EnvelopeError::OriginMismatch { id, origin } => Refusal::new(
            "wrong_origin",
            format!("record {id} does not belong to its stated origin {origin}"),
        ),
        e => Refusal::new("malformed", e.to_string()),
    })?;
    if envelope.unsigned.origin != keys.origin {
        return Err(Refusal::new(
            "wrong_origin",
            format!(
                "a record of hub {} in a source from hub {}; only a hub's own records are accepted from it",
                envelope.unsigned.origin, keys.origin
            ),
        ));
    }
    Ok(envelope)
}

/// The spaces an import refers to: the one it writes to, the owner's own,
/// and every space the owner can read (their own and public ones).
#[derive(Debug)]
struct Reach {
    target: Uuid,
    own: Vec<Uuid>,
    readable: Vec<Uuid>,
}

/// Running totals of an import.
#[derive(Debug)]
struct Tally {
    summary: ImportSummary,
}

impl Tally {
    fn new(hub_id: &HubId, space: &str) -> Self {
        Self {
            summary: ImportSummary {
                hub_id: hub_id.to_string(),
                space: space.to_owned(),
                imported: 0,
                held: 0,
                skipped: 0,
                rejected: 0,
                rejections: Vec::new(),
                held_records: Vec::new(),
            },
        }
    }

    fn reject(&mut self, line: usize, id: Option<RecordId>, rev: Option<u32>, why: Refusal) {
        self.summary.rejected += 1;
        if self.summary.rejections.len() < MAX_LISTED_REJECTIONS {
            self.summary.rejections.push(ImportRejection {
                line,
                id,
                rev,
                code: why.code.to_owned(),
                reason: why.reason,
            });
        }
    }

    fn reject_incoming(&mut self, inc: &Incoming, why: Refusal) {
        let u = &inc.envelope.unsigned;
        self.reject(inc.line, Some(u.id.clone()), Some(u.rev), why);
    }
}

/// The record ID and revision a line names, best effort (for rejections of
/// lines that failed verification).
fn named(raw: &Value) -> (Option<RecordId>, Option<u32>) {
    let id = raw
        .get("id")
        .and_then(Value::as_str)
        .and_then(|s| s.parse().ok());
    let rev = raw
        .get("rev")
        .and_then(Value::as_u64)
        .and_then(|r| u32::try_from(r).ok());
    (id, rev)
}

/// The non-empty lines of a file, numbered from 1, after the size checks.
fn lines(file: &[u8], limits: TransferLimits) -> Result<Vec<(usize, &[u8])>> {
    if file.len() > limits.max_bytes {
        return Err(CoreError::TooLarge(format!(
            "the file is larger than {}",
            size(limits.max_bytes)
        )));
    }
    let mut out = Vec::new();
    for (i, line) in file.split(|b| *b == b'\n').enumerate() {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.len() > limits.max_line {
            return Err(CoreError::TooLarge(format!(
                "line {} is longer than {}",
                i + 1,
                size(limits.max_line)
            )));
        }
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        out.push((i + 1, line));
        if out.len() > limits.max_revisions + 1 {
            return Err(CoreError::TooLarge(format!(
                "the file holds more than {} revisions",
                limits.max_revisions
            )));
        }
    }
    Ok(out)
}

/// A byte count for people: whole MiB or KiB where it is one.
fn size(bytes: usize) -> String {
    if bytes >= 1 << 20 && bytes.is_multiple_of(1 << 20) {
        format!("{} MiB", bytes >> 20)
    } else if bytes >= 1 << 10 && bytes.is_multiple_of(1 << 10) {
        format!("{} KiB", bytes >> 10)
    } else {
        format!("{bytes} bytes")
    }
}

/// One record's revisions from a source, in revision order.
struct Group {
    id: RecordId,
    revs: Vec<Incoming>,
}

/// Group verified revisions by record, in order of each record's first
/// appearance (an origin's commit order puts parents first), each sorted
/// by revision. A repeated revision with the same content is skipped; one
/// with different content conflicts with the first.
fn group(incoming: Vec<Incoming>, tally: &mut Tally) -> Vec<Group> {
    let mut index: HashMap<RecordId, usize> = HashMap::new();
    let mut groups: Vec<Group> = Vec::new();
    for inc in incoming {
        let id = inc.envelope.unsigned.id.clone();
        let at = *index.entry(id.clone()).or_insert_with(|| {
            groups.push(Group {
                id,
                revs: Vec::new(),
            });
            groups.len() - 1
        });
        groups[at].revs.push(inc);
    }
    for g in &mut groups {
        g.revs.sort_by_key(|r| r.envelope.unsigned.rev);
        let mut kept: Vec<Incoming> = Vec::with_capacity(g.revs.len());
        for inc in g.revs.drain(..) {
            match kept.last() {
                Some(prev) if prev.envelope.unsigned.rev == inc.envelope.unsigned.rev => {
                    if prev.envelope.content_hash == inc.envelope.content_hash {
                        tally.summary.skipped += 1;
                    } else {
                        let why = Refusal::new(
                            "conflict",
                            format!(
                                "line {} has a different revision {} of this record",
                                prev.line, inc.envelope.unsigned.rev
                            ),
                        );
                        tally.reject_incoming(&inc, why);
                    }
                }
                _ => kept.push(inc),
            }
        }
        g.revs = kept;
    }
    groups
}

/// What became of one stored revision.
struct Stored {
    row: RecordRow,
    prepared: Prepared,
}

impl Hub {
    /// The keys `owner` pinned for peer hub `origin`, if `origin` is one of
    /// their peers.
    ///
    /// # Errors
    /// Storage errors.
    pub async fn pinned_keys(&self, owner: Uuid, origin: &HubId) -> Result<Option<TrustedKeys>> {
        let mut conn = self.store.acquire().await?;
        let Some(peer) = federation::by_hub(&mut conn, owner, origin.as_str()).await? else {
            return Ok(None);
        };
        let keys = federation::keys(&mut conn, &peer).await?;
        Ok(Some(TrustedKeys::pinned(origin.clone(), keys)))
    }

    /// This hub's signing keys as published.
    ///
    /// # Errors
    /// Storage errors.
    pub async fn published_keys(&self) -> Result<Vec<PublishedKey>> {
        Ok(self.hub_keys().await?.iter().map(published_key).collect())
    }

    /// Export one of the owner's spaces: the records this hub created
    /// there, as signed revisions. Published records bring every revision,
    /// deleted ones only their tombstone, held and rejected ones nothing.
    ///
    /// Read the result with [`ExportCursor::pages`] unless the reader is
    /// sure to keep reading: the export holds a database connection and one
    /// of the hub's [`EXPORT_SLOTS`] until it is read or dropped.
    ///
    /// # Errors
    /// [`CoreError::NotFound`] if the owner has no such space;
    /// [`CoreError::Busy`] if the owner, or the hub, already runs as many
    /// exports as it may; [`CoreError::TooLarge`] if the file would be
    /// past the hub's [`TransferLimits`], so no hub could import it;
    /// storage errors.
    pub async fn export_space(&self, owner: &OwnerCaller, space: &str) -> Result<Export> {
        let space = {
            let mut conn = self.store.acquire().await?;
            identity::space_by_name(&mut conn, owner.owner.id, space).await?
        };
        let slot = self.exports.take(owner.owner.id)?;

        let mut snapshot = self.store.begin().await?;
        ax_store::sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            .execute(&mut *snapshot)
            .await?;
        let keys = identity::hub_keys(&mut snapshot).await?;
        let header = ExportHeader {
            format: EXPORT_FORMAT.to_owned(),
            version: EXPORT_VERSION,
            hub_id: self.identity.to_string(),
            space: space.name.clone(),
            exported_at: Timestamp::now().to_string(),
            keys: keys.iter().map(published_key).collect(),
        };
        let header_len = export_line(&header)?.len();
        let mut revisions = ExportCursor {
            tx: Some(snapshot),
            space: space.id,
            origin: self.identity.to_string(),
            after: 0,
            _slot: slot,
        };
        revisions.check_fits(header_len, self.transfer).await?;

        let mut tx = self.store.begin().await?;
        audit::append(
            &mut tx,
            NewEntry {
                actor_kind: ActorKind::Owner,
                actor_id: &owner.owner.id.to_string(),
                action: events::audit::SPACE_EXPORTED,
                target: Some(&space.id.to_string()),
                detail: &json!({ "name": space.name }),
            },
        )
        .await?;
        tx.commit().await?;
        Ok(Export { header, revisions })
    }

    /// Import an export file into one of the owner's spaces (by default the
    /// space the header names). Each revision is verified, validated, and
    /// re-scanned; flagged ones are held for review. Re-importing a file
    /// changes nothing.
    ///
    /// # Errors
    /// [`CoreError::TooLarge`] for a file past the size, line, or revision
    /// limits; [`CoreError::BadRequest`] for a missing or untrustworthy
    /// header; [`CoreError::NotFound`] if the owner has no such space.
    /// [`CoreError::Busy`] if the owner, or the hub, already runs as many
    /// imports as it may. Refusals of single revisions are listed in the
    /// summary instead.
    pub async fn import_file(
        &self,
        owner: &OwnerCaller,
        space: Option<&str>,
        file: &[u8],
    ) -> Result<ImportSummary> {
        let slot = self.import_slot(owner)?;
        self.import_file_in(&slot, owner, space, file).await
    }

    /// Take one of the hub's [`IMPORT_SLOTS`] for `owner`, before reading
    /// the file, so that files waiting to be imported can't pile up in
    /// memory. Pass it to [`Hub::import_file_in`].
    ///
    /// # Errors
    /// [`CoreError::Busy`] if the owner, or the hub, already runs as many
    /// imports as it may.
    pub fn import_slot(&self, owner: &OwnerCaller) -> Result<Slot> {
        self.imports.take(owner.owner.id)
    }

    /// [`Hub::import_file`] in a slot already taken with
    /// [`Hub::import_slot`].
    ///
    /// # Errors
    /// As [`Hub::import_file`], except [`CoreError::Busy`].
    pub async fn import_file_in(
        &self,
        _slot: &Slot,
        owner: &OwnerCaller,
        space: Option<&str>,
        file: &[u8],
    ) -> Result<ImportSummary> {
        let lines = lines(file, self.transfer)?;
        let Some(((_, header), body)) = lines.split_first() else {
            return Err(CoreError::BadRequest("the file is empty".into()));
        };
        let header: ExportHeader = serde_json::from_slice(header)
            .map_err(|e| CoreError::BadRequest(format!("line 1 is not an export header: {e}")))?;
        let mut keys = TrustedKeys::from_header(&header)?;
        if keys.origin == self.identity {
            // This hub's own export: trust its key table, not the file.
            keys = TrustedKeys::local(self.identity.clone(), self.hub_keys().await?);
        } else if let Some(pinned) = self.pinned_keys(owner.owner.id, &keys.origin).await? {
            // A peer the owner pinned: its pinned keys, rotated ones
            // included, and not the file's.
            keys = pinned;
        }
        let name = space.unwrap_or(&header.space);
        let target = {
            let mut conn = self.store.acquire().await?;
            identity::space_by_name(&mut conn, owner.owner.id, name)
                .await
                .map_err(|e| match e {
                    StoreError::NotFound(_) => CoreError::NotFound(format!(
                        "space {name}: create it first, or import into another space"
                    )),
                    e => e.into(),
                })?
        };
        let mut tally = Tally::new(&keys.origin, &target.name);
        let mut incoming = Vec::with_capacity(body.len());
        for &(line, text) in body {
            let raw: Value = match serde_json::from_slice(text) {
                Ok(raw) => raw,
                Err(e) => {
                    tally.reject(
                        line,
                        None,
                        None,
                        Refusal::new("malformed", format!("not JSON: {e}")),
                    );
                    continue;
                }
            };
            match verify_revision(&raw, &keys) {
                Ok(envelope) => incoming.push(Incoming {
                    line,
                    raw,
                    envelope,
                }),
                Err(why) => {
                    let (id, rev) = named(&raw);
                    tally.reject(line, id, rev, why);
                }
            }
        }
        self.import_into(owner, &target, incoming, &mut tally)
            .await?;

        let s = &tally.summary;
        let mut tx = self.store.begin().await?;
        outbox::enqueue(
            &mut tx,
            NewEvent {
                event_type: events::IMPORT_COMPLETED,
                owner_id: owner.owner.id,
                record_id: None,
                payload: &json!({
                    "origin": s.hub_id,
                    "space": target.id,
                    "space_name": target.name,
                    "imported": s.imported,
                    "held": s.held,
                    "skipped": s.skipped,
                    "rejected": s.rejected,
                }),
            },
        )
        .await?;
        audit::append(
            &mut tx,
            NewEntry {
                actor_kind: ActorKind::Owner,
                actor_id: &owner.owner.id.to_string(),
                action: events::audit::IMPORT_COMPLETED,
                target: Some(&target.id.to_string()),
                detail: &json!({
                    "origin": s.hub_id,
                    "space": target.name,
                    "file": ContentHash::of_bytes(file).to_string(),
                    "bytes": file.len(),
                    "imported": s.imported,
                    "held": s.held,
                    "skipped": s.skipped,
                    "rejected": s.rejected,
                }),
            },
        )
        .await?;
        tx.commit().await?;
        Ok(tally.summary)
    }

    /// Store revisions that already passed [`verify_revision`] against one
    /// origin's keys, into one of the owner's spaces. Each record commits on
    /// its own, so a long import doesn't hold up other writers; a failed
    /// import can simply be repeated.
    ///
    /// # Errors
    /// Storage errors. Refusals of single revisions are in the summary.
    pub async fn import_revisions(
        &self,
        owner: &OwnerCaller,
        space: &Space,
        origin: &HubId,
        incoming: Vec<Incoming>,
    ) -> Result<ImportSummary> {
        let mut tally = Tally::new(origin, &space.name);
        self.import_into(owner, space, incoming, &mut tally).await?;
        Ok(tally.summary)
    }

    async fn import_into(
        &self,
        owner: &OwnerCaller,
        space: &Space,
        incoming: Vec<Incoming>,
        tally: &mut Tally,
    ) -> Result<()> {
        if !owner.spaces.contains(&space.id) {
            return Err(CoreError::NotFound(format!("space {}", space.name)));
        }
        let reach = Reach {
            target: space.id,
            own: owner.spaces.clone(),
            readable: {
                let mut conn = self.store.acquire().await?;
                identity::readable_spaces(&mut conn, owner.owner.id).await?
            },
        };
        let mut indexed = false;
        for g in group(incoming, tally) {
            indexed |= self.import_record(owner, space, &reach, g, tally).await?;
        }
        if indexed {
            self.signal_indexer();
        }
        Ok(())
    }

    /// Import one record's revisions in one transaction. Returns whether
    /// anything was published (so search needs indexing).
    async fn import_record(
        &self,
        owner: &OwnerCaller,
        space: &Space,
        reach: &Reach,
        g: Group,
        tally: &mut Tally,
    ) -> Result<bool> {
        let mut tx = self.store.begin().await?;
        // Imports of the same record ID take turns, whether or not it
        // exists yet, so a deletion and a first revision can't both land.
        records::lock_id(&mut tx, &g.id).await?;
        let existing = match records::get_for_update(&mut tx, &g.id).await {
            Ok(row) => Some(row),
            Err(StoreError::NotFound(_)) => None,
            Err(e) => return Err(e.into()),
        };
        let outside = |space: Uuid| !owner.spaces.contains(&space);
        if existing.as_ref().is_some_and(|row| outside(row.space_id)) {
            refuse_all(&g, tally, &outside_refusal());
            return Ok(false);
        }
        if existing.is_none() {
            if let Some(gone) = records::deletion(&mut tx, &g.id).await? {
                if outside(gone.space_id) {
                    refuse_all(&g, tally, &outside_refusal());
                } else {
                    refuse_deleted(&g, &gone, tally);
                }
                return Ok(false);
            }
            if g.revs.first().is_some_and(|inc| {
                inc.envelope.unsigned.kind == KindName::tombstone() && inc.envelope.unsigned.rev > 1
            }) {
                self.import_deletion(&mut tx, owner, space, &g, tally)
                    .await?;
                tx.commit().await?;
                return Ok(false);
            }
        }
        let was = existing.as_ref().map(|r| r.status);
        let Some((stored, head)) = self
            .apply_revisions(&mut tx, space, reach, existing, &g, tally)
            .await?
        else {
            return Ok(false);
        };
        let published = self
            .finish_record(&mut tx, owner, was, &stored, head, tally)
            .await?;
        tx.commit().await?;
        Ok(published)
    }

    /// Import the tombstone of a record this hub never had: keep its
    /// identity, so no older copy of the record can bring it back later.
    async fn import_deletion(
        &self,
        conn: &mut PgConnection,
        owner: &OwnerCaller,
        space: &Space,
        g: &Group,
        tally: &mut Tally,
    ) -> Result<()> {
        let Some((tombstone, later)) = g.revs.split_first() else {
            return Ok(());
        };
        let rev = tombstone.envelope.unsigned.rev;
        if let Err(why) = self.scan_signed(tombstone) {
            tally.reject_incoming(tombstone, why);
            for inc in later {
                let why = format!("follows revision {rev}, which was refused");
                tally.reject_incoming(inc, Refusal::new("out_of_order", why));
            }
            return Ok(());
        }
        records::record_deletion(&mut *conn, &tombstone.envelope, space.id).await?;
        tally.summary.imported += 1;
        for inc in later {
            tally.reject_incoming(inc, Refusal::new("deleted", "the record was deleted"));
        }
        audit::append(
            conn,
            NewEntry {
                actor_kind: ActorKind::Owner,
                actor_id: &owner.owner.id.to_string(),
                action: events::audit::RECORD_IMPORTED,
                target: Some(&g.id.to_string()),
                detail: &json!({
                    "origin": tombstone.envelope.unsigned.origin,
                    "kind": KindName::tombstone(),
                    "revs": [rev],
                    "status": RecordStatus::Deleted,
                    "space": space.id,
                    "rules": [],
                    "never_had": true,
                }),
            },
        )
        .await?;
        Ok(())
    }

    /// Store the revisions a record doesn't have yet, in order, skipping
    /// the ones it has. After a refusal, the record's later revisions are
    /// refused too. Returns the stored revision numbers and the new head,
    /// if anything was stored.
    async fn apply_revisions(
        &self,
        conn: &mut PgConnection,
        space: &Space,
        reach: &Reach,
        existing: Option<RecordRow>,
        g: &Group,
        tally: &mut Tally,
    ) -> Result<Option<(Vec<u32>, Stored)>> {
        let local: Vec<StoredRevision> = if existing.is_some() {
            records::history(&mut *conn, &g.id).await?
        } else {
            Vec::new()
        };
        let mut row = existing;
        let mut broken: Option<u32> = None;
        let mut stored = Vec::new();
        let mut head: Option<Stored> = None;
        for inc in &g.revs {
            let rev = inc.envelope.unsigned.rev;
            if let Some(at) = broken {
                let why = format!("follows revision {at}, which was refused");
                tally.reject_incoming(inc, Refusal::new("out_of_order", why));
                continue;
            }
            if let Some(have) = local.iter().find(|l| l.rev == rev) {
                if have.content_hash == inc.envelope.content_hash {
                    tally.summary.skipped += 1;
                } else {
                    let why = format!(
                        "this hub has a different revision {rev} ({}); it is kept",
                        have.content_hash
                    );
                    tally.reject_incoming(inc, Refusal::new("conflict", why));
                    broken = Some(rev);
                }
                continue;
            }
            match self
                .store_revision(&mut *conn, space, reach, row.as_ref(), inc)
                .await?
            {
                Ok(Some(s)) => {
                    stored.push(rev);
                    row = Some(s.row.clone());
                    head = Some(s);
                }
                // A tombstone of a record this hub never had.
                Ok(None) => tally.summary.skipped += 1,
                Err(why) => {
                    tally.reject_incoming(inc, why);
                    broken = Some(rev);
                }
            }
        }
        Ok(head.map(|h| (stored, h)))
    }

    /// Make a record's new head take effect: publish it (events, search),
    /// or hold it for review; then audit the import of its revisions.
    async fn finish_record(
        &self,
        conn: &mut PgConnection,
        owner: &OwnerCaller,
        was: Option<RecordStatus>,
        stored: &[u32],
        head: Stored,
        tally: &mut Tally,
    ) -> Result<bool> {
        let Stored { row, prepared } = head;
        let id = row.id.to_string();
        let rules: Vec<&str> = prepared.findings.iter().map(|f| f.rule.as_str()).collect();
        let published = row.status == RecordStatus::Published;
        match row.status {
            RecordStatus::Published if was == Some(RecordStatus::Published) => {
                // Already visible: refresh its search documents.
                self.index_record(&mut *conn, &row, &prepared.body).await?;
            }
            RecordStatus::Published => {
                // Imported records have no local author, so there is no
                // verify run to credit.
                self.on_published(&mut *conn, &row, &prepared.body, false)
                    .await?;
            }
            RecordStatus::Quarantined => {
                quarantine::hold(&mut *conn, &row.id, row.head_rev).await?;
                let payload = json!({
                    "id": id,
                    "rev": row.head_rev,
                    "kind": row.kind,
                    "space": row.space_id,
                    "rules": rules,
                });
                outbox::enqueue(
                    &mut *conn,
                    NewEvent {
                        event_type: events::POST_QUARANTINED,
                        owner_id: owner.owner.id,
                        record_id: Some(&id),
                        payload: &payload,
                    },
                )
                .await?;
                tally.summary.held_records.push(row.id.clone());
            }
            RecordStatus::Deleted | RecordStatus::Rejected => {}
        }
        if row.status == RecordStatus::Quarantined {
            tally.summary.held += stored.len();
        } else {
            tally.summary.imported += stored.len();
        }
        audit::append(
            conn,
            NewEntry {
                actor_kind: ActorKind::Owner,
                actor_id: &owner.owner.id.to_string(),
                action: events::audit::RECORD_IMPORTED,
                target: Some(&id),
                detail: &json!({
                    "origin": row.origin,
                    "kind": row.kind,
                    "revs": stored,
                    "status": row.status,
                    "space": row.space_id,
                    "rules": rules,
                }),
            },
        )
        .await?;
        Ok(published)
    }

    /// Check and store one new revision. `Ok(None)` means there was nothing
    /// to store (a tombstone of a record this hub never had).
    async fn store_revision(
        &self,
        conn: &mut PgConnection,
        space: &Space,
        reach: &Reach,
        row: Option<&RecordRow>,
        inc: &Incoming,
    ) -> Result<std::result::Result<Option<Stored>, Refusal>> {
        match check_chain(&mut *conn, row, inc).await? {
            Ok(true) => {}
            Ok(false) => return Ok(Ok(None)),
            Err(why) => return Ok(Err(why)),
        }
        let mut prepared = match self.scan_signed(inc) {
            Ok(p) => p,
            Err(why) => return Ok(Err(why)),
        };
        if prepared.status != RecordStatus::Deleted {
            match self
                .held_by_parent(&mut *conn, reach, row, &prepared, inc)
                .await?
            {
                Ok(true) => prepared.status = RecordStatus::Quarantined,
                Ok(false) => {}
                Err(why) => return Ok(Err(why)),
            }
        }
        let findings = serde_json::to_value(&prepared.findings)
            .map_err(|e| CoreError::Internal(e.to_string()))?;
        let stored = match row {
            None => {
                records::insert(
                    &mut *conn,
                    records::NewRecord {
                        envelope: &inc.envelope,
                        raw: &inc.raw,
                        space_id: space.id,
                        author_agent_id: None,
                        status: prepared.status,
                        risk_flags: &prepared.risk_flags,
                        findings: &findings,
                        source: self.vouched_source(&inc.envelope),
                    },
                )
                .await?
            }
            Some(_) => {
                records::append(
                    &mut *conn,
                    &inc.envelope,
                    &inc.raw,
                    &findings,
                    prepared.status,
                    &prepared.risk_flags,
                )
                .await?
            }
        };
        records::replace_signature_keys(&mut *conn, &stored.id, &prepared.sig_keys).await?;
        Ok(Ok(Some(Stored {
            row: stored,
            prepared,
        })))
    }

    /// Validate a signed body against its exact kind version and scan it
    /// with this hub's scanner. The body stays as signed; anything the
    /// scanner would rewrite holds it, like anything it quarantines.
    fn scan_signed(&self, inc: &Incoming) -> std::result::Result<Prepared, Refusal> {
        let u = &inc.envelope.unsigned;
        let Some(spec) = self.registry.get(&u.kind, u.kind_version) else {
            return Err(Refusal::new(
                "unknown_kind",
                format!("this hub does not know kind {} v{}", u.kind, u.kind_version),
            ));
        };
        if let Err(issues) = spec.validate(&u.body) {
            let at: Vec<&str> = issues.iter().map(|i| i.pointer.as_str()).collect();
            return Err(Refusal::new(
                "invalid_body",
                format!("the body fails its schema at {}", at.join(", ")),
            ));
        }
        self.check_metadata(u)?;
        let config = spec.config();
        let tombstone = u.kind == KindName::tombstone();
        // Never trust the exporter's scan.
        let report = self.scanner.scan(&u.body, &config.command_fields);
        let rewrites = report.body != u.body || report.findings.iter().any(|f| f.unrewritable);
        let status = if tombstone {
            RecordStatus::Deleted
        } else if report.verdict() == Verdict::Quarantine || rewrites {
            RecordStatus::Quarantined
        } else {
            RecordStatus::Published
        };
        let sig_keys = if config.searchable && !tombstone {
            crate::pipeline::sig_rows(&report.body, &config.signature_fields)
        } else {
            Vec::new()
        };
        let risk_flags = report.risk_flags().into_iter().map(str::to_owned).collect();
        Ok(Prepared {
            kind: u.kind.clone(),
            kind_version: u.kind_version,
            body: u.body.clone(),
            findings: report.findings,
            status,
            risk_flags,
            sig_keys,
            parent_rule: config.parent.clone(),
        })
    }

    /// Check the envelope fields agents are shown besides the body, which
    /// records made here never set freely: a source URL must be a plain
    /// `https` URL with nothing the scanner flags (a URL can't be held and
    /// redacted, since the origin signed it), and a license an SPDX
    /// expression.
    fn check_metadata(&self, u: &UnsignedEnvelope) -> std::result::Result<(), Refusal> {
        if let Some(url) = u.source_url.as_deref() {
            let authority = url
                .strip_prefix("https://")
                .map(|rest| rest.split(['/', '?', '#']).next().unwrap_or_default());
            if url.len() > MAX_SOURCE_URL
                || !url.bytes().all(|b| b.is_ascii_graphic())
                || authority.is_none_or(|a| a.is_empty() || a.contains('@'))
            {
                return Err(Refusal::new(
                    "invalid_body",
                    format!(
                        "source_url must be an https URL of at most {MAX_SOURCE_URL} \
                         printable ASCII characters, without credentials"
                    ),
                ));
            }
            let report = self.scanner.scan_text(url, false);
            if !report.findings.is_empty() {
                let rules: Vec<&str> = report.findings.iter().map(|f| f.rule.as_str()).collect();
                return Err(Refusal::new(
                    "invalid_body",
                    format!("source_url carries {}", rules.join(", ")),
                ));
            }
        }
        let license = u.license.as_str();
        if license.is_empty()
            || license.len() > MAX_LICENSE
            || !license
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || ".-+:() ".contains(c))
        {
            return Err(Refusal::new(
                "invalid_body",
                "license must be an SPDX license expression",
            ));
        }
        Ok(())
    }

    /// The provenance this hub vouches for in an imported record: a
    /// sandbox drill counts only if this hub ran it, so another hub's
    /// `drill` claim is kept in the signed envelope but shown, and ranked,
    /// as an ordinary record.
    fn vouched_source(&self, envelope: &Envelope) -> Source {
        let u = &envelope.unsigned;
        if u.source == Source::Drill && u.origin != self.identity {
            Source::Live
        } else {
            u.source
        }
    }

    /// Check a new record's parent (it must be here, readable by the owner,
    /// of the right kind, and for an answer in the space imported into),
    /// and say whether the revision must wait for
    /// review because of it: a child of a held or rejected parent waits,
    /// and so does a new revision of a record that is held or that the
    /// owner rejected (so every later revision waits too, in this import
    /// or the next, until the owner decides).
    async fn held_by_parent(
        &self,
        conn: &mut PgConnection,
        reach: &Reach,
        row: Option<&RecordRow>,
        prepared: &Prepared,
        inc: &Incoming,
    ) -> Result<std::result::Result<bool, Refusal>> {
        let parent = inc.envelope.unsigned.parent.as_ref();
        let parent_status = if let Some(r) = row {
            match &r.parent_id {
                Some(p) => Some(records::get(&mut *conn, p).await?.status),
                None => None,
            }
        } else {
            // Readability first: a parent the owner can't read is
            // "missing", whatever its kind or status, so an import can't
            // probe other owners' spaces.
            if let Some(p) = parent {
                let at = match records::get(&mut *conn, p).await {
                    Ok(r) if reach.readable.contains(&r.space_id) => r.space_id,
                    Ok(_) | Err(StoreError::NotFound(_)) => {
                        return Ok(Err(parent_missing(Some(p))));
                    }
                    Err(e) => return Err(e.into()),
                };
                // A thread's child (an answer) lives in its parent's space,
                // which must be the owner's, as when it is posted here
                // (`Hub::answer`); otherwise an import could attach
                // answers to other owners' public questions. An outcome
                // may name any answer the owner can read, as
                // `Hub::report_outcome` allows.
                if matches!(prepared.parent_rule, ParentRule::Envelope { .. }) && at != reach.target
                {
                    return Ok(Err(if reach.own.contains(&at) {
                        Refusal::new(
                            "invalid_body",
                            format!(
                                "parent {p} is in another of your spaces; a {} lives in its \
                                 parent's space, so import it into that space",
                                prepared.kind
                            ),
                        )
                    } else {
                        parent_missing(Some(p))
                    }));
                }
            }
            match self.check_parent(&mut *conn, prepared, parent, true).await {
                Ok(s) => s,
                Err(CoreError::NotFound(_)) => return Ok(Err(parent_missing(parent))),
                Err(CoreError::BadRequest(m)) => return Ok(Err(Refusal::new("invalid_body", m))),
                Err(e) => return Err(e),
            }
        };
        Ok(Ok(matches!(
            parent_status,
            Some(RecordStatus::Quarantined | RecordStatus::Rejected)
        ) || row.is_some_and(|r| {
            // The owner hasn't accepted the record as it stands: a new
            // revision on top of a held or rejected one waits for review
            // too, or it would publish the chain under it unreviewed.
            matches!(r.status, RecordStatus::Quarantined | RecordStatus::Rejected)
        })))
    }
}

/// Check that a revision continues its record's chain here. `Ok(true)`:
/// store it; `Ok(false)`: nothing to store (a tombstone of a record this
/// hub never had).
async fn check_chain(
    conn: &mut PgConnection,
    row: Option<&RecordRow>,
    inc: &Incoming,
) -> Result<std::result::Result<bool, Refusal>> {
    let u = &inc.envelope.unsigned;
    let tombstone = u.kind == KindName::tombstone();
    let Some(r) = row else {
        return Ok(match (u.rev, tombstone) {
            (1, false) => Ok(true),
            (1, true) => Err(Refusal::new(
                "invalid_body",
                "a record can't start with a tombstone",
            )),
            (_, true) => Ok(false),
            (_, false) => Err(Refusal::new(
                "out_of_order",
                "revision 1 of this record is missing",
            )),
        });
    };
    if r.status == RecordStatus::Deleted {
        return Ok(Err(Refusal::new("deleted", "the record was deleted")));
    }
    if u.rev != r.head_rev + 1 {
        return Ok(Err(Refusal::new(
            "out_of_order",
            format!("revision {} of this record is missing", r.head_rev + 1),
        )));
    }
    let head = records::head(conn, &r.id).await?;
    if u.prev_hash.as_ref() != Some(&head.content_hash) {
        return Ok(Err(Refusal::new(
            "out_of_order",
            format!("prev_hash does not name revision {}", r.head_rev),
        )));
    }
    if !tombstone && u.kind.as_str() != r.kind {
        return Ok(Err(Refusal::new(
            "invalid_body",
            format!("a {} revision of a {} record", u.kind, r.kind),
        )));
    }
    if u.parent != r.parent_id {
        return Ok(Err(Refusal::new(
            "invalid_body",
            "the revision names a different parent than the record",
        )));
    }
    Ok(Ok(true))
}

fn outside_refusal() -> Refusal {
    Refusal::new(
        "forbidden",
        "this record is already on this hub, outside your spaces",
    )
}

fn refuse_all(g: &Group, tally: &mut Tally, why: &Refusal) {
    for inc in &g.revs {
        tally.reject_incoming(inc, why.clone());
    }
}

/// Revisions of a record whose deletion this hub recorded before it had
/// the record: the tombstone again is skipped, anything else refused.
fn refuse_deleted(g: &Group, gone: &records::Deletion, tally: &mut Tally) {
    for inc in &g.revs {
        if inc.envelope.content_hash == gone.content_hash {
            tally.summary.skipped += 1;
        } else {
            let why = format!(
                "the record was deleted (revision {}); it can't come back",
                gone.rev
            );
            tally.reject_incoming(inc, Refusal::new("deleted", why));
        }
    }
}

fn parent_missing(parent: Option<&RecordId>) -> Refusal {
    Refusal::new(
        "parent_missing",
        match parent {
            Some(p) => {
                format!("parent {p} is not in your spaces on this hub; import its space first")
            }
            None => "the record's parent is missing".to_owned(),
        },
    )
}

#[cfg(test)]
mod tests {
    use ax_crypto::SigningKey;

    use super::*;

    #[test]
    fn a_reader_at_the_minimum_rate_is_never_cut_off_by_large_pages() {
        let limits = ExportLimits::default();
        let chunk = chunk_size(limits);
        assert_eq!(chunk, EXPORT_CHUNK);
        // Pages of 10 MiB (revisions of 20 KiB) and of a whole 64 MiB file,
        // read at the minimum rate and a little above it: each chunk waits
        // its transfer time, and none runs out of budget. Handed over
        // whole, a 10 MiB page at 150 KiB/s would wait about 68 s, past
        // the one-minute stall limit.
        for page in [10 << 20, 64 << 20] {
            for rate in [limits.min_rate, 150 * 1024] {
                let (mut sent, mut waited) = (0u64, Duration::ZERO);
                for _ in 0..2 {
                    for len in vec![0u8; page].chunks(chunk).map(<[u8]>::len) {
                        let len = u64::try_from(len).unwrap();
                        let budget = wait_budget(limits, sent, waited).unwrap();
                        let took = Duration::from_millis(len * 1000 / rate);
                        assert!(took < budget, "{page} {rate} {took:?} {budget:?}");
                        sent += len;
                        waited += took;
                    }
                }
            }
        }
        // Tighter limits get smaller chunks: half a stall at the minimum
        // rate.
        let tight = ExportLimits {
            stall: Duration::from_millis(200),
            min_rate: 4096,
            ..limits
        };
        assert_eq!(chunk_size(tight), 409);
        let none = ExportLimits {
            min_rate: 0,
            ..limits
        };
        assert_eq!(chunk_size(none), EXPORT_CHUNK);
    }

    #[test]
    fn a_reader_that_takes_each_page_just_inside_the_stall_limit_is_cut_off() {
        let limits = ExportLimits::default();
        // About 100 pages of 500 small revisions (the finding's 50 000),
        // each taken 59 s after it was offered.
        let page = 500 * 600;
        let (mut sent, mut waited, mut pages) = (0u64, Duration::ZERO, 0);
        while let Some(budget) = wait_budget(limits, sent, waited) {
            let took = Duration::from_secs(59);
            if took >= budget {
                break;
            }
            waited += took;
            sent += page;
            pages += 1;
        }
        // Cut off after a few pages, long before the 15-minute limit.
        assert!(pages < 5, "{pages}");
        assert!(waited < Duration::from_mins(5), "{waited:?}");

        // A reader at the minimum rate keeps going, however long the file.
        let (mut sent, mut waited) = (0u64, Duration::ZERO);
        for _ in 0..1000 {
            let budget = wait_budget(limits, sent, waited).unwrap();
            assert_eq!(budget, limits.stall);
            sent += 128 * 1024;
            waited += Duration::from_secs(1);
        }

        // Every page still waits at most `stall`, and a reader that has
        // used up its time gets none.
        assert_eq!(
            wait_budget(limits, u64::MAX, Duration::ZERO),
            Some(limits.stall)
        );
        assert_eq!(wait_budget(limits, 0, limits.stall), None);
        let none = ExportLimits {
            min_rate: 0,
            ..limits
        };
        assert_eq!(
            wait_budget(none, 0, Duration::from_hours(1)),
            Some(limits.stall)
        );
    }

    fn header_for(keys: &[&SigningKey], hub: &HubId) -> ExportHeader {
        ExportHeader {
            format: EXPORT_FORMAT.into(),
            version: EXPORT_VERSION,
            hub_id: hub.to_string(),
            space: "default".into(),
            exported_at: Timestamp::now().to_string(),
            keys: keys
                .iter()
                .map(|k| PublishedKey {
                    key_id: k.key_id().to_string(),
                    alg: "ed25519".into(),
                    public_key: k.public_key().to_string(),
                    valid_from: "2026-01-01T00:00:00.000Z".into(),
                    valid_to: None,
                    revoked: false,
                    revoked_at: None,
                })
                .collect(),
        }
    }

    #[test]
    fn the_hub_id_must_be_a_listed_key_and_only_that_key_is_trusted() {
        let identity = SigningKey::generate().unwrap();
        let other = SigningKey::generate().unwrap();
        let hub = identity.public_key().hub_id();
        let keys = TrustedKeys::from_header(&header_for(&[&other, &identity], &hub)).unwrap();
        let at: Timestamp = "2026-06-01T00:00:00Z".parse().unwrap();
        assert!(keys.key_for(&identity.key_id(), at).is_some());
        assert!(keys.key_for(&other.key_id(), at).is_none());
        assert_eq!(keys.untrusted, vec![other.key_id()]);
        // Before the key's validity: not trusted.
        let early: Timestamp = "2025-06-01T00:00:00Z".parse().unwrap();
        assert!(keys.key_for(&identity.key_id(), early).is_none());

        let err = TrustedKeys::from_header(&header_for(&[&other], &hub)).unwrap_err();
        assert!(err.to_string().contains("fingerprint"), "{err}");

        let mut lying = header_for(&[&identity], &hub);
        lying.keys[0].key_id = other.key_id().to_string();
        assert!(TrustedKeys::from_header(&lying).is_err());

        let mut revoked = header_for(&[&identity], &hub);
        revoked.keys[0].revoked = true;
        let keys = TrustedKeys::from_header(&revoked).unwrap();
        assert!(keys.key_for(&identity.key_id(), at).is_none());

        let mut newer = header_for(&[&identity], &hub);
        newer.version = 2;
        assert!(TrustedKeys::from_header(&newer).is_err());
    }

    #[test]
    fn size_limits_refuse_the_whole_file() {
        let limits = TransferLimits::default();
        let long = vec![b'x'; MAX_IMPORT_LINE + 1];
        assert!(matches!(lines(&long, limits), Err(CoreError::TooLarge(_))));
        let many = "{}\n".repeat(MAX_IMPORT_REVISIONS + 2);
        assert!(matches!(
            lines(many.as_bytes(), limits),
            Err(CoreError::TooLarge(_))
        ));
        let ok = "{}\r\n\n  \n{}\n".to_owned();
        let got = lines(ok.as_bytes(), limits).unwrap();
        assert_eq!(got.iter().map(|(n, _)| *n).collect::<Vec<_>>(), vec![1, 4]);
        assert_eq!(got[0].1, b"{}");
    }
}
