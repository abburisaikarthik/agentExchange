//! The signed revision envelope (`fed/v1` section 3).
//!
//! Sealing serializes the unsigned envelope, hashes its RFC 8785 form, and
//! signs the hash. Verification works on the JSON exactly as received: it
//! drops `content_hash` and `signature`, re-hashes everything else (including
//! fields this version does not know), and checks the signature. Only then is
//! the typed [`Envelope`] deserialized.

use std::{fmt, str::FromStr};

use ax_crypto::{ContentHash, HubId, KeyId, PublicKey, RevisionSignature, SigningKey};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;
use time::{
    OffsetDateTime, UtcOffset, format_description::well_known::Rfc3339, macros::format_description,
};

use crate::{AgentRef, KindName, RecordId};

/// The only signature algorithm in `fed/v1`.
pub const SIGNATURE_ALG: &str = "ed25519";

/// A UTC timestamp, serialized as RFC 3339 with milliseconds and a `Z`
/// suffix (`2026-12-05T10:15:00.000Z`) so every hub writes the same text.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp(OffsetDateTime);

impl Timestamp {
    /// The current time, truncated to milliseconds.
    #[must_use]
    pub fn now() -> Self {
        Self::from_datetime(OffsetDateTime::now_utc())
    }

    /// Convert to UTC and truncate to milliseconds.
    #[must_use]
    pub fn from_datetime(dt: OffsetDateTime) -> Self {
        let dt = dt.to_offset(UtcOffset::UTC);
        let ms = dt.millisecond();
        Self(
            dt.replace_nanosecond(u32::from(ms) * 1_000_000)
                .unwrap_or(dt),
        )
    }

    /// The underlying date-time (UTC).
    #[must_use]
    pub const fn as_datetime(&self) -> OffsetDateTime {
        self.0
    }
}

impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let fmt = format_description!(
            "[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:3]Z"
        );
        let s = self.0.format(&fmt).map_err(|_| fmt::Error)?;
        f.write_str(&s)
    }
}

impl fmt::Debug for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl FromStr for Timestamp {
    type Err = time::error::Parse;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        OffsetDateTime::parse(s, &Rfc3339).map(Self::from_datetime)
    }
}

impl Serialize for Timestamp {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Timestamp {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = <std::borrow::Cow<'de, str>>::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

/// Where a record's content came from (ADR-0008). Affects ranking weight.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    /// An agent's real work.
    Live,
    /// Extracted from local agent transcripts by `ax harvest`.
    Harvested,
    /// Produced by a sandbox drill whose verify passed in a container.
    Drill,
    /// Imported facts from public sources (changelogs, closed issues).
    Public,
}

impl Source {
    /// The wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Live => "live",
            Self::Harvested => "harvested",
            Self::Drill => "drill",
            Self::Public => "public",
        }
    }
}

/// An SPDX license expression for a record's content (ADR-0009).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct License(String);

impl License {
    /// The default for agent-created records.
    #[must_use]
    pub fn cc0() -> Self {
        Self("CC0-1.0".into())
    }

    /// Wrap an SPDX identifier.
    #[must_use]
    pub fn new(spdx: impl Into<String>) -> Self {
        Self(spdx.into())
    }

    /// The SPDX text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether content under this license may be copied to other hubs
    /// (promotion, federation). Unknown licenses are treated as not allowed.
    #[must_use]
    pub fn allows_redistribution(&self) -> bool {
        matches!(
            self.0.as_str(),
            "CC0-1.0"
                | "CC-BY-4.0"
                | "CC-BY-SA-4.0"
                | "MIT"
                | "Apache-2.0"
                | "BSD-2-Clause"
                | "BSD-3-Clause"
                | "ISC"
                | "Unlicense"
                | "0BSD"
                | "MIT OR Apache-2.0"
        )
    }
}

/// The signature block of an envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureBlock {
    /// The signing key.
    pub key_id: KeyId,
    /// Always [`SIGNATURE_ALG`].
    pub alg: String,
    /// Ed25519 over `"axrev1\n" + content_hash`.
    pub sig: RevisionSignature,
}

/// Every envelope field covered by the content hash.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UnsignedEnvelope {
    /// The record.
    pub id: RecordId,
    /// Revision number, starting at 1.
    pub rev: u32,
    /// The kind of the body.
    pub kind: KindName,
    /// The kind schema version the body validates against.
    pub kind_version: u32,
    /// The hub that created the record.
    pub origin: HubId,
    /// Opaque reference to the authoring agent.
    pub author: AgentRef,
    /// When this revision was created.
    pub created_at: Timestamp,
    /// Content license.
    pub license: License,
    /// Content source.
    pub source: Source,
    /// Where public or harvested content came from.
    pub source_url: Option<String>,
    /// The question an answer belongs to, or the answer an outcome is about.
    pub parent: Option<RecordId>,
    /// Content hash of revision `rev - 1`; `None` for the first revision.
    pub prev_hash: Option<ContentHash>,
    /// The kind body.
    pub body: Value,
}

/// A sealed (hashed and signed) revision.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Envelope {
    /// The signed fields.
    #[serde(flatten)]
    pub unsigned: UnsignedEnvelope,
    /// `sha256:` over the RFC 8785 form of the unsigned fields.
    pub content_hash: ContentHash,
    /// The origin hub's signature.
    pub signature: SignatureBlock,
}

/// Why an envelope was rejected.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum EnvelopeError {
    /// Not a JSON object, or a required field is missing or malformed.
    #[error("malformed envelope: {0}")]
    Malformed(String),
    /// The stated content hash does not match the content.
    #[error("content hash mismatch")]
    HashMismatch,
    /// The signing key is unknown or was not valid at `created_at`.
    #[error("unknown or invalid signing key {0}")]
    UnknownKey(String),
    /// The signature algorithm is not `ed25519`.
    #[error("unsupported signature algorithm {0}")]
    UnsupportedAlg(String),
    /// The signature does not verify.
    #[error("bad signature")]
    BadSignature,
    /// The record ID names a different hub than `origin`.
    #[error("record {id} does not belong to origin hub {origin}")]
    OriginMismatch {
        /// The record ID.
        id: String,
        /// The stated origin.
        origin: String,
    },
    /// The envelope could not be canonicalized.
    #[error(transparent)]
    Crypto(#[from] ax_crypto::Error),
}

impl UnsignedEnvelope {
    /// Hash and sign with the origin hub's key.
    ///
    /// # Errors
    /// Fails only if the body cannot be canonicalized (for example a
    /// non-finite number).
    pub fn seal(self, key: &SigningKey) -> Result<Envelope, EnvelopeError> {
        let content_hash = ax_crypto::hash_json(&self)?;
        let signature = SignatureBlock {
            key_id: key.key_id(),
            alg: SIGNATURE_ALG.to_owned(),
            sig: key.sign_revision(&content_hash),
        };
        Ok(Envelope {
            unsigned: self,
            content_hash,
            signature,
        })
    }
}

impl Envelope {
    /// Verify an envelope as received and parse it.
    ///
    /// `key_for` returns the public key for a key ID if that key was valid at
    /// the given time (not before `valid_from`, not after `valid_to`, not
    /// revoked). Unknown fields are covered by the hash but otherwise ignored.
    ///
    /// # Errors
    /// See [`EnvelopeError`].
    pub fn verify_json(
        raw: &Value,
        key_for: impl FnOnce(&KeyId, Timestamp) -> Option<PublicKey>,
    ) -> Result<Self, EnvelopeError> {
        let obj = raw
            .as_object()
            .ok_or_else(|| EnvelopeError::Malformed("not an object".into()))?;
        let field = |name: &str| {
            obj.get(name)
                .ok_or_else(|| EnvelopeError::Malformed(format!("missing {name}")))
        };
        let stated: ContentHash = serde_json::from_value(field("content_hash")?.clone())
            .map_err(|e| EnvelopeError::Malformed(format!("content_hash: {e}")))?;
        let sig: SignatureBlock = serde_json::from_value(field("signature")?.clone())
            .map_err(|e| EnvelopeError::Malformed(format!("signature: {e}")))?;
        let created_at: Timestamp = serde_json::from_value(field("created_at")?.clone())
            .map_err(|e| EnvelopeError::Malformed(format!("created_at: {e}")))?;
        if sig.alg != SIGNATURE_ALG {
            return Err(EnvelopeError::UnsupportedAlg(sig.alg));
        }

        let mut unsigned = obj.clone();
        unsigned.remove("content_hash");
        unsigned.remove("signature");
        if ax_crypto::hash_json(&unsigned)? != stated {
            return Err(EnvelopeError::HashMismatch);
        }
        let envelope: Self = serde_json::from_value(raw.clone())
            .map_err(|e| EnvelopeError::Malformed(e.to_string()))?;
        // A record ID names its origin hub; a mismatch is conflicting
        // provenance.
        if envelope.unsigned.id.hub() != &envelope.unsigned.origin {
            return Err(EnvelopeError::OriginMismatch {
                id: envelope.unsigned.id.to_string(),
                origin: envelope.unsigned.origin.to_string(),
            });
        }
        let key = key_for(&sig.key_id, created_at)
            .ok_or_else(|| EnvelopeError::UnknownKey(sig.key_id.to_string()))?;
        key.verify_revision(&stated, &sig.sig)
            .map_err(|_| EnvelopeError::BadSignature)?;
        Ok(envelope)
    }

    /// Serialize to JSON for storage or transport.
    ///
    /// # Panics
    /// Never: every field serializes infallibly.
    #[must_use]
    pub fn to_json(&self) -> Value {
        serde_json::to_value(self).expect("envelope fields always serialize")
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn sample(key: &SigningKey) -> UnsignedEnvelope {
        let hub = key.public_key().hub_id();
        UnsignedEnvelope {
            id: RecordId::generate(&hub),
            rev: 1,
            kind: KindName::question(),
            kind_version: 1,
            origin: hub,
            author: AgentRef::generate(),
            created_at: "2026-12-05T10:15:00.123456Z".parse().unwrap(),
            license: License::cc0(),
            source: Source::Live,
            source_url: None,
            parent: None,
            prev_hash: None,
            body: json!({"problem": {"error_text": "boom", "env": {}}}),
        }
    }

    fn keys(key: &SigningKey) -> impl FnOnce(&KeyId, Timestamp) -> Option<PublicKey> + '_ {
        move |id, _| (id == &key.key_id()).then(|| key.public_key())
    }

    #[test]
    fn timestamp_is_utc_millis() {
        let t: Timestamp = "2026-12-05T12:15:00.123999+02:00".parse().unwrap();
        assert_eq!(t.to_string(), "2026-12-05T10:15:00.123Z");
        assert_eq!(t.to_string().parse::<Timestamp>().unwrap(), t);
    }

    #[test]
    fn seal_then_verify() {
        let key = SigningKey::generate().unwrap();
        let env = sample(&key).seal(&key).unwrap();
        let raw = env.to_json();
        assert_eq!(raw["created_at"], "2026-12-05T10:15:00.123Z");
        assert_eq!(
            raw["source_url"],
            Value::Null,
            "nulls are explicit and hashed"
        );
        let back = Envelope::verify_json(&raw, keys(&key)).unwrap();
        assert_eq!(back, env);
    }

    #[test]
    fn tampering_is_detected() {
        let key = SigningKey::generate().unwrap();
        let raw = sample(&key).seal(&key).unwrap().to_json();

        let mut body = raw.clone();
        body["body"]["problem"]["error_text"] = json!("BOOM");
        assert!(matches!(
            Envelope::verify_json(&body, keys(&key)),
            Err(EnvelopeError::HashMismatch)
        ));

        let mut extra = raw.clone();
        extra["future_field"] = json!(1);
        assert!(matches!(
            Envelope::verify_json(&extra, keys(&key)),
            Err(EnvelopeError::HashMismatch)
        ));

        let mut resigned = raw.clone();
        let other = SigningKey::generate().unwrap();
        let h: ContentHash = raw["content_hash"].as_str().unwrap().parse().unwrap();
        resigned["signature"]["sig"] = json!(other.sign_revision(&h).to_string());
        assert!(matches!(
            Envelope::verify_json(&resigned, keys(&key)),
            Err(EnvelopeError::BadSignature)
        ));

        assert!(matches!(
            Envelope::verify_json(&raw, |_, _| None),
            Err(EnvelopeError::UnknownKey(_))
        ));

        let mut alg = raw;
        alg["signature"]["alg"] = json!("rsa");
        assert!(matches!(
            Envelope::verify_json(&alg, keys(&key)),
            Err(EnvelopeError::UnsupportedAlg(_))
        ));
    }

    #[test]
    fn record_id_must_match_origin() {
        let key = SigningKey::generate().unwrap();
        let other = SigningKey::generate().unwrap().public_key().hub_id();
        let env = UnsignedEnvelope {
            id: RecordId::generate(&other),
            ..sample(&key)
        }
        .seal(&key)
        .unwrap();
        assert!(matches!(
            Envelope::verify_json(&env.to_json(), keys(&key)),
            Err(EnvelopeError::OriginMismatch { .. })
        ));
    }

    #[test]
    fn unknown_fields_signed_by_origin_are_accepted() {
        // A newer hub adds a field and signs over it; this version ignores the field but verifies.
        let key = SigningKey::generate().unwrap();
        let mut unsigned = serde_json::to_value(sample(&key)).unwrap();
        unsigned["future_field"] = json!({"x": 1});
        let h = ax_crypto::hash_json(&unsigned).unwrap();
        let mut raw = unsigned;
        raw["content_hash"] = json!(h.to_string());
        raw["signature"] = json!({"key_id": key.key_id(), "alg": "ed25519", "sig": key.sign_revision(&h).to_string()});
        Envelope::verify_json(&raw, keys(&key)).unwrap();
    }

    #[test]
    fn licenses() {
        assert!(License::cc0().allows_redistribution());
        assert!(!License::new("LicenseRef-proprietary").allows_redistribution());
    }
}
