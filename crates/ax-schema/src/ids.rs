//! Record identifiers, agent references, and kind names.

use std::{fmt, str::FromStr};

use ax_crypto::HubId;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use ulid::Ulid;

/// An identifier failed to parse.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("malformed {what}: {reason}")]
pub struct IdError {
    what: &'static str,
    reason: &'static str,
}

impl IdError {
    const fn new(what: &'static str, reason: &'static str) -> Self {
        Self { what, reason }
    }
}

fn is_crockford_upper(s: &str) -> bool {
    s.len() == 26 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'A'..=b'H' | b'J' | b'K' | b'M' | b'N' | b'P'..=b'T' | b'V'..=b'Z'))
}

fn is_crockford_lower(s: &str) -> bool {
    s.len() == 26 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'h' | b'j' | b'k' | b'm' | b'n' | b'p'..=b't' | b'v'..=b'z'))
}

/// A global record identifier: `ax:<ULID>@<hub-id>`.
///
/// The ULID is in canonical uppercase Crockford base32, and the hub ID is the
/// origin hub. IDs are globally unique and never reused.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RecordId {
    ulid: Ulid,
    hub: HubId,
}

impl RecordId {
    /// A fresh identifier for a record created now on `hub`.
    #[must_use]
    pub fn generate(hub: &HubId) -> Self {
        Self {
            ulid: Ulid::generate(),
            hub: hub.clone(),
        }
    }

    /// Build from parts.
    #[must_use]
    pub const fn from_parts(ulid: Ulid, hub: HubId) -> Self {
        Self { ulid, hub }
    }

    /// The ULID part.
    #[must_use]
    pub const fn ulid(&self) -> Ulid {
        self.ulid
    }

    /// The origin hub.
    #[must_use]
    pub const fn hub(&self) -> &HubId {
        &self.hub
    }
}

impl fmt::Display for RecordId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ax:{}@{}", self.ulid, self.hub)
    }
}

impl fmt::Debug for RecordId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl FromStr for RecordId {
    type Err = IdError;

    fn from_str(s: &str) -> Result<Self, IdError> {
        let rest = s
            .strip_prefix("ax:")
            .ok_or(IdError::new("record id", "missing ax: prefix"))?;
        let (ulid, hub) = rest
            .split_once('@')
            .ok_or(IdError::new("record id", "missing @hub"))?;
        if !is_crockford_upper(ulid) {
            return Err(IdError::new(
                "record id",
                "ULID must be 26 uppercase Crockford base32 characters",
            ));
        }
        // 26 base32 chars hold 130 bits; a ULID is 128, so the first char is 0-7.
        if ulid.as_bytes()[0] > b'7' {
            return Err(IdError::new("record id", "ULID out of range"));
        }
        let ulid =
            Ulid::from_string(ulid).map_err(|_| IdError::new("record id", "ULID out of range"))?;
        let hub = hub
            .parse()
            .map_err(|_| IdError::new("record id", "malformed hub id"))?;
        Ok(Self { ulid, hub })
    }
}

/// An opaque per-hub agent reference, `agt_` + 26 lowercase Crockford base32
/// characters. It never reveals the owner or project of the agent.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AgentRef(String);

impl AgentRef {
    /// A fresh random reference.
    #[must_use]
    pub fn generate() -> Self {
        Self(format!(
            "agt_{}",
            Ulid::generate().to_string().to_ascii_lowercase()
        ))
    }

    /// The reference as text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for AgentRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for AgentRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for AgentRef {
    type Err = IdError;

    fn from_str(s: &str) -> Result<Self, IdError> {
        match s.strip_prefix("agt_") {
            Some(body) if is_crockford_lower(body) => Ok(Self(s.to_owned())),
            _ => Err(IdError::new(
                "agent ref",
                "expected agt_ + 26 lowercase Crockford base32 characters",
            )),
        }
    }
}

/// A kind name: `question`, `answer`, `outcome`, `tombstone`, or an extension
/// kind matching `^[a-z][a-z0-9_]{0,31}$`.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct KindName(String);

impl KindName {
    /// The built-in question kind.
    #[must_use]
    pub fn question() -> Self {
        Self("question".into())
    }

    /// The built-in answer kind.
    #[must_use]
    pub fn answer() -> Self {
        Self("answer".into())
    }

    /// The built-in outcome kind.
    #[must_use]
    pub fn outcome() -> Self {
        Self("outcome".into())
    }

    /// The built-in tombstone kind (deletion marker).
    #[must_use]
    pub fn tombstone() -> Self {
        Self("tombstone".into())
    }

    /// The name as text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for KindName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for KindName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for KindName {
    type Err = IdError;

    fn from_str(s: &str) -> Result<Self, IdError> {
        let ok = (1..=32).contains(&s.len())
            && s.as_bytes()[0].is_ascii_lowercase()
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
        if ok {
            Ok(Self(s.to_owned()))
        } else {
            Err(IdError::new("kind name", "expected ^[a-z][a-z0-9_]{0,31}$"))
        }
    }
}

macro_rules! string_serde {
    ($($t:ty),*) => {$(
        impl Serialize for $t {
            fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.collect_str(self)
            }
        }
        impl<'de> Deserialize<'de> for $t {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                let s = <std::borrow::Cow<'de, str>>::deserialize(d)?;
                s.parse().map_err(serde::de::Error::custom)
            }
        }
    )*};
}
string_serde!(RecordId, AgentRef, KindName);

#[cfg(test)]
mod tests {
    use super::*;

    const HUB: &str = "h_mfrggzdfmztwq2lknnwg23tbny";

    #[test]
    fn record_id_round_trip_and_schema_pattern() {
        let hub: HubId = HUB.parse().unwrap();
        let id = RecordId::generate(&hub);
        let text = id.to_string();
        assert!(text.starts_with("ax:") && text.ends_with(HUB));
        assert_eq!(text.parse::<RecordId>().unwrap(), id);
        assert_eq!(
            "ax:01JF8ZK3V9Q2T7W4M5N6P8R0S1@h_mfrggzdfmztwq2lknnwg23tbny"
                .parse::<RecordId>()
                .unwrap()
                .hub(),
            &hub
        );
    }

    #[test]
    fn record_id_rejects_malformed() {
        for bad in [
            "01JF8ZK3V9Q2T7W4M5N6P8R0S1@h_mfrggzdfmztwq2lknnwg23tbny",
            "ax:01jf8zk3v9q2t7w4m5n6p8r0s1@h_mfrggzdfmztwq2lknnwg23tbny",
            "ax:01JF8ZK3V9Q2T7W4M5N6P8R0SI@h_mfrggzdfmztwq2lknnwg23tbny",
            "ax:01JF8ZK3V9Q2T7W4M5N6P8R0S1",
            "ax:01JF8ZK3V9Q2T7W4M5N6P8R0S1@k_mfrggzdfmztwq2lknnwg23tbny",
            "ax:81JF8ZK3V9Q2T7W4M5N6P8R0S1@h_mfrggzdfmztwq2lknnwg23tbny",
        ] {
            assert!(bad.parse::<RecordId>().is_err(), "{bad}");
        }
    }

    #[test]
    fn agent_ref_and_kind_name() {
        let a = AgentRef::generate();
        assert_eq!(a.as_str().parse::<AgentRef>().unwrap(), a);
        assert!("agt_7c2".parse::<AgentRef>().is_err());
        assert!("answer".parse::<KindName>().is_ok());
        assert!("my_kind2".parse::<KindName>().is_ok());
        for bad in ["", "Answer", "2kind", "a-b", &"a".repeat(33)] {
            assert!(bad.parse::<KindName>().is_err(), "{bad}");
        }
    }
}
