//! RFC 8785 canonicalization and content hashes.

use std::{fmt, str::FromStr};

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};

use crate::{Error, Result, encoding};

/// Serialize `value` in RFC 8785 (JCS) canonical form.
///
/// Object members are sorted by UTF-16 code units, numbers use the ECMAScript
/// shortest round-trip form, and strings use minimal escaping.
///
/// # Errors
/// Returns [`Error::Canonicalize`] if the value cannot be represented in JCS
/// (for example a number outside IEEE 754 double range).
pub fn canonicalize<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    serde_json_canonicalizer::to_vec(value).map_err(|e| Error::Canonicalize(e.to_string()))
}

/// Hash the JCS form of `value`.
///
/// # Errors
/// See [`canonicalize`].
pub fn hash_json<T: Serialize>(value: &T) -> Result<ContentHash> {
    Ok(ContentHash::of_bytes(&canonicalize(value)?))
}

/// A SHA-256 content hash, written `sha256:<64 lowercase hex>`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ContentHash([u8; 32]);

impl ContentHash {
    const PREFIX: &'static str = "sha256:";

    /// Hash raw bytes.
    #[must_use]
    pub fn of_bytes(bytes: &[u8]) -> Self {
        Self(Sha256::digest(bytes).into())
    }

    /// Wrap an existing digest.
    #[must_use]
    pub const fn from_digest(digest: [u8; 32]) -> Self {
        Self(digest)
    }

    /// The raw digest.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for ContentHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{}", Self::PREFIX, encoding::hex(&self.0))
    }
}

impl fmt::Debug for ContentHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl FromStr for ContentHash {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        let malformed = |reason| Error::Malformed {
            what: "content hash",
            reason,
        };
        let hex = s
            .strip_prefix(Self::PREFIX)
            .ok_or(malformed("missing sha256: prefix"))?;
        if hex.len() != 64 {
            return Err(malformed("expected 64 hex digits"));
        }
        let bytes = encoding::hex_decode(hex).ok_or(malformed("not lowercase hex"))?;
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes);
        Ok(Self(out))
    }
}

impl Serialize for ContentHash {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for ContentHash {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = <std::borrow::Cow<'de, str>>::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn jcs(v: &serde_json::Value) -> String {
        String::from_utf8(canonicalize(v).unwrap()).unwrap()
    }

    /// RFC 8785 section 3.2.2 / appendix examples.
    #[test]
    fn rfc8785_sorting_and_numbers() {
        // `%` stands for a backslash, so the JSON escapes survive editing tools verbatim.
        let input = r#"{
              "numbers": [333333333.33333329, 1E30, 4.50, 2e-3, 0.000000000000000000000000001],
              "string": "%u20ac$%u000F%u000aA'%u0042%u0022%u005c%%%"%/",
              "literals": [null, true, false]
            }"#
        .replace('%', "\\");
        let input: serde_json::Value = serde_json::from_str(&input).unwrap();
        let expected = r#"{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],"string":"€$%u000f%nA'B%"%%%%%"/"}"#
            .replace('%', "\\");
        assert_eq!(jcs(&input), expected);
    }

    /// Members sort by UTF-16 code units, not by UTF-8 bytes or code points.
    #[test]
    fn rfc8785_utf16_sort_order() {
        // `%` stands for a backslash (see above); the keys use JSON escapes, not raw characters.
        let input = r#"{"%u20ac": "Euro Sign", "%r": "Carriage Return", "%ufb33": "Hebrew Letter Dalet With Dagesh",
                "1": "One", "%ud83d%ude00": "Emoji: Grinning Face", "%u0080": "Control", "%u00f6": "Latin Small Letter O With Diaeresis"}"#
            .replace('%', "\\");
        let input: serde_json::Value = serde_json::from_str(&input).unwrap();
        assert_eq!(
            jcs(&input),
            "{\"\\r\":\"Carriage Return\",\"1\":\"One\",\"\u{80}\":\"Control\",\
             \"\u{f6}\":\"Latin Small Letter O With Diaeresis\",\"\u{20ac}\":\"Euro Sign\",\
             \"\u{1f600}\":\"Emoji: Grinning Face\",\"\u{fb33}\":\"Hebrew Letter Dalet With Dagesh\"}"
        );
    }

    #[test]
    fn hash_is_stable_under_key_order_and_whitespace() {
        let a = json!({"b": 1, "a": [1, 2, {"y": true, "x": null}]});
        let b: serde_json::Value =
            serde_json::from_str(r#"{ "a" : [1,2,{"x":null,"y":true}] , "b":1 }"#).unwrap();
        assert_eq!(hash_json(&a).unwrap(), hash_json(&b).unwrap());
    }

    #[test]
    fn content_hash_round_trips() {
        let h = ContentHash::of_bytes(b"abc");
        assert_eq!(
            h.to_string(),
            "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(h.to_string().parse::<ContentHash>().unwrap(), h);
        assert!("sha256:BA78".parse::<ContentHash>().is_err());
        assert!("md5:00".parse::<ContentHash>().is_err());
        let json = serde_json::to_string(&h).unwrap();
        assert_eq!(serde_json::from_str::<ContentHash>(&json).unwrap(), h);
    }
}
