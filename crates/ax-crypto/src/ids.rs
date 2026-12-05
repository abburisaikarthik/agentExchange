//! Key IDs and hub IDs (`fed/v1` section 2).
//!
//! Both are the first 16 bytes of SHA-256 over the raw 32-byte Ed25519 public
//! key, in lowercase unpadded base32 (26 characters), with a `k_` or `h_` prefix.
//! A hub ID is derived from the hub's first key and never changes.

use std::{fmt, str::FromStr};

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};

use crate::{Error, Result, encoding};

const ID_CHARS: usize = 26;

fn fingerprint(public_key: &[u8; 32]) -> String {
    let digest = Sha256::digest(public_key);
    encoding::base32(&digest[..16])
}

fn validate(s: &str, prefix: &str, what: &'static str) -> Result<()> {
    let malformed = |reason| Error::Malformed { what, reason };
    let body = s.strip_prefix(prefix).ok_or(malformed("wrong prefix"))?;
    if body.len() != ID_CHARS {
        return Err(malformed("expected 26 base32 characters"));
    }
    if !body
        .bytes()
        .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
    {
        return Err(malformed("not lowercase base32"));
    }
    Ok(())
}

macro_rules! fingerprint_id {
    ($name:ident, $prefix:literal, $what:literal, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $name(String);

        impl $name {
            /// Derive the identifier from a raw Ed25519 public key.
            #[must_use]
            pub fn from_public_key(public_key: &[u8; 32]) -> Self {
                Self(format!("{}{}", $prefix, fingerprint(public_key)))
            }

            /// The identifier as text.
            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl FromStr for $name {
            type Err = Error;

            fn from_str(s: &str) -> Result<Self> {
                validate(s, $prefix, $what)?;
                Ok(Self(s.to_owned()))
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.serialize_str(&self.0)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                let s = <std::borrow::Cow<'de, str>>::deserialize(d)?;
                s.parse().map_err(serde::de::Error::custom)
            }
        }
    };
}

fingerprint_id!(
    KeyId,
    "k_",
    "key id",
    "Identifies one Ed25519 key: `k_` + 26 base32 characters."
);
fingerprint_id!(
    HubId,
    "h_",
    "hub id",
    "Identifies a hub, derived from its first key: `h_` + 26 base32 characters."
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derivation_matches_spec() {
        // RFC 8032 test 1 public key.
        let pk: [u8; 32] = encoding::hex_decode(
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        )
        .unwrap()
        .try_into()
        .unwrap();
        let k = KeyId::from_public_key(&pk);
        let h = HubId::from_public_key(&pk);
        assert_eq!(k.as_str().len(), 28);
        assert_eq!(&k.as_str()[2..], &h.as_str()[2..]);
        // Expected value computed independently: base32(sha256(pk)[..16]).
        let digest = Sha256::digest(pk);
        assert_eq!(k.as_str(), format!("k_{}", encoding::base32(&digest[..16])));
        assert_eq!(k.to_string().parse::<KeyId>().unwrap(), k);
        assert_eq!(h.to_string().parse::<HubId>().unwrap(), h);
    }

    #[test]
    fn rejects_malformed() {
        assert!("h_short".parse::<HubId>().is_err());
        assert!(
            "k_mfrggzdfmztwq2lknnwg23tbny".parse::<HubId>().is_err(),
            "wrong prefix"
        );
        assert!(
            "h_MFRGGZDFMZTWQ2LKNNWG23TBNY".parse::<HubId>().is_err(),
            "uppercase"
        );
        assert!(
            "h_mfrggzdfmztwq2lknnwg23tbn1".parse::<HubId>().is_err(),
            "digit 1 is not base32"
        );
        assert!("h_mfrggzdfmztwq2lknnwg23tbny".parse::<HubId>().is_ok());
    }
}
