//! Ed25519 hub keys and revision signatures.

use std::{fmt, str::FromStr};

use ed25519_dalek::{Signature, Signer};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

use crate::{ContentHash, Error, HubId, KeyId, Result, encoding};

/// Domain-separation prefix for revision signatures (`fed/v1` section 3).
const REVISION_CONTEXT: &str = "axrev1\n";

/// An RFC 9421 signature base always starts with a quoted component
/// identifier, so it can never be mistaken for a revision message (which
/// starts with [`REVISION_CONTEXT`]).
fn http_base(base: &[u8]) -> Result<&[u8]> {
    if base.first() == Some(&b'"') {
        Ok(base)
    } else {
        Err(Error::Malformed {
            what: "HTTP signature base",
            reason: "must start with a quoted component identifier",
        })
    }
}

fn revision_message(hash: &ContentHash) -> Vec<u8> {
    let mut msg = Vec::with_capacity(REVISION_CONTEXT.len() + 71);
    msg.extend_from_slice(REVISION_CONTEXT.as_bytes());
    msg.extend_from_slice(hash.to_string().as_bytes());
    msg
}

/// A hub's Ed25519 signing key. The secret never appears in `Debug` output and
/// is zeroized on drop.
pub struct SigningKey(ed25519_dalek::SigningKey);

impl SigningKey {
    /// Generate a fresh key from the operating system's random source.
    ///
    /// # Errors
    /// [`Error::Rng`] if the OS random source fails.
    pub fn generate() -> Result<Self> {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(seed.as_mut()).map_err(|_| Error::Rng)?;
        Ok(Self::from_secret_bytes(&seed))
    }

    /// Load a key from its 32-byte secret seed.
    #[must_use]
    pub fn from_secret_bytes(seed: &[u8; 32]) -> Self {
        Self(ed25519_dalek::SigningKey::from_bytes(seed))
    }

    /// The 32-byte secret seed, for storing the key. Handle with care.
    #[must_use]
    pub fn secret_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.0.to_bytes())
    }

    /// The public half.
    #[must_use]
    pub fn public_key(&self) -> PublicKey {
        PublicKey(self.0.verifying_key())
    }

    /// This key's identifier.
    #[must_use]
    pub fn key_id(&self) -> KeyId {
        self.public_key().key_id()
    }

    /// Sign a revision's content hash.
    #[must_use]
    pub fn sign_revision(&self, hash: &ContentHash) -> RevisionSignature {
        RevisionSignature(self.0.sign(&revision_message(hash)).to_bytes())
    }

    /// Sign an RFC 9421 HTTP message signature base (`ed25519`), for the
    /// signed requests between hubs (`fed/v1` section 4).
    ///
    /// # Errors
    /// [`Error::Malformed`] if `base` is not a signature base (it must
    /// start with a quoted component identifier).
    pub fn sign_http_message(&self, base: &[u8]) -> Result<[u8; 64]> {
        Ok(self.0.sign(http_base(base)?).to_bytes())
    }
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKey")
            .field("key_id", &self.key_id())
            .finish_non_exhaustive()
    }
}

/// An Ed25519 public key. Serialized as unpadded base64url of the raw 32 bytes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PublicKey(ed25519_dalek::VerifyingKey);

impl PublicKey {
    /// Parse a raw 32-byte public key.
    ///
    /// # Errors
    /// [`Error::Malformed`] if the bytes are not a valid curve point.
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self> {
        ed25519_dalek::VerifyingKey::from_bytes(bytes)
            .map(Self)
            .map_err(|_| Error::Malformed {
                what: "public key",
                reason: "not a valid Ed25519 point",
            })
    }

    /// The raw 32 bytes.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0.to_bytes()
    }

    /// The key ID derived from this key.
    #[must_use]
    pub fn key_id(&self) -> KeyId {
        KeyId::from_public_key(&self.to_bytes())
    }

    /// The hub ID derived from this key, for a hub whose first key this is.
    #[must_use]
    pub fn hub_id(&self) -> HubId {
        HubId::from_public_key(&self.to_bytes())
    }

    /// Verify a revision signature over `hash`.
    ///
    /// Uses strict verification (rejects small-order keys and non-canonical
    /// signatures), so a signature has exactly one valid encoding.
    ///
    /// # Errors
    /// [`Error::BadSignature`] if it does not verify.
    pub fn verify_revision(&self, hash: &ContentHash, sig: &RevisionSignature) -> Result<()> {
        self.0
            .verify_strict(&revision_message(hash), &Signature::from_bytes(&sig.0))
            .map_err(|_| Error::BadSignature)
    }

    /// Verify an RFC 9421 HTTP message signature over `base`, strictly.
    ///
    /// # Errors
    /// [`Error::Malformed`] if `base` is not a signature base;
    /// [`Error::BadSignature`] if the signature does not verify.
    pub fn verify_http_message(&self, base: &[u8], sig: &[u8; 64]) -> Result<()> {
        self.0
            .verify_strict(http_base(base)?, &Signature::from_bytes(sig))
            .map_err(|_| Error::BadSignature)
    }
}

impl fmt::Display for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&encoding::b64url(&self.to_bytes()))
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey({})", self.key_id())
    }
}

impl FromStr for PublicKey {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        let bytes: [u8; 32] = encoding::b64url_decode(s)
            .and_then(|b| b.try_into().ok())
            .ok_or(Error::Malformed {
                what: "public key",
                reason: "expected 32 bytes of base64url",
            })?;
        Self::from_bytes(&bytes)
    }
}

impl Serialize for PublicKey {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for PublicKey {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = <std::borrow::Cow<'de, str>>::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

/// A 64-byte Ed25519 signature over a revision. Serialized as unpadded base64url.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RevisionSignature([u8; 64]);

impl RevisionSignature {
    /// The raw signature bytes.
    #[must_use]
    pub const fn to_bytes(&self) -> [u8; 64] {
        self.0
    }

    /// Wrap raw signature bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 64]) -> Self {
        Self(bytes)
    }
}

impl fmt::Display for RevisionSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&encoding::b64url(&self.0))
    }
}

impl fmt::Debug for RevisionSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RevisionSignature({self})")
    }
}

impl FromStr for RevisionSignature {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        encoding::b64url_decode(s)
            .and_then(|b| b.try_into().ok())
            .map(Self)
            .ok_or(Error::Malformed {
                what: "signature",
                reason: "expected 64 bytes of base64url",
            })
    }
}

impl Serialize for RevisionSignature {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for RevisionSignature {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = <std::borrow::Cow<'de, str>>::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn hex32(s: &str) -> [u8; 32] {
        encoding::hex_decode(s).unwrap().try_into().unwrap()
    }

    /// RFC 8032 section 7.1, test 1: our key handling matches the reference vectors.
    #[test]
    fn rfc8032_test1_public_key() {
        let sk = SigningKey::from_secret_bytes(&hex32(
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        ));
        assert_eq!(
            encoding::hex(&sk.public_key().to_bytes()),
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        );
    }

    #[test]
    fn http_signatures_are_separate_from_revision_signatures() {
        let sk = SigningKey::generate().unwrap();
        let pk = sk.public_key();
        let base = b"\"@method\": GET\n\"@signature-params\": (\"@method\")";
        let sig = sk.sign_http_message(base).unwrap();
        pk.verify_http_message(base, &sig).unwrap();
        assert!(pk.verify_http_message(b"\"@method\": PUT", &sig).is_err());
        // A revision message can't be signed or verified as a request.
        let h = ContentHash::of_bytes(b"revision");
        let msg = revision_message(&h);
        assert!(sk.sign_http_message(&msg).is_err());
        let rev = sk.sign_revision(&h);
        assert!(pk.verify_http_message(&msg, &rev.to_bytes()).is_err());
    }

    #[test]
    fn sign_and_verify_revision() {
        let sk = SigningKey::generate().unwrap();
        let pk = sk.public_key();
        let h = ContentHash::of_bytes(b"revision");
        let sig = sk.sign_revision(&h);
        pk.verify_revision(&h, &sig).unwrap();

        let other = ContentHash::of_bytes(b"other");
        assert!(matches!(
            pk.verify_revision(&other, &sig),
            Err(Error::BadSignature)
        ));

        let other_key = SigningKey::generate().unwrap().public_key();
        assert!(other_key.verify_revision(&h, &sig).is_err());
    }

    #[test]
    fn revision_signatures_are_domain_separated() {
        // A plain signature over the hash text (no axrev1 prefix) must not verify as a revision.
        let sk = SigningKey::generate().unwrap();
        let h = ContentHash::of_bytes(b"x");
        let raw = RevisionSignature(sk.0.sign(h.to_string().as_bytes()).to_bytes());
        assert!(sk.public_key().verify_revision(&h, &raw).is_err());
    }

    #[test]
    fn text_round_trips_and_debug_hides_secret() {
        let sk = SigningKey::generate().unwrap();
        let pk = sk.public_key();
        assert_eq!(pk.to_string().parse::<PublicKey>().unwrap(), pk);
        let sig = sk.sign_revision(&ContentHash::of_bytes(b"a"));
        assert_eq!(sig.to_string().parse::<RevisionSignature>().unwrap(), sig);
        let seed_hex = encoding::hex(sk.secret_bytes().as_ref());
        assert!(!format!("{sk:?}").contains(&seed_hex));
        assert_eq!(
            SigningKey::from_secret_bytes(&sk.secret_bytes()).public_key(),
            pk
        );
    }

    proptest! {
        #[test]
        fn any_bitflip_breaks_the_signature(msg in proptest::collection::vec(any::<u8>(), 0..256), bit in 0usize..512) {
            let sk = SigningKey::from_secret_bytes(&[7u8; 32]);
            let h = ContentHash::of_bytes(&msg);
            let mut bytes = sk.sign_revision(&h).to_bytes();
            bytes[bit / 8] ^= 1 << (bit % 8);
            prop_assert!(sk.public_key().verify_revision(&h, &RevisionSignature(bytes)).is_err());
        }
    }
}
