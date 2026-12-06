//! Webhook signatures: [Standard Webhooks] v1 (ADR-0024).
//!
//! A delivery carries `webhook-id`, `webhook-timestamp` (Unix seconds),
//! and `webhook-signature`: space-separated `v1,<base64>` entries, each an
//! HMAC-SHA256 under one of the webhook's secrets over
//! `"{id}.{timestamp}.{body}"`. Secrets are written `whsec_<base64>`.
//!
//! Hubs derive each webhook's secret from a hub-wide webhook key
//! ([`WebhookSecret::derive`]), so the database never holds one.
//!
//! [Standard Webhooks]: https://www.standardwebhooks.com/

use data_encoding::BASE64;
use hmac::{KeyInit as _, Mac as _};
use zeroize::Zeroizing;

use crate::Error;

type HmacSha256 = hmac::Hmac<sha2::Sha256>;

/// How secrets are written.
pub const SECRET_PREFIX: &str = "whsec_";

/// The longest a timestamp may be off from the receiver's clock, in
/// seconds, as Standard Webhooks recommends.
pub const TIMESTAMP_TOLERANCE: i64 = 5 * 60;

/// Domain separation for derived secrets.
const DERIVE_CONTEXT: &[u8] = b"axwh1\n";

/// A webhook's signing secret.
#[derive(Clone, PartialEq, Eq)]
pub struct WebhookSecret(Zeroizing<Vec<u8>>);

impl std::fmt::Debug for WebhookSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WebhookSecret(..)")
    }
}

impl WebhookSecret {
    /// The secret of webhook `id` at `version`, under the hub's webhook
    /// key: a keyed BLAKE3 hash, so it can be recomputed but not learned
    /// from the ID and version alone.
    #[must_use]
    pub fn derive(key: &[u8; 32], id: &[u8; 16], version: u32) -> Self {
        let mut input = Vec::with_capacity(DERIVE_CONTEXT.len() + 20);
        input.extend_from_slice(DERIVE_CONTEXT);
        input.extend_from_slice(id);
        input.extend_from_slice(&version.to_be_bytes());
        Self(Zeroizing::new(
            blake3::keyed_hash(key, &input).as_bytes().to_vec(),
        ))
    }

    /// Parse `whsec_<base64>` (24 to 64 bytes of key, as Standard
    /// Webhooks allows).
    ///
    /// # Errors
    /// [`Error::Malformed`] for anything else.
    pub fn parse(s: &str) -> Result<Self, Error> {
        let malformed = |reason| Error::Malformed {
            what: "webhook secret",
            reason,
        };
        let b64 = s
            .strip_prefix(SECRET_PREFIX)
            .ok_or(malformed("missing the whsec_ prefix"))?;
        let bytes = Zeroizing::new(
            BASE64
                .decode(b64.as_bytes())
                .map_err(|_| malformed("not base64"))?,
        );
        if !(24..=64).contains(&bytes.len()) {
            return Err(malformed("a secret is 24 to 64 bytes"));
        }
        Ok(Self(bytes))
    }

    /// The secret as `whsec_<base64>`, to show the owner once.
    #[must_use]
    pub fn encode(&self) -> String {
        format!("{SECRET_PREFIX}{}", BASE64.encode(&self.0))
    }

    fn mac(&self, id: &str, timestamp: i64, body: &[u8]) -> HmacSha256 {
        // HMAC takes keys of any length.
        let mut mac = HmacSha256::new_from_slice(&self.0).unwrap_or_else(|_| unreachable!());
        mac.update(id.as_bytes());
        mac.update(b".");
        mac.update(timestamp.to_string().as_bytes());
        mac.update(b".");
        mac.update(body);
        mac
    }

    /// One `webhook-signature` entry: `v1,<base64>`.
    #[must_use]
    pub fn sign(&self, id: &str, timestamp: i64, body: &[u8]) -> String {
        format!(
            "v1,{}",
            BASE64.encode(&self.mac(id, timestamp, body).finalize().into_bytes())
        )
    }

    /// Check a delivery's headers and body, as a receiver would: the
    /// timestamp is within [`TIMESTAMP_TOLERANCE`] of `now` (Unix
    /// seconds), and one `v1` entry of `signature` is this secret's
    /// signature (compared in constant time).
    ///
    /// # Errors
    /// [`Error::Malformed`] for a bad or stale timestamp;
    /// [`Error::BadSignature`] if no entry verifies.
    pub fn verify(
        &self,
        id: &str,
        timestamp: &str,
        signature: &str,
        body: &[u8],
        now: i64,
    ) -> Result<(), Error> {
        let ts: i64 = timestamp.trim().parse().map_err(|_| Error::Malformed {
            what: "webhook-timestamp",
            reason: "not a Unix time",
        })?;
        if ts.abs_diff(now) > TIMESTAMP_TOLERANCE.unsigned_abs() {
            return Err(Error::Malformed {
                what: "webhook-timestamp",
                reason: "too far from the current time",
            });
        }
        let ok = signature.split_whitespace().any(|entry| {
            entry
                .strip_prefix("v1,")
                .and_then(|b64| BASE64.decode(b64.as_bytes()).ok())
                .is_some_and(|sig| self.mac(id, ts, body).verify_slice(&sig).is_ok())
        });
        if ok { Ok(()) } else { Err(Error::BadSignature) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_the_standard_webhooks_test_vector() {
        // From the Standard Webhooks reference libraries.
        let secret = WebhookSecret::parse("whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw").unwrap();
        let id = "msg_p5jXN8AQM9LWM0D4loKWxJek";
        let ts = 1_614_265_330;
        let body = br#"{"test": 2432232314}"#;
        assert_eq!(
            secret.sign(id, ts, body),
            "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE="
        );
        secret
            .verify(id, "1614265330", &secret.sign(id, ts, body), body, ts + 60)
            .unwrap();
    }

    #[test]
    fn verification_needs_the_right_secret_body_id_and_time() {
        let key = [7u8; 32];
        let id = [1u8; 16];
        let secret = WebhookSecret::derive(&key, &id, 1);
        let body = br#"{"type":"webhook.test"}"#;
        let sig = secret.sign("evt", 1000, body);
        secret.verify("evt", "1000", &sig, body, 1000).unwrap();
        // Another entry first, as during a rotation.
        let other = WebhookSecret::derive(&key, &id, 2);
        let both = format!("{} {sig}", other.sign("evt", 1000, body));
        secret.verify("evt", "1000", &both, body, 1000).unwrap();
        other.verify("evt", "1000", &both, body, 1000).unwrap();

        for (sec, id, ts, sig, body, now) in [
            (&other, "evt", "1000", sig.as_str(), &body[..], 1000),
            (&secret, "evt2", "1000", sig.as_str(), &body[..], 1000),
            (&secret, "evt", "1001", sig.as_str(), &body[..], 1001),
            (&secret, "evt", "1000", sig.as_str(), &b"{}"[..], 1000),
            (&secret, "evt", "1000", "v2,abc", &body[..], 1000),
            (&secret, "evt", "1000", "", &body[..], 1000),
        ] {
            assert!(matches!(
                sec.verify(id, ts, sig, body, now),
                Err(Error::BadSignature)
            ));
        }
        assert!(matches!(
            secret.verify("evt", "1000", &sig, body, 1000 + TIMESTAMP_TOLERANCE + 1),
            Err(Error::Malformed { .. })
        ));
        assert!(matches!(
            secret.verify("evt", "soon", &sig, body, 1000),
            Err(Error::Malformed { .. })
        ));
    }

    #[test]
    fn derived_secrets_differ_by_key_webhook_and_version_and_round_trip() {
        let a = WebhookSecret::derive(&[1; 32], &[2; 16], 1);
        assert_ne!(a, WebhookSecret::derive(&[3; 32], &[2; 16], 1));
        assert_ne!(a, WebhookSecret::derive(&[1; 32], &[4; 16], 1));
        assert_ne!(a, WebhookSecret::derive(&[1; 32], &[2; 16], 2));
        assert_eq!(WebhookSecret::parse(&a.encode()).unwrap(), a);
        assert!(!format!("{a:?}").contains(&a.encode()[6..]));
        for bad in ["MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw", "whsec_!!", "whsec_AAAA"] {
            assert!(WebhookSecret::parse(bad).is_err(), "{bad}");
        }
    }
}
